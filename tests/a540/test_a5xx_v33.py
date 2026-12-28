from dataclasses import replace
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_host as host  # noqa: E402
import a5xx_offscreen as off  # noqa: E402
import a5xx_v31 as v31  # noqa: E402
import a5xx_v33 as v33  # noqa: E402
import a5xx_v33_probe  # noqa: E402

PROGRAM_EVIDENCE = ROOT / "tools/a540/evidence/20g81-v3-program.json"
V33_EVIDENCE = ROOT / "tools/a540/evidence/a5xx-v33-relocations.json"
FIXED_SEQUENCE = 0x22220001


class V33RelocationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.program_evidence = json.loads(PROGRAM_EVIDENCE.read_text())
        cls.pair = v31.ProgramPair.from_compiled_evidence(cls.program_evidence)
        cls.template = v31.build_v31_triangle_words(cls.pair, FIXED_SEQUENCE)

    def _apply(self, table=None):
        return v33.apply_relocations(
            self.template, self.pair, table or v33.layout_a())

    def _expect(self, action, needle):
        with self.assertRaisesRegex(v33.V33Error, needle):
            action()

    def test_fixed_v32_vector_is_preserved(self):
        self.assertEqual(344, len(self.template))
        self.assertEqual(
            "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c",
            v31.sha256_le32(self.template))
        self.assertEqual("7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c",
                         v31.sha256_le32(v31.build_v31_triangle_words(
                             self.pair, FIXED_SEQUENCE)))

    def test_two_layouts_resolve_page_mappings_guards_and_carry(self):
        for table in (v33.layout_a(), v33.layout_b()):
            v33.validate_layout(table)
            resolved = v33.resolve_layout(table)
            self.assertEqual(set(v33.BUFFER_KINDS),
                             set(resolved.by_kind()))
            for buffer in table.buffers:
                self.assertEqual(0, buffer.mapping_iova % v33.PAGE_SIZE)
                self.assertEqual(0, buffer.mapping_size % v33.PAGE_SIZE)
                self.assertGreaterEqual(buffer.guard_before, v33.PAGE_SIZE)
                self.assertGreaterEqual(buffer.guard_after, v33.PAGE_SIZE)
                self.assertEqual(v33.EXPECTED_VALID_LENGTH[buffer.kind],
                                 buffer.valid_length)
                self.assertGreaterEqual(
                    buffer.mapping_size,
                    buffer.data_offset + buffer.valid_length)
                self.assertNotEqual(buffer.valid_length, buffer.mapping_size)
            resolved_map = {k: v.iova for k, v in resolved.by_kind().items()}
            for index, left in enumerate(resolved.buffers):
                for right in resolved.buffers[index + 1:]:
                    self.assertTrue(left.block_end <= right.block_first or
                                    right.block_end <= left.block_first)
        layout_b = v33.resolve_layout(v33.layout_b()).by_kind()
        self.assertEqual(0x000000A1_00000000, layout_b["vs_code"].iova)
        self.assertEqual(0x000000A0_FFFFF000,
                         layout_b["vs_code"].mapping_iova)
        self.assertEqual(0x1000, layout_b["vs_code"].data_offset)

    def test_typed_relocations_change_only_permitted_positions(self):
        for table in (v33.layout_a(), v33.layout_b()):
            before = list(self.template)
            result = v33.apply_relocations(self.template, self.pair, table)
            self.assertEqual(before, self.template)
            permitted = sorted(
                index for rel in result.plan.relocations
                for index in (rel.word_index, rel.word_index + 1))
            self.assertTrue(set(result.changed_dword_indices).issubset(
                set(permitted)))
            self.assertEqual(
                tuple(sorted(result.changed_dword_indices)),
                result.changed_dword_indices)
            # Inline shader payload dwords are never relocation sites.
            for start, end in ((169, 201), (205, 237)):
                self.assertEqual(self.template[start:end],
                                 list(result.words[start:end]))
            self.assertEqual(
                [rel.site for rel in result.plan.relocations],
                ["target", "vs_object", "fs_object", "vertex_fetch0",
                 "vertex_fetch1", "index", "fence"])
            self.assertEqual(
                [rel.word_index for rel in result.plan.relocations],
                [100, 152, 159, 302, 312, 336, 341])
            # Independent decode reports the typed resolved addresses.
            decoded = v31.decode_v31_stream(result.words)
            addresses = v33._relocated_addresses(decoded)
            expected = v33._resolved_site_values(result.resolved)
            self.assertEqual(addresses, expected)
            self.assertEqual(v31.sha256_le32(self.template),
                             "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c")

    def test_relocated_execution_matches_independent_reference_and_padding(self):
        for table in (v33.layout_a(), v33.layout_b()):
            result = v33.apply_relocations(self.template, self.pair, table)
            decoded_frame, samples = v33.execute_v33_decoded(
                result.decoded, self.pair, table)
            reference, _ = v31.cpu_reference_v31()
            self.assertEqual(reference.data, decoded_frame.data)
            self.assertEqual(
                "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
                __import__("hashlib").sha256(decoded_frame.data).hexdigest())
            self.assertTrue(v31._target_spec(result.decoded) == v31.FIXED_SPEC)
            # 68-byte row-tail sentinel survives the same relocated execution.
            for y in range(v31.FIXED_HEIGHT):
                tail_start = y * v31.FIXED_PITCH + v31.FIXED_WIDTH * 4
                tail_end = (y + 1) * v31.FIXED_PITCH
                self.assertTrue(all(
                    value == v31.FIXED_SENTINEL
                    for value in decoded_frame.data[tail_start:tail_end]))
            pixel = [decoded_frame.data[17 * v31.FIXED_PITCH + 30 * 4 + i]
                     for i in range(4)]
            self.assertEqual([117, 100, 93, 255], pixel)
            self.assertEqual([93, 100, 117, 255],
                             [pixel[2], pixel[1], pixel[0], pixel[3]])

    def test_fence_completion_is_independent_from_pixel_execution(self):
        table = v33.layout_a()
        result = v33.apply_relocations(self.template, self.pair, table)
        resolved = result.resolved.by_kind()
        sentinel = bytearray([v31.FIXED_SENTINEL]) * v31.FIXED_SPEC.size
        frame = off.Framebuffer(v31.FIXED_SPEC)
        completion = host.CompletionModel()
        completion.register(FIXED_SEQUENCE, resolved["marker"].iova,
                            expected_value=FIXED_SEQUENCE, ring_range=(0, 344))
        self.assertEqual("irq_observed", completion.inject_irq(FIXED_SEQUENCE))
        self.assertEqual("rptr_observed", completion.inject_rptr(344))
        self.assertEqual("pending",
                         completion.tasks[FIXED_SEQUENCE].status)
        self.assertEqual(sentinel, frame.data)
        self.assertEqual("completed",
                         completion.inject_writeback(FIXED_SEQUENCE,
                                                     FIXED_SEQUENCE))
        self.assertEqual("completed",
                         completion.tasks[FIXED_SEQUENCE].status)
        self.assertEqual(sentinel, frame.data)
        executed, _ = v33.execute_v33_decoded(result.decoded, self.pair, table)
        self.assertEqual(frame.data, sentinel)
        self.assertNotEqual(executed.data, sentinel)

    def test_ring_wrap_and_atomic_rejection(self):
        table = v33.layout_a()
        result = v33.apply_relocations(self.template, self.pair, table)
        ring = host.RingAllocator(512, wptr=400, rptr=400)
        reservation = ring.allocate(list(result.words))
        self.assertTrue(reservation.wrapped)
        self.assertEqual(0, reservation.start)
        self.assertEqual(344, reservation.next_wptr)
        self.assertEqual(400, reservation.pad_header_index)
        self.assertEqual(111, reservation.pad_skip_dwords)
        self.assertEqual(host.pkt7_header(host.CP_NOP, 111),
                         ring.storage[400])
        self.assertEqual(0xA5A5A5A5, ring.storage[511])
        before = list(ring.storage)
        with self.assertRaises(host.RingFull):
            ring.allocate(list(result.words))
        self.assertEqual(before, ring.storage)
        self.assertEqual(344, ring.wptr)

        ring2 = host.RingAllocator(512, wptr=400, rptr=400)
        ring_before = list(ring2.storage)
        bad = v33.layout_a()
        bad_buffers = list(bad.buffers)
        bad_buffers[0] = replace(bad_buffers[0], writable=False)
        with self.assertRaises(v33.V33Error):
            v33.apply_relocations(self.template, self.pair,
                                  v33.BufferTable(tuple(bad_buffers)))
        self.assertEqual(ring_before, ring2.storage)
        self.assertEqual(400, ring2.wptr)

    def test_layout_contract_negatives_and_64bit_ranges(self):
        base = v33.layout_a()
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(base.buffers[:-1])), "exactly six")
        duplicate_kind = list(base.buffers)
        duplicate_kind[2] = replace(duplicate_kind[2], kind="vertex",
                                    owner="vertices", valid_length=36,
                                    handle=0x2299, generation=29)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(duplicate_kind))), "duplicate buffer kind")
        duplicate_handle = list(base.buffers)
        duplicate_handle[2] = replace(duplicate_handle[2],
                                      handle=duplicate_handle[0].handle)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(duplicate_handle))), "duplicate buffer handle")
        misaligned = list(base.buffers)
        misaligned[0] = replace(misaligned[0],
                                mapping_iova=misaligned[0].mapping_iova + 1)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(misaligned))), "page aligned")
        bad_guard = list(base.buffers)
        bad_guard[1] = replace(bad_guard[1], guard_before=0)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(bad_guard))), "guard before")
        alias = list(base.buffers)
        alias[2] = replace(alias[2], mapping_iova=alias[0].mapping_iova,
                           mapping_size=alias[0].mapping_size)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(alias))), "ownership spaces alias")
        wrong_owner = list(base.buffers)
        wrong_owner[0] = replace(wrong_owner[0], owner="attacker")
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(wrong_owner))), "owner mismatch")
        truncated = list(base.buffers)
        truncated[2] = replace(truncated[2], valid_length=5)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(truncated))), "valid length mismatch")
        readonly = list(base.buffers)
        readonly[0] = replace(readonly[0], writable=False)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(readonly))), "read-only target")
        overflow = list(base.buffers)
        overflow[4] = replace(overflow[4], mapping_iova=0xFFFFFFFFFFFFF000,
                              mapping_size=0x2000, data_offset=0x1000)
        self._expect(lambda: v33.apply_relocations(
            self.template, self.pair,
            v33.BufferTable(tuple(overflow))), "overflows 64-bit")
        self._expect(lambda: v33.apply_relocations(
            self.template[:-1], self.pair, base), "344 dwords")

    def test_plan_negatives_are_rejected_atomically(self):
        table = v33.layout_a()
        plan = v33.build_relocation_plan(
            self.template, self.pair, table)
        self._expect(lambda: v33.validate_relocation_plan(
            self.template, self.pair, table,
            v33.RelocationPlan(plan.relocations[:-1])),
            "exactly seven")
        duplicate = list(plan.relocations)
        duplicate[-1] = duplicate[-2]
        self._expect(lambda: v33.validate_relocation_plan(
            self.template, self.pair, table,
            v33.RelocationPlan(tuple(duplicate))), "duplicate relocation site")
        misplaced = list(plan.relocations)
        misplaced[0] = replace(misplaced[0], word_index=101)
        self._expect(lambda: v33.validate_relocation_plan(
            self.template, self.pair, table,
            v33.RelocationPlan(tuple(misplaced))), "misplaced relocation")
        stale = list(plan.relocations)
        stale[5] = replace(stale[5], generation=stale[5].generation + 1)
        self._expect(lambda: v33.validate_relocation_plan(
            self.template, self.pair, table,
            v33.RelocationPlan(tuple(stale))), "stale generation")
        wrong_kind = list(plan.relocations)
        wrong_kind[0] = replace(wrong_kind[0], kind="vertex")
        self._expect(lambda: v33.validate_relocation_plan(
            self.template, self.pair, table,
            v33.RelocationPlan(tuple(wrong_kind))), "wrong typed relocation kind")
        inline = list(plan.relocations)
        inline[3] = replace(inline[3], word_index=169)
        self._expect(lambda: v33.validate_relocation_plan(
            self.template, self.pair, table,
            v33.RelocationPlan(tuple(inline))), "inline shader")
        original = list(self.template)
        bad_plan = v33.RelocationPlan(tuple(inline))
        with self.assertRaises(v33.V33Error):
            v33.apply_relocations(self.template, self.pair, table, bad_plan)
        self.assertEqual(original, self.template)

    def test_evidence_matches_probe_and_has_no_hardware_claim(self):
        expected = json.loads(V33_EVIDENCE.read_text())
        actual = a5xx_v33_probe.build_report()
        self.assertEqual(expected, actual)
        self.assertFalse(actual["qualification"]["hardware"])
        self.assertFalse(actual["qualification"]["pixels"])
        self.assertFalse(actual["qualification"]["gpu_execution_ready"])
        self.assertFalse(actual["qualification"]["device_access"])
        self.assertTrue(actual["qualification"]["fixed_v32_vector_preserved"])
        self.assertTrue(all(actual["negative_tests"].values()))
        self.assertTrue(actual["layouts"]["layout_b"]["carry_observed"])
        self.assertEqual(
            [100, 101, 152, 153, 159, 160, 302, 303, 312, 313, 336, 337, 341, 342],
            actual["layouts"]["layout_a"]["changed_dword_indices"])
        self.assertEqual(
            [100, 101, 153, 159, 160, 302, 303, 312, 313, 336, 337, 341, 342],
            actual["layouts"]["layout_b"]["changed_dword_indices"])
        self.assertTrue(actual["layouts"]["layout_a"]["only_permitted_dwords_changed"])
        self.assertTrue(actual["layouts"]["layout_b"]["only_permitted_dwords_changed"])
        self.assertTrue(actual["layouts"]["layout_a"]["inline_shader_code_unchanged"])
        self.assertTrue(actual["layouts"]["layout_b"]["inline_shader_code_unchanged"])
        text = V33_EVIDENCE.read_text()
        for marker in ("/Users/", "/Volumes/", "/home/", "/tmp/"):
            self.assertNotIn(marker, text)


if __name__ == "__main__":
    unittest.main()
