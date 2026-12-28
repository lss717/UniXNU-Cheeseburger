from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_host as host  # noqa: E402
import a5xx_v31 as v31  # noqa: E402
import a5xx_v33 as v33  # noqa: E402
import a5xx_v34 as v34  # noqa: E402
import a5xx_v34_probe  # noqa: E402

PROGRAM_EVIDENCE = ROOT / "tools/a540/evidence/20g81-v3-program.json"
V34_EVIDENCE = ROOT / "tools/a540/evidence/a5xx-v34-sysmem-stream.json"
SEQUENCE = 0x22220001


class V34FixedSysmemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = json.loads(PROGRAM_EVIDENCE.read_text())
        cls.pair = v31.ProgramPair.from_compiled_evidence(evidence)
        cls.template = v34.build_v34_template(cls.pair, SEQUENCE)

    def _expect(self, action, needle):
        with self.assertRaisesRegex(v34.V34Error, needle):
            action()

    def test_v33_fixed_vector_preserved_and_v34_template_contract(self):
        old = v31.build_v31_triangle_words(self.pair, SEQUENCE)
        self.assertEqual(344, len(old))
        self.assertEqual(
            "7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c",
            v31.sha256_le32(old))
        self.assertEqual(549, len(self.template.words))
        self.assertEqual(9, len(self.template.slots))
        self.assertEqual(2, len(self.template.code_spans))
        self.assertEqual(
            ["restore", "sysmem_prep", "draw_state", "program_vfd",
             "draw", "sysmem_fini", "fence"],
            [span.name for span in self.template.state_spans])
        decoded = v34.decode_v34_stream(
            self.template.words, self.pair, sequence=SEQUENCE)
        self.assertEqual(9, len(decoded.observed))
        self.assertTrue(all(item.address == 0 for item in decoded.observed))
        v34.validate_v34_template(self.template, self.pair)
        self.assertEqual(
            [130, 338, 345, 488, 498, 523, 536, 541, 546],
            [slot.word_index for slot in self.template.slots])
        self.assertEqual(
            ["target", "vs_object", "fs_object", "vertex_fetch0",
             "vertex_fetch1", "index", "sysmem_flush_color",
             "sysmem_flush_depth", "completion_fence"],
            [slot.site for slot in self.template.slots])

    def test_two_layouts_only_typed_slots_change(self):
        for table in (v33.layout_a(), v33.layout_b()):
            before = tuple(self.template.words)
            result = v34.apply_v34_template(self.template, self.pair, table)
            self.assertEqual(before, self.template.words)
            permitted = sorted(
                index for slot in self.template.slots
                for index in (slot.word_index, slot.word_index + 1))
            self.assertTrue(set(result.changed_dword_indices).issubset(
                set(permitted)))
            self.assertEqual(sorted(result.changed_dword_indices),
                             list(result.changed_dword_indices))
            for (start, end), variant in zip(
                    self.template.code_spans, (self.pair.vs, self.pair.fs)):
                self.assertEqual(self.template.words[start:end],
                                 result.words[start:end])
                self.assertEqual(variant.binary_words,
                                 tuple(result.words[start:end]))
            for item in result.decoded.observed:
                self.assertEqual(result.addresses[item.slot.site],
                                 item.address)
            frame, _ = v34.execute_v34_decoded(
                result.decoded, self.pair, table)
            reference, _ = v31.cpu_reference_v31()
            self.assertEqual(reference.data, frame.data)
            self.assertEqual(
                "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
                hashlib.sha256(frame.data).hexdigest())
            for y in range(v31.FIXED_HEIGHT):
                start = y * v31.FIXED_PITCH + v31.FIXED_WIDTH * 4
                end = (y + 1) * v31.FIXED_PITCH
                self.assertTrue(all(value == v31.FIXED_SENTINEL
                                    for value in frame.data[start:end]))
            off_ = 17 * v31.FIXED_PITCH + 30 * 4
            self.assertEqual([117, 100, 93, 255],
                             list(frame.data[off_:off_ + 4]))

    def test_fixed_sysmem_state_and_disabled_features(self):
        result = v34.apply_v34_template(
            self.template, self.pair, v33.layout_a())
        regs = result.decoded.registers
        expected = {
            v34.REG_RB_CCU_CNTL: 0x10000000,
            v34.REG_RB_CNTL: 0x00020000,
            v34.REG_GRAS_SC_SCREEN_SCISSOR_CNTL: 0,
            v34.REG_GRAS_SC_WINDOW_SCISSOR_TL: 0,
            v34.REG_GRAS_SC_WINDOW_SCISSOR_TL + 1: v34.BR,
            v34.REG_RB_WINDOW_OFFSET: 0,
            v34.REG_VPC_SO_OVERRIDE: 0,
            v34.REG_RB_RENDER_CNTL: 0x8,
            v34.REG_GRAS_SC_CNTL: 0x8,
            v31.REG_RB_RENDER_COMPONENTS: 0xF,
            v31.REG_RB_DEPTH_CNTL: 0x1C,
            v34.REG_RB_DEPTH_BUFFER_INFO: 0,
            v31.REG_SP_BLEND_CNTL: 0x100,
            v31.REG_RB_BLEND_CNTL: 0xFFFF0000,
            v31.REG_GRAS_CL_VPORT_XOFFSET_0: v34.VIEWPORT_WORDS[0],
            v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 1: v34.VIEWPORT_WORDS[1],
            v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 2: v34.VIEWPORT_WORDS[2],
            v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 3: v34.VIEWPORT_WORDS[3],
            v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 4: v34.VIEWPORT_WORDS[4],
            v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 5: v34.VIEWPORT_WORDS[5],
        }
        for reg, value in expected.items():
            self.assertEqual(value, regs.get(reg), hex(reg))
        self.assertEqual(v34.TARGET_INFO, regs.get(v34.REG_RB_MRT_BUF_INFO))
        self.assertEqual(v34.TARGET_PITCH_DWORDS,
                         regs.get(v34.REG_RB_MRT_BUF_INFO + 1))
        self.assertEqual(v34.TARGET_ARRAY_PITCH_DWORDS,
                         regs.get(v34.REG_RB_MRT_BUF_INFO + 2))
        self.assertEqual(0, regs.get(v34.REG_GRAS_LRZ_CNTL))
        for i in range(1, 8):
            self.assertEqual(0, regs.get(v34.REG_RB_MRT_BUF_INFO + 7 * i))
        for base in (v34.REG_TPL1_TP_RAS_MSAA_CNTL,
                     v34.REG_RB_RAS_MSAA_CNTL,
                     v34.REG_GRAS_SC_RAS_MSAA_CNTL):
            self.assertEqual(0, regs.get(base))
            self.assertEqual(4, regs.get(base + 1))
        event_ids = [packet.payload[0] & 0xFF
                     for packet in result.decoded.packets
                     if packet.packet_type == 7 and
                     packet.identifier == v34.CP_EVENT_WRITE]
        self.assertEqual([25, 38, 29, 28, 4], event_ids)
        render_mode = [p for p in result.decoded.packets
                       if p.packet_type == 7 and
                       p.identifier == v34.CP_SET_RENDER_MODE]
        self.assertEqual(1, len(render_mode))
        self.assertEqual((1, 0, 0, 0, 0), render_mode[0].payload)
        direct = indirect = 0
        for p in result.decoded.packets:
            if p.packet_type == 7 and p.identifier == v34.CP_LOAD_STATE4:
                src = (p.payload[0] >> 16) & 3
                direct += int(src == v31.SS4_DIRECT)
                indirect += int(src == 1)
        self.assertEqual((2, 0), (direct, indirect))

    def test_prefix_length_variation_and_stale_plan(self):
        base_plan = v34.bind_v34_plan(self.template, v33.layout_b())
        clean_frame, _ = v31.cpu_reference_v31()
        clean_slots = [slot.word_index for slot in self.template.slots]
        for n, shift in ((1, 2), (5, 6)):
            prefix = v34.build_v34_template(
                self.pair, SEQUENCE, extra_leading_nops=n)
            result = v34.apply_v34_template(
                prefix, self.pair, v33.layout_b())
            self.assertEqual(len(self.template.words) + shift,
                             len(result.words))
            self.assertEqual([slot.word_index for slot in prefix.slots],
                             [index + shift for index in clean_slots])
            frame, _ = v34.execute_v34_decoded(
                result.decoded, self.pair, v33.layout_b())
            self.assertEqual(clean_frame.data, frame.data)
            with self.assertRaisesRegex(
                    v34.V34Error, "stale/misplaced relocation slot"):
                v34.validate_v34_plan(
                    prefix, self.pair, v33.layout_b(), base_plan)

    def test_missing_reordered_inline_shader_and_atomic_refusal(self):
        packets = host.decode_stream(self.template.words)
        missing_words = list(self.template.words)
        packet = next(p for p in packets
                      if p.packet_type == 4 and
                      p.identifier == v34.REG_HLSQ_UPDATE_CNTL)
        del missing_words[packet.offset:packet.offset + packet.total_dwords]
        missing = replace(self.template, words=tuple(missing_words))
        self._expect(lambda: v34.validate_v34_template(missing, self.pair), "packet mismatch")
        reordered_words = list(self.template.words)
        reordered_words[0:6], reordered_words[6:12] = (
            reordered_words[6:12], reordered_words[0:6])
        reordered = replace(self.template, words=tuple(reordered_words))
        self._expect(lambda: v34.validate_v34_template(reordered, self.pair), "packet")
        inline = replace(self.template, slots=(
            replace(self.template.slots[0],
                    word_index=self.template.code_spans[0][0]),
            *self.template.slots[1:]))
        self._expect(lambda: v34.validate_v34_template(inline, self.pair),
                     "stale/misplaced relocation slot")
        readonly = v33.BufferTable(tuple(
            replace(buffer, writable=False) if buffer.kind == "target"
            else buffer for buffer in v33.layout_a().buffers))
        original = list(self.template.words)
        with self.assertRaisesRegex(v34.V34Error, "read-only target"):
            v34.apply_v34_template(self.template, self.pair, readonly)
        self.assertEqual(original, list(self.template.words))

    def test_prior_draw_state_pollution_recovers(self):
        clean = v34.apply_v34_template(
            self.template, self.pair, v33.layout_a())
        polluted_template = v34.build_v34_template(
            self.pair, SEQUENCE, prior_pollution=True)
        self.assertEqual(583, len(polluted_template.words))
        self.assertEqual("prior_pollution",
                         polluted_template.state_spans[0].name)
        polluted = v34.apply_v34_template(
            polluted_template, self.pair, v33.layout_a())
        self.assertTrue(all(
            polluted.decoded.registers.get(reg) == value
            for reg, value in v34.critical_final_state().items()))
        replayed = v34.replay_register_state(
            clean.decoded.packets, v34.polluted_state_sample())
        self.assertTrue(all(
            replayed.get(reg) == value
            for reg, value in v34.critical_final_state().items()))
        frame, _ = v34.execute_v34_decoded(
            polluted.decoded, self.pair, v33.layout_a())
        reference, _ = v31.cpu_reference_v31()
        self.assertEqual(reference.data, frame.data)

    def test_ring_capacity_wrap_and_atomicity(self):
        result = v34.apply_v34_template(
            self.template, self.pair, v33.layout_a())
        ring = host.RingAllocator(1024, wptr=900, rptr=800)
        res = ring.allocate(list(result.words))
        self.assertTrue(res.wrapped)
        self.assertEqual(0, res.start)
        self.assertEqual(549, res.next_wptr)
        self.assertEqual(900, res.pad_header_index)
        self.assertEqual(123, res.pad_skip_dwords)
        self.assertEqual(host.pkt7_header(host.CP_NOP, 123), ring.storage[900])
        self.assertEqual(0xA5A5A5A5, ring.storage[1023])
        full = host.RingAllocator(1024)
        full.allocate(list(result.words))
        before = list(full.storage)
        with self.assertRaises(host.RingFull):
            full.allocate(list(result.words))
        self.assertEqual(before, full.storage)
        readonly = v33.BufferTable(tuple(
            replace(buffer, writable=False) if buffer.kind == "target"
            else buffer for buffer in v33.layout_a().buffers))
        bad_ring = host.RingAllocator(1024, wptr=900, rptr=800)
        bad_before = list(bad_ring.storage)
        with self.assertRaises(v34.V34Error):
            v34.apply_v34_template(self.template, self.pair, readonly)
        self.assertEqual(bad_before, bad_ring.storage)

    def test_probe_evidence_and_no_hardware_claim(self):
        expected = json.loads(V34_EVIDENCE.read_text())
        actual = a5xx_v34_probe.build_report()
        self.assertEqual(expected, actual)
        self.assertFalse(actual["qualification"]["hardware"])
        self.assertFalse(actual["qualification"]["pixels"])
        self.assertFalse(actual["qualification"]["gpu_execution_ready"])
        self.assertFalse(actual["qualification"]["device_access"])
        self.assertFalse(actual["qualification"]["ir3_execution_claimed"])
        self.assertTrue(all(actual["negative_tests"].values()))
        self.assertTrue(all(actual["disabled_features"][key] for key in (
            "single_target", "inactive_mrt_descriptors_zero", "single_sample",
            "depth_disabled", "blend_disabled", "texture_counts_zero",
            "render_mode_bypass")))
        self.assertEqual(2, actual["disabled_features"]["direct_shader_loads"])
        self.assertEqual(0, actual["disabled_features"]["indirect_shader_loads"])
        self.assertEqual([25, 38, 29, 28, 4],
                         actual["disabled_features"]["event_ids"])
        self.assertTrue(
            actual["pollution_recovery"]["critical_registers_recovered"])


if __name__ == "__main__":
    unittest.main()
