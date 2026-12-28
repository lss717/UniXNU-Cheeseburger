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
import a5xx_v35 as v35  # noqa: E402
import a5xx_v35_probe  # noqa: E402

PROGRAM_EVIDENCE = ROOT / "tools/a540/evidence/20g81-v3-program.json"
V35_EVIDENCE = ROOT / "tools/a540/evidence/a5xx-v35-kernel-ring-completion.json"
SEQUENCE = 0x22220001


class V35SubmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        evidence = json.loads(PROGRAM_EVIDENCE.read_text(encoding="utf-8"))
        cls.pair = v31.ProgramPair.from_compiled_evidence(evidence)
        cls.template = v35.build_v35_template(cls.pair, SEQUENCE)

    def test_v34_vector_is_preserved_and_v35_adds_full_restore_lrz(self):
        old34 = v34.build_v34_template(self.pair, SEQUENCE)
        self.assertEqual(549, len(old34.words))
        self.assertEqual(
            "862865a515e7c41eff00e84cf7d37dd2858f6b97b8f390739976c2be700f3fa3",
            v31.sha256_le32(old34.words))
        self.assertEqual(631, len(self.template.words))
        self.assertEqual(
            "1ae0794c65ca951a0b8c49f51286ec68da6461cebf58cec10d0e70ee86baf684",
            v31.sha256_le32(self.template.words))
        self.assertEqual(
            [212, 420, 427, 570, 580, 605, 618, 623, 628],
            [slot.word_index for slot in self.template.slots])
        self.assertEqual(
            ["restore", "sysmem_prep", "draw_state", "program_vfd",
             "draw", "sysmem_fini", "fence"],
            [span.name for span in self.template.state_spans])
        decoded = v35.decode_v35_stream(
            self.template.words, self.pair, sequence=SEQUENCE)
        v35.validate_v35_template(self.template, self.pair)
        self.assertEqual(9, len(decoded.observed))
        self.assertEqual(2, len(decoded.code_spans))
        # Full restore point values are the Mesa fixed-point values, not the
        # later draw-state override.
        events = [p for p in decoded.packets
                  if p.packet_type == 7 and p.identifier == host.CP_EVENT_WRITE]
        self.assertEqual([38, 25, 38, 29, 28, 4],
                         [p.payload[0] & 0xFF for p in events])
        minmax = [p for p in decoded.packets
                  if p.packet_type == 4 and
                  p.identifier == v35.REG_GRAS_SU_POINT_MINMAX]
        self.assertEqual((0xFFC00010, 8), minmax[0].payload)

    def test_full_restore_and_stack_tail_present(self):
        packets = host.decode_stream(self.template.words)
        restore_end = next(span.end_word for span in self.template.state_spans
                           if span.name == "restore")
        restore_packets = [p for p in packets if p.offset < restore_end]
        identifiers = [p.identifier for p in restore_packets
                       if p.packet_type == 4]
        for required in (
                v35.REG_GRAS_SU_POINT_MINMAX,
                v35.REG_GRAS_SU_LAYERED,
                v35.REG_VPC_SO_BUF_CNTL,
                v35.REG_VPC_SO_BUFFER_OFFSET0,
                v35.REG_VPC_SO_BUFFER_OFFSET1,
                v35.REG_VPC_SO_BUFFER_OFFSET2,
                v35.REG_VPC_SO_BUFFER_OFFSET3,
                v35.REG_PC_GS_LAYERED,
                v35.REG_UNKNOWN_E004,
                v35.REG_UNKNOWN_E5DB,
                v35.REG_UNKNOWN_E7C0,
                v35.REG_UNKNOWN_E7D9):
            self.assertIn(required, identifiers)
        # The prep LRZ triple is between restore and CP_SKIP.
        lrz = [p for p in packets
               if p.packet_type == 4 and
               p.identifier == v35.REG_GRAS_LRZ_CNTL]
        self.assertGreaterEqual(len(lrz), 4)
        self.assertEqual((1,), lrz[0].payload)
        self.assertEqual((0,), lrz[1].payload)

    def test_two_layouts_and_independent_frame_reference(self):
        reference, _ = v31.cpu_reference_v31()
        for table in (v33.layout_a(), v33.layout_b()):
            before = tuple(self.template.words)
            result = v35.apply_v35_template(self.template, self.pair, table)
            self.assertEqual(before, self.template.words)
            permitted = sorted(index for slot in self.template.slots
                               for index in (slot.word_index, slot.word_index + 1))
            self.assertTrue(set(result.changed_dword_indices).issubset(permitted))
            frame, _ = v35.execute_v35_decoded(result.decoded, self.pair, table)
            self.assertEqual(reference.data, frame.data)
            self.assertEqual(
                "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a",
                hashlib.sha256(frame.data).hexdigest())
            for y in range(v31.FIXED_HEIGHT):
                start = y * v31.FIXED_PITCH + v31.FIXED_WIDTH * 4
                end = (y + 1) * v31.FIXED_PITCH
                self.assertTrue(all(v == v31.FIXED_SENTINEL
                                    for v in frame.data[start:end]))

    def test_prefix_pollution_and_atomic_failures(self):
        for n, count in ((1, 633), (5, 637)):
            p = v35.build_v35_template(self.pair, SEQUENCE,
                                       extra_leading_nops=n)
            r = v35.apply_v35_template(p, self.pair, v33.layout_b())
            self.assertEqual(count, len(r.words))
            frame, _ = v35.execute_v35_decoded(
                r.decoded, self.pair, v33.layout_b())
            ref, _ = v31.cpu_reference_v31()
            self.assertEqual(ref.data, frame.data)
        poll = v35.build_v35_template(
            self.pair, SEQUENCE, prior_pollution=True)
        pr = v35.apply_v35_template(poll, self.pair, v33.layout_a())
        frame, _ = v35.execute_v35_decoded(pr.decoded, self.pair, v33.layout_a())
        ref, _ = v31.cpu_reference_v31()
        self.assertEqual(ref.data, frame.data)
        self.assertTrue(all(pr.decoded.registers.get(reg) == val
                            for reg, val in v35.critical_final_state().items()))
        readonly = v33.BufferTable(tuple(
            replace(buf, writable=False) if buf.kind == "target" else buf
            for buf in v33.layout_a().buffers))
        before = list(self.template.words)
        with self.assertRaisesRegex(v35.V35Error, "read-only target"):
            v35.apply_v35_template(self.template, self.pair, readonly)
        self.assertEqual(before, list(self.template.words))

    def test_kernel_wrapper_separates_user_and_kernel_fences(self):
        user = v35.apply_v35_template(self.template, self.pair, v33.layout_a())
        upstream = v35.user_pipe_fence(user.decoded)
        self.assertEqual(4, upstream.event_id)
        self.assertEqual(4, upstream.flags)
        self.assertEqual(SEQUENCE, upstream.value)
        r = v35.kernel_layout_a()
        words = v35.build_kernel_submission(
            user.words, kernel_seq=0x101, context_timestamp=0x70000001,
            rb_timestamp=0x90000001, resources=r)
        decoded = v35.decode_kernel_submission(
            words, r, expected_user_ib_dwords=len(user.words))
        self.assertEqual(21, len(words))
        self.assertEqual(631, decoded.ib_dwords)
        self.assertEqual(0x101, decoded.ref_wait_ts.value)
        self.assertEqual(0x70000001, decoded.context_eop.value)
        self.assertEqual(0x90000001, decoded.rb_eop.value)
        self.assertEqual(0x80000004, decoded.context_eop.flags)
        self.assertTrue(decoded.kernel_irq_requested)
        self.assertEqual(r.memstore_iova + 0, decoded.ref_wait_ts.address)
        self.assertEqual(r.memstore_iova + 4, decoded.context_eop.address)
        self.assertEqual(r.memstore_iova + 8, decoded.rb_eop.address)
        # Exactly one kernel IRQ fence and one user (no-IRQ) pipe fence.
        kernel_irq_events = [p for p in host.decode_stream(words)
                             if p.packet_type == 7 and
                             p.identifier == host.CP_EVENT_WRITE and
                             (p.payload[0] & host.EVENT_WRITE_IRQ)]
        self.assertEqual(1, len(kernel_irq_events))
        self.assertEqual(0, upstream.flags & host.EVENT_WRITE_IRQ)

    def test_v1_completion_requires_address_and_writeback_not_irq(self):
        user = v35.apply_v35_template(self.template, self.pair, v33.layout_a())
        r = v35.kernel_layout_a()
        wrapper = v35.build_kernel_submission(
            user.words, kernel_seq=0x101, context_timestamp=0x70000001,
            rb_timestamp=0x90000001, resources=r)
        decoded = v35.decode_kernel_submission(
            wrapper, r, expected_user_ib_dwords=len(user.words))
        comp = v35.KernelCompletion()
        comp.register_decoded(decoded, ring_range=(0, 21))
        self.assertEqual("irq_observed", comp.inject_irq(decoded))
        self.assertEqual(0, comp.model.completed_count)
        wrong = replace(decoded.context_eop,
                        address=decoded.context_eop.address + 4)
        self.assertEqual("writeback_address_mismatch",
                         comp.inject_context_write(wrong, comp.model.generation))
        self.assertEqual("pending",
                         comp.model.tasks[decoded.context_eop.value].status)
        self.assertEqual("completed", comp.inject_decoded_context_write(decoded))
        self.assertEqual(1, comp.model.completed_count)
        self.assertEqual("writeback_duplicate", comp.inject_decoded_context_write(decoded))
        self.assertEqual("timeout_ignored", comp.timeout(decoded.context_eop.value + 1))
        timeout_comp = v35.KernelCompletion()
        timeout_comp.register_decoded(decoded, ring_range=(0, 21))
        self.assertEqual("quarantined", timeout_comp.timeout(decoded.context_eop.value))
        self.assertEqual("writeback_quarantined",
                         timeout_comp.inject_decoded_context_write(decoded))
        self.assertEqual(0, timeout_comp.model.completed_count)
        # A stale generation cannot complete a new same-sequence binding.
        gen0 = comp.model.generation
        gen1 = comp.reopen()
        self.assertNotEqual(gen0, gen1)
        comp.register_decoded(decoded, ring_range=(0, 21))
        self.assertEqual("writeback_ignored",
                         comp.inject_decoded_context_write(decoded, gen0))
        self.assertEqual("pending",
                         comp.model.tasks[decoded.context_eop.value].status)
        self.assertEqual("completed", comp.inject_decoded_context_write(decoded, gen1))

    def test_committed_evidence_matches_generated_report(self):
        expected = json.loads(V35_EVIDENCE.read_text(encoding="utf-8"))
        actual = a5xx_v35_probe.build_report()
        self.assertEqual(expected, actual)
        self.assertTrue(actual["qualification"]["v34_fixed_vector_preserved"])
        self.assertTrue(actual["qualification"]["prep_lrz_flush_present"])
        self.assertTrue(actual["kernel_wrapper"]["independent_reference_equal"])
        self.assertTrue(actual["reference_sequence"]["prep_critical_equal"])
        self.assertTrue(actual["reference_sequence"][
            "preceding_packet_is_restore_rb_clear"])
        self.assertFalse(actual["qualification"]["hardware"])
        self.assertFalse(actual["qualification"]["pixels"])
        self.assertTrue(all(v for k, v in actual["negative_tests"].items()
                            if isinstance(v, bool)))
        self.assertTrue(all(v for v in actual["completion_negative"].values()))
        self.assertEqual(
            [38, 25, 38, 29, 28, 4],
            [ev["event"] for ev in actual["template"]["event_sequence"]])
        self.assertEqual(actual["layouts"]["layout_a"]["decoded_frame_sha256"],
                         "7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a")
        self.assertEqual(actual["completion_model"]["events"]["completed_after_irq"], 0)
        self.assertEqual(actual["completion_model"]["events"]["late_frame2_irq_without_prior_irq"],
                         "irq_late_after_completion")
        self.assertEqual(actual["completion_model"]["timeout_isolation"]["late_write"],
                         "writeback_quarantined")
        self.assertTrue(actual["completion_model"]["reopen"]["new_task_pending_after_stale_write"])


if __name__ == "__main__":
    unittest.main()
