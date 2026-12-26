import hashlib
import json
import struct
import sys
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a5xx_host as host  # noqa: E402
import a5xx_host_probe  # noqa: E402


def stream_digest(words):
    return hashlib.sha256(struct.pack("<%dI" % len(words), *words)).hexdigest()


class Pm4HeaderAndDecoderTests(unittest.TestCase):
    def test_fixed_header_vectors_are_independent_golden_values(self):
        self.assertEqual(0x40123401, host.pkt4_header(0x1234, 1))
        self.assertEqual(0x40800002, host.pkt4_header(0x8000, 2))
        self.assertEqual(0x4BFFFFFE, host.pkt4_header(0x3FFFF, 126))
        self.assertEqual(0x70460004, host.pkt7_header(host.CP_EVENT_WRITE, 4))
        self.assertEqual(0x70108000, host.pkt7_header(host.CP_NOP, 0))
        self.assertEqual(0x70108005, host.pkt7_header(host.CP_NOP, 5))
        self.assertEqual(0x70268000, host.pkt7_header(host.CP_WAIT_FOR_IDLE, 0))
        self.assertEqual(0x703D8003, host.pkt7_header(host.CP_MEM_WRITE, 3))
        self.assertEqual("742a20f48c59e8649533c84c4d49dd95b403f5da",
                         host.PROVENANCE["mesa_commit"])
        self.assertEqual("9932c9e387c8e9a82f3ce57b2104216c3ae958bb",
                         host.PROVENANCE["lineage_commit"])

    def test_encoder_and_decoder_agree_on_fixed_register_and_event_packets(self):
        encoder = host.Pm4Encoder()
        encoder.pkt4(0x1234, [0x01020304])
        encoder.nop()
        encoder.event_write(0x00000002_00001000, 0x11223344, irq=True)
        expected = [0x40123401, 0x01020304, 0x70108000, 0x70460004,
                    0x80000004, 0x00001000, 0x00000002, 0x11223344]
        self.assertEqual(expected, encoder.words)
        packets = host.decode_stream(encoder.words)
        self.assertEqual([4, 7, 7], [packet.packet_type for packet in packets])
        self.assertEqual([0x1234, host.CP_NOP, host.CP_EVENT_WRITE],
                         [packet.identifier for packet in packets])
        self.assertEqual((0x01020304,), packets[0].payload)
        self.assertEqual((0x80000004, 0x1000, 2, 0x11223344), packets[2].payload)
        self.assertEqual(64, len(stream_digest(encoder.words)))

    def test_repeated_encoding_is_byte_identical_and_digest_pinned(self):
        def make():
            encoder = host.Pm4Encoder()
            encoder.pkt4(0x1234, [0x01020304])
            encoder.event_write(0x00000002_00001000, 0x11223344, irq=True)
            return encoder.words

        first = make()
        second = make()
        self.assertEqual(first, second)
        self.assertEqual(
            "165d2c044801da7c25f06e6f6c81586c204f56a5538529945067d0275e8c8ad5",
            stream_digest(first))

    def test_decoder_rejects_truncated_and_bad_parity_packets(self):
        with self.assertRaisesRegex(host.HostModelError, "needs 5 dwords"):
            host.decode_stream([0x70460004])
        bad_parity = 0x40123401 ^ (1 << 7)
        with self.assertRaisesRegex(host.HostModelError, "parity"):
            host.decode_stream([bad_parity, 0])
        bad_opcode_parity = host.pkt7_header(host.CP_EVENT_WRITE, 4) ^ (1 << 23)
        with self.assertRaisesRegex(host.HostModelError, "parity"):
            host.decode_stream([bad_opcode_parity, 0, 0, 0, 0])
        with self.assertRaises(host.HostModelError):
            host.pkt4_header(0, 1)
        with self.assertRaises(host.HostModelError):
            host.pkt4_header(0x40000, 1)
        with self.assertRaises(host.HostModelError):
            host.pkt4_header(1, 0)
        with self.assertRaises(host.HostModelError):
            host.pkt4_header(1, 127)
        with self.assertRaises(host.HostModelError):
            host.pkt7_header(0x80, 0)


class RingContractTests(unittest.TestCase):
    NOP = 0x70108000

    def test_one_slot_empty_full_rule_is_distinct_from_fixed_last_dword(self):
        ring = host.RingAllocator(16, wptr=2, rptr=10)
        before = list(ring.storage)
        with self.assertRaises(host.RingFull):
            ring.allocate([self.NOP] * 8)  # would make WPTR == RPTR
        self.assertEqual(2, ring.wptr)
        self.assertEqual(before, ring.storage)

        reservation = ring.allocate([self.NOP] * 7)
        self.assertEqual((2, 9), (reservation.start, ring.wptr))
        self.assertEqual(0xA5A5A5A5, ring.storage[15])  # fixed last dword
        with self.assertRaises(host.RingFull):
            ring.allocate([self.NOP])  # only the empty/full sentinel remains
        self.assertEqual(9, ring.wptr)

    def test_exactly_fill_ordinary_tail_and_atomic_reject(self):
        ring = host.RingAllocator(16)
        reservation = ring.allocate([self.NOP] * 14)
        self.assertEqual((0, 14, False), (reservation.start, ring.wptr, reservation.wrapped))
        self.assertEqual(0xA5A5A5A5, ring.storage[15])
        self.assertEqual(14, len(host.decode_ring(ring.storage, 0, 14)))
        snapshot = list(ring.storage)
        with self.assertRaises(host.RingFull):
            ring.allocate([self.NOP])
        self.assertEqual(14, ring.wptr)
        self.assertEqual(snapshot, ring.storage)

        ring = host.RingAllocator(16, wptr=12, rptr=5)
        snapshot = list(ring.storage)
        with self.assertRaises(host.RingFull):
            ring.allocate([self.NOP] * 5)  # dwords == rptr: no room to wrap
        self.assertEqual((12, snapshot), (ring.wptr, ring.storage))

    def test_tail_one_dword_wraps_with_nop_header_without_writing_last_word(self):
        ring = host.RingAllocator(16, wptr=14, rptr=6)
        reservation = ring.allocate([self.NOP])
        self.assertTrue(reservation.wrapped)
        self.assertEqual(0, reservation.start)
        self.assertEqual(1, ring.wptr)
        self.assertEqual(14, reservation.pad_header_index)
        self.assertEqual(1, reservation.pad_skip_dwords)
        self.assertEqual(host.pkt7_header(host.CP_NOP, 1), ring.storage[14])
        self.assertEqual(0xA5A5A5A5, ring.storage[15])
        packets = host.decode_ring(ring.storage, 14, 1)
        self.assertEqual([host.CP_NOP, host.CP_NOP], [p.identifier for p in packets])
        self.assertEqual([1, 0], [p.count for p in packets])

    def test_wptr_rptr_wrap_and_padding_order(self):
        ring = host.RingAllocator(16, wptr=13, rptr=6)
        packet = [host.pkt7_header(host.CP_NOP, 0)] * 3
        reservation = ring.allocate(packet)
        self.assertTrue(reservation.wrapped)
        self.assertEqual((0, 3), (reservation.start, ring.wptr))
        self.assertEqual(host.pkt7_header(host.CP_NOP, 2), ring.storage[13])
        self.assertEqual(0xA5A5A5A5, ring.storage[15])
        decoded = host.decode_ring(ring.storage, 13, 3)
        self.assertEqual([2, 0, 0, 0], [p.count for p in decoded])


class IovaContractTests(unittest.TestCase):
    def test_guard_boundaries_high_low_parts_and_alias_rejection(self):
        base = 0x00000001_00000000
        allocator = host.IovaAllocator(base, 0x22000)
        mapping = allocator.allocate(0x10000, owner="target", alignment=0x1000,
                                     guard_before=0x1000, guard_after=0x1000,
                                     writable=True)
        self.assertEqual(base + 0x1000, mapping.address)
        self.assertEqual((0x1000, 1), allocator.split(mapping.address))
        allocator.validate(mapping.address, mapping.size, generation=mapping.generation)
        allocator.validate(mapping.address + mapping.size - 1, 1,
                           generation=mapping.generation, write=True)
        for address in (mapping.address - 1, mapping.address + mapping.size,
                        mapping.address + mapping.size + 1, base + 0x22000):
            with self.assertRaises(host.IovaError):
                allocator.validate(address, 1)
        with self.assertRaises(host.IovaError):
            allocator.allocate(0x10000, owner="alias", alignment=0x1000,
                               guard_before=0x1000, guard_after=0x1000)
        with self.assertRaises(host.IovaError):
            allocator.validate(mapping.address, 1, write=True,
                               generation=mapping.generation + 1)

    def test_stale_generation_after_free_and_reuse(self):
        allocator = host.IovaAllocator(0x10000000, 0x22000)
        first = allocator.allocate(0x10000, owner="first", guard_before=0x1000,
                                   guard_after=0x1000, writable=True)
        allocator.free(first.generation)
        with self.assertRaises(host.IovaError):
            allocator.validate(first.address, 1, generation=first.generation)
        second = allocator.allocate(0x10000, owner="second", guard_before=0x1000,
                                    guard_after=0x1000, writable=True)
        self.assertEqual(first.address, second.address)
        self.assertNotEqual(first.generation, second.generation)
        with self.assertRaises(host.IovaError):
            allocator.validate(first.address, 1, generation=first.generation)
        allocator.validate(second.address, 1, generation=second.generation)

    def test_64bit_top_window_overflow_and_invalid_sizes(self):
        base = 0xFFFF_FFFF_FFFF_0000
        allocator = host.IovaAllocator(base, 0x10000)
        mapping = allocator.allocate(0xE000, owner="top", alignment=0x1000,
                                     guard_before=0x1000, guard_after=0x1000,
                                     writable=True)
        self.assertEqual(0xFFFF_FFFF_FFFF_1000, mapping.address)
        self.assertEqual(0xFFFF_FFFF_FFFF_F000, mapping.end)
        allocator.validate(0xFFFF_FFFF_FFFF_EFFF, 1, generation=mapping.generation)
        with self.assertRaises(host.IovaError):
            allocator.validate(0xFFFF_FFFF_FFFF_F000, 1)
        with self.assertRaises(host.IovaError):
            allocator.allocate(0xE001, owner="overflow", alignment=0x1000,
                               guard_before=0x1000, guard_after=0x1000)
        with self.assertRaises(host.IovaError):
            host.checked_add_u64(0xFFFF_FFFF_FFFF_FFFF, 2)
        with self.assertRaises(host.IovaError):
            allocator.allocate(0, owner="zero")
        with self.assertRaises(host.IovaError):
            host.iova_parts(-1)


class CompletionAndV1Tests(unittest.TestCase):
    def test_v1_marker_submission_exact_words_decode_and_digest(self):
        ring = host.RingAllocator(16)
        marker = 0x00000002_00001000
        sequence = 0x12345678
        reservation, words = host.build_v1_marker_submission(ring, marker, sequence)
        expected = [0x70108000, 0x70460004, 0x80000004,
                    0x00001000, 0x00000002, 0x12345678]
        self.assertEqual(expected, words)
        self.assertEqual((0, 6, 6), (reservation.start, reservation.dwords, ring.wptr))
        self.assertEqual(0xA5A5A5A5, ring.storage[15])
        decoded_linear = host.decode_stream(words)
        decoded_ring = host.decode_ring(ring.storage, 0, ring.wptr)
        self.assertEqual([(7, host.CP_NOP, ()), (7, host.CP_EVENT_WRITE,
                                        (0x80000004, 0x1000, 2, sequence))],
                         [(p.packet_type, p.identifier, p.payload) for p in decoded_linear])
        self.assertEqual(decoded_linear, decoded_ring)
        self.assertEqual(
            "bf2991689e4bcc6c8a7e92b830fd060cd82f671b13df00f5d5320d7ad39ce5d2",
            stream_digest(words))
        repeat_ring = host.RingAllocator(16)
        repeat_reservation, repeat_words = host.build_v1_marker_submission(
            repeat_ring, marker, sequence)
        self.assertEqual(words, repeat_words)
        self.assertEqual(reservation, repeat_reservation)

    def test_completion_before_irq_and_single_completion(self):
        model = host.CompletionModel()
        seq = 0x12345678
        record = model.register(seq, 0x200001000, ring_range=(0, 6))
        self.assertEqual("pending", record.status)
        self.assertEqual("completed", model.inject_writeback(seq, seq))
        self.assertEqual("completed", record.status)
        self.assertEqual(1, model.completed_count)
        self.assertEqual([(0, 6)], model.released_ranges)
        self.assertEqual("irq_late_after_completion", model.inject_irq(seq))
        self.assertEqual("irq_duplicate", model.inject_irq(seq))
        self.assertEqual("writeback_duplicate", model.inject_writeback(seq, seq))
        self.assertEqual(1, model.completed_count)
        self.assertEqual(1, record.duplicate_irq_count)
        self.assertEqual(1, record.duplicate_writeback_count)

    def test_irq_or_rptr_alone_never_completes(self):
        model = host.CompletionModel()
        seq = 7
        record = model.register(seq, 0x1000)
        self.assertEqual("irq_observed", model.inject_irq(seq))
        self.assertEqual("rptr_observed", model.inject_rptr(6))
        self.assertEqual("irq_duplicate", model.inject_irq(seq))
        self.assertEqual("rptr_observed", model.inject_rptr(12))
        self.assertEqual("pending", record.status)
        self.assertEqual(0, model.completed_count)
        self.assertEqual("completed", model.inject_writeback(seq, seq))
        self.assertEqual(1, model.completed_count)

    def test_lost_duplicate_and_out_of_order_signals_are_idempotent(self):
        model = host.CompletionModel()
        first = model.register(1, 0x1000)
        second = model.register(2, 0x2000)
        self.assertEqual("irq_observed", model.inject_irq(2))
        self.assertEqual("pending", second.status)  # out-of-order IRQ alone
        self.assertEqual("completed", model.inject_writeback(1, 1))
        self.assertEqual("completed", first.status)
        self.assertEqual("pending", second.status)
        self.assertEqual("completed", model.inject_writeback(2, 2))
        self.assertEqual("irq_duplicate", model.inject_irq(2))
        self.assertEqual(2, model.completed_count)
        self.assertEqual(1, second.duplicate_irq_count)

    def test_timeout_quarantines_late_events_and_isolates_next_fence(self):
        model = host.CompletionModel()
        record = model.register(3, 0x3000, ring_range=(8, 16))
        self.assertEqual("quarantined", model.timeout(3))
        self.assertEqual("quarantined", record.status)
        self.assertEqual("writeback_quarantined", model.inject_writeback(3, 3))
        self.assertEqual("irq_quarantined", model.inject_irq(3))
        self.assertEqual(0, model.completed_count)
        self.assertEqual([(8, 16)], model.quarantined_ranges)
        self.assertEqual([], model.released_ranges)
        next_record = model.register(4, 0x4000, ring_range=(16, 20))
        self.assertEqual("completed", model.inject_writeback(4, 4))
        self.assertEqual("completed", next_record.status)
        self.assertEqual("quarantined", record.status)

    def test_sequence_wrap_and_stale_generation_after_reopen(self):
        model = host.CompletionModel()
        model.register(0xFFFFFFFF, 0x1000)
        model.register(0, 0x2000)
        self.assertEqual("completed", model.inject_writeback(0xFFFFFFFF, 0xFFFFFFFF))
        self.assertEqual("completed", model.inject_writeback(0, 0))
        self.assertEqual(2, model.completed_count)

        old_generation = model.generation
        old_seq = 5
        old = model.register(old_seq, 0x5000, ring_range=(20, 26))
        new_generation = model.reopen()
        self.assertNotEqual(old_generation, new_generation)
        new = model.register(old_seq, 0x5000, ring_range=(20, 26))
        self.assertEqual("writeback_ignored",
                         model.inject_writeback(old_seq, old_seq, generation=old_generation))
        self.assertEqual("irq_ignored", model.inject_irq(old_seq, generation=old_generation))
        self.assertEqual("pending", new.status)
        self.assertEqual(2, model.stale_generation_events)
        self.assertEqual("completed", model.inject_writeback(old_seq, old_seq,
                                                              generation=new_generation))
        self.assertEqual("completed", new.status)
        self.assertEqual("pending", old.status)

    def test_wrong_writeback_value_does_not_complete(self):
        model = host.CompletionModel()
        record = model.register(9, 0x9000, expected_value=0xAABBCCDD)
        self.assertEqual("writeback_mismatch", model.inject_writeback(9, 123))
        self.assertEqual("pending", record.status)
        self.assertEqual(1, record.mismatch_count)
        self.assertEqual("completed", model.inject_writeback(9, 0xAABBCCDD))


class HostEvidenceProbeTests(unittest.TestCase):
    def test_probe_report_matches_committed_evidence(self):
        expected = json.loads((ROOT / "tools/a540/evidence/a5xx-host-v0-v1.json").read_text())
        self.assertEqual(expected, a5xx_host_probe.build_report())
        self.assertFalse(expected["qualification"]["hardware"])
        self.assertFalse(expected["qualification"]["pixels"])
        self.assertEqual(
            "e3257f90670dc9ca7c5f54e26373a3aac19c1bb879385c51e28c12b2fb05fcda",
            expected["v0"]["command_sha256_le32"])
        self.assertEqual(
            "bf2991689e4bcc6c8a7e92b830fd060cd82f671b13df00f5d5320d7ad39ce5d2",
            expected["v1"]["command_sha256_le32"])


if __name__ == "__main__":
    unittest.main()
