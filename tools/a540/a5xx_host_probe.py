#!/usr/bin/env python3
"""Emit deterministic V0/V1 host vectors for the A540 offscreen contract."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import a5xx_host as host  # noqa: E402


def digest(words: list[int]) -> str:
    return hashlib.sha256(struct.pack("<%dI" % len(words), *words)).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def build_report() -> dict:
    header_vectors = [
        {"kind": "pkt4", "reg": 0x1234, "count": 1, "expected": 0x40123401,
         "actual": host.pkt4_header(0x1234, 1)},
        {"kind": "pkt4", "reg": 0x8000, "count": 2, "expected": 0x40800002,
         "actual": host.pkt4_header(0x8000, 2)},
        {"kind": "pkt4", "reg": 0x3FFFF, "count": 126, "expected": 0x4BFFFFFE,
         "actual": host.pkt4_header(0x3FFFF, 126)},
        {"kind": "pkt7", "opcode": host.CP_EVENT_WRITE, "count": 4,
         "expected": 0x70460004, "actual": host.pkt7_header(host.CP_EVENT_WRITE, 4)},
        {"kind": "pkt7", "opcode": host.CP_NOP, "count": 0,
         "expected": 0x70108000, "actual": host.pkt7_header(host.CP_NOP, 0)},
        {"kind": "pkt7", "opcode": host.CP_NOP, "count": 5,
         "expected": 0x70108005, "actual": host.pkt7_header(host.CP_NOP, 5)},
        {"kind": "pkt7", "opcode": host.CP_WAIT_FOR_IDLE, "count": 0,
         "expected": 0x70268000, "actual": host.pkt7_header(host.CP_WAIT_FOR_IDLE, 0)},
        {"kind": "pkt7", "opcode": host.CP_MEM_WRITE, "count": 3,
         "expected": 0x703D8003, "actual": host.pkt7_header(host.CP_MEM_WRITE, 3)},
    ]
    for vector in header_vectors:
        require(vector["expected"] == vector["actual"], f"header vector changed: {vector}")

    encoder = host.Pm4Encoder()
    encoder.pkt4(0x1234, [0x01020304])
    encoder.nop()
    encoder.event_write(0x00000002_00001000, 0x11223344, irq=True)
    v0_words = list(encoder.words)
    v0_expected = [0x40123401, 0x01020304, 0x70108000, 0x70460004,
                   0x80000004, 0x00001000, 0x00000002, 0x11223344]
    require(v0_words == v0_expected, "V0 fixed stream changed")
    v0_digest = digest(v0_words)
    require(v0_digest == "e3257f90670dc9ca7c5f54e26373a3aac19c1bb879385c51e28c12b2fb05fcda",
            "V0 digest changed")
    decoded_v0 = host.decode_stream(v0_words)
    require([(p.packet_type, p.identifier, list(p.payload)) for p in decoded_v0] == [
        (4, 0x1234, [0x01020304]),
        (7, host.CP_NOP, []),
        (7, host.CP_EVENT_WRITE, [0x80000004, 0x1000, 2, 0x11223344]),
    ], "V0 independent decode changed")

    nop = host.pkt7_header(host.CP_NOP, 0)
    ring_one = host.RingAllocator(16, wptr=2, rptr=10)
    rejected_eq = False
    try:
        ring_one.allocate([nop] * 8)
    except host.RingFull:
        rejected_eq = True
    one_slot = ring_one.allocate([nop] * 7)
    rejected_gap = False
    try:
        ring_one.allocate([nop])
    except host.RingFull:
        rejected_gap = True
    require(rejected_eq and rejected_gap and ring_one.wptr == 9,
            "one-slot empty/full contract changed")

    ring_tail = host.RingAllocator(16, wptr=14, rptr=6)
    tail_res = ring_tail.allocate([nop])
    require(tail_res.wrapped and tail_res.pad_header_index == 14 and
            tail_res.pad_skip_dwords == 1 and ring_tail.wptr == 1 and
            ring_tail.storage[14] == host.pkt7_header(host.CP_NOP, 1) and
            ring_tail.storage[15] == 0xA5A5A5A5,
            "tail wrap/fixed-last-word contract changed")

    ring_fill = host.RingAllocator(16)
    fill_res = ring_fill.allocate([nop] * 14)
    rejected_full = False
    try:
        ring_fill.allocate([nop])
    except host.RingFull:
        rejected_full = True
    require(fill_res.start == 0 and fill_res.dwords == 14 and ring_fill.wptr == 14 and
            rejected_full and ring_fill.storage[15] == 0xA5A5A5A5,
            "exact-fill/atomic-refusal contract changed")

    ring_atomic = host.RingAllocator(16, wptr=12, rptr=5)
    atomic_before = list(ring_atomic.storage)
    rejected_atomic = False
    try:
        ring_atomic.allocate([nop] * 5)
    except host.RingFull:
        rejected_atomic = True
    require(rejected_atomic and ring_atomic.wptr == 12 and ring_atomic.storage == atomic_before,
            "atomic ring refusal mutated state")

    window_base = 0x00000001_00000000
    iova = host.IovaAllocator(window_base, 0x22000)
    mapping = iova.allocate(0x10000, owner="target", guard_before=0x1000,
                            guard_after=0x1000, writable=True)
    rejected_guard_addresses = []
    for candidate in (mapping.address - 1, mapping.address + mapping.size,
                      mapping.address + mapping.size + 1, window_base + 0x22000):
        try:
            iova.validate(candidate, 1)
        except host.IovaError:
            rejected_guard_addresses.append(candidate)
    require(len(rejected_guard_addresses) == 4, "guard boundary accepted an invalid address")
    require(iova.split(mapping.address) == (0x1000, 1), "high/low IOVA split changed")

    top_base = 0xFFFF_FFFF_FFFF_0000
    top = host.IovaAllocator(top_base, 0x10000)
    top_mapping = top.allocate(0xE000, owner="top", guard_before=0x1000,
                               guard_after=0x1000, writable=True)
    top_rejected = False
    try:
        top.allocate(0xE001, owner="overflow", guard_before=0x1000, guard_after=0x1000)
    except host.IovaError:
        top_rejected = True
    require(top_mapping.address == 0xFFFF_FFFF_FFFF_1000 and top_mapping.end == 0xFFFF_FFFF_FFFF_F000,
            "top-window mapping changed")
    require(top_rejected, "64-bit overflow allocation was accepted")

    v1_ring = host.RingAllocator(16)
    marker = 0x00000002_00001000
    sequence = 0x12345678
    v1_reservation, v1_words = host.build_v1_marker_submission(v1_ring, marker, sequence)
    v1_expected = [0x70108000, 0x70460004, 0x80000004,
                   0x00001000, 0x00000002, 0x12345678]
    require(v1_words == v1_expected, "V1 fixed marker submission changed")
    v1_digest = digest(v1_words)
    require(v1_digest == "bf2991689e4bcc6c8a7e92b830fd060cd82f671b13df00f5d5320d7ad39ce5d2",
            "V1 digest changed")
    decoded_v1 = host.decode_stream(v1_words)
    decoded_v1_ring = host.decode_ring(v1_ring.storage, 0, v1_ring.wptr)
    require(decoded_v1 == decoded_v1_ring, "V1 linear and ring decoders differ")

    completion = host.CompletionModel()
    v1_record = completion.register(sequence, marker, ring_range=(0, len(v1_words)))
    steps = []
    steps.append({"event": "irq", "result": completion.inject_irq(sequence),
                  "status": v1_record.status})
    steps.append({"event": "rptr", "result": completion.inject_rptr(v1_ring.wptr),
                  "status": v1_record.status})
    steps.append({"event": "writeback", "result": completion.inject_writeback(sequence, sequence),
                  "status": v1_record.status})
    steps.append({"event": "duplicate_irq", "result": completion.inject_irq(sequence),
                  "status": v1_record.status})
    require(v1_record.status == "completed" and completion.completed_count == 1,
            "V1 completion count changed")

    timeout_model = host.CompletionModel()
    timeout_record = timeout_model.register(3, 0x3000, ring_range=(8, 16))
    timeout_result = timeout_model.timeout(3)
    late_writeback = timeout_model.inject_writeback(3, 3)
    require(timeout_result == "quarantined" and late_writeback == "writeback_quarantined" and
            timeout_record.status == "quarantined" and timeout_model.completed_count == 0 and
            timeout_model.quarantined_ranges == [(8, 16)],
            "timeout quarantine contract changed")

    reopen_model = host.CompletionModel()
    old_gen = reopen_model.generation
    reopen_model.register(5, 0x5000, ring_range=(20, 26))
    new_gen = reopen_model.reopen()
    new_record = reopen_model.register(5, 0x5000, ring_range=(20, 26))
    stale_result = reopen_model.inject_writeback(5, 5, generation=old_gen)
    new_result = reopen_model.inject_writeback(5, 5, generation=new_gen)
    require(stale_result == "writeback_ignored" and new_record.status == "completed" and
            new_result == "completed", "reopen generation contract changed")

    return {
        "schema": 1,
        "qualification": {
            "host_encoder_contract": True,
            "independent_decoder": True,
            "hardware": False,
            "pixels": False,
            "device_access": False,
        },
        "provenance": host.PROVENANCE,
        "v0": {
            "header_vectors": header_vectors,
            "command_words": v0_words,
            "command_sha256_le32": v0_digest,
            "decoded_packets": [
                {"packet_type": p.packet_type, "identifier": p.identifier,
                 "payload": list(p.payload), "total_dwords": p.total_dwords}
                for p in decoded_v0
            ],
            "ring_contract": {
                "one_slot_empty_full": {
                    "ring_dwords": 16, "wptr": 2, "rptr": 10,
                    "equal_rptr_request": 8, "equal_rptr_rejected": rejected_eq,
                    "accepted_request": 7, "accepted_wptr": 9,
                    "one_slot_request_rejected": rejected_gap,
                },
                "tail_one_dword_wrap": {
                    "ring_dwords": 16, "initial_wptr": 14, "rptr": 6,
                    "wrapped": tail_res.wrapped, "packet_start": tail_res.start,
                    "new_wptr": ring_tail.wptr, "pad_header_index": tail_res.pad_header_index,
                    "pad_skip_dwords": tail_res.pad_skip_dwords,
                    "pad_header": ring_tail.storage[14], "fixed_last_word": ring_tail.storage[15],
                },
                "exact_fill_and_atomic_refusal": {
                    "ring_dwords": 16, "accepted_dwords": 14,
                    "wptr": ring_fill.wptr, "next_request_rejected": rejected_full,
                    "fixed_last_word": ring_fill.storage[15],
                },
                "atomic_insufficient_space": {
                    "ring_dwords": 16, "wptr": 12, "rptr": 5, "request": 5,
                    "rejected": rejected_atomic, "wptr_after": ring_atomic.wptr,
                    "storage_unchanged": ring_atomic.storage == atomic_before,
                },
            },
        },
        "iova": {
            "window_base": window_base,
            "window_size": 0x22000,
            "mapping": {"address": mapping.address, "size": mapping.size,
                        "guard_before": mapping.guard_before,
                        "guard_after": mapping.guard_after,
                        "generation": mapping.generation,
                        "low32": iova.split(mapping.address)[0],
                        "high32": iova.split(mapping.address)[1]},
            "rejected_boundaries": rejected_guard_addresses,
            "top_window": {"base": top_base, "size": 0x10000,
                           "address": top_mapping.address, "end": top_mapping.end,
                           "overflow_request_rejected": top_rejected},
        },
        "v1": {
            "ring_dwords": 16,
            "marker_iova": marker,
            "fence_sequence": sequence,
            "command_words": v1_words,
            "command_sha256_le32": v1_digest,
            "wptr_after": v1_ring.wptr,
            "decoded_packets": [
                {"packet_type": p.packet_type, "identifier": p.identifier,
                 "payload": list(p.payload), "skipped_dwords": p.skipped_dwords}
                for p in decoded_v1
            ],
            "completion": {
                "steps": steps,
                "final_status": v1_record.status,
                "completed_count": completion.completed_count,
            },
        },
        "completion_contract": {
            "timeout_quarantine": {
                "timeout": timeout_result, "late_writeback": late_writeback,
                "status": timeout_record.status,
                "completed_count": timeout_model.completed_count,
                "quarantined_ranges": [list(item) for item in timeout_model.quarantined_ranges],
            },
            "reopen_stale_generation": {
                "old_generation": old_gen, "new_generation": new_gen,
                "stale_writeback": stale_result, "new_writeback": new_result,
                "new_status": new_record.status,
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    text = json.dumps(build_report(), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
