#!/usr/bin/env python3
"""R2.70 offline exact GlinkDxe PE passive replay model (no deployable patch)."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
PE_PATH = WORKSPACE / "img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries/GlinkDxe.efi"
PE_SHA256 = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
NPA_SHA256 = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"
NPA_BASE = 0x170000000
GLINK_BASE = 0x180000000
STACK_BASE = 0x20000000
STACK_SIZE = 0x100000
STACK_TOP = 0x200F0000
HANDLE_ADDR = 0x30000000
INTERFACE_ADDR = 0x30001000
INDEX_A_ADDR = 0x30002000
INDEX_B_ADDR = 0x30002010
SENTINEL_ADDR = 0x30003000
POLL_STUB_ADDR = 0x30003010
BOOT_NONCE = 0x1122334455667788
BASE_IMAGE_ENTRY = 0x4C18
ENTRY_RVA = 0x1464
BODY_RVA = 0x4C18
OPEN_RVA = 0x30F0
POLL_RVA = 0x3C68
TX_RVA = 0x34B0
WAIT_RVA = 0x3D20
PREDICATE_RVA = 0x5610

CAPTURE_SIZE = 4608
HEADER_SIZE = 256
EVENT_SIZE = 128
MAX_EVENTS = 32
MAX_ATTEMPTS = 4
EVENT_COUNT_OFF = 24
NEXT_SEQ_OFF = 28
LAST_TICK_OFF = 32
ATTEMPTS_USED_OFF = 40
LAST_SUCCESS_OFF = 44
NPA_BASE_OFF = 48
NPA_SIZE_OFF = 56
GLINK_BASE_OFF = 64
GLINK_SIZE_OFF = 72
NPA_SHA_OFF = 80
GLINK_SHA_OFF = 112
CAPTURE_FAILURES_OFF = 144
CRC_OFF = 4604

STAGE_ATTEMPT_BEGIN = 1
STAGE_NPA_BEFORE = 2
STAGE_NPA_AFTER = 3
STAGE_GLINK_BEFORE = 4
STAGE_GLINK_AFTER = 5
STAGE_EBS_SUCCESS = 6
STAGE_EBS_FAILED = 7
STAGE_PROBE_ENTER = 0x100
STAGE_OPEN_RESULT = 0x101
STAGE_TX_PUBLISH = 0x102
STAGE_WAIT_RESULT = 0x103
STAGE_POST_ACCESS = 0x104
STAGE_PROBE_EXIT = 0x105
FLAG_PRESENT = 1
FLAG_CALLBACK_RETURNED = 2
FLAG_IMAGE_IDENTITY_OK = 4
FLAG_COVERAGE_VALID = 0x10000
FLAG_APSS_CLEANUP = 0x20000
FLAG_OPEN_CALLED = 0x40000
FLAG_OPEN_SUCCEEDED = 0x80000
FLAG_TX_PUBLISHED = 0x100000
FLAG_WAIT_ENTERED = 0x200000
FLAG_WAIT_ALL_ZERO = 0x400000
FLAG_WAIT_TIMEOUT = 0x800000
FLAG_POST_ACCESS = 0x1000000
FLAG_INDEX_SNAPSHOT_VALID = 0x2000000
FLAG_PROBE_COMPLETE = 0x4000000
HISTORY_UNKNOWN = 0
HISTORY_NONE_OBSERVED = 1
HISTORY_ESTABLISHED = 2

EXPECTED_WORDS = {
    0x1464: 0x14000DED,  # registered EBS callback trampoline: b 0x4c18
    0x4C18: 0xA9BE4FF4, 0x4C1C: 0xA9017BFD, 0x4C20: 0x910043FD,
    0x4C24: 0xD10303FF, 0x4C60: 0xB81AC3A8, 0x4CE8: 0x381CB3AC,
    0x4CEC: 0x97FFF901, 0x4CF0: 0x35000220, 0x4CF4: 0xB85AC3AD,
    0x4CF8: 0x340000AD, 0x4CFC: 0xF85B03A0, 0x4D00: 0x97FFFBDA,
    0x4D04: 0xB85AC3AE, 0x4D08: 0x35FFFFAE, 0x4D0C: 0xF85B03A0,
    0x4D20: 0x97FFF9E4, 0x4D24: 0x35FFFF40, 0x4D28: 0xF85B03A0,
    0x4D2C: 0x97FFFBFD, 0x4D30: 0x35FFFFC0, 0x4D34: 0xF85E83AF,
    0x4D38: 0xCB0F0270, 0x4D3C: 0xB50000B0, 0x4D40: 0xD10043BF,
    0x4D44: 0xA9417BFD, 0x4D48: 0xA8C24FF4, 0x4D4C: 0xD65F03C0,
    0x4D50: 0x97FFF115,
    0x11A4: 0xD10043FF, 0x11A8: 0x320003E8, 0x11AC: 0xB9000FE8,
    0x11B0: 0xB9400FE9, 0x11B4: 0x35FFFFE9, 0x11B8: 0x910043FF,
    0x11BC: 0xD65F03C0,
    0x5610: 0xF9406008, 0x3C68: 0xA9BE4FF4,
    0x3D20: 0xA9BE4FF4, 0x3D70: 0x72001C1F, 0x3D74: 0x1A9F17E0,
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def p32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def p64(v: int) -> bytes:
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def load_pe() -> tuple[bytes, dict[int, bytes]]:
    raw = PE_PATH.read_bytes()
    if sha256(raw) != PE_SHA256:
        raise RuntimeError("unexpected GlinkDxe hash")
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    nsec = struct.unpack_from("<H", raw, pe + 6)[0]
    opt = struct.unpack_from("<H", raw, pe + 20)[0]
    sections: dict[int, bytes] = {}
    for i in range(nsec):
        off = pe + 24 + opt + i * 40
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", raw, off + 8)
        sections[va] = raw[rawptr:rawptr + rawsize]
    return raw, sections


def read_rva_word(sections: dict[int, bytes], rva: int) -> int:
    for va, data in sections.items():
        if va <= rva < va + len(data):
            return struct.unpack_from("<I", data, rva - va)[0]
    raise KeyError(hex(rva))


def verify_exact_bytes(sections: dict[int, bytes]) -> dict[str, Any]:
    mismatches = {}
    for rva, expected in EXPECTED_WORDS.items():
        actual = read_rva_word(sections, rva)
        if actual != expected:
            mismatches[f"0x{rva:x}"] = {"expected": f"0x{expected:08x}", "actual": f"0x{actual:08x}"}
    return {"all_expected_words_match": not mismatches,
            "checked_count": len(EXPECTED_WORDS), "mismatches": mismatches}


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _direct_branch_target(word: int, pc: int) -> int | None:
    """Decode only the direct AArch64 control-transfer forms used here."""
    if (word & 0xFC000000) == 0x14000000:  # B imm26
        return (pc + (_sext(word & 0x03FFFFFF, 26) << 2)) & 0xFFFFFFFFFFFFFFFF
    if (word & 0xFF000000) == 0x54000000:  # B.cond imm19
        return (pc + (_sext((word >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFFFFFFFFFF
    if (word & 0x7E000000) == 0x34000000:  # CBZ/CBNZ imm19
        return (pc + (_sext((word >> 5) & 0x7FFFF, 19) << 2)) & 0xFFFFFFFFFFFFFFFF
    return None


def verify_callback_w0_contract(sections: dict[int, bytes]) -> dict[str, Any]:
    """Audit the exact PE bytes on which the return-W0 interpretation rests."""
    exact = verify_exact_bytes(sections)
    start, end = 0x4C18, 0x4D54
    ret_sites: list[int] = []
    indirect_tail_branches: list[int] = []
    direct_to_4d34: list[int] = []
    for pc in range(start, end, 4):
        word = read_rva_word(sections, pc)
        if (word & 0xFFFFFC1F) == 0xD65F0000:  # RET [xN]/x30
            ret_sites.append(pc)
        if (word & 0xFFFFFC1F) == 0xD61F0000:  # BR xN
            indirect_tail_branches.append(pc)
        if _direct_branch_target(word, pc) == 0x4D34:
            direct_to_4d34.append(pc)
    guard_words = [read_rva_word(sections, a)
                   for a in (0x4D34, 0x4D38, 0x4D3C, 0x4D40, 0x4D44,
                             0x4D48, 0x4D4C)]
    guard_loop = [read_rva_word(sections, a)
                  for a in range(0x11A4, 0x11C0, 4)]
    return {
        "exact_bytes": exact,
        "registered_trampoline_word": f"0x{read_rva_word(sections, 0x1464):08x}",
        "callback_ret_sites": [f"0x{x:x}" for x in ret_sites],
        "callback_indirect_tail_branches": [
            f"0x{x:x}" for x in indirect_tail_branches],
        "direct_branches_to_0x4d34": [f"0x{x:x}" for x in direct_to_4d34],
        "fallthrough_predecessor_0x4d34": "0x4d30",
        "return_tail_words_match": guard_words == [
            0xF85E83AF, 0xCB0F0270, 0xB50000B0, 0xD10043BF,
            0xA9417BFD, 0xA8C24FF4, 0xD65F03C0,
        ],
        "guard_failure_loop_words_match": guard_loop == [
            0xD10043FF, 0x320003E8, 0xB9000FE8, 0xB9400FE9,
            0x35FFFFE9, 0x910043FF, 0xD65F03C0,
        ],
        "return_tail_writes_x0": False,
        "interpretation": (
            "Under this exact PE, the only returning W0 producer is either "
            "the failed open result at 0x4cf0 (nonzero) or the zero from "
            "0x3d20 at 0x4d30; 0x4d34..0x4d4c does not overwrite W0. "
            "The stack-guard failure path at 0x4d50 enters the non-returning "
            "loop at 0x11a4."),
        "valid": bool(exact["all_expected_words_match"] and
                      ret_sites == [0x4D4C] and
                      not indirect_tail_branches and
                      direct_to_4d34 == [0x4CF0] and
                      guard_words == [0xF85E83AF, 0xCB0F0270, 0xB50000B0,
                                      0xD10043BF, 0xA9417BFD, 0xA8C24FF4,
                                      0xD65F03C0] and
                      guard_loop == [0xD10043FF, 0x320003E8, 0xB9000FE8,
                                     0xB9400FE9, 0x35FFFFE9, 0x910043FF,
                                     0xD65F03C0]),
    }


class RecordBuilder:
    def __init__(self) -> None:
        self.buf = bytearray(CAPTURE_SIZE)
        self.buf[0:4] = b"REBS"
        struct.pack_into("<HHI", self.buf, 4, 1, HEADER_SIZE, CAPTURE_SIZE)
        struct.pack_into("<I", self.buf, 12, 1)
        struct.pack_into("<Q", self.buf, 16, BOOT_NONCE)
        struct.pack_into("<I", self.buf, 28, 1)
        struct.pack_into("<Q", self.buf, NPA_BASE_OFF, NPA_BASE)
        struct.pack_into("<Q", self.buf, NPA_SIZE_OFF, 0x1B000)
        struct.pack_into("<Q", self.buf, GLINK_BASE_OFF, GLINK_BASE)
        struct.pack_into("<Q", self.buf, GLINK_SIZE_OFF, 0xC000)
        self.buf[NPA_SHA_OFF:NPA_SHA_OFF + 32] = bytes.fromhex(NPA_SHA256)
        self.buf[GLINK_SHA_OFF:GLINK_SHA_OFF + 32] = bytes.fromhex(PE_SHA256)
        self.event_count = 0
        self.next_sequence = 1
        self.last_tick = 0
        self.attempts_used = 0
        self.last_success = 0
        self.capture_failures = 0

    def _pack_common(self) -> None:
        struct.pack_into("<I", self.buf, EVENT_COUNT_OFF, self.event_count)
        struct.pack_into("<I", self.buf, NEXT_SEQ_OFF, self.next_sequence)
        struct.pack_into("<Q", self.buf, LAST_TICK_OFF, self.last_tick)
        struct.pack_into("<I", self.buf, ATTEMPTS_USED_OFF, self.attempts_used)
        struct.pack_into("<I", self.buf, LAST_SUCCESS_OFF, self.last_success)
        struct.pack_into("<I", self.buf, CAPTURE_FAILURES_OFF, self.capture_failures)

    def append(self, attempt: int, stage: int, flags: int, tick: int,
               image_base: int = 0, callback: int = 0, payload: list[int] | None = None,
               failure: int = 0, unknown_counts: bool = False) -> bool:
        if self.event_count >= MAX_EVENTS:
            self.capture_failures |= 1
            self._pack_common()
            return False
        if self.event_count != 0 and tick < self.last_tick:
            self.capture_failures |= 2
            self._pack_common()
            return False
        ev = bytearray(EVENT_SIZE)
        struct.pack_into("<I", ev, 0, self.next_sequence)
        struct.pack_into("<I", ev, 4, attempt)
        struct.pack_into("<I", ev, 8, stage)
        struct.pack_into("<I", ev, 12, flags | FLAG_PRESENT)
        struct.pack_into("<Q", ev, 16, tick)
        struct.pack_into("<Q", ev, 24, image_base)
        struct.pack_into("<Q", ev, 32, callback)
        if unknown_counts or payload is None:
            for i in range(4):
                struct.pack_into("<I", ev, 48 + i * 4, 0xFFFFFFFF)
                struct.pack_into("<I", ev, 64 + i * 4, 0xFFFFFFFF)
        else:
            for i in range(4):
                struct.pack_into("<I", ev, 48 + i * 4, payload[i] & 0xFFFFFFFF)
                struct.pack_into("<I", ev, 64 + i * 4, payload[i + 4] & 0xFFFFFFFF)
            struct.pack_into("<I", ev, 80, 0x0F)
            struct.pack_into("<I", ev, 84, 0x0F)
            struct.pack_into("<I", ev, 104, 3)
            struct.pack_into("<I", ev, 108, 3)
        struct.pack_into("<I", ev, 112, failure)
        base = HEADER_SIZE + self.event_count * EVENT_SIZE
        self.buf[base:base + EVENT_SIZE] = ev
        self.event_count += 1
        self.next_sequence = (self.next_sequence + 1) & 0xFFFFFFFF or 1
        self.last_tick = tick
        self._pack_common()
        return True

    def begin_attempt(self, attempt: int, tick: int) -> bool:
        self.attempts_used = attempt
        return self.append(attempt, STAGE_ATTEMPT_BEGIN, 0, tick, unknown_counts=True)

    def finish_attempt(self, attempt: int, success: bool, tick: int) -> bool:
        flags = FLAG_CALLBACK_RETURNED if success else 0
        ok = self.append(attempt, STAGE_EBS_SUCCESS if success else STAGE_EBS_FAILED,
                         flags, tick, unknown_counts=True)
        if success and ok:
            self.last_success = attempt
            self._pack_common()
        return ok

    def seal(self) -> None:
        self._pack_common()
        struct.pack_into("<I", self.buf, 12, 2)
        struct.pack_into("<I", self.buf, CRC_OFF, zlib.crc32(self.buf[:CRC_OFF]) & 0xFFFFFFFF)


def standard_before(rb: RecordBuilder, attempt: int, tick: int) -> None:
    rb.append(attempt, STAGE_GLINK_BEFORE, FLAG_IMAGE_IDENTITY_OK, tick,
              GLINK_BASE, GLINK_BASE + ENTRY_RVA, unknown_counts=True)


def standard_after(rb: RecordBuilder, attempt: int, tick: int) -> None:
    rb.append(attempt, STAGE_GLINK_AFTER, FLAG_CALLBACK_RETURNED | FLAG_IMAGE_IDENTITY_OK,
              tick, GLINK_BASE, GLINK_BASE + ENTRY_RVA, unknown_counts=True)


def custom(rb: RecordBuilder, stage: int, flags: int, tick: int,
           payload: list[int], callback: int = GLINK_BASE + BODY_RVA) -> None:
    rb.append(1, stage, flags, tick, GLINK_BASE, callback, payload)


def ev_enter(rb: RecordBuilder, history: int = HISTORY_UNKNOWN, prior: int = 0, tick: int = 120) -> None:
    custom(rb, STAGE_PROBE_ENTER, FLAG_APSS_CLEANUP | FLAG_COVERAGE_VALID, tick,
           [history, prior, 0, 1, 0, 0, 0, 0])


def ev_open(rb: RecordBuilder, calls: int, returns: int, result: int, failures: int, tick: int = 130) -> None:
    custom(rb, STAGE_OPEN_RESULT, FLAG_OPEN_CALLED | (FLAG_OPEN_SUCCEEDED if result == 0 else 0), tick,
           [calls, returns, result, failures, 0, 0, 0, 0])


def ev_tx(rb: RecordBuilder, attempts: int, published: int, failures: int,
          indices: list[int], tick: int = 140) -> None:
    custom(rb, STAGE_TX_PUBLISH, FLAG_INDEX_SNAPSHOT_VALID | (FLAG_TX_PUBLISHED if published else 0), tick,
           [attempts, published, 0, failures] + indices)


def ev_wait(rb: RecordBuilder, scans: int, zero: int, timeout: int,
            nonzero_mask: int, indices: list[int], tick: int = 150) -> None:
    flags = FLAG_WAIT_ENTERED | FLAG_INDEX_SNAPSHOT_VALID
    if zero:
        flags |= FLAG_WAIT_ALL_ZERO
    if timeout:
        flags |= FLAG_WAIT_TIMEOUT
    custom(rb, STAGE_WAIT_RESULT, flags, tick,
           [scans, zero, timeout, nonzero_mask] + indices)


def ev_post(rb: RecordBuilder, count: int, indices: list[int], tick: int = 155) -> None:
    custom(rb, STAGE_POST_ACCESS, FLAG_POST_ACCESS | FLAG_INDEX_SNAPSHOT_VALID, tick,
           [count, 1, 0, 0] + indices)


def ev_exit(rb: RecordBuilder, coverage: int, open_calls: int, open_failures: int,
            tx_published: int, wait_scans: int, zero_seen: int, post_access: int, tick: int = 160) -> None:
    custom(rb, STAGE_PROBE_EXIT, FLAG_PROBE_COMPLETE | (FLAG_COVERAGE_VALID if coverage else 0), tick,
           [coverage, open_calls, open_failures, tx_published, wait_scans, zero_seen, post_access, 0])


def make_budget_record(attempts: int) -> RecordBuilder:
    rb = RecordBuilder()
    tick = 100
    for attempt in range(1, attempts + 1):
        ok = rb.begin_attempt(attempt, tick); tick += 1
        ok &= rb.append(attempt, STAGE_NPA_BEFORE, FLAG_IMAGE_IDENTITY_OK, tick, unknown_counts=True); tick += 1
        ok &= rb.append(attempt, STAGE_NPA_AFTER, FLAG_CALLBACK_RETURNED | FLAG_IMAGE_IDENTITY_OK,
                        tick, unknown_counts=True); tick += 1
        ok &= rb.append(attempt, STAGE_GLINK_BEFORE, FLAG_IMAGE_IDENTITY_OK, tick,
                        GLINK_BASE, GLINK_BASE + ENTRY_RVA, unknown_counts=True); tick += 1
        for stage in (STAGE_PROBE_ENTER, STAGE_OPEN_RESULT, STAGE_TX_PUBLISH,
                      STAGE_WAIT_RESULT, STAGE_POST_ACCESS, STAGE_PROBE_EXIT):
            ok &= rb.append(attempt, stage, FLAG_INDEX_SNAPSHOT_VALID, tick,
                            GLINK_BASE, GLINK_BASE + BODY_RVA, [0, 1, 0, 0, 0, 0, 0, 0]); tick += 1
        ok &= rb.append(attempt, STAGE_GLINK_AFTER,
                        FLAG_CALLBACK_RETURNED | FLAG_IMAGE_IDENTITY_OK, tick,
                        GLINK_BASE, GLINK_BASE + ENTRY_RVA, unknown_counts=True); tick += 1
        ok &= rb.finish_attempt(attempt, attempt == attempts, tick); tick += 1
        if not ok:
            break
    return rb


def build_open_failure(include_before: bool = True) -> bytes:
    rb = RecordBuilder(); rb.begin_attempt(1, 100)
    if include_before: standard_before(rb, 1, 110)
    ev_enter(rb); ev_open(rb, 1, 1, 0x36, 1); ev_exit(rb, 1, 1, 1, 0, 0, 0, 0)
    standard_after(rb, 1, 170); rb.finish_attempt(1, True, 180); rb.seal()
    return bytes(rb.buf)


def build_wait_complete(history: int = HISTORY_UNKNOWN, prior: int = 0,
                        timeout: bool = False, post: bool = False,
                        include_before: bool = True, include_open: bool = True,
                        wrong_hash: bool = False, reorder: bool = False,
                        tx_published: int = 0) -> bytes:
    rb = RecordBuilder()
    if wrong_hash: rb.buf[GLINK_SHA_OFF:GLINK_SHA_OFF + 32] = bytes([0xA5] * 32)
    rb.begin_attempt(1, 100)
    if include_before: standard_before(rb, 1, 110)
    ev_enter(rb, history, prior)
    if include_open: ev_open(rb, 1, 1, 0, 0)
    if reorder:
        ev_wait(rb, 1, 0 if timeout else 1, 1 if timeout else 0, 0x8 if timeout else 0,
                [0, 0, 0, 8] if timeout else [0, 0, 0, 0])
        ev_tx(rb, 1, tx_published, 0, [0, 0, 0, 0])
    else:
        ev_tx(rb, 1, tx_published, 0, [0, 0, 0, 0])
        ev_wait(rb, 1, 0 if timeout else 1, 1 if timeout else 0, 0x8 if timeout else 0,
                [0, 0, 0, 8] if timeout else [0, 0, 0, 0])
    if post: ev_post(rb, 1, [0, 0, 0, 1])
    ev_exit(rb, 1, 1 if include_open else 0, 0, tx_published, 1, 0 if timeout else 1, 1 if post else 0)
    standard_after(rb, 1, 170); rb.finish_attempt(1, True, 180); rb.seal()
    return bytes(rb.buf)


def build_tx_return_zero_unsealed() -> bytes:
    rb = RecordBuilder(); rb.begin_attempt(1, 100); standard_before(rb, 1, 110)
    ev_enter(rb); ev_open(rb, 1, 1, 0, 0); ev_tx(rb, 1, 0, 0, [0, 0, 0, 0])
    ev_wait(rb, 3, 0, 0, 0x8, [0, 0, 0, 8])
    return bytes(rb.buf)


def build_interrupted_unsealed() -> bytes:
    rb = RecordBuilder(); rb.begin_attempt(1, 100)
    return bytes(rb.buf)


def mark_capture_failure(record: bytes, failure: int = 1) -> bytes:
    buf = bytearray(record)
    struct.pack_into("<I", buf, CAPTURE_FAILURES_OFF, failure)
    struct.pack_into("<I", buf, CRC_OFF, zlib.crc32(buf[:CRC_OFF]) & 0xFFFFFFFF)
    return bytes(buf)


@dataclass
class Scenario:
    name: str
    open_result: int
    tx_results: list[int]
    wait_indices: list[list[int]]
    max_wait_scans: int
    stop_on_wait_limit: bool = False
    poll_clears_after: int = 1
    max_poll_calls: int = 0
    max_tx_attempts: int = 0
    stack_guard_failure: bool = False


SCENARIOS = [
    Scenario("cleanup_open_failure", 0x36, [], [], 0),
    Scenario("tx_return_zero_no_publish_evidence", 0, [0], [[0, 0, 0, 0]], 1),
    Scenario("tx_return_zero_no_publish_stalled", 0, [0], [[0, 0, 0, 1]], 3, True),
    Scenario("poll_retries_then_wait_zero", 0, [0], [[0, 0, 0, 0]], 1,
             poll_clears_after=3),
    Scenario("tx_retries_then_wait_zero", 0, [1, 1, 0], [[0, 0, 0, 0]], 1),
    Scenario("wait_nonzero_then_zero", 0, [0],
             [[0, 0, 0, 8], [0, 0, 0, 8], [0, 0, 0, 0]], 3),
    Scenario("tx_retry_no_return", 0, [1], [], 0, max_tx_attempts=3),
    Scenario("wait_incomplete_no_return", 0, [0], [[0, 0, 0, 1]], 3, True),
    Scenario("stack_guard_no_return", 0x36, [], [], 0,
             stack_guard_failure=True),
]


def run_glink_cleanup(scenario: Scenario, observe: bool) -> dict[str, Any]:
    import unicorn.arm64_const as ac
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, Uc
    _raw, sections = load_pe()
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(GLINK_BASE, 0x10000, UC_PROT_ALL)
    for va, data in sections.items():
        uc.mem_write(GLINK_BASE + va, data)
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(0x30000000, 0x10000, UC_PROT_ALL)
    uc.mem_write(HANDLE_ADDR + 0x48, p64(INTERFACE_ADDR))
    uc.mem_write(INTERFACE_ADDR + 0x88, p64(POLL_STUB_ADDR))
    uc.mem_write(INTERFACE_ADDR + 0x98, p64(GLINK_BASE + PREDICATE_RVA))
    uc.mem_write(INTERFACE_ADDR + 0xC0, p64(INDEX_A_ADDR))
    uc.mem_write(INTERFACE_ADDR + 0xC8, p64(INDEX_B_ADDR))
    uc.mem_write(SENTINEL_ADDR, p32(0xD65F03C0))
    uc.mem_write(POLL_STUB_ADDR, p32(0xD65F03C0))
    # Enable FP/SIMD for the function prologue's NEON zeroing instructions.
    uc.reg_write(ac.UC_ARM64_REG_CPACR_EL1, 0x300000)
    uc.reg_write(ac.UC_ARM64_REG_SP, STACK_TOP)
    uc.reg_write(ac.UC_ARM64_REG_X30, SENTINEL_ADDR)

    state: dict[str, Any] = {
        "returned": False, "stalled": False, "open_calls": 0,
        "open_failures": 0, "open_result": scenario.open_result & 0xFFFFFFFF,
        "tx_attempts": 0, "tx_failures": 0, "tx_return_zero_calls": 0,
        "tx_publish_observed": 0, "tx_published": 0,
        "tx_return_semantics": "stub_return_only_not_publish_evidence",
        "wait_scans": 0, "zero_seen": 0, "indices": [0, 0, 0, 0],
        "poll_calls": 0, "poll_flag_addr": None,
        "events": [], "stop_pc": None, "returned_x0": None,
        "stalled_reason": None,
    }
    tx_index = 0
    tx_event_emitted = False
    wait_event_emitted = False

    def set_indices(values: list[int]) -> None:
        uc.mem_write(INDEX_A_ADDR, struct.pack("<II", values[0] & 0xFFFFFFFF, values[1] & 0xFFFFFFFF))
        uc.mem_write(INDEX_B_ADDR, struct.pack("<II", values[2] & 0xFFFFFFFF, values[3] & 0xFFFFFFFF))

    def append_obs(stage: int, payload: list[int], flags: int) -> None:
        if observe:
            state["events"].append({"stage": stage, "flags": flags, "payload": payload})

    def return_from_stub(value: int) -> None:
        uc.reg_write(ac.UC_ARM64_REG_X0, value & 0xFFFFFFFF)
        uc.reg_write(ac.UC_ARM64_REG_PC, uc.reg_read(ac.UC_ARM64_REG_X30))

    def hook(uc_obj: Uc, address: int, size: int, user: Any) -> None:
        nonlocal tx_index, tx_event_emitted, wait_event_emitted
        if address == GLINK_BASE + BASE_IMAGE_ENTRY:
            append_obs(STAGE_PROBE_ENTER, [HISTORY_UNKNOWN, 0, 0, 1, 0, 0, 0, 0],
                       FLAG_APSS_CLEANUP | FLAG_COVERAGE_VALID)
            return
        if address == GLINK_BASE + OPEN_RVA:
            if scenario.open_result == 0:
                uc_obj.mem_write(uc_obj.reg_read(ac.UC_ARM64_REG_X1), p64(HANDLE_ADDR))
            return_from_stub(scenario.open_result)
            return
        if address == POLL_STUB_ADDR:
            # 0x3c68 tail-branches here through transport +0x88.  The real
            # callback's local channel_event is at callback_x29 - 0x54.
            state["poll_calls"] += 1
            flag_addr = state.get("poll_flag_addr")
            if (flag_addr is not None and scenario.poll_clears_after > 0 and
                    state["poll_calls"] >= scenario.poll_clears_after):
                uc_obj.mem_write(flag_addr, p32(0))
            if (scenario.max_poll_calls > 0 and
                    state["poll_calls"] >= scenario.max_poll_calls and
                    (scenario.poll_clears_after == 0 or
                     state["poll_calls"] < scenario.poll_clears_after)):
                state["stalled"] = True
                state["stalled_reason"] = "poll_retry_no_return"
                state["stop_pc"] = address
                uc_obj.emu_stop()
            return
        if address == GLINK_BASE + TX_RVA:
            result = scenario.tx_results[min(tx_index, len(scenario.tx_results) - 1)] if scenario.tx_results else 1
            tx_index += 1
            if (result != 0 and scenario.max_tx_attempts > 0 and
                    state["tx_attempts"] >= scenario.max_tx_attempts):
                state["stalled"] = True
                state["stalled_reason"] = "tx_retry_no_return"
                state["stop_pc"] = address
                uc_obj.emu_stop()
                return
            return_from_stub(result)
            return
        if address == GLINK_BASE + 0x4CF4:
            state["poll_flag_addr"] = (
                uc_obj.reg_read(ac.UC_ARM64_REG_X29) - 0x54)
            return
        if address == GLINK_BASE + 0x4CF0:
            result = uc_obj.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF
            state["open_calls"] += 1
            state["open_result"] = result
            if result != 0:
                state["open_failures"] += 1
            append_obs(STAGE_OPEN_RESULT,
                       [1, 1, result, state["open_failures"], 0, 0, 0, 0],
                       FLAG_OPEN_CALLED | (FLAG_OPEN_SUCCEEDED if result == 0 else 0))
            return
        if address == GLINK_BASE + 0x4D24:
            result = uc_obj.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF
            state["tx_attempts"] += 1
            if result == 0:
                # The Unicorn TX callee is a stub.  A zero return only proves
                # this simulated call returned zero; it is not a FIFO-local
                # publish observation.  Never set tx_published here.
                state["tx_return_zero_calls"] += 1
                state["indices"] = scenario.wait_indices[0] if scenario.wait_indices else [0, 0, 0, 0]
                set_indices(state["indices"])
                if observe and not tx_event_emitted:
                    tx_event_emitted = True
                    append_obs(STAGE_TX_PUBLISH,
                               [state["tx_attempts"], 0, 0, state["tx_failures"]] + state["indices"],
                               FLAG_INDEX_SNAPSHOT_VALID)
            else:
                state["tx_failures"] += 1
            return
        if address == GLINK_BASE + 0x4D28:
            idx = min(state["wait_scans"], len(scenario.wait_indices) - 1) if scenario.wait_indices else 0
            state["indices"] = scenario.wait_indices[idx] if scenario.wait_indices else [0, 0, 0, 0]
            set_indices(state["indices"])
            return
        if address == GLINK_BASE + 0x4D30:
            wait_ret = uc_obj.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF
            state["wait_scans"] += 1
            if wait_ret == 0:
                state["zero_seen"] = 1
                if observe and not wait_event_emitted:
                    wait_event_emitted = True
                    append_obs(STAGE_WAIT_RESULT,
                               [state["wait_scans"], 1, 0, 0] + state["indices"],
                               FLAG_WAIT_ENTERED | FLAG_WAIT_ALL_ZERO | FLAG_INDEX_SNAPSHOT_VALID)
            else:
                mask = 0
                for bit, value in enumerate(state["indices"]):
                    if value != 0:
                        mask |= 1 << bit
                if scenario.stop_on_wait_limit and state["wait_scans"] >= scenario.max_wait_scans:
                    if observe and not wait_event_emitted:
                        wait_event_emitted = True
                        append_obs(STAGE_WAIT_RESULT,
                                   [state["wait_scans"], 0, 0, mask] + state["indices"],
                                   FLAG_WAIT_ENTERED | FLAG_INDEX_SNAPSHOT_VALID)
                    state["stalled"] = True
                    state["stalled_reason"] = "wait_incomplete_no_return"
                    state["stop_pc"] = address
                    uc_obj.emu_stop()
            return
        if address == GLINK_BASE + 0x4D34:
            if scenario.stack_guard_failure:
                uc_obj.reg_write(ac.UC_ARM64_REG_X19, 0)
            else:
                append_obs(STAGE_PROBE_EXIT,
                           [1, state["open_calls"], state["open_failures"], state["tx_published"],
                            state["wait_scans"], state["zero_seen"], 0, 0],
                           FLAG_PROBE_COMPLETE | FLAG_COVERAGE_VALID)
            return
        if address == GLINK_BASE + 0x11B0 and scenario.stack_guard_failure:
            state["stalled"] = True
            state["stalled_reason"] = "stack_guard_no_return"
            state["stop_pc"] = address
            uc_obj.emu_stop()
            return
        if address == SENTINEL_ADDR:
            state["returned"] = True
            state["returned_x0"] = (
                uc_obj.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF)
            state["stop_pc"] = address
            uc_obj.emu_stop()
            return

    uc.hook_add(UC_HOOK_CODE, hook)
    try:
        uc.emu_start(GLINK_BASE + BASE_IMAGE_ENTRY, SENTINEL_ADDR, count=200000)
    except Exception as exc:
        state["unicorn_error"] = repr(exc)
    state["stop_pc"] = uc.reg_read(ac.UC_ARM64_REG_PC)
    if (not state["stalled"]) and ("unicorn_error" not in state) and (state["stop_pc"] == SENTINEL_ADDR):
        state["returned"] = True
        state["returned_x0"] = uc.reg_read(ac.UC_ARM64_REG_X0) & 0xFFFFFFFF
    state["regs"] = {f"x{i}": uc.reg_read(getattr(ac, f"UC_ARM64_REG_X{i}")) for i in range(31)}
    state["regs"]["sp"] = uc.reg_read(ac.UC_ARM64_REG_SP)
    state["regs"]["pc"] = uc.reg_read(ac.UC_ARM64_REG_PC)
    state["regs"]["nzcv"] = uc.reg_read(ac.UC_ARM64_REG_NZCV)
    state["stack"] = bytes(uc.mem_read(STACK_TOP - 0x200, 0x200))
    state["image_data"] = bytes(uc.mem_read(GLINK_BASE + 0x9000, 0x2000))
    state["helper_memory"] = bytes(uc.mem_read(0x30000000, 0x3000))
    return state


def run_replay() -> dict[str, Any]:
    rows = []
    for sc in SCENARIOS:
        original = run_glink_cleanup(sc, observe=False)
        passive = run_glink_cleanup(sc, observe=True)
        same = (
            original["returned"] == passive["returned"] and
            original["stalled"] == passive["stalled"] and
            original.get("unicorn_error") == passive.get("unicorn_error") and
            original["regs"] == passive["regs"] and
            original["stack"] == passive["stack"] and
            original["image_data"] == passive["image_data"] and
            original["helper_memory"] == passive["helper_memory"]
        )
        rows.append({
            "name": sc.name,
            "original": {k: original[k] for k in ("returned", "stalled", "stalled_reason", "returned_x0", "open_calls", "open_failures", "poll_calls", "tx_attempts", "tx_return_zero_calls", "tx_publish_observed", "tx_published", "wait_scans", "zero_seen")},
            "passive": {k: passive[k] for k in ("returned", "stalled", "stalled_reason", "returned_x0", "open_calls", "open_failures", "poll_calls", "tx_attempts", "tx_return_zero_calls", "tx_publish_observed", "tx_published", "wait_scans", "zero_seen", "events")},
            "tx_return_semantics": "stub_return_zero_is_not_publish_evidence",
            "same_simulated_non_record_state": same,
            "same_non_record_state": same,
            "equivalence_scope": "Unicorn model only; Python hooks do not alter simulated CPU/stack/image memory and are not equivalent to a deployable firmware patch",
            "passive_event_stages": [e["stage"] for e in passive["events"]],
        })
    return {"scenarios": rows}


def assess_record(assessor: Path, record: bytes, expected_sha: str = PE_SHA256,
                  expected_base: int = GLINK_BASE) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile(suffix=".rebs", delete=False) as handle:
        path = Path(handle.name)
        handle.write(record)
    try:
        proc = subprocess.run(
            [str(assessor), "--assess-record", str(path),
             f"{BOOT_NONCE:016x}", expected_sha, f"{expected_base:x}"],
            check=False, capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            return {"rc": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
        return json.loads(proc.stdout.strip().splitlines()[-1])
    finally:
        path.unlink(missing_ok=True)


def make_event_budget_report() -> dict[str, Any]:
    existing = 6
    added = 6
    per_attempt = existing + added
    rows = []
    for attempts in range(1, 5):
        rb = make_budget_record(attempts)
        rows.append({
            "attempts_requested": attempts,
            "event_count": rb.event_count,
            "capture_failures": rb.capture_failures,
            "attempts_used": rb.attempts_used,
            "last_success_attempt": rb.last_success,
            "next_sequence": rb.next_sequence,
            "fits_without_overflow": rb.capture_failures == 0,
        })
    return {
        "existing_events_per_attempt": existing,
        "added_custom_events_per_attempt": added,
        "total_events_per_full_attempt": per_attempt,
        "capacity_events": MAX_EVENTS,
        "max_full_attempts_without_overflow": MAX_EVENTS // per_attempt,
        "rows": rows,
        "overflow_semantics": "Append event refuses the 33rd write, sets CaptureFailures OVERFLOW, leaves prior bytes untouched; R2.69 evaluator sets FormatValid=0/conflict and never reports completion.",
        "actual_current_glue": "RpmEbsR239BeginEbs sets mRpmEbsAttempt=1 and is guarded by active/sealed/closed; the current R2.64 producer has one attempt, 12 events total, 20 slots free. The 1-4 attempt table describes generic record/retry capacity, not a current retry loop.",
        "full_slot_probe": full_slot_probe(),
    }


def full_slot_probe() -> dict[str, Any]:
    rb = RecordBuilder()
    for i in range(MAX_EVENTS):
        rb.append(1, STAGE_NPA_BEFORE, 0, 100 + i, GLINK_BASE, GLINK_BASE + BODY_RVA,
                  [i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7])
    before = bytes(rb.buf[HEADER_SIZE:HEADER_SIZE + MAX_EVENTS * EVENT_SIZE])
    ok = rb.append(1, STAGE_NPA_BEFORE, 0, 200, GLINK_BASE, GLINK_BASE + BODY_RVA,
                   [0, 0, 0, 0, 0, 0, 0, 0])
    after = bytes(rb.buf[HEADER_SIZE:HEADER_SIZE + MAX_EVENTS * EVENT_SIZE])
    return {
        "filled_event_count": MAX_EVENTS,
        "thirty_third_accepted": ok,
        "event_array_unchanged_after_overflow": before == after,
        "capture_failures_after_overflow": rb.capture_failures,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--assessor", type=Path, required=True)
    ap.add_argument("--output", type=Path)
    ap.add_argument("--record-dir", type=Path)
    args = ap.parse_args()
    pe_hash = sha256(PE_PATH.read_bytes())
    _raw, sections = load_pe()
    replay = run_replay()
    budget = make_event_budget_report()
    records = {
        "replay_open_failure": build_open_failure(),
        "replay_tx_return_zero_no_publish": build_wait_complete(tx_published=0),
        "replay_tx_return_zero_no_publish_stalled_unsealed": build_tx_return_zero_unsealed(),
        "replay_interrupted_unsealed": build_interrupted_unsealed(),
        "synthetic_timeout_published_incomplete": build_wait_complete(timeout=True, tx_published=1),
        "synthetic_cleanup_only": build_wait_complete(history=HISTORY_NONE_OBSERVED, prior=0, tx_published=1),
        "synthetic_tx_return_no_publish_evidence": build_wait_complete(tx_published=0),
        "synthetic_missing_before": build_wait_complete(include_before=False, tx_published=1),
        "synthetic_wrong_identity": build_wait_complete(wrong_hash=True, tx_published=1),
        "synthetic_out_of_order": build_wait_complete(reorder=True, tx_published=1),
        "synthetic_post_access": build_wait_complete(post=True, tx_published=1),
        "synthetic_capture_overflow": mark_capture_failure(build_wait_complete(tx_published=1), 1),
    }
    if args.record_dir:
        args.record_dir.mkdir(parents=True, exist_ok=True)
    evaluations: dict[str, Any] = {}
    for name, record in records.items():
        if args.record_dir:
            (args.record_dir / f"{name}.rebs").write_bytes(record)
        evaluations[name] = assess_record(args.assessor, record)
    for attempts in (1, 2, 3, 4):
        rb = make_budget_record(attempts)
        rb.seal()
        evaluations[f"budget_attempts_{attempts}"] = assess_record(args.assessor, bytes(rb.buf))
    report = {
        "round": "R2.71 (corrects R2.70 replay TX-publish semantics)",
        "schema": 1,
        "scope": "offline exact-PE passive replay model plus host-only pre-EBS history model; no deployable firmware, no default modification, no device",
        "pe": {"path": str(PE_PATH), "sha256": pe_hash, "exact_bytes": verify_exact_bytes(sections)},
        "lifecycle_and_capacity": {
            "order": [
                "CoreInitializeEventServices -> RpmEbsR239EarlyInit: nonce generated, 4608 B record allocated and zeroed, protocol installed; header is not REBS yet",
                "DXE drivers load including GlinkDxe; any pre-EBS history written into the record would be zeroed later",
                "CoreTerminateMemoryMap succeeds -> RpmEbsR239BeginEbs: RpmEbsCaptureInit zeros the whole 4608 B record and writes REBS header; mRpmEbsAttempt=1 and BeginAttempt appends ATTEMPT_BEGIN",
                "EBS callbacks: GLINK_BEFORE -> cleanup body -> PROBE events -> PROBE_EXIT -> GLINK_AFTER -> RpmEbsR239FinishEbs appends EBS_SUCCESS and seals",
            ],
            "pre_ebs_history_result": "HISTORY_UNKNOWN in the current REBS container: current EarlyInit zeroing + BeginEbs RpmEbsCaptureInit wipe means pre-EBS history does not survive there. R2.71 adds a host-only, preallocated sidecar model (RpmGlinkPreEbsHistory.h) that survives this clear and is imported once through PROBE_ENTER; it is not wired into firmware and does not prove load-time binding.",
            "coverage_window": "Inside GlinkDxe 0x4c18 cleanup callback only, from entry through callback return. GLINK_BEFORE/AFTER are DxeCore envelope events outside the body; post-return local access and other module/TZ/HYP accesses are outside this window and remain unknown.",
            "budget": budget,
        },
        "replay": replay,
        "replay_semantics": {
            "tx_return_zero_is_not_publish_evidence": True,
            "tx_stub_source": "Unicorn Python hooks replace GlinkDxe call targets; they are not actual firmware instrumentation",
            "publish_field_limits": "The passive model leaves TX published=0 because the replay has no independent FIFO publication observation. Explicit synthetic records set tx_published=1 only to exercise the evaluator and are labelled synthetic.",
            "equivalence_scope": "same_non_record_state compares simulated CPU/stack/image bytes inside the Unicorn model only; it does not prove deployable patch equivalence.",
        },
        "pre_ebs_history_model": {
            "header": "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkPreEbsHistory.h",
            "host_test": "tests/macos/cheeseburger_rpm_glink_pre_ebs_history.cpp",
            "status": "host_only_not_deployed",
            "separate_from_rebs": True,
            "rebs_capture_init_clears_sidecar": False,
            "required_bind_point": "before the first related GlinkDxe access and before RpmEbsCaptureInit",
            "required_freeze_point": "after CoreTerminateMemoryMap succeeds and immediately before RpmEbsCaptureInit clears the REBS record",
            "single_use_import": True,
            "unknown_limits": [
                "no actual load-time pointer binding or reserved-memory ownership proof",
                "no production producer in DxeCore or GlinkDxe",
                "no proof that all pre-EBS accesses were observed; missing history remains UNKNOWN",
            ],
        },
        "evaluations": evaluations,
        "interpretation": {
            "replay_records_are_model_only": True,
            "actual_binary_patch_deployed": False,
            "device_measurements_present": False,
            "fifo_indices_source": "synthetic Unicorn memory model, not a device sample",
            "pre_ebs_history_preserved_in_rebs": False,
            "pre_ebs_history_sidecar_model_present": True,
            "pre_ebs_history_sidecar_deployed": False,
            "binding_blocker": "No proven load-time pointer binding from DxeCore record to GlinkDxe private memory; replay models the observer at exact instruction addresses and does not emit a deployable patch.",
            "outcome_limits": [
                "open failure can be classified CLEANUP_OPEN_FAILED (HistoryState=UNKNOWN)",
                "a Simulated TX return of zero without an independent publication observation remains tx_published=0; local completion is not inferred from the return value",
                "local wait completion with HistoryState=UNKNOWN remains INSUFFICIENT_EVIDENCE with LocalPathComplete=1, not ESTABLISHED_LOCAL_COMPLETE or CLEANUP_ONLY",
                "stalled published wait cannot produce a sealed passive record because original callback has no timeout; partial/unsealed record is rejected",
                "cleanup-only and established-history outcomes require the separate pre-EBS history mechanism; the host model can produce them only in offline tests, not from this replay",
                "post-return access is outside the callback-local observation window and remains unknown",
            ],
        },
        "gates": {"production_enabled": False, "r3_authorized": False,
                  "remote_reset_proven": False, "global_exclusion_proven": False},
    }
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.output} sha256={sha256(text.encode())}")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
