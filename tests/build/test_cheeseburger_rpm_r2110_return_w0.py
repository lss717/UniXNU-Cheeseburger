from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
for p in (SCRIPTS, ROOT / "tests" / "build"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import cheeseburger_cb_rebs_interpret as cb  # noqa: E402
import cheeseburger_rpm_r270_glink_replay as replay  # noqa: E402
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402
from test_cheeseburger_rpm_r297_bundle import (  # noqa: E402
    BOOT_ID, make_bundle, row_for,
)


W0_STAGE = 0x106
W0_FLAGS = 0x10000001
W0_META = 0x57300101
GLINK_BASE = 0x00200000
GLINK_ENTRY = GLINK_BASE + 0x1464


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    found = shutil.which("zig")
    return [found, "c++"] if found else None


def make_type5_with_w0(w0: int | None = 0, *, duplicate: bool = False,
                       wrong_meta: bool = False, wrong_order: bool = False,
                       wrong_attempt: bool = False) -> bytes:
    raw = bytearray(make_bundle())
    events: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []

    def add(stage: int, flags: int, waiter: int, msgid: int,
            gen: int, tick: int, cb: int, attempt: int = 1) -> None:
        events.append((attempt, stage, flags, 0, waiter, msgid,
                       gen, tick, cb))

    add(1, 0x00000001, 0xFFFFFFFF, 0xFFFFFFFF, 0, 100, 0)
    add(2, 0x00000001, 0, 3, 1, 110, GLINK_BASE + 0x1548)
    add(3, 0x00000003, 0, 3, 1, 120, GLINK_BASE + 0x1548)
    add(4, 0x00000005, 0xFFFFFFFF, 0xFFFFFFFF, 0, 130, GLINK_ENTRY)
    add(0x100, 0x08020001, 0, 0, 0, 140, GLINK_ENTRY)
    if wrong_order and w0 is not None:
        add(W0_STAGE, 0x10000001, w0, W0_META ^ (0x100 if wrong_meta else 0),
            0, 150, GLINK_ENTRY, 2 if wrong_attempt else 1)
    add(5, 0x00000007, 0xFFFFFFFF, 0xFFFFFFFF, 0, 150, GLINK_ENTRY)
    if w0 is not None and not wrong_order:
        add(W0_STAGE, 0x10000001, w0, W0_META ^ (0x100 if wrong_meta else 0),
            0, 160, GLINK_ENTRY, 2 if wrong_attempt else 1)
    if duplicate and w0 is not None:
        add(W0_STAGE, 0x10000001, w0, W0_META, 0, 165, GLINK_ENTRY)
    add(6, 0x00000003, 0xFFFFFFFF, 0xFFFFFFFF, 0, 180, 0)

    packed_events = []
    for seq, ev in enumerate(events, 1):
        packed_events.append(struct.pack(bundle.EVENT_FMT, seq, *ev))
    stored_events = packed_events[:bundle.MAX_EVENTS]
    raw[824:1208] = b"".join(stored_events) + bytes(
        48 * (bundle.MAX_EVENTS - len(stored_events)))
    ebs = list(struct.unpack(bundle.EBS_FMT, raw[704:824]))
    ebs[7] = len(events)
    ebs[8] = min(len(events), bundle.MAX_EVENTS)
    raw[704:824] = struct.pack(bundle.EBS_FMT, *ebs)
    struct.pack_into("<I", raw, bundle.CRC_OFFSET,
                     zlib.crc32(raw[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
    return bytes(raw)


def make_text(w0: int | None = 0, *, include_summary: bool = True,
              duplicate: bool = False, wrong_meta: bool = False,
              wrong_order: bool = False, wrong_attempt: bool = False,
              wrong_identity: bool = False) -> bytes:
    event_lines: list[str] = []

    def ev(seq: int, stage: int, flags: int, waiter: int, msgid: int,
           gen: int, seq2: int, c2: tuple[int, int, int, int],
           image: int, callback: int, tick: int, attempt: int = 1,
           failure: int = 0) -> None:
        c = [0xFFFFFFFF] * 4
        if stage in (2, 3):
            c = [0, 0, 0, 50]
        elif stage == 0x100:
            c = [0, 0, 0, 1]
        event_lines.append(
            f"CB-REBS ev seq={seq} att={attempt} stage={stage} "
            f"flags={flags:08x} fail={failure} c={','.join(map(str, c))} "
            f"w={waiter} m={msgid} gen={gen} seq2={seq2}")
        event_lines.append(
            f"CB-REBS evx seq={seq} c2={c2[0]},{c2[1]},{c2[2]},{c2[3]} "
            f"img={image:x} cb={callback:x} tick={tick}")

    ev(1, 1, 1, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, (0xFFFFFFFF,) * 4,
       0, 0, 100)
    ev(2, 2, 0x1FD, 0, 3, 1, 1, (0, 0, 0, 50),
       GLINK_BASE, GLINK_BASE + 0x1548, 110)
    ev(3, 3, 0x1FF, 0, 3, 1, 1, (0, 0, 0, 50),
       GLINK_BASE, GLINK_BASE + 0x1548, 120)
    ev(4, 4, 0x5, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0, (0xFFFFFFFF,) * 4,
       GLINK_BASE, GLINK_ENTRY, 130)
    ev(5, 0x100, 0x08020001, 0, 0, 0, 0, (1, 0, 0, 2),
       GLINK_BASE, GLINK_ENTRY, 140)
    if wrong_order and w0 is not None:
        ev(6, W0_STAGE,
           W0_FLAGS, w0, W0_META ^ (0x100 if wrong_meta else 0), 0, 0,
           (0xFFFFFFFF,) * 4,
           GLINK_BASE, GLINK_ENTRY, 150, 2 if wrong_attempt else 1)
    ev(6 if not wrong_order else 7, 5, 0x7, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0,
       (0xFFFFFFFF,) * 4, GLINK_BASE, GLINK_ENTRY, 150)
    if w0 is not None and not wrong_order:
        ev(7, W0_STAGE, W0_FLAGS, w0,
           W0_META ^ (0x100 if wrong_meta else 0), 0, 0,
           (0xFFFFFFFF,) * 4,
           GLINK_BASE, GLINK_ENTRY, 160, 2 if wrong_attempt else 1)
    if duplicate and w0 is not None:
        ev(8, W0_STAGE, W0_FLAGS, w0, W0_META, 0, 0,
           (0xFFFFFFFF,) * 4, GLINK_BASE, GLINK_ENTRY, 165)
    success_seq = 9 if duplicate else 8
    if wrong_order:
        success_seq = 8
    ev(success_seq, 6, 0x3, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0,
       (0xFFFFFFFF,) * 4, 0, 0, 180)
    event_count = len([line for line in event_lines if line.startswith("CB-REBS ev ")])
    w0_seq = 7 if w0 is not None else 0
    if wrong_order:
        w0_seq = 6
    lines = [
        "SYNTHETIC FIXTURE - NOT DEVICE CAPTURE",
        f"CB-REBS slot present=1 len=4608 magic=53424552 zero=0 state=2 events={event_count} hdr=1 assess=1 crc=1234abcd/1234abcd",
        f"CB-REBS status present=1 decoded=1 proto=1 sig=53424552 ver=2 stage=13 fail=0 efail=0 cb=f rec=2 ev={event_count} darwin=1 dfail=0 slot=53424552/0/4608/2 nonce=1122334455667788",
        "CB-REBS assess ok=1 fmt=1 sealed=1 crc=1 ident=1 complete=1 order=1 attempt=1 alloc=1",
        "CB-REBS npa pre=0,0,0,50 post=0,0,0,50 waiter=0 msg=3 preV=1 postV=1 ctx=1",
        "CB-REBS verdict empty=1 unfinished=0 completed=0 waiter=0 blockers=00700000",
        *event_lines,
        "CB-REBS glink outcome=6 history=0 coverage=0 local=0 tx=0 zero=0 post=0 blockers=00007180 attempt=1 wrapper=1",
    ]
    if include_summary and w0 is not None:
        value = 0 if wrong_meta or wrong_attempt or wrong_identity else w0
        valid = 0 if wrong_meta or wrong_attempt or wrong_identity else 1
        lines.append(
            f"CB-REBS glink-w0 present=1 valid={valid} w0={value:08x} "
            f"attempt=1 seq={w0_seq} blockers={'00000100' if not valid else '00000000'} "
            f"nonce=1122334455667788")
    return ("\n".join(lines) + "\n").encode("ascii")


@unittest.skipUnless(replay.PE_PATH.is_file() and replay.WORKSPACE.joinpath(
    "img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries/GlinkDxe.efi").is_file(),
    "R2.110 exact GlinkDxe replay input unavailable")
class R2110ReplayTests(unittest.TestCase):
    def test_exact_callback_return_w0_paths(self):
        raw, sections = replay.load_pe()
        self.assertEqual(replay.sha256(raw), replay.PE_SHA256)
        contract = replay.verify_callback_w0_contract(sections)
        self.assertTrue(contract["valid"], contract)
        self.assertEqual(contract["direct_branches_to_0x4d34"], ["0x4cf0"])
        self.assertEqual(contract["callback_ret_sites"], ["0x4d4c"])
        self.assertEqual(contract["fallthrough_predecessor_0x4d34"], "0x4d30")
        result = replay.run_replay()
        rows = {row["name"]: row for row in result["scenarios"]}
        expected = {
            "cleanup_open_failure": (True, 0x36),
            "tx_return_zero_no_publish_evidence": (True, 0),
            "poll_retries_then_wait_zero": (True, 0),
            "tx_retries_then_wait_zero": (True, 0),
            "wait_nonzero_then_zero": (True, 0),
        }
        for name, (returned, w0) in expected.items():
            row = rows[name]
            self.assertEqual(row["original"]["returned"], returned, name)
            self.assertEqual(row["original"]["returned_x0"], w0, name)
            self.assertEqual(row["passive"]["returned_x0"], w0, name)
        for name, reason in (
                ("tx_return_zero_no_publish_stalled", "wait_incomplete_no_return"),
                ("tx_retry_no_return", "tx_retry_no_return"),
                ("wait_incomplete_no_return", "wait_incomplete_no_return"),
                ("stack_guard_no_return", "stack_guard_no_return")):
            row = rows[name]
            self.assertFalse(row["original"]["returned"], name)
            self.assertIsNone(row["original"]["returned_x0"], name)
            self.assertEqual(row["original"]["stalled_reason"], reason, name)

    def test_wrong_trampoline_is_rejected(self):
        _raw, sections = replay.load_pe()
        mutated = dict(sections)
        data = bytearray(mutated[0x1000])
        off = 0x1464 - 0x1000
        struct.pack_into("<I", data, off, 0xD65F03C0)
        mutated[0x1000] = bytes(data)
        self.assertFalse(replay.verify_callback_w0_contract(mutated)["valid"])


@unittest.skipUnless(compiler() is not None, "C++17 compiler required")
class R2110CppHeaderTests(unittest.TestCase):
    def test_return_w0_header_assessment(self):
        with tempfile.TemporaryDirectory(prefix="r2110-cpp-") as td:
            exe = Path(td) / ("return-w0.exe" if os.name == "nt" else "return-w0")
            cmd = [*compiler(), "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   str(ROOT / "tests/macos/cheeseburger_rpm_r2110_return_w0.cpp"),
                   "-o", str(exe)]
            cp = subprocess.run(cmd, cwd=ROOT, text=True,
                                capture_output=True, timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            run = subprocess.run([str(exe)], cwd=ROOT, text=True,
                                 capture_output=True, timeout=120)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("PASS: R2.110", run.stdout)


class R2110BundleAndTextTests(unittest.TestCase):
    def test_xnu_reader_wires_w0_assessment_and_output(self):
        source = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h").read_text(
            encoding="utf-8")
        self.assertIn('#include "../DarwinBoot/DarwinBootPkg/Driver/RpmGlinkReturnW0.h"',
                      source)
        self.assertIn("RpmGlinkReturnW0Assess(", source)
        self.assertIn('CB-REBS glink-w0 present=%u valid=%u w0=%08x', source)
        self.assertIn("gSummary.glinkReturnW0Valid", source)

    def parse_bundle(self, payload: bytes):
        return bundle.parse_bundle(payload, row_for(payload))

    def test_type5_w0_zero_nonzero_and_missing_are_distinct(self):
        zero = self.parse_bundle(make_type5_with_w0(0))["return_w0"]
        self.assertTrue(zero["valid"])
        self.assertEqual(zero["status"], "valid_zero")
        self.assertEqual(zero["value"], 0)
        self.assertTrue(zero["zero"])

        nonzero = self.parse_bundle(make_type5_with_w0(0x36))["return_w0"]
        self.assertTrue(nonzero["valid"])
        self.assertEqual(nonzero["status"], "valid_nonzero")
        self.assertEqual(nonzero["value"], 0x36)
        self.assertFalse(nonzero["zero"])

        missing = self.parse_bundle(make_type5_with_w0(None))["return_w0"]
        self.assertFalse(missing["present"])
        self.assertFalse(missing["valid"])
        self.assertEqual(missing["status"], "missing")
        self.assertIsNone(missing["value"])

    def test_type5_w0_duplicate_order_version_and_attempt_fail_closed(self):
        for kwargs, blocker in (
                ({"duplicate": True}, "duplicate_w0_event"),
                ({"wrong_meta": True}, "w0_meta_or_version"),
                ({"wrong_order": True}, "w0_order"),
                ({"wrong_attempt": True}, "attempt_mismatch")):
            with self.subTest(kwargs=kwargs):
                result = self.parse_bundle(make_type5_with_w0(0, **kwargs))["return_w0"]
                self.assertFalse(result["valid"], result)
                self.assertIsNone(result["value"], result)
                self.assertIn(blocker, result["blockers"], result)

    def test_text_parser_matches_type5_result_and_rejects_contradictions(self):
        block = cb.interpret_bytes(make_text(0))["blocks"][0]
        w0 = block["glink_return_w0"]
        self.assertTrue(w0["valid"], w0)
        self.assertEqual(w0["status"], "valid_zero")
        self.assertEqual(w0["value"], 0)
        self.assertFalse(block["acceptance_ready"])
        self.assertFalse(block["glink_handoff"]["body_coverage"])

        block = cb.interpret_bytes(make_text(0x36))["blocks"][0]
        self.assertEqual(block["glink_return_w0"]["status"], "valid_nonzero")
        self.assertEqual(block["glink_return_w0"]["value"], 0x36)

        for kwargs, blocker in (
                ({"include_summary": False}, "w0_summary_line_missing"),
                ({"duplicate": True}, "w0_duplicate_event"),
                ({"wrong_meta": True}, "w0_meta_or_version"),
                ({"wrong_order": True}, "w0_order_not_after_glink_return"),
                ({"wrong_attempt": True}, "w0_attempt_mismatch"),
                ({"wrong_identity": True}, "xnu_w0_summary_not_valid")):
            with self.subTest(kwargs=kwargs):
                w0 = cb.interpret_bytes(make_text(0, **kwargs))["blocks"][0]["glink_return_w0"]
                self.assertFalse(w0["valid"], w0)
                self.assertIn(blocker, w0["blockers"], w0)


if __name__ == "__main__":
    unittest.main()
