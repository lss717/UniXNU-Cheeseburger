from __future__ import annotations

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
for p in (ROOT / "scripts", ROOT / "tests" / "build", ROOT / "scripts" / "unixnu"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import cheeseburger_rpm_r2105_tail_diag as tail  # noqa: E402
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402
from test_cheeseburger_rpm_r297_bundle import (  # noqa: E402
    BOOT_ID, make_bundle, row_for, write_capture,
)
from test_cheeseburger_rpm_r2110_return_w0 import make_type5_with_w0  # noqa: E402


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        p = shutil.which(name)
        if p:
            return [p]
    zig = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / ("zig.exe" if os.name == "nt" else "zig")
    return [str(zig), "c++"] if zig.is_file() else None


@unittest.skipUnless(compiler() is not None, "C++17 compiler required")
class R2106TailRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="r2106-tail-")
        cls.dir = Path(cls.tmp.name)
        cls.exe = cls.dir / ("tail-runtime.exe" if os.name == "nt" else "tail-runtime")
        src = ROOT / "tests/macos/cheeseburger_rpm_r2106_tail_runtime.cpp"
        cmd = compiler() + [
            "-std=c++17", "-Wall", "-Wextra", "-Werror",
            "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
            "-I", str(ROOT / "drivers/CheeseburgerUsb"),
            str(src), "-o", str(cls.exe),
        ]
        cp = subprocess.run(cmd, text=True, capture_output=True)
        if cp.returncode != 0:
            raise RuntimeError(cp.stderr)
        cp = subprocess.run([str(cls.exe)], text=True, capture_output=True)
        if cp.returncode != 0:
            raise RuntimeError(cp.stdout + cp.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def generated_type6(self, mode: str, bundle_payload: bytes) -> bytes:
        bpath = self.dir / f"{mode}-bundle.bin"
        out = self.dir / f"{mode}-tail.bin"
        bpath.write_bytes(bundle_payload)
        cp = subprocess.run([str(self.exe), mode, str(bpath), str(out)],
                            text=True, capture_output=True)
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        data = out.read_bytes()
        self.assertEqual(len(data), 96)
        return data

    def assess(self, mode: str, *, mutate=None, repair: bool = True, include_tail: bool = True,
               tail_boot: int = BOOT_ID):
        bundle_payload = make_bundle()
        rows = [row_for(bundle_payload, boot_id=BOOT_ID, sequence=1)]
        if include_tail:
            rec = bytearray(self.generated_type6(mode, bundle_payload))
            if mutate:
                mutate(rec)
                if repair:
                    struct.pack_into("<I", rec, 92,
                                     zlib.crc32(rec[:92]) & 0xFFFFFFFF)
            rows.append(row_for(bytes(rec), boot_id=tail_boot, sequence=2,
                                frame_type=tail.FRAME_TYPE_RPM_TAIL_DIAG))
        jsonl, raw = write_capture(rows)
        try:
            return tail.assess_capture(jsonl, raw), jsonl, raw
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

    def test_rebs_to_type6_to_raw_uxnl1_end_to_end(self):
        expected = {
            "zero": "complete_zero",
            "after": "complete_nonzero_after_glink",
            "outer": "complete_nonzero_after_glink",
            "missing": "invalid_or_missing",
        }
        for mode, status in expected.items():
            with self.subTest(mode=mode):
                result, _, _ = self.assess(mode)
                self.assertEqual(result["status"], status, result)
                # The raw UXNL1 frames are parsed exactly and match JSONL.
                self.assertTrue(result["type5"]["raw_verified"])
                if mode == "zero":
                    self.assertTrue(result["body_zero_evidence_valid"])
                    self.assertNotEqual(result["evidence_grade"], "model_only")
                else:
                    self.assertFalse(result["body_zero_evidence_valid"])
        after, _, _ = self.assess("after")
        self.assertEqual(after["selected"]["first_after_kind"], "npa")
        self.assertEqual(after["selected"]["first_after_tpl"], "callback")
        outer, _, _ = self.assess("outer")
        self.assertEqual(outer["selected"]["tail"]["raw"]["first_after_kind"], 0)
        self.assertEqual(outer["selected"]["tail"]["raw"]["outer_resumes"], 1)

    def test_old_type5_only_is_compatible_and_not_zero(self):
        result, _, _ = self.assess("zero", include_tail=False)
        self.assertFalse(result["body_zero_evidence_valid"])
        self.assertIn("tail_record_missing", result["blockers"])
        # The legacy type-5 parser remains functional without a type-6 record.
        bundle_payload = make_bundle()
        parsed = bundle.parse_bundle(bundle_payload, row_for(bundle_payload))
        self.assertTrue(parsed["valid"])
        self.assertTrue(parsed["diagnostic_complete"])

    def test_w0_event_keeps_type5_type6_event_count_binding(self):
        bundle_payload = make_type5_with_w0(0)
        parsed = bundle.parse_bundle(bundle_payload, row_for(bundle_payload))
        self.assertEqual(parsed["ebs"]["event_count"], 8, parsed)
        self.assertEqual(parsed["ebs"]["event_stored"], 8, parsed)
        self.assertEqual(
            [event["stage"] for event in parsed["ebs"]["events"]],
            [1, 2, 3, 4, 0x100, 5, 0x106, 6])
        self.assertTrue(parsed["return_w0"]["valid"], parsed["return_w0"])

        tail_payload = self.generated_type6("zero", bundle_payload)
        self.assertEqual(struct.unpack_from("<I", tail_payload, 76)[0], 8)
        rows = [
            row_for(bundle_payload, boot_id=BOOT_ID, sequence=1),
            row_for(tail_payload, boot_id=BOOT_ID, sequence=2,
                    frame_type=tail.FRAME_TYPE_RPM_TAIL_DIAG),
        ]
        jsonl, raw = write_capture(rows)
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertEqual(result["status"], "complete_zero", result)
            self.assertEqual(result["type5"]["event_count"], 8)
            self.assertTrue(result["event_count_binding"]["matched"], result)
            self.assertEqual(
                result["event_count_binding"]["selected_type6_event_count"], 8)
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

    def test_wrong_attempt_crc_and_cross_boot_are_rejected(self):
        def wrong_attempt(rec):
            struct.pack_into("<I", rec, 20, 2)

        result, _, _ = self.assess("zero", mutate=wrong_attempt)
        self.assertFalse(result["body_zero_evidence_valid"])
        self.assertIn("tail_record_for_success_attempt_missing", result["blockers"])

        def bad_crc(rec):
            rec[92] ^= 1

        result, _, _ = self.assess("zero", mutate=bad_crc, repair=False)
        self.assertFalse(result["body_zero_evidence_valid"])
        self.assertIn("envelope_crc_or_header", result["blockers"])
        # Verify bundle binding mismatch via a wrong nonce next.
        def wrong_nonce(rec):
            struct.pack_into("<Q", rec, 32, 0x1111111111111111)

        result, _, _ = self.assess("zero", mutate=wrong_nonce)
        self.assertFalse(result["body_zero_evidence_valid"])
        self.assertIn("bundle_binding_mismatch", result["blockers"])

        bundle_payload = make_bundle()
        rec = self.generated_type6("zero", bundle_payload)
        rows = [
            row_for(bundle_payload, boot_id=BOOT_ID, sequence=1),
            row_for(rec, boot_id=BOOT_ID ^ 1, sequence=2,
                    frame_type=tail.FRAME_TYPE_RPM_TAIL_DIAG),
        ]
        jsonl, raw = write_capture(rows)
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertFalse(result["body_zero_evidence_valid"])
            self.assertTrue(set(result["blockers"]) &
                            {"outer_boot_id", "type5_diagnostic_incomplete"})
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
