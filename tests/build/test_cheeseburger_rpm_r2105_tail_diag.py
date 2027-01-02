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
    BOOT_ID, NONCE, make_bundle, row_for, write_capture,
)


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
class R2105TailDiagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="r2105-tail-")
        cls.dir = Path(cls.tmp.name)
        cls.exe = cls.dir / ("tail.exe" if os.name == "nt" else "tail")
        src = ROOT / "tests/macos/cheeseburger_rpm_r2105_tail_diag.cpp"
        cmd = compiler() + ["-std=c++17", "-Wall", "-Wextra",
                            "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                            str(src), "-o", str(cls.exe)]
        cp = subprocess.run(cmd, text=True, capture_output=True)
        if cp.returncode != 0:
            raise RuntimeError(cp.stderr)
        cp = subprocess.run([str(cls.exe)], text=True, capture_output=True)
        if cp.returncode != 0:
            raise RuntimeError(cp.stdout + cp.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def tail_record(self, mode: str, bundle_crc: int) -> bytes:
        path = self.dir / f"{mode}.bin"
        cp = subprocess.run([str(self.exe), mode, str(path)], text=True, capture_output=True)
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        data = bytearray(path.read_bytes())
        self.assertEqual(len(data), 96)
        struct.pack_into("<I", data, 24, bundle_crc)
        struct.pack_into("<I", data, 92,
                         zlib.crc32(data[:92]) & 0xFFFFFFFF)
        return bytes(data)

    def capture(self, mode: str, *, mutate=None, repair: bool = True, include_tail: bool = True,
                tail_boot: int = BOOT_ID, tail_seq: int = 2):
        bundle_payload = make_bundle()
        bundle_crc = zlib.crc32(bundle_payload[:bundle.CRC_OFFSET]) & 0xFFFFFFFF
        rows = [row_for(bundle_payload, boot_id=BOOT_ID, sequence=1)]
        if include_tail:
            data = bytearray(self.tail_record(mode, bundle_crc))
            if mutate:
                mutate(data)
                if repair:
                    struct.pack_into("<I", data, 92,
                                     zlib.crc32(data[:92]) & 0xFFFFFFFF)
            rows.append(row_for(bytes(data), boot_id=tail_boot,
                                sequence=tail_seq, frame_type=6))
        return write_capture(rows), bundle_payload

    def test_complete_zero_requires_all_hooks_and_valid_binding(self):
        (jsonl, raw), bundle_payload = self.capture("zero")
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertEqual(result["status"], "complete_zero", result)
            self.assertTrue(result["body_zero_evidence_valid"])
            self.assertEqual(result["type5"]["bundle_crc32"],
                             zlib.crc32(bundle_payload[:bundle.CRC_OFFSET]) & 0xFFFFFFFF)
            self.assertIn("does not exclude interrupts", result["scope"])
            # Existing type5 semantics are unchanged by the independent type6 record.
            base = bundle.parse_jsonl(jsonl, raw)
            self.assertTrue(base["diagnostic_complete"])
            self.assertEqual(base["unique_bundle_count"], 1)
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

    def test_after_callback_and_outer_resume_are_nonzero(self):
        for mode in ("after", "outer"):
            with self.subTest(mode=mode):
                (jsonl, raw), _ = self.capture(mode)
                try:
                    result = tail.assess_capture(jsonl, raw)
                    self.assertEqual(result["status"], "complete_nonzero_after_glink", result)
                    self.assertFalse(result["body_zero_evidence_valid"])
                    self.assertTrue(result["after_glink_activity_observed"])
                finally:
                    jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

    def test_missing_hook_is_not_zero(self):
        (jsonl, raw), _ = self.capture("missing")
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertEqual(result["status"], "invalid_or_missing", result)
            self.assertFalse(result["body_zero_evidence_valid"])
            self.assertIn("raw_not_complete", result["blockers"])
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

    def test_missing_record_and_wrong_binding_are_not_zero(self):
        (jsonl, raw), _ = self.capture("zero", include_tail=False)
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertFalse(result["body_zero_evidence_valid"])
            self.assertIn("tail_record_missing", result["blockers"])
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

        for mutate, expected in (
            (lambda d: struct.pack_into("<Q", d, 32, NONCE ^ 1), "mismatch"),
            (lambda d: struct.pack_into("<I", d, 24, 0xDEADBEEF), "mismatch"),
            (lambda d: struct.pack_into("<I", d, 20, 2), "invalid_or_missing"),
        ):
            with self.subTest(expected=expected):
                (jsonl, raw), _ = self.capture("zero", mutate=mutate)
                try:
                    result = tail.assess_capture(jsonl, raw)
                    self.assertEqual(result["status"], expected, result)
                    self.assertFalse(result["body_zero_evidence_valid"])
                finally:
                    jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

    def test_crc_and_cross_boot_rejected(self):
        def bad_crc(d):
            d[92] ^= 1
        (jsonl, raw), _ = self.capture("zero", mutate=bad_crc, repair=False)
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertFalse(result["body_zero_evidence_valid"])
            self.assertIn("envelope_crc_or_header", result["blockers"])
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

        (jsonl, raw), _ = self.capture("zero", tail_boot=0x11223344)
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertFalse(result["body_zero_evidence_valid"])
            self.assertTrue(set(result["blockers"]) & {"outer_boot_id", "type5_diagnostic_incomplete"})
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

    def test_type5_type6_event_count_binding_is_exact(self):
        (jsonl, raw), _ = self.capture("zero")
        try:
            result = tail.assess_capture(jsonl, raw)
            self.assertEqual(result["status"], "complete_zero", result)
            self.assertTrue(result["event_count_binding"]["matched"])
            self.assertEqual(result["event_count_binding"]["type5_event_count"], 4)
            self.assertEqual(result["event_count_binding"]["selected_type6_event_count"], 4)

            def wrong_event_count(d):
                struct.pack_into("<I", d, 76, 5)

            (jsonl2, raw2), _ = self.capture("zero", mutate=wrong_event_count)
            try:
                mismatch = tail.assess_capture(jsonl2, raw2)
                self.assertEqual(mismatch["status"], "mismatch", mismatch)
                self.assertFalse(mismatch["body_zero_evidence_valid"])
                self.assertIn("bundle_ebs_event_count_mismatch", mismatch["blockers"])
                self.assertFalse(mismatch["event_count_binding"]["matched"])
            finally:
                jsonl2.unlink(missing_ok=True); raw2.unlink(missing_ok=True)
        finally:
            jsonl.unlink(missing_ok=True); raw.unlink(missing_ok=True)

    def test_real_r2107_capture_keeps_seven_event_binding(self):
        capture = ROOT.parent / "img/ab-runs/r2106-ondevice-20270102"
        jsonl = capture / "com.txt.jsonl"
        raw = capture / "com.raw"
        if not jsonl.is_file() or not raw.is_file():
            self.skipTest("R2.107 real capture is unavailable")
        result = tail.assess_capture(jsonl, raw)
        self.assertEqual(result["status"], "complete_zero", result)
        self.assertEqual(result["type5"]["event_count"], 7)
        self.assertTrue(result["event_count_binding"]["matched"], result)
        self.assertEqual(result["event_count_binding"]["selected_type6_event_count"], 7)


if __name__ == "__main__":
    unittest.main()
