from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
for path in (SCRIPTS, Path(__file__).resolve().parent):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402
from test_cheeseburger_rpm_r297_bundle import (  # noqa: E402
    make_usb, row_for, write_capture,
)


def find_compiler() -> list[str] | None:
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


def recompute_bundle_crc(payload: bytearray) -> None:
    struct.pack_into("<I", payload, bundle.CRC_OFFSET,
                     bundle.crc32(bytes(payload[:bundle.CRC_OFFSET])))


@unittest.skipUnless(find_compiler() is not None,
                     "C++17 host compiler is required for R2.101 pipeline")
class R2101OrderPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiler = find_compiler()
        cls.tmp = tempfile.TemporaryDirectory(prefix="r2101-order-")
        cls.tmp_path = Path(cls.tmp.name)
        cls.exe = cls.tmp_path / ("r2101.exe" if os.name == "nt" else "r2101")
        source = ROOT / "tests/macos/cheeseburger_rpm_r2101_order_pipeline.cpp"
        cmd = [*cls.compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
               "-I", str(ROOT / "drivers/CheeseburgerUsb"),
               "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
               str(source), "-o", str(cls.exe)]
        cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                            timeout=180)
        if cp.returncode != 0:
            raise AssertionError(f"C++ compile failed:\n{cp.stdout}\n{cp.stderr}")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def build_bundle(self, nonce: int, boot_id: int, tag: str) -> bytes:
        usb_path = self.tmp_path / f"usb-{tag}.bin"
        out_path = self.tmp_path / f"bundle-{tag}.bin"
        usb_path.write_bytes(make_usb(nonce))
        cp = subprocess.run(
            [str(self.exe), str(out_path), hex(nonce), hex(boot_id),
             str(usb_path)],
            cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(cp.returncode, 0,
                         f"C++ pipeline failed:\n{cp.stdout}\n{cp.stderr}")
        self.assertIn("PASS: R2.101 order pipeline", cp.stdout)
        data = out_path.read_bytes()
        self.assertEqual(len(data), bundle.SIZE)
        return data

    def test_production_pipeline_preserves_order_through_tracker_and_seal(self):
        nonce = 0x1122334455667788
        boot_id = 0x10203040
        payload = self.build_bundle(nonce, boot_id, "positive")
        parsed = bundle.parse_bundle(payload, row_for(
            payload, boot_id=boot_id, sequence=1))
        self.assertTrue(parsed["envelope_valid"], parsed["contradictions"])
        self.assertTrue(parsed["valid"], parsed["contradictions"])
        self.assertTrue(parsed["diagnostic_complete"], parsed["blockers"])
        self.assertTrue(parsed["synthetic"])
        order = parsed["order_diagnostics"]
        self.assertTrue(order["present"])
        self.assertTrue(order["valid"], order["contradictions"])
        self.assertEqual(order["attempt"], 1)
        expected = {
            "usb_enter": 1, "usb_return": 2,
            "npa_enter": 3, "npa_return": 4,
            "glink_enter": 5, "glink_return": 6,
            "ebs_success": 7,
        }
        self.assertEqual(
            {k: v["value"] for k, v in order["sequence"].items()}, expected)
        self.assertEqual(order["relations"], {
            "usb_vs_npa": "a_before_b",
            "usb_vs_glink": "a_before_b",
            "npa_vs_glink": "a_before_b",
        })
        self.assertTrue(order["npa_glink_matches_ebs_order"])
        self.assertFalse(order["proves_remote_cleanup"])
        self.assertFalse(order["proves_ap_fifo_exclusion"])
        self.assertFalse(order["proves_request_ownership"])

    def test_missing_corrupt_or_mismatched_order_never_becomes_valid(self):
        nonce = 0x1122334455667788
        boot_id = 0x10203040
        payload = self.build_bundle(nonce, boot_id, "mutations")

        def parse(mutated: bytes):
            return bundle.parse_bundle(mutated, row_for(
                mutated, boot_id=boot_id, sequence=1))

        # Missing DOT1 extension: clear the 60-byte trailer and repair the
        # outer bundle CRC so only the optional diagnostic is absent.
        missing = bytearray(payload)
        missing[bundle.CRC_OFFSET - 60:bundle.CRC_OFFSET] = b"\x00" * 60
        recompute_bundle_crc(missing)
        missing_order = parse(bytes(missing))["order_diagnostics"]
        self.assertFalse(missing_order["present"])
        self.assertFalse(missing_order["valid"])
        self.assertEqual(missing_order["blocked_reason"], "not_present")

        # Corrupt one sequence word while keeping the new bundle CRC valid.
        corrupt = bytearray(payload)
        struct.pack_into("<I", corrupt, bundle.CRC_OFFSET - 60 + 32 + 3 * 4, 0)
        recompute_bundle_crc(corrupt)
        corrupt_order = parse(bytes(corrupt))["order_diagnostics"]
        self.assertFalse(corrupt_order["valid"])
        self.assertIn("npa_return_missing", corrupt_order["contradictions"])

        # A bundle CRC mismatch must invalidate the order extension even if
        # DOT1 itself still looks structurally complete.
        crc_bad = bytearray(payload)
        crc_bad[bundle.CRC_OFFSET - 60 + 32] ^= 1
        self.assertFalse(parse(bytes(crc_bad))["valid"])
        self.assertFalse(parse(bytes(crc_bad))["order_diagnostics"]["valid"])

        # Wrong attempt must not be attached to this successful EBS attempt.
        wrong_attempt = bytearray(payload)
        struct.pack_into("<I", wrong_attempt, bundle.CRC_OFFSET - 60 + 12, 2)
        recompute_bundle_crc(wrong_attempt)
        wrong_order = parse(bytes(wrong_attempt))["order_diagnostics"]
        self.assertFalse(wrong_order["valid"])
        self.assertIn("success_attempt_mismatch", wrong_order["contradictions"])

        # NPA-after-GLINK contradicts the legacy REBS EBS order bit.
        reversed_order = bytearray(payload)
        base = bundle.CRC_OFFSET - 60 + 32
        seq = {2: 5, 3: 6, 4: 3, 5: 4}
        for kind_index, value in seq.items():
            struct.pack_into("<I", reversed_order, base + 4 * kind_index, value)
        recompute_bundle_crc(reversed_order)
        reversed_result = parse(bytes(reversed_order))["order_diagnostics"]
        self.assertFalse(reversed_result["valid"])
        self.assertEqual(reversed_result["relations"]["npa_vs_glink"],
                         "b_before_a")
        self.assertIn("npa_glink_order_mismatch",
                      reversed_result["contradictions"])

        truncated = parse(payload[:-1])
        self.assertFalse(truncated["valid"])
        self.assertFalse(truncated["diagnostic_complete"])

    def test_cross_boot_bundles_are_not_merged(self):
        first = self.build_bundle(0x1122334455667788, 0x10203040, "boot-a")
        second = self.build_bundle(0x8877665544332211, 0x50607080, "boot-b")
        rows = [row_for(first, boot_id=0x10203040, sequence=1),
                row_for(second, boot_id=0x50607080, sequence=2)]
        jsonl, raw = write_capture(rows)
        try:
            result = bundle.parse_jsonl(jsonl, raw)
            self.assertFalse(result["diagnostic_complete"])
            self.assertFalse(result["full_boot_capture_from_sequence_1"])
            self.assertTrue(any(
                item in result["blockers"]
                for item in ("multiple_conflicting_bundles",
                             "cross_boot_or_zero_boot_id")))
        finally:
            jsonl.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)

    def test_source_tail_boundaries_and_real_finish_order_are_explicit(self):
        capture = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h").read_text(encoding="utf-8")
        self.assertIn("RpmEbsZero (Raw, RPM_EBS_TRACKER_DIAG_DATA_SIZE);", capture)
        self.assertNotIn("RpmEbsZero (Raw, RPM_EBS_TRACKER_DIAG_REGION_SIZE);", capture)
        self.assertIn("(RPM_EBS_TRACKER_DIAG_OFFSET + RPM_EBS_TRACKER_DIAG_DATA_SIZE) > RPM_EBS_ORDER_DIAG_OFFSET", capture)
        self.assertIn("(RPM_EBS_ORDER_DIAG_OFFSET + RPM_EBS_ORDER_DIAG_SIZE) > RPM_EBS_CAPTURE_CRC_OFFSET", capture)
        glue = (ROOT / "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h").read_text(encoding="utf-8")
        finish = glue.index("RpmEbsR239FinishEbs (")
        f_finish = glue.index("RpmEbsCaptureFinishAttempt (", finish)
        f_tracker = glue.index("RpmEbsR253WriteTrackerDiagnostics ();", f_finish)
        f_seal = glue.index("RpmEbsCaptureSeal (", f_tracker)
        self.assertLess(f_finish, f_tracker)
        self.assertLess(f_tracker, f_seal)
        patch = (ROOT / "tools/rpm-trace-probe/uefi-r2100/patch_order_diag.py").read_text(encoding="utf-8")
        self.assertIn('shutil.copyfile(capture_src, dxe / "RpmEbsCapture.h")', patch)
        self.assertIn("if (Success != 0u) {\n    RpmEbsOrderDiagRecordForCallback (", patch)


if __name__ == "__main__":
    unittest.main()