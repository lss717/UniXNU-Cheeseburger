from __future__ import annotations

import base64
import hashlib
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
DECODER_PATH = ROOT / "scripts/cheeseburger_rpm_r276_debug_cal_interpret.py"
SPEC = importlib.util.spec_from_file_location("r276_decode_r279", DECODER_PATH)
decoder = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = decoder
SPEC.loader.exec_module(decoder)
FIXTURE = ROOT / "tests/fixtures/rpm_debug/r278_envelope.b64"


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


def reseal(blob: bytearray) -> bytes:
    inner = zlib.crc32(blob[48:464]) & 0xFFFFFFFF
    struct.pack_into("<Q", blob, 40, inner)
    outer = zlib.crc32(blob[:464]) & 0xFFFFFFFF
    struct.pack_into("<Q", blob, 464, outer)
    return bytes(blob)


class R279DaifAndDecoderTests(unittest.TestCase):
    compiler: list[str] | None = None

    @classmethod
    def setUpClass(cls):
        cls.compiler = find_compiler()

    def require_compiler(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")

    def compile_and_run(self, include_root: str, defines: list[str], label: str,
                        sanitizers: bool = False):
        source = ROOT / "tests/macos/cheeseburger_rpm_r279_debug_calibration.cpp"
        with tempfile.TemporaryDirectory(prefix=f"r279-{label}-") as td:
            exe = Path(td) / "run"
            extra = ["-O1", "-g", "-fsanitize=address,undefined",
                     "-fno-omit-frame-pointer"] if sanitizers else []
            cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   *extra, *defines,
                   "-I", str(ROOT / "tests/macos/r244_stubs"),
                   "-I", str(ROOT / include_root),
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   str(source), "-o", str(exe)]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                                timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True,
                                text=True, timeout=60)
            self.assertEqual(rp.returncode, 0, rp.stderr)
            return rp.stdout

    def test_legacy_daif_mask_reproduces_no_hit(self):
        self.require_compiler()
        out = self.compile_and_run(
            "tools/rpm-trace-probe/uefi-r276", ["-DTEST_LEGACY_DAIF=1"], "legacy")
        self.assertIn("legacy PSTATE.D mask suppresses both self-hosted probes", out)

    def test_safe_daif_fix_and_refusal(self):
        self.require_compiler()
        out = self.compile_and_run("tools/rpm-trace-probe/uefi-r279", [], "safe")
        self.assertIn("safe fix keeps D clear", out)
        self.assertIn("inherited PSTATE.D refuses probe", out)
        self.assertIn("unexpected exception preserves ELR and delegates", out)
        self.assertIn("restore mismatch detected for debug slot and DAIF", out)
        out = self.compile_and_run("tools/rpm-trace-probe/uefi-r279", [], "safe-san",
                                   sanitizers=True)
        self.assertIn("safe fix keeps D clear", out)
        self.assertIn("unexpected exception preserves ELR and delegates", out)
        self.assertIn("restore mismatch detected for debug slot and DAIF", out)

    def test_r278_actual_record_not_misclassified(self):
        self.assertTrue(FIXTURE.is_file())
        raw = base64.b64decode(FIXTURE.read_text(encoding="ascii"))
        self.assertEqual(len(raw), 472)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "4c8acfb19953d643b32a51c1bc5bd5a8197aae55d6d544fdc9796752e5343801")
        report = decoder.decode_binary(raw)
        block = report["blocks"][0]
        self.assertEqual(block["status"], "unknown_no_hit")
        self.assertFalse(block["calibration_ready"])
        self.assertEqual(block["reasons"], ["no_probe_hit"])
        self.assertEqual(block["contradictions"], [])
        self.assertEqual(block["regs"]["bcr"], [5300320, 5300320])
        self.assertEqual(block["regs"]["wcr"], [1416088, 1416088])
        self.assertEqual(block["regs"]["ctl"], [483, 8179])
        self.assertEqual(block["control_state"], {
            "exec_after_probe_before_clear": 483,
            "write_after_probe_before_clear": 8179,
            "breakpoint_restored": True,
            "watchpoint_restored": True,
        })

    def test_r278_no_hit_decoder_strictness(self):
        raw = base64.b64decode(FIXTURE.read_text(encoding="ascii"))
        # After-restore BCR mismatch must still be rejected even though a
        # non-zero E=0 default is accepted.
        bad_bcr = bytearray(raw)
        struct.pack_into("<Q", bad_bcr, 48 + 96 + 36 * 8, 5300321)
        block = decoder.decode_binary(reseal(bad_bcr))["blocks"][0]
        self.assertIn("breakpoint_control_not_restored", block["contradictions"])
        self.assertFalse(block["calibration_ready"])
        # No-hit with the slot apparently never armed before clear.
        no_arm = bytearray(raw)
        struct.pack_into("<Q", no_arm, 48 + 96 + 12 * 8, 0)
        block = decoder.decode_binary(reseal(no_arm))["blocks"][0]
        self.assertIn("breakpoint_control_not_armed_before_clear",
                      block["contradictions"])
        self.assertFalse(block["calibration_ready"])
        # Changing overall to pass without probe hits must not become ready.
        false_pass = bytearray(raw)
        struct.pack_into("<I", false_pass, 48 + 12, 1)
        block = decoder.decode_binary(reseal(false_pass))["blocks"][0]
        self.assertFalse(block["calibration_ready"])
        self.assertTrue(block["contradictions"])


if __name__ == "__main__":
    unittest.main()
