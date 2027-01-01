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
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r276_debug_cal_interpret.py"
SPEC = importlib.util.spec_from_file_location("r276_decode", SCRIPT)
r276 = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = r276
SPEC.loader.exec_module(r276)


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


def reseal(blob: bytearray) -> bytearray:
    inner = zlib.crc32(blob[48:464]) & 0xFFFFFFFF
    struct.pack_into("<Q", blob, 40, inner)
    outer = zlib.crc32(blob[:464]) & 0xFFFFFFFF
    struct.pack_into("<Q", blob, 464, outer)
    return blob


def scenario(text: str, name: str) -> str:
    start = text.index(f"R276-SCENARIO name={name}\n") + len(
        f"R276-SCENARIO name={name}\n")
    end = text.index(f"R276-END name={name}\n", start)
    return text[start:end]


class R276DebugCalibrationTests(unittest.TestCase):
    compiler: list[str] | None = None

    @classmethod
    def setUpClass(cls):
        cls.compiler = find_compiler()

    def require_compiler(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")

    def test_core_delegate_crc_and_handoff(self):
        self.require_compiler()
        source = ROOT / "tests/macos/cheeseburger_rpm_r276_debug_calibration.cpp"
        with tempfile.TemporaryDirectory(prefix="r276-core-") as td:
            tmp = Path(td)
            for kind, extra in (("normal", []), ("asan_ubsan", [
                    "-O1", "-g", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer"])):
                exe = tmp / f"core-{kind}"
                cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra",
                       "-Werror", *extra,
                       "-I", str(ROOT / "tests/macos/r244_stubs"),
                       "-I", str(ROOT / "tools/rpm-trace-probe/uefi-r276"),
                       "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                       str(source), "-o", str(exe)]
                cp = subprocess.run(cmd, cwd=ROOT, capture_output=True,
                                    text=True, timeout=120)
                self.assertEqual(cp.returncode, 0, cp.stderr)
                rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True,
                                    text=True, timeout=60)
                self.assertEqual(rp.returncode, 0, rp.stderr)
                self.assertIn("PASS: R2.76 all host tests", rp.stdout)
                self.assertIn("only exact expected events are handled", rp.stdout)

            fixture = tmp / "fixture.bin"
            exe = tmp / "core-normal"
            rp = subprocess.run([str(exe), "--write-fixture", str(fixture)],
                                cwd=ROOT, capture_output=True, text=True,
                                timeout=60)
            self.assertEqual(rp.returncode, 0, rp.stderr)
            report = r276.decode_binary(fixture.read_bytes())
            self.assertTrue(report["binary_crc_verified"])
            self.assertTrue(report["calibration_ready"])
            self.assertEqual(report["blocks"][0]["status"], "pass")

    def test_binary_negative_mutations(self):
        self.require_compiler()
        source = ROOT / "tests/macos/cheeseburger_rpm_r276_debug_calibration.cpp"
        with tempfile.TemporaryDirectory(prefix="r276-bin-") as td:
            tmp = Path(td)
            exe = tmp / "core"
            cp = subprocess.run([*self.compiler, "-std=c++17",
                                 "-I", str(ROOT / "tests/macos/r244_stubs"),
                                 "-I", str(ROOT / "tools/rpm-trace-probe/uefi-r276"),
                                 "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                                 str(source), "-o", str(exe)],
                                cwd=ROOT, capture_output=True, text=True,
                                timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            fixture = tmp / "fixture.bin"
            subprocess.run([str(exe), "--write-fixture", str(fixture)], check=True,
                           cwd=ROOT, capture_output=True)
            good = fixture.read_bytes()

            bad_crc = bytearray(good)
            bad_crc[464] ^= 1
            r = r276.decode_binary(bytes(bad_crc))
            self.assertFalse(r["calibration_ready"])
            self.assertFalse(r["binary_crc_verified"])

            bad_inner = bytearray(good)
            bad_inner[48 + 12] = 2  # overall=partial, outer unchanged
            r = r276.decode_binary(bytes(bad_inner))
            self.assertFalse(r["calibration_ready"])
            self.assertFalse(r["blocks"][0]["record_crc_verified"])

            zero = bytes(472)
            r = r276.decode_binary(zero)
            self.assertFalse(r["calibration_ready"])
            self.assertEqual(r["blocks"][0]["status"], "slot_zero")

            wrong_magic = bytearray(good)
            struct.pack_into("<Q", wrong_magic, 0, 0x1234)
            reseal(wrong_magic)
            r = r276.decode_binary(bytes(wrong_magic))
            self.assertFalse(r["calibration_ready"])
            self.assertFalse(r["blocks"][0]["hdr"]["valid"])

            zero_nonce = bytearray(good)
            struct.pack_into("<Q", zero_nonce, 16, 0)
            reseal(zero_nonce)
            r = r276.decode_binary(bytes(zero_nonce))
            self.assertFalse(r["calibration_ready"])
            self.assertIn("produced_record_with_zero_nonce",
                          r["blocks"][0]["contradictions"])

            partial = bytearray(good)
            struct.pack_into("<I", partial, 48 + 8, 1)       # Completed
            struct.pack_into("<I", partial, 48 + 12, 2)      # Overall partial
            struct.pack_into("<I", partial, 48 + 56, 2)      # Exec result unknown
            struct.pack_into("<Q", partial, 48 + 96 + 9 * 8, 0)  # Exec armed
            reseal(partial)
            r = r276.decode_binary(bytes(partial))
            self.assertFalse(r["calibration_ready"])
            self.assertEqual(r["blocks"][0]["status"], "partial")

            restore = bytearray(good)
            struct.pack_into("<I", restore, 48 + 12, 5)
            struct.pack_into("<I", restore, 48 + 20, 12)
            struct.pack_into("<I", restore, 48 + 64, 3)
            struct.pack_into("<I", restore, 48 + 68, 1)
            reseal(restore)
            r = r276.decode_binary(bytes(restore))
            self.assertFalse(r["calibration_ready"])
            self.assertEqual(r["blocks"][0]["status"], "restore_failed")

            failed_state = bytearray(good)
            struct.pack_into("<4I", failed_state, 24, 3, 1, 2, 1)
            reseal(failed_state)
            r = r276.decode_binary(bytes(failed_state))
            self.assertFalse(r["calibration_ready"])
            self.assertEqual(r["blocks"][0]["status"], "darwin_failed")

            short = r276.decode_binary(good[:-1])
            self.assertFalse(short["calibration_ready"])
            self.assertIn("envelope_size_471_not_472", short["errors"])

    def test_console_pipeline_and_contradictions(self):
        self.require_compiler()
        source = ROOT / "tests/macos/cheeseburger_rpm_r276_reader_pipeline.cpp"
        with tempfile.TemporaryDirectory(prefix="r276-pipe-") as td:
            tmp = Path(td)
            exe = tmp / "pipe"
            output = tmp / "pipe.txt"
            cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                   "-Wno-null-arithmetic", "-Wno-unused-function",
                   "-I", str(ROOT / "tests/macos/r249_stubs"),
                   "-I", str(ROOT / "tests/macos/r244_stubs"),
                   "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                   str(source), "-o", str(exe)]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                                timeout=120)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            rp = subprocess.run([str(exe), str(output)], cwd=ROOT,
                                capture_output=True, text=True, timeout=60)
            self.assertEqual(rp.returncode, 0, rp.stderr)
            text = output.read_text(encoding="utf-8")

        report = r276.interpret_text(text)
        by_name = {}
        for name in ("copied_pass", "absent", "zero_slot", "bad_crc",
                     "protocol_missing", "partial_no_write_hit",
                     "no_hit_unknown", "restore_failed"):
            body = scenario(text, name)
            one = r276.interpret_text(body)
            self.assertEqual(one["block_count"], 1, name)
            by_name[name] = one["blocks"][0]
        self.assertTrue(by_name["copied_pass"]["calibration_ready"])
        self.assertEqual(by_name["copied_pass"]["status"], "pass")
        self.assertEqual(by_name["absent"]["status"], "absent")
        self.assertEqual(by_name["zero_slot"]["status"], "slot_zero")
        self.assertFalse(by_name["bad_crc"]["calibration_ready"])
        self.assertEqual(by_name["protocol_missing"]["status"], "darwin_failed")
        self.assertEqual(by_name["partial_no_write_hit"]["status"], "partial")
        self.assertEqual(by_name["no_hit_unknown"]["status"], "unknown_no_hit")
        self.assertEqual(by_name["restore_failed"]["status"], "restore_failed")
        self.assertFalse(report["calibration_ready"])  # many blocks in one stream

        good = scenario(text, "copied_pass")
        mutations = [
            ("zero", good.replace("zero=0", "zero=1")),
            ("overall", good.replace("overall=1", "overall=2")),
            ("fail", good.replace("fail=0", "fail=1")),
            ("restore", good.replace("restore=1", "restore=0")),
            ("counts", good.replace("exec=1/1/1/1", "exec=1/1/1/0")),
            ("esr", good.replace("ex=0000000000004000/00000000c4000000",
                                 "ex=0000000000004000/0000000000000000")),
            ("no_rec", "\n".join(line for line in good.splitlines()
                                 if not line.startswith("CB-DCAL rec"))),
        ]
        for name, bad in mutations:
            one = r276.interpret_text(bad)
            self.assertFalse(one["calibration_ready"], name)
            self.assertTrue(one["blocks"][0]["contradictions"] or
                            one["blocks"][0]["reasons"], name)

        two_boots = scenario(text, "copied_pass") + "\n" + scenario(text, "copied_pass")
        one_more = r276.interpret_text(two_boots)
        self.assertFalse(one_more["calibration_ready"])
        self.assertEqual(one_more["block_count"], 2)
        self.assertFalse(one_more["single_block"])


if __name__ == "__main__":
    unittest.main()
