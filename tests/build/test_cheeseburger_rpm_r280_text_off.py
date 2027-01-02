from __future__ import annotations

import base64
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE_ON = ROOT / "tests/macos/cheeseburger_rpm_r280_text_on.cpp"
SOURCE_OFF = ROOT / "tests/macos/cheeseburger_rpm_r280_text_off.cpp"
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


class R280TextReportAuditTests(unittest.TestCase):
    compiler: list[str] | None = None

    @classmethod
    def setUpClass(cls):
        cls.compiler = find_compiler()

    def require_compiler(self):
        if self.compiler is None:
            self.skipTest("host C++ compiler unavailable")

    def compile_and_run(self, tmp: Path, raw: Path, text_report: int, label: str,
                        sanitizers: bool = False) -> str:
        exe = tmp / label
        cmd = [*self.compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror"]
        if sanitizers:
            cmd += ["-O1", "-g", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer"]
        cmd += [
            "-I", str(ROOT / "tests/macos/r280_stubs"),
            "-I", str(ROOT / "tests/macos/r249_stubs"),
            "-I", str(ROOT / "drivers/CheeseburgerInput"),
            "-I", str(ROOT / "drivers/CheeseburgerUsb"),
            "-I", str(ROOT / "drivers/CheeseburgerUsb/native"),
            "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
            str(SOURCE_OFF if text_report == 0 else SOURCE_ON), "-o", str(exe),
        ]
        cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        rp = subprocess.run([str(exe), str(raw)], cwd=ROOT, capture_output=True,
                            text=True, timeout=60)
        self.assertEqual(rp.returncode, 0, rp.stderr)
        return rp.stdout

    def test_text_on_timing_and_line_bounds(self):
        self.require_compiler()
        raw = base64.b64decode(FIXTURE.read_text(encoding="ascii"))
        with tempfile.TemporaryDirectory(prefix="r280-text-") as td:
            tmp = Path(td)
            fixture = tmp / "r278_envelope.bin"
            fixture.write_bytes(raw)
            out = self.compile_and_run(tmp, fixture, 1, "text-on")
            self.assertIn(
                "TEXT_ON ready0 thread_start=1 terminate=1 sleep_calls=600 "
                "sleep_ms=60000 logs=0", out)
            self.assertIn(
                "TEXT_ON ready1 thread_start=1 terminate=1 sleep_calls=0 "
                "sleep_ms=0 logs=3 max_line_bytes=541", out)
            sizes = [int(x) for x in re.findall(r"TEXT_ON line_bytes=(\d+)", out)]
            limits = [int(x) for x in re.findall(
                r"TEXT_ON line_bytes=\d+ usb_capture_limit=(\d+)", out)]
            self.assertEqual(sizes, [174, 213, 541])
            self.assertEqual(limits, [174, 213, 240])
            # Define log via the project IOLib contract; IOLog format mismatch
            # would be caught by the real XNU and by the stub format attribute.
            iolib = (ROOT / "tests/macos/r280_stubs/IOKit/IOLib.h").read_text()
            self.assertIn("__attribute__((format(printf, 1, 2)))", iolib)

    def test_text_off_keeps_only_offer_path(self):
        self.require_compiler()
        raw = base64.b64decode(FIXTURE.read_text(encoding="ascii"))
        with tempfile.TemporaryDirectory(prefix="r280-off-") as td:
            tmp = Path(td)
            fixture = tmp / "r278_envelope.bin"
            fixture.write_bytes(raw)
            out = self.compile_and_run(tmp, fixture, 0, "text-off")
            self.assertIn(
                "TEXT_OFF thread_start=0 terminate=0 sleep_calls=0 sleep_ms=0 "
                "logs=0 offer=1 envelope=472", out)
            out = self.compile_and_run(tmp, fixture, 0, "text-off-san",
                                       sanitizers=True)
            self.assertIn("TEXT_OFF thread_start=0", out)

    def test_source_wiring_only_controls_report_thread(self):
        header = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h").read_text()
        build = (ROOT / "scripts/build-arm-driver.py").read_text()
        self.assertIn("#ifndef CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT", header)
        self.assertIn("ml_usb_console_debug_cal_offer(", header)
        off = header.index("#if CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT")
        offer = header.index("ml_usb_console_debug_cal_offer(")
        thread_guard = header.index("#if CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT", offer)
        self.assertLess(offer, thread_guard)
        self.assertIn("CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT", build)
        self.assertIn("text_report not in ('0', '1')", build)


if __name__ == "__main__":
    unittest.main()
