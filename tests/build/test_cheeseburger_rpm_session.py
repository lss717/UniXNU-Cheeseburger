from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


def compiler_command():
    env_cxx = os.environ.get("CXX")
    if env_cxx:
        command = shlex.split(env_cxx, posix=(os.name != "nt"))
        if command:
            base = Path(command[0]).name.lower()
            if base in {"zig", "zig.exe"} and len(command) == 1:
                command.append("c++")
            return command
    for name in ("zig", "clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            command = [found]
            if Path(found).name.lower() in {"zig", "zig.exe"}:
                command.append("c++")
            return command
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    return None


class RpmSessionArbiterTests(unittest.TestCase):
    def test_host_arbiter_and_native_w1_wiring(self):
        compiler = compiler_command()
        if not compiler:
            self.skipTest("no C++ compiler available")
        source = ROOT / "tests/macos/cheeseburger_rpm_session_arbiter.cpp"
        with tempfile.TemporaryDirectory(prefix="rpm-session-") as temp:
            output = Path(temp) / ("rpm-session.exe" if os.name == "nt" else "rpm-session")
            result = subprocess.run(
                compiler + [
                    "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-I", str(ROOT / "drivers/CheeseburgerInput"),
                    str(source), "-o", str(output),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0,
                             msg=result.stdout + result.stderr)
            run = subprocess.run([str(output)], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(run.returncode, 0,
                             msg=run.stdout + run.stderr)
            self.assertIn("rpm-session-arbiter: PASS", run.stdout)

        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        for token in (
            '#include "CheeseburgerRpmSessionArbiter.h"',
            "static rpmsession::RpmSessionArbiter gRpmSessionArbiter;",
            "w1RpmSessionEnsure()", "w1RpmLeaseWrite",
            "rpmDiagProbe = probe >= 17 && probe <= 35",
            "w1RpmSessionEnd();", "CB-RPMG role=w1 acquire=1",
        ):
            self.assertIn(token, native)

        start = native.index("static IOMemoryMap *w1RpmIrqMap()")
        end = native.index("static bool w1MssClockOn", start)
        rpm_section = native[start:end]
        self.assertIsNone(re.search(r"writeMmio\((?:reg|irq),", rpm_section))
        self.assertIn("writeMmio(base, offset, value)", native)
        self.assertIn("markDiagnosticRingTouched", native)

        header = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h").read_text(
            encoding="utf-8")
        for token in (
            "ProductionBackendDisabled", "OwnerEvidenceMissing",
            "W1DiagnosticSelected", "W1RingTouched", "OtherReaderOrWriter",
            "owner_baseline_verified", "acquireDiagnostic", "acquireProduction",
            "markDiagnosticRingTouched", "advanceFlushEpoch",
        ):
            self.assertIn(token, header)


if __name__ == "__main__":
    unittest.main()
