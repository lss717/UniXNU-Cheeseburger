import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CheeseburgerUsbPolicyTests(unittest.TestCase):
    def test_host_policy_matrix(self):
        compiler = os.environ.get("CXX") or shutil.which("clang++")
        self.assertIsNotNone(compiler, "clang++ is required for the USB policy host test")
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "usb-policy-host"
            subprocess.run([
                compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
                "-I", str(ROOT / "drivers/CheeseburgerUsb"),
                str(ROOT / "tests/macos/cheeseburger_usb_policy_host.cpp"),
                "-o", str(binary),
            ], check=True, timeout=60)
            result = subprocess.run([str(binary)], check=True, capture_output=True, text=True,
                                    timeout=30)
            self.assertIn("PASS: CheeseburgerUsb log policy", result.stdout)


if __name__ == "__main__":
    unittest.main()
