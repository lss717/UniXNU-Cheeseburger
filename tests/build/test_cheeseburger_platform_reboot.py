"""ArmDTPlatform PSCI halt/restart policy and registration contracts."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


def compiler_command():
    env_cxx = os.environ.get("CXX")
    if env_cxx:
        command = shlex.split(env_cxx, posix=(os.name != "nt"))
        if command:
            if Path(command[0]).name.lower() in {"zig", "zig.exe"} and len(command) == 1:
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


class PlatformRebootContractTests(unittest.TestCase):
    def test_psci_policy_header_with_host_compiler(self):
        compiler = compiler_command()
        if not compiler:
            self.skipTest("no C++ compiler available")
        source = ROOT / "tests/macos/cheeseburger_armdt_halt_policy.cpp"
        with tempfile.TemporaryDirectory(prefix="armdt-halt-") as temporary:
            output = Path(temporary) / ("policy.exe" if os.name == "nt" else "policy")
            result = subprocess.run(
                compiler + [
                    "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-I", str(ROOT / "drivers/ArmDTPlatform"),
                    str(source), "-o", str(output),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)
            run = subprocess.run([str(output)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)

    def test_psci_registration_is_opt_in_and_preserves_existing_handlers(self):
        platform = (ROOT / "drivers/ArmDTPlatform/ArmDTPlatform.cpp").read_text(encoding="utf-8")
        self.assertIn('#include "ArmDTHaltRestart.h"', platform)
        self.assertIn('provider->getProperty ("unixnu,psci-halt-restart")', platform)
        self.assertIn('IORegistryEntry::fromPath ("/psci", gIODTPlane)', platform)
        self.assertIn("psciHaltRestartProbe", platform)
        self.assertIn("armdt_halt::versionSupported", platform)
        self.assertIn("if (PE_halt_restart != nullptr)", platform)
        self.assertIn("PE_halt_restart = platformHaltRestart;", platform)
        self.assertIn("if (type == kPERestartCPU) action = armdt_halt::Action::Restart;", platform)
        self.assertIn("else if (type == kPEHaltCPU) action = armdt_halt::Action::PowerOff;", platform)
        self.assertNotIn("kPEPanicRestartCPU) action", platform)
        self.assertIn("armdt_platform_halt_restart_stage = armdt_halt::StageEntered;", platform)
        self.assertIn("armdt_platform_halt_restart_stage = armdt_halt::StageReturned;", platform)
        self.assertIn("registerPsciHaltRestart (provider)", platform)
        register_at = platform.index("if (platformStage == 0 && platformProbe == 0)")
        self.assertLess(platform.index("registerPsciHaltRestart (provider)", register_at),
                        platform.index("registerService ();", register_at))

        board = tomllib.loads((ROOT / "devices/cheeseburger/board.toml").read_text(encoding="utf-8"))
        self.assertEqual(board["adt"]["root"]["u32"]["unixnu,psci-halt-restart"], 1)
        dts = (ROOT / "devices/cheeseburger/dts/cheeseburger.dts").read_text(encoding="utf-8")
        self.assertNotIn("psci-halt-restart", dts)
        usb = (ROOT / "drivers/CheeseburgerUsb/native/QcomUSBConsole.cpp").read_text(encoding="utf-8")
        self.assertIn("PEHaltRestart(kPERestartCPU);", usb)
        self.assertIn("platform reboot returned", usb)
        self.assertNotIn("smc #0", usb)


if __name__ == "__main__":
    unittest.main()
