from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "drivers" / "Wcn3990" / "tests"


def _compiler_command() -> list[str] | None:
    env_cc = os.environ.get("CC")
    if env_cc:
        command = shlex.split(env_cc, posix=(os.name != "nt"))
        if command and Path(command[0]).name.lower() in {"zig", "zig.exe"} and len(command) == 1:
            command.append("cc")
        return command or None

    for name in ("zig", "clang", "gcc", "cc"):
        found = shutil.which(name)
        if found:
            command = [found]
            if Path(found).name.lower() in {"zig", "zig.exe"}:
                command.append("cc")
            return command

    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local_zig = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local_zig.is_file():
        return [str(local_zig), "cc"]
    return None


class WlfwHostReplayTests(unittest.TestCase):
    def _run_c_test(self, source: str) -> None:
        compiler = _compiler_command()
        if not compiler:
            self.skipTest("no C compiler or Zig host compiler available")
        suffix = ".exe" if os.name == "nt" else ""
        with tempfile.TemporaryDirectory(prefix="wlfw-replay-") as directory:
            executable = Path(directory) / (Path(source).stem + suffix)
            compile_result = subprocess.run(
                compiler
                + [
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(TESTS / source),
                    "-o",
                    str(executable),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                compile_result.returncode,
                0,
                msg=f"compile failed for {source}:\n{compile_result.stdout}\n{compile_result.stderr}",
            )
            run_result = subprocess.run(
                [str(executable)], capture_output=True, text=True, timeout=10
            )
            self.assertEqual(
                run_result.returncode,
                0,
                msg=f"host replay failed for {source} at status {run_result.returncode}:\n"
                f"{run_result.stdout}\n{run_result.stderr}",
            )

    def test_discovery_host_replay(self) -> None:
        self._run_c_test("discovery.c")

    def test_ipcrtr_host_replay(self) -> None:
        self._run_c_test("ipcrtr_replay.c")

    def test_glink_to_ipcrtr_host_replay(self) -> None:
        self._run_c_test("glink_replay.c")

    def test_qmi_ind_register_host_replay(self) -> None:
        self._run_c_test("qmi_register.c")


if __name__ == "__main__":
    unittest.main()