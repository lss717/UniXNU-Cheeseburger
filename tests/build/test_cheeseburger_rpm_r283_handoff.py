from pathlib import Path
import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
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


class RpmHandoffReadOnlyTests(unittest.TestCase):
    def test_source_contract(self):
        header = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmHandoffReadOnlyCore.h").read_text(
            encoding="utf-8")
        for token in (
            "struct ColdHandoffRecord", "struct LiveHandoffRecord",
            "verifyColdHandoff", "verifyLiveHandoff",
            "remote_cleanup_proven", "exclusive_proven",
            "kMaxInitialVersionBytes", "InternalWriteAttempt",
            "InitialVersionInvalid", "layout_pvt1",
        ):
            self.assertIn(token, header)
        for forbidden in ("appendTxFrame", "commitRxTail", "ringNotifyIrq",
                          "ringWrite32", "rpmGate("):
            self.assertNotIn(forbidden, header)
        self.assertNotIn("remote_cleanup_proven = true", header)
        self.assertNotIn("exclusive_proven = true", header)
        self.assertIn("remote_cleanup_proven", header)
        self.assertIn("exclusive_proven", header)

    def test_host_cpp_readonly_handoff_and_replay(self):
        compiler = compiler_command()
        if not compiler:
            self.skipTest("no C++ compiler available")
        source = ROOT / "tests/macos/cheeseburger_rpm_handoff_readonly_core.cpp"
        with tempfile.TemporaryDirectory(prefix="r283-handoff-") as td:
            output = Path(td) / ("r283-handoff.exe" if os.name == "nt" else "r283-handoff")
            cp = subprocess.run(
                compiler + [
                    "-std=c++17", "-Wall", "-Wextra", "-Werror",
                    "-I", str(ROOT / "drivers/CheeseburgerInput"),
                    str(source), "-o", str(output),
                ],
                cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            run = subprocess.run([str(output)], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("PASS: R2.85/R2.86", run.stdout)

    def test_sagit_source_audit_if_local_clone_present(self):
        script = ROOT / "scripts/cheeseburger_rpm_r283_ios_sagit_audit.py"
        spec = importlib.util.spec_from_file_location("r283_audit", script)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        required = [
            module.DEFAULT_SAGIT, module.DEFAULT_BINARIES, module.DEFAULT_MAIN_FD,
        ]
        if not all(path.exists() for path in required):
            self.skipTest("local ios_sagit clone or retained audit inputs absent")
        report = module.audit(module.DEFAULT_SAGIT, module.DEFAULT_BINARIES,
                              module.DEFAULT_MAIN_FD)
        self.assertTrue(report["ok"], [k for k, v in report["checks"].items() if not v])
        self.assertEqual(report["evidence"]["main_fd"]["glink_pe_sha256"], module.GLINK_SHA)
        self.assertEqual(report["evidence"]["main_fd"]["npa_pe_sha256"], module.NPA_SHA)
        self.assertEqual(report["evidence"]["main_fd"]["usbconfig_pe_sha256"], module.USBCONFIG_SHA)
        self.assertFalse(report["evidence"]["main_static_comparison"]["has_initialize_cold"])
        self.assertFalse(report["evidence"]["main_static_comparison"]["has_rpm_transport_cold_property"])


if __name__ == "__main__":
    unittest.main()
