from pathlib import Path
import os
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


class RpmColdHandshakeAdapterTests(unittest.TestCase):
    def test_source_contract_and_default_off(self):
        adapter = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmColdHandshakeAdapter.h").read_text(
            encoding="utf-8")
        for token in (
            "enum class OriginEvidence", "VerifiedSameBootByCaller",
            "struct Policy", "bool host_simulation_enabled",
            "PrequeuedVersionAck", "SourceNotVerified",
            "bindAuthorizedColdHandshake", "coldHandshakeSnapshotStillValid",
            "publish_atomicity_proven", "hardware_admission_allowed",
            "resourceSubmissionsAllowed() const { return false; }",
            "verifyColdHandoff", "ColdHandshakeAdapter",
        ):
            self.assertIn(token, adapter)
        self.assertNotIn("publish_atomicity_proven = true", adapter)
        self.assertNotIn("hardware_admission_allowed = true", adapter)
        self.assertIn("test_bind_to_send_revalidation", (ROOT / "tests/macos/cheeseburger_rpm_cold_handshake_adapter.cpp").read_text(encoding="utf-8"))
        # The adapter may only go through SharedEntry; it must not create a
        # second owner or bind a session directly.
        self.assertNotIn("bindProduction(", adapter)
        self.assertNotIn("enableProduction(", adapter)
        self.assertNotIn("RpmOwnerSessionCore", adapter)
        self.assertNotIn("RpmSessionSlot", adapter)
        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        self.assertNotIn("CheeseburgerRpmColdHandshakeAdapter.h", native)
        self.assertNotIn("ColdHandshakeAdapter", native)

        shared = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h").read_text(
            encoding="utf-8")
        self.assertIn("if (q.tx_pending != 0u || q.rx_pending != 0u)", shared)
        self.assertIn("RpmSharedBlocker::QueueNotEmpty", shared)
        self.assertIn("friend class cheeseburger_rpm_cold_handshake::ColdHandshakeAdapter", shared)
        self.assertIn("RpmColdHandshakeBindView", shared)
        self.assertIn("ColdHandshakeInitialAck", shared)
        self.assertIn("ColdHandshakeChanged", shared)
        self.assertIn("coldHandshakeSnapshotStillValid", shared)
        self.assertIn("coldHandshakeBindingValid", shared)
        self.assertIn("enableProductionHandshakeOnly(true)", shared)
        self.assertIn("resource_submit_enabled_ = !handshake_only", (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h").read_text(encoding="utf-8"))

        old_replay = (ROOT / "tests/macos/cheeseburger_rpm_handoff_readonly_core.cpp").read_text(
            encoding="utf-8")
        for forbidden in ("session.bindProduction(", "session.sendFrame(",
                          "session.markVersionRequestSent(", "session.pollOne("):
            self.assertNotIn(forbidden, old_replay)

    def test_host_cpp_adapter(self):
        compiler = compiler_command()
        if not compiler:
            self.skipTest("no C++ compiler available")
        source = ROOT / "tests/macos/cheeseburger_rpm_cold_handshake_adapter.cpp"
        self.assertIn("test_bind_to_send_revalidation",
                      source.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="r288-cold-") as td:
            output = Path(td) / ("r288-cold.exe" if os.name == "nt" else "r288-cold")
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
            self.assertIn("PASS: R2.88 cold handoff handshake admission", run.stdout)


if __name__ == "__main__":
    unittest.main()
