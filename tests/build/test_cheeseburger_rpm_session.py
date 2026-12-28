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
    def run_host_core(self, name):
        compiler = compiler_command()
        if not compiler:
            self.skipTest("no C++ compiler available")
        source = ROOT / "tests/macos" / f"cheeseburger_{name}.cpp"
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
            return run.stdout

    def test_shared_rpm_cores(self):
        for name in (
            "rpm_mx_core", "gpu_rpm_owner_core", "shared_rpm_owner_core",
            "rpm_rx_dispatch_core", "rpm_reply_reassembly_core", "rpm_ring_core",
            "rpm_owner_dispatch_core", "rpm_owner_session_core",
            "rpm_session_slot", "rpm_shared_entry_core",
        ):
            with self.subTest(core=name):
                self.run_host_core(name)

    def test_host_arbiter_and_native_w1_wiring(self):
        self.assertIn("rpm-session-arbiter: PASS", self.run_host_core("rpm_session_arbiter"))

        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        for token in (
            '#include "CheeseburgerRpmSessionArbiter.h"',
            '#include "CheeseburgerRpmSessionSlot.h"',
            "static rpmarbiter::RpmSessionArbiter gRpmSessionArbiter;",
            "static rpmarbiter::RpmSessionSlot gRpmSessionSlot(&gRpmSessionArbiter);",
            "gRpmSessionSlot.validFor(role)", "gRpmSessionSlot.ensure(role, &blocker)",
            "gRpmSessionSlot.releaseOwned(role)",
            "rpmarbiter::rpmSessionWrite(",
            "w1RpmSessionEnsure()", "w1RpmLeaseWrite",
            "rpmDiagProbe = probe >= 17 && probe <= 35",
            "w1RpmSessionEnsure()",
            "w1RpmSessionEnd();", "CB-RPMG role=w1 acquire=1",
            "w1RpmA2b24SessionEnsure()", "w1RpmA2b24SessionEnd()",
            "rpmarbiter::RpmSessionRole::Production",
            "w1RpmLeaseWrite(io->irq, 0, cb_smem::rpmIrqMask, io->role)",
        ):
            self.assertIn(token, native)
        # Exactly one arbiter and one slot; role calls go through the slot, not
        # through direct arbiter acquisition from Native.
        self.assertEqual(native.count("RpmSessionArbiter gRpmSessionArbiter"), 1)
        self.assertNotIn("w1RpmSessionLease", native)
        self.assertNotIn("acquireDiagnostic", native)
        self.assertNotIn("acquireProduction", native)
        self.assertEqual(native.count("w1RpmSessionEnd();"), 1)

        start = native.index("struct W1RpmRingIo")
        end = native.index("static bool w1MssClockOn", start)
        rpm_section = native[start:end]
        self.assertIsNone(re.search(r"writeMmio\((?:reg|irq),", rpm_section))
        self.assertIn("w1RpmLeaseWrite", rpm_section)
        self.assertIn("writeMmio(b, o, v)", native)
        self.assertNotIn("markDiagnosticRingTouched", native)
        self.assertIn("w1RpmSessionEnsure()", native)

        header = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionArbiter.h").read_text(
            encoding="utf-8")
        for token in (
            "ProductionBackendDisabled", "OwnerEvidenceMissing",
            "W1DiagnosticSelected", "W1RingTouched", "OtherReaderOrWriter",
            "owner_baseline_verified", "acquireDiagnostic", "acquireProduction",
            "markDiagnosticRingTouched", "advanceFlushEpoch",
        ):
            self.assertIn(token, header)

        slot = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionSlot.h").read_text(
            encoding="utf-8")
        for token in (
            "class RpmSessionSlot", "ensure(RpmSessionRole requested",
            "validFor(RpmSessionRole requested)", "releaseOwned(RpmSessionRole requested)",
            "attemptedRoles", "rpmSessionWrite(", "markDiagnosticRingTouched",
            "RpmSessionArbiter *arbiter_", "RpmTransportLease lease_",
        ):
            self.assertIn(token, slot)
        for forbidden in ("IODeviceMemory", "IOMemoryMap", "readMmio", "writeMmio",
                          "fastboot", "subprocess"):
            self.assertNotIn(forbidden, slot)


    def test_shared_entry_core_contract(self):
        entry = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h").read_text(
            encoding="utf-8")
        for token in (
            "class RpmSharedEntry", "acquireProduction",
            "RpmSessionRole::Production", "ensureExclusive",
            "validForGrant", "releaseGrant", "sendVersionRequest",
            "SlotRefused", "QueueNotEmpty", "QueueInvalid", "QueueUnstable",
            "UnknownChannelData", "UnknownControl", "UnmatchedReply",
            "UnroutableChannel", "StaleLease", "ConsumerMismatch",
            "ConsumerPending", "ReplyPending", "abandon()", "release()",
            "ownsSession()", "writeGranted", "exclusiveGrant", "NoFrame",
        ):
            self.assertIn(token, entry)
        # The facade never clears/resets an index, never silently swallows
        # another channel's data, and never maps real MMIO.
        for forbidden in ("commitRxTail", "0x778204", "0x778900",
                          "resetForNewOwner", "readMmio", "writeMmio",
                          "IODeviceMemory", "IOMemoryMap", "fastboot",
                          "subprocess"):
            self.assertNotIn(forbidden, entry)
        # Status: host-verified only; Native does not include it yet.
        self.assertIn("Native\n// (NativeCheeseburgerInput.cpp)", entry)
        native = (ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
            encoding="utf-8")
        self.assertNotIn("CheeseburgerRpmSharedEntryCore.h", native)
        slot = (ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSessionSlot.h").read_text(
            encoding="utf-8")
        for token in ("ensureExclusive", "validForGrant", "releaseGrant",
                      "grant_token_", "grant_counter_", "holdsRole",
                      "rpmSessionWriteGranted", "grant_token_ == 0u"):
            self.assertIn(token, slot)
        # A token grant must never be operable through the legacy gates.
        self.assertIn("bool validFor(RpmSessionRole requested) const\n    {\n        return holdsRole(requested) && grant_token_ == 0u;", slot)
        self.assertIn("if (lease_.role() == requested && grant_token_ == 0u)\n                return true;", slot)
        self.assertIn("if (!slot.validFor(requested))\n        return false;", slot)
        self.assertIn("if (!slot.validForGrant(requested, grant))\n        return false;", slot)


if __name__ == "__main__":
    unittest.main()
