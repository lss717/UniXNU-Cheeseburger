from pathlib import Path
import json
import tomllib
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a2b30_same_boot_audit as audit  # noqa: E402

EVIDENCE = ROOT / "tools/a540/evidence/20g81-a2b30-same-boot-correlation.json"
NATIVE = ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp"
DARWIN = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
RPMO = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmObservation.h"
CORE = ROOT / "drivers/CheeseburgerInput/CheeseburgerGpuA2B30Core.h"
RUNTIME = ROOT / "drivers/CheeseburgerInput/CheeseburgerGpuA2B30.h"


class CheeseburgerGpuA2B30Tests(unittest.TestCase):
    def test_source_wiring_is_default_off_read_only_and_mutually_exclusive(self):
        native = NATIVE.read_text(encoding="utf-8")
        darwin = DARWIN.read_text(encoding="utf-8")
        rpmo = RPMO.read_text(encoding="utf-8")
        core = CORE.read_text(encoding="utf-8")
        runtime = RUNTIME.read_text(encoding="utf-8")
        self.assertIn('#include "CheeseburgerGpuA2B30.h"', native)
        self.assertIn("gA2b30ProbePresent", native)
        self.assertIn("cb-gpu-a2b30", native)
        self.assertIn("runGpuA2B30Once", native)
        self.assertIn('"cb-gpu-a2b30"', native)
        self.assertIn("RpmCorrelationGate", darwin)
        self.assertIn("WriteRpmObservationCorrelated", darwin)
        self.assertIn("RpmObservationBootTag", darwin)
        self.assertIn("RPM_OBSERVATION_VERSION_CORRELATED", rpmo)
        self.assertIn("RpmCorrelationGate", rpmo)
        self.assertIn('"cb-gpu-a2b30=1"', rpmo)
        self.assertIn("parseCorrelatedObservation", core)
        self.assertIn("xnu_receipt_verified", core)
        self.assertIn("independent_capture_pairing", core)
        self.assertIn("ownership_proven = false", core)
        for forbidden in ("readMmio(", "writeMmio(", "IODeviceMemory",
                          "IOSleep(", "gBS->", "gRT->"):
            self.assertNotIn(forbidden, runtime)
        self.assertIn("CB-GA2B30", runtime)
        self.assertIn("mmio=0 writes=0 vote=0", runtime)
        self.assertIn('"cb-gpu-a2b26"', runtime)

    def test_adoption_of_existing_184_byte_slot_and_three_match_bound(self):
        board = tomllib.loads(
            (ROOT / "devices/cheeseburger/board.toml").read_text(encoding="utf-8"))
        value = board["adt"]["chosen"]["bytes"]["unixnu,rpm-boot-observation-v1"]
        self.assertEqual(len(value), 184 * 2)
        self.assertEqual(set(value), {"0"})
        core = CORE.read_text(encoding="utf-8")
        self.assertIn("kCorrelatedObservationVersion = 2u", core)
        self.assertIn("kCorrelatedMaxMatches = 3u", core)
        self.assertIn("kCorrelatedBootTagOffset = 148u", core)
        self.assertIn("kCorrelatedTagFlagsOffset = 156u", core)

    def test_darwinboot_retry_loop_is_pure_and_commits_only_success(self):
        contract = audit.source_loop_contract()
        self.assertTrue(all(contract.values()), contract)
        self.assertTrue(contract["time_captured_before_retry_loop"])
        self.assertTrue(contract["no_gettime_between_final_map_and_exit"])
        self.assertTrue(contract["no_print_between_final_map_and_exit"])
        self.assertTrue(contract["copy_only_after_exit_success"])

    def test_host_replay_evidence_when_present(self):
        if not EVIDENCE.is_file():
            self.skipTest("A2b.30 Mac host replay evidence not generated")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        self.assertFalse(report["boundary"]["hardware"])
        self.assertFalse(report["boundary"]["boot_image"])
        self.assertFalse(report["boundary"]["ownership_proven"])
        self.assertTrue(report["boundary"]["uses_actual_xnu_a2b30_parser"])
        self.assertTrue(report["boundary"]["uses_actual_darwinboot_correlation_writer"])
        self.assertFalse(report["boundary"][
            "darwinboot_print_to_xnu_com_channel_verified"])
        self.assertFalse(report["boundary"]["independent_capture_pairing_supported"])
        self.assertTrue(report["record_checks"]["capture_tag_nonzero"])
        self.assertTrue(report["record_checks"]["scene_tags_differ"])
        self.assertEqual(report["record_checks"]["corrupt_crc"]["result"], "bad-crc")
        self.assertEqual(report["record_checks"]["zero_placeholder"]["result"], "bad-magic")
        self.assertEqual(report["record_checks"]["clock_unavailable"]["result"],
                         "bad-correlation-tag")
        self.assertTrue(all(report["loop_contract"].values()))
        receipt = report["xnu_receipt_checks"]
        self.assertTrue(receipt["verified"]["xnu_receipt_verified"])
        self.assertFalse(receipt["verified"]["independent_capture_pairing"])
        self.assertFalse(receipt["verified"]["ownership_proven"])
        self.assertIn("independent-capture-pairing-unavailable",
                      receipt["verified"]["blockers"])
        self.assertFalse(receipt["missing_receipt"]["xnu_receipt_verified"])
        self.assertIn("receipt-line-absent", receipt["missing_receipt"]["blockers"])
        self.assertFalse(receipt["duplicate_receipt"]["xnu_receipt_verified"])
        self.assertIn("duplicate-receipt-line", receipt["duplicate_receipt"]["blockers"])
        self.assertFalse(receipt["wrong_tag"]["xnu_receipt_verified"])
        self.assertIn("receipt-tag-mismatch", receipt["wrong_tag"]["blockers"])
        self.assertFalse(receipt["state_conflict"]["xnu_receipt_verified"])
        self.assertIn("state-conflict", receipt["state_conflict"]["blockers"])
        self.assertTrue(report["conclusion"]["xnu_v2_receipt_integrity_verified"])
        self.assertFalse(report["conclusion"]["independent_capture_pairing"])
        self.assertFalse(report["conclusion"]["rpm_handoff_proven"])
        self.assertFalse(report["conclusion"]["gpu_ring_ownership_proven"])

    def test_host_compiler_replays_real_writer_and_xnu_parser(self):
        compiler = shutil.which("xcrun") or shutil.which("clang")
        if not compiler:
            self.skipTest("host clang unavailable")
        with tempfile.TemporaryDirectory(prefix="a2b30-test-") as temporary:
            report = audit.build_report(Path(temporary))
        self.assertTrue(report["xnu_receipt_checks"]["verified"]["xnu_receipt_verified"])
        self.assertFalse(report["conclusion"]["independent_capture_pairing"])
        self.assertFalse(report["conclusion"]["rpm_handoff_proven"])
        self.assertFalse(report["conclusion"]["gpu_ring_ownership_proven"])


if __name__ == "__main__":
    unittest.main()
