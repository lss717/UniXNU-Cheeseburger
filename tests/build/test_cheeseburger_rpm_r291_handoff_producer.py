from pathlib import Path
import importlib.util
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r291_handoff_producer.py"
SPEC = importlib.util.spec_from_file_location("r291_producer_test_module", SCRIPT)
PROD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROD)
import cheeseburger_rpm_r289_cold_evidence_chain as R289  # noqa: E402


class RpmR291HandoffProducerTests(unittest.TestCase):
    def test_oneplus_audit_reports_missing_real_producer(self):
        adt = ROOT.parent / "img/ab-runs/r264-session-lease-20261231/r264.adt"
        if not adt.is_file():
            self.skipTest("local R2.64 ADT absent")
        report = PROD.audit_oneplus(ROOT, adt)
        ebs = report["ebs_behavior"]
        self.assertTrue(ebs["exit_boot_services_call_present"])
        self.assertTrue(ebs["npa_callback_boundary_observed"])
        self.assertTrue(ebs["glink_callback_boundary_observed"])
        self.assertTrue(ebs["other_ebs_callbacks_passed_through_unchanged"])
        self.assertTrue(ebs["usb_stop_abi_defined"])
        self.assertFalse(ebs["usb_stop_producer_present"])
        self.assertFalse(ebs["usb_event_close_producer_present"])
        self.assertFalse(ebs["usb_driver_detach_producer_present"])
        self.assertFalse(ebs["usb_callback_registration_observed"])
        self.assertEqual(ebs["usb_stop_references_outside_header"], [])
        self.assertEqual(report["adt_layout"]["rpm_nodes"], [])
        for blocker in (
            "oneplus_usb_stop_producer_absent",
            "usb_events_closed_unobserved",
            "usb_drivers_detached_unobserved",
            "oneplus_adt_rpm_node_missing",
            "oneplus_adt_version3_missing",
            "oneplus_adt_cold_record_missing",
            "oneplus_adt_usb_stop_missing",
        ):
            self.assertIn(blocker, report["blockers"])
        self.assertFalse(report["verdict"]["producer_available"])
        self.assertFalse(report["verdict"]["safe_diagnostic_package_ready"])
        self.assertFalse(report["verdict"]["hardware_evidence_ready"])
        evidence = report["source_evidence"]
        self.assertEqual(evidence["exit_boot_services"]["line"], 1876)
        self.assertEqual(evidence["npa_callback_branch"]["line"], 1191)
        self.assertEqual(evidence["glink_callback_branch"]["line"], 1203)
        self.assertEqual(evidence["other_callback_passthrough"]["line"], 1225)
        for key in ("exit_boot_services", "npa_callback_branch",
                    "glink_callback_branch", "other_callback_passthrough"):
            item = evidence[key]
            lines = (ROOT / item["file"]).read_text(
                encoding="utf-8", errors="replace").splitlines()
            self.assertTrue(lines[item["line"] - 1].strip(), key)

    def _fixture_root(self, td: Path, *, real_producer: bool) -> Path:
        root = td
        (root / "drivers/CheeseburgerUsb/native").mkdir(parents=True)
        (root / "drivers/DarwinBoot/DarwinBootPkg/Driver").mkdir(parents=True)
        (root / "devices/cheeseburger").mkdir(parents=True)
        (root / "drivers/CheeseburgerUsb/native/USBFirmware.h").write_text(
            '''#pragma once
struct FirmwareStop { bool valid() const; };
constexpr const char *FirmwareStopProperty = "qcom,usb-firmware-stop";
static_assert(sizeof(FirmwareStop)==64, "ABI");
''', encoding="utf-8")
        (root / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c").write_text(
            'Status = gBS->ExitBootServices (mImage, Key);\n', encoding="utf-8")
        (root / "devices/cheeseburger/board.toml").write_text(
            '"qcom,usb-firmware-stop" = "0000"\n', encoding="utf-8")
        if real_producer:
            (root / "drivers/CheeseburgerUsb/native/stop.c").write_text(
                'const char *name = USB::FirmwareStopProperty;\n', encoding="utf-8")
            (root / "drivers/CheeseburgerUsb/native/stop.h").write_text(
                '''bool emit(const USB::FirmwareStop &record) {
  UINT8 output[64];
  for (unsigned i = 0; i < sizeof(record); ++i) output[i] = p[i];
  record.closedEvents++;
  gBS->CloseEvent(e);
  record.removedInterfaces++;
  gBS->DisconnectController(h, NULL, NULL);
  return record.valid();
}
''', encoding="utf-8")
        else:
            # Comments and a mere read reference must not become a producer.
            (root / "drivers/CheeseburgerUsb/native/reader.c").write_text(
                '''/* CloseEvent DisconnectController FirmwareStop closedEvents removedInterfaces */
const char *property = USB::FirmwareStopProperty;
// output[i] = p[i]; record.valid();
''', encoding="utf-8")
        return root

    def test_declaration_or_reference_is_not_a_producer_or_package_ready(self):
        with tempfile.TemporaryDirectory(prefix="r291-source-neg-") as td:
            root = self._fixture_root(Path(td), real_producer=False)
            report = PROD.audit_oneplus(root)
            source = report["usb_stop_source_classification"]
            self.assertTrue(source["abi_declared"])
            self.assertIn("drivers/CheeseburgerUsb/native/reader.c",
                          source["property_readers_or_references"])
            self.assertEqual(source["record_writers"], [])
            self.assertEqual(source["event_closers"], [])
            self.assertEqual(source["driver_detachers"], [])
            self.assertFalse(source["producer_verified"])
            self.assertFalse(report["verdict"]["producer_available"])
            self.assertFalse(report["verdict"]["safe_diagnostic_package_ready"])
            self.assertFalse(report["verdict"]["hardware_evidence_ready"])
            self.assertIn("oneplus_usb_stop_producer_absent",
                          report["package_blockers"])

    def test_package_ready_is_derived_and_runtime_evidence_is_required(self):
        with tempfile.TemporaryDirectory(prefix="r291-source-pos-") as td:
            root = self._fixture_root(Path(td), real_producer=True)
            report = PROD.audit_oneplus(root)
            source = report["usb_stop_source_classification"]
            self.assertTrue(source["producer_verified"])
            self.assertTrue(source["event_close_verified"])
            self.assertTrue(source["driver_detach_verified"])
            self.assertTrue(report["verdict"]["producer_available"])
            self.assertTrue(report["verdict"]["safe_diagnostic_package_ready"])
            self.assertFalse(report["verdict"]["hardware_evidence_ready"])

            obs = PROD.synthetic_complete_observations()
            produced = PROD.produce_records(obs, enabled=True, source="host_model")
            evidence = {
                "synthetic": False,
                "source": "captured_same_boot",
                "capture_provenance_verified": True,
                "boot_nonce": "0123456789abcdef",
                "record_hex": produced["records"]["usb_stop"]["hex"],
            }
            runtime = PROD.audit_oneplus(root, runtime_evidence=evidence)
            self.assertTrue(runtime["verdict"]["safe_diagnostic_package_ready"])
            self.assertTrue(runtime["verdict"]["hardware_evidence_ready"])
            bad = dict(evidence, capture_provenance_verified=False)
            rejected = PROD.audit_oneplus(root, runtime_evidence=bad)
            self.assertFalse(rejected["verdict"]["hardware_evidence_ready"])
            self.assertIn("usb_stop_runtime_capture_unverified",
                          rejected["runtime_blockers"])

    def test_disabled_and_incomplete_observations_do_not_produce_records(self):
        obs = PROD.synthetic_complete_observations()
        default = PROD.produce_records(obs)
        self.assertEqual(default["status"], "disabled")
        self.assertIsNone(default["records"])
        self.assertFalse(default["hardware_evidence_ready"])
        for key, expected in (
            ("events_closed_observed", "usb_events_closed_unobserved"),
            ("drivers_detached_observed", "usb_drivers_detached_unobserved"),
            ("efi_exit_succeeded", "efi_exit_not_observed"),
            ("glink_local_fence_zero", "glink_local_fence_zero_unobserved"),
            ("npa_local_stop_observed", "npa_local_stop_observed_unobserved"),
        ):
            bad = dict(obs)
            bad[key] = False
            result = PROD.produce_records(bad, enabled=True,
                                          source="captured_same_boot")
            self.assertEqual(result["status"], "blocked")
            self.assertIsNone(result["records"])
            self.assertIn(expected, result["blockers"])
            self.assertFalse(result["hardware_evidence_ready"])
        no_counts = dict(obs)
        no_counts.pop("closed_events", None)
        no_counts.pop("removed_interfaces", None)
        result = PROD.produce_records(no_counts, enabled=True,
                                      source="captured_same_boot")
        self.assertEqual(result["status"], "blocked")
        self.assertIn("usb_closed_events_count_missing_or_invalid",
                      result["blockers"])
        self.assertIn("usb_removed_interfaces_count_missing_or_invalid",
                      result["blockers"])

    def test_host_model_records_are_valid_but_never_hardware_evidence(self):
        obs = PROD.synthetic_complete_observations()
        result = PROD.produce_records(obs, enabled=True, source="host_model")
        self.assertEqual(result["status"], "host_model_ready")
        self.assertTrue(result["simulation_only"])
        self.assertFalse(result["hardware_evidence_ready"])
        cold = bytes.fromhex(result["records"]["cold"]["hex"])
        stop = bytes.fromhex(result["records"]["usb_stop"]["hex"])
        self.assertEqual(len(cold), 40)
        self.assertEqual(len(stop), 64)
        self.assertTrue(R289.parse_cold_record(cold)["valid"])
        self.assertTrue(R289.parse_usb_stop(stop)["valid"])
        self.assertEqual(result["records"]["cold"]["sha256"],
                         PROD.sha256(cold))

    def test_transfer_plan_requires_reference_layout(self):
        obs = PROD.synthetic_complete_observations()
        result = PROD.produce_records(obs, enabled=True)
        cold = bytes.fromhex(result["records"]["cold"]["hex"])
        stop = bytes.fromhex(result["records"]["usb_stop"]["hex"])
        adt = PROD.build_prototype_adt(cold, stop)
        with tempfile.TemporaryDirectory(prefix="r291-transfer-") as td:
            path = Path(td) / "prototype.adt"
            path.write_bytes(adt)
            plan = PROD.transfer_plan(result["records"], adt_path=path)
        self.assertTrue(plan["layout_compatible"], plan)
        self.assertFalse(plan["writes_device"])

        actual = ROOT.parent / "img/ab-runs/r264-session-lease-20261231/r264.adt"
        if actual.is_file():
            actual_plan = PROD.transfer_plan(result["records"], adt_path=actual)
            self.assertFalse(actual_plan["layout_compatible"])
            self.assertIn("rpm_handoff_node_missing", actual_plan["blockers"])

    def test_end_to_end_host_replay_through_r289(self):
        replay = PROD.host_replay(PROD.synthetic_complete_observations())
        self.assertEqual(replay["producer"]["status"], "host_model_ready")
        self.assertTrue(replay["transfer"]["layout_compatible"])
        report = replay["r289"]
        self.assertTrue(report["verdict"]["local_chain_logic_complete"])
        self.assertTrue(report["verdict"]["simulation_only"])
        self.assertFalse(report["verdict"]["hardware_evidence_ready"])
        self.assertFalse(report["verdict"]["remote_cleanup_proven"])
        self.assertFalse(report["verdict"]["global_exclusion_proven"])
        self.assertFalse(report["verdict"]["r3_authorized"])
        self.assertEqual(report["inputs"]["rpm_handoff_version"]["little_endian"], 3)


if __name__ == "__main__":
    unittest.main()
