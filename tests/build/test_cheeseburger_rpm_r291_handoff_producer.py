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
