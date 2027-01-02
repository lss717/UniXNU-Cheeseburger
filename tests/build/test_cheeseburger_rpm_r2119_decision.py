from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2116_acceptance as acceptance  # noqa: E402
import cheeseburger_rpm_r2119_decision as decision  # noqa: E402

RUN = ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102"


def _load_positive_candidate():
    path = ROOT / "tests/build/test_cheeseburger_rpm_r2116_acceptance.py"
    spec = importlib.util.spec_from_file_location("_r2116_fixture", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module.positive_candidate


@unittest.skipUnless(RUN.is_dir(), "R2.112 local evidence directory unavailable")
class R2119DecisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = decision.build_report(RUN, reparse_raw=True)
        cls.parsed = acceptance.load_run(RUN, reparse_raw=False)["parsed"]
        cls.manifest = decision.local.build_manifest(RUN, reparse_raw=False)
        cls.nonce = cls.report["binding"]["boot_nonce"]

    def test_actual_22_conditions_and_gate_version_drift(self) -> None:
        rows = self.report["version_conditions"]
        self.assertEqual(len(rows), 22)
        self.assertEqual(
            [row["condition"] for row in rows], list(decision.CONDITIONS))
        self.assertEqual(self.report["binding"]["boot_nonce"],
                         0x4DF5836C9681E819)
        self.assertTrue(self.report["binding"]["valid"])
        self.assertTrue(self.report["r2117_vs_current_gate"][
            "evidence_sections_equal"])
        self.assertIn("return_w0_valid_zero", self.report[
            "r2117_vs_current_gate"]["saved_checks_missing_in_current"])
        self.assertIn("producer_stopped_record_valid", self.report[
            "r2117_vs_current_gate"]["saved_checks_missing_in_current"])
        self.assertIn("producer_stopped_observed", self.report[
            "r2117_vs_current_gate"]["saved_checks_obsolete_in_current"])
        self.assertFalse(self.report["decisions"]["version_only_review_ready"])
        self.assertFalse(self.report["decisions"]["hardware_evidence_ready"])

        # The current 22-condition gate has only 7 model checks true, of which
        # handoff_mode_cold_v3 is an artificial fixture and source_label_valid
        # is bookkeeping; no R2.118 capture may be used as if it were R2.112.
        self.assertEqual(self.report["condition_counts"]["current_model_true"], 7)
        self.assertEqual(self.report["condition_counts"]["total"], 22)
        self.assertEqual(self.report["condition_counts"]["format_blocked"], 1)
        self.assertEqual(self.report["condition_counts"]["model_only"], 1)

    def test_r2118_candidate_cannot_resolve_current_gate(self) -> None:
        audit = self.report["r2118_single_boot_audit"]
        self.assertTrue(audit["enables_cb_rebs"])
        self.assertFalse(audit["enables_type5_rpm_bundle"])
        self.assertFalse(audit["enables_ap_desc_samples"])
        self.assertFalse(audit["enables_usb_diag"])
        self.assertTrue(audit["record_claim"]["not_rpmtransportcold_40b"])
        self.assertTrue(audit["record_claim"]["not_usb_firmware_stop_64b"])
        self.assertFalse(self.report["recommendation"][
            "recommend_r2118_single_boot_for_version_decision"])
        self.assertIn("cb-rpm-bundle", self.report["recommendation"]["reason"])

    def test_local_64b_stop_dependency_is_permanent_and_not_fakeable(self) -> None:
        p = self.report["producer_stop_audit"]
        self.assertTrue(p["permanent_dependency_if_gate_unchanged"])
        self.assertFalse(p["local_runtime_producer_exists"])
        src = p["local_static_audit"]
        self.assertTrue(src["firmware_stop_abi_defined_size_64"])
        self.assertEqual(src["firmware_stop_property_ref_files"], [
            "drivers/CheeseburgerUsb/native/USBFirmware.h"])
        self.assertFalse(src["firmware_stop_production_writer_found"])
        self.assertTrue(src["rpm_usb_diag_not_firmware_stop"])
        self.assertEqual(src["rpm_usb_diag_size_bytes"], 640)
        self.assertTrue(src["darwinboot_forces_usbdiag_handoff_record_zero"])
        self.assertTrue(src["rpm_handoff_evidence_not_64b"])
        self.assertEqual(src["rpm_handoff_evidence_unknown_all"], 0x7F)
        self.assertEqual(p["r2112_usb_diag_is_not_stop"]
                         ["handoff_record_valid"], 0)
        self.assertEqual(p["r2112_usb_diag_is_not_stop"]
                         ["handoff_kind"], 1)
        self.assertEqual(p["r2118_cbhev_is_not_stop"]["unknown_mask"], 0x7F)
        self.assertEqual(p["current_valid_64b_record"], False)

    def test_candidate_boolean_impersonation_is_model_only(self) -> None:
        positive_candidate = _load_positive_candidate()
        base = positive_candidate(self.nonce)
        self.assertTrue(acceptance.evaluate_candidate(
            self.parsed, base)["version_only_contract_satisfied"])
        manual = copy.deepcopy(base)
        manual["predecessor_exit_proven"] = True
        manual["unique_successor_writer_proven"] = True
        row = acceptance.evaluate_candidate(self.parsed, manual)
        self.assertTrue(row["version_only_required_evidence"]
                        ["predecessor_exit_proven"])
        self.assertTrue(row["version_only_required_evidence"]
                        ["unique_successor_writer_proven"])
        self.assertFalse(row["hardware_evidence_ready"])
        self.assertFalse(row["version_only_negotiation_review_ready"])
        self.assertFalse(acceptance.evaluate_evidence(
            self.parsed, candidate=manual)
            ["version_only_negotiation_review_ready"])

        # A caller's producer_stopped_observed boolean cannot replace parsed
        # 64 B stop bytes.
        no_stop = copy.deepcopy(base)
        no_stop.pop("usb_stop_record")
        no_stop["producer_stopped_observed"] = True
        no_stop["producer_stopped_source"] = "caller_claim"
        row = acceptance.evaluate_candidate(self.parsed, no_stop)
        self.assertFalse(row["version_only_contract_satisfied"])
        self.assertFalse(row["checks"]["producer_stopped_record_valid"])
        self.assertTrue(row["producer_stop_caller_boolean_ignored"])

        audit = self.report["candidate_boolean_audit"]
        for field in ("predecessor_exit_proven",
                      "unique_successor_writer_proven"):
            self.assertFalse(audit["fields"][field]
                             ["derived_from_r2112_bytes"])
            self.assertEqual(audit["fields"][field]["hardware_evidence_effect"],
                             "none")
        self.assertEqual(audit["actual_r2117_candidate_values"], {
            "predecessor_exit_proven": False,
            "unique_successor_writer_proven": False,
        })
        self.assertFalse(audit["manual_true_probe"]["hardware_evidence_ready"])
        self.assertFalse(audit["manual_true_probe"]
                         ["report_version_only_negotiation_review_ready"])

    def test_missing_stale_ack_multi_handle_and_cross_boot_negatives(self) -> None:
        # Missing means unknown, never observed empty/zero.
        missing = decision.assess_cbhev_capture(None, self.nonce)
        self.assertFalse(missing["present"])
        self.assertFalse(missing["merge_allowed"])
        self.assertEqual(missing["advanced_conditions"], [])

        # Prequeued VERSION_ACK is well-formed but not fresh.
        prequeued_ack = struct.pack("<II", 1 | (1 << 16), 0)
        prefix = decision.assess_rx_prefix(prequeued_ack)
        self.assertTrue(prefix["observed"])
        self.assertTrue(prefix["structurally_valid"])
        self.assertTrue(prefix["prequeued_version_ack"])
        self.assertFalse(prefix["fresh_for_new_handshake"])

        # Two handles that resolve to the same interface are not two writers.
        multi = decision.assess_protocol_instances(2, 1)
        self.assertTrue(multi["handles_observed"])
        self.assertTrue(multi["unique_protocol_interface"])
        self.assertTrue(multi["multiple_handles_same_interface"])
        self.assertFalse(multi["unique_successor_writer_proven"])
        self.assertEqual(multi["producer_stopped"], "unknown")

        # The same synthetic capture accepted on its own boot must not be
        # spliced into R2.112's boot.
        synthetic = {
            "complete": True,
            "parsed": {
                "boot_nonce": self.nonce,
                "protocol_handle_count": 2,
                "unique_interface_count": 1,
            },
            "assessment": {"protocol_instance_evidence_ready": True},
        }
        same = decision.assess_cbhev_capture(synthetic, self.nonce)
        self.assertTrue(same["merge_allowed"])
        self.assertEqual(same["advanced_conditions"], [
            "sagit_protocol_handles_observed",
            "sagit_protocol_instance_unique",
        ])
        cross = copy.deepcopy(synthetic)
        cross["parsed"]["boot_nonce"] = self.nonce ^ 1
        rejected = decision.assess_cbhev_capture(cross, self.nonce)
        self.assertFalse(rejected["same_boot_as_r2112"])
        self.assertFalse(rejected["merge_allowed"])
        self.assertEqual(rejected["advanced_conditions"], [])

    def test_report_hash_is_canonical_payload_hash(self) -> None:
        body = copy.deepcopy(self.report)
        stored = body.pop("report_sha256")
        actual = hashlib.sha256(json.dumps(
            body, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(stored, actual)

    def test_static_meta_is_strictly_bound_to_the_r2112_sample(self) -> None:
        bound = decision.assert_reference_r2112_manifest(self.manifest)
        self.assertTrue(bound["reference_bound"])

        wrong = copy.deepcopy(self.manifest)
        wrong["binding"]["type5_payload_sha256"] = "0" * 64
        with self.assertRaises(decision.ReferenceSampleMismatch):
            decision.assert_reference_r2112_manifest(wrong)

        # build_report must refuse before emitting any META-derived row when a
        # different manifest is supplied, instead of carrying old labels over.
        with mock.patch.object(decision.local, "build_manifest", return_value=wrong):
            with self.assertRaises(decision.ReferenceSampleMismatch):
                decision.build_report(RUN, reparse_raw=False)

    def test_original_r2119_report_is_preserved_byte_for_byte(self) -> None:
        path = (ROOT / "tools/rpm-trace-probe" /
                "uefi-rpm-r2119-version-decision-20270102.json")
        raw = path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         decision.R2119_ORIGINAL_FILE_SHA256)
        report = json.loads(raw.decode("utf-8"))
        self.assertEqual(report["report_sha256"],
                         decision.R2119_ORIGINAL_REPORT_SHA256)
        body = copy.deepcopy(report)
        body.pop("report_sha256")
        body_hash = hashlib.sha256(json.dumps(
            body, ensure_ascii=False, sort_keys=True,
            separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(body_hash, decision.R2119_ORIGINAL_REPORT_SHA256)


if __name__ == "__main__":
    unittest.main()
