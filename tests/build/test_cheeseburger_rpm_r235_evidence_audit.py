from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r235_evidence_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r235_evidence", MODULE)
evidence = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = evidence
SPEC.loader.exec_module(evidence)
CLEANUP_REPORT = ROOT / "tools/rpm-trace-probe/uefi-rpm-r235-cleanup-audit-20261230.json"


def _assets_present() -> bool:
    required = [
        WORKSPACE / evidence.OPS_RPM_REL,
        WORKSPACE / evidence.BOOT_EXTRACT_REL,
        WORKSPACE / evidence.SETTINGS_REL,
        WORKSPACE / evidence.COMPARISON_REL,
        WORKSPACE / evidence.A0_GPT_REL,
        WORKSPACE / evidence.Q10_RPM_LOG_REL,
        WORKSPACE / evidence.LINEAGE_RPM_LOG_REL,
        CLEANUP_REPORT,
    ]
    return all(path.is_file() for path in required) and any(WORKSPACE.glob(evidence.OTA_GLOB))


@unittest.skipUnless(_assets_present(), "local R2.35 evidence inputs are unavailable")
class RpmR235EvidenceAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = evidence.build_report(WORKSPACE, ROOT, CLEANUP_REPORT)

    def test_package_identity_and_device_limit_are_reported_separately(self):
        candidates = self.report["candidate_to_device_identity"]["candidates"]
        ops = candidates["ops_200908"]
        ota = candidates["ota_201203"]
        self.assertEqual(ops["qc_image_version"], "RPM.BF.1.7-00128")
        self.assertEqual(ota["qc_image_version"], "RPM.BF.1.7-00128")
        self.assertTrue(ops["rpm_sha256_matches_cleanup_report"])
        self.assertTrue(ops["settings_sha256_matches_4k_padded"])
        self.assertTrue(ota["rpm_sha256_matches_cleanup_report"])
        self.assertEqual(ops["settings_entries"][0]["label"], "rpm")
        self.assertEqual(ops["settings_entries"][1]["label"], "rpmbak")
        device = self.report["candidate_to_device_identity"]["device_evidence"]
        self.assertTrue(device["fingerprint"].endswith("/2009080001:user/release-keys"))
        self.assertTrue(device["running_kernel_matches_201203_ota_boot"])
        self.assertFalse(device["running_kernel_matches_200908_ops_boot"])
        self.assertEqual(device["boot_partition_read_status"], "unknown-permission-denied")
        self.assertFalse(device["rpm_partition_readback_present"])
        self.assertFalse(device["gpt_checks_firmware_body_read"])
        self.assertEqual([(p["name"], p["bytes"]) for p in device["gpt_rpm_entries"]],
                         [("rpm", 524288), ("rpmbak", 524288)])
        conclusion = self.report["candidate_to_device_identity"]["conclusion"]
        self.assertEqual(conclusion["live_running_rpm_identity"], "unknown")
        self.assertFalse(conclusion["can_select_candidate_for_current_device"])

    def test_rpm_log_sources_are_raw_read_only_and_decode_no_event_schema(self):
        readout = self.report["rpm_log_assessment"]["kernel_readout"]
        self.assertTrue(readout["same_reviewed_semantics"])
        for name in ("q10", "lineage"):
            facts = readout[name]
            self.assertTrue(facts["debugfs_read_only_node"])
            self.assertTrue(facts["copy_uses_head_tail"])
            self.assertTrue(facts["starts_reader_at_head"])
            self.assertTrue(facts["prints_raw_hex_bytes"])
            self.assertFalse(facts["writes_remote_buffer"])
            self.assertFalse(facts["decoded_event_schema_in_source"])
            self.assertEqual(facts["recheck_ms"], 50)
        self.assertFalse(readout["can_decode_reset_event"])
        self.assertFalse(readout["can_prove_apss_reset"])
        self.assertFalse(readout["can_prove_predecessor_exit"])
        self.assertFalse(readout["can_prove_global_exclusion"])

    def test_cleanup_replay_does_not_reach_candidate_g_link_ulog_path(self):
        ulog = self.report["rpm_log_assessment"]["candidate_firmware_ulog"]
        self.assertEqual(ulog["g_link_ulog_tag_rva"], "0x2fe8")
        self.assertTrue(ulog["static_contract_matches_both_candidates"])
        self.assertTrue(ulog["static_contract_checks"]["g_link_ulog_string_at_0x2fe8"])
        self.assertTrue(ulog["static_contract_checks"]["g_link_ulog_adr_at_0x2fd4"])
        self.assertEqual(ulog["ulog_related_pcs_reached_in_all_replay_cases"], [])
        self.assertFalse(ulog["cleanup_path_reaches_g_link_ulog_init"])
        self.assertFalse(ulog["event_write_observed"])

    def test_future_design_keeps_all_gates_closed_and_no_device_test_ready(self):
        design = self.report["same_boot_verification_design"]
        self.assertFalse(design["device_test_ready"])
        self.assertEqual(design["evidence_gates"]["link_reset"]["status"], "unknown")
        self.assertEqual(design["evidence_gates"]["npa_drain_predecessor_exit"]["status"], "unknown")
        self.assertEqual(design["evidence_gates"]["ap_fifo_exclusion"]["status"], "unknown")
        self.assertEqual(design["callback_model"]["runtime_order"], "unknown")
        self.assertTrue(any(x.startswith("npa_close_call_start") for x in design["callback_model"]["npa_callback_chain"]))
        self.assertTrue(any(x.startswith("glink_zero_index_scan") for x in design["callback_model"]["glink_callback_chain"]))
        self.assertIn("not a callback timestamp", design["callback_model"]["npa_drain"])
        self.assertIn("cheeseburger_rpm_partition_compare.py",
                      design["next_actions"]["most_actionable_offline"])
        self.assertIn("RPM remote PC producer",
                      design["next_actions"]["no_more_source_less_requests"])
        gates = self.report["gates"]
        for name in ("runtime_firmware_identity_proven", "apss_link_reset_proven",
                     "npa_drain_and_predecessor_exit_proven", "global_exclusion_proven",
                     "device_test_ready", "production_enabled", "r3_enabled"):
            self.assertFalse(gates[name], name)

    def test_version_extractor_is_strict(self):
        self.assertEqual(
            evidence.extract_rpm_version(b"prefix QC_IMAGE_VERSION_STRING=RPM.BF.1.7-00128 suffix"),
            "RPM.BF.1.7-00128")
        self.assertIsNone(evidence.extract_rpm_version(b"no version"))


if __name__ == "__main__":
    unittest.main()
