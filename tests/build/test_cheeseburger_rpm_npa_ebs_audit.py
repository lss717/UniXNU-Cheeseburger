from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_npa_ebs_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_npa_ebs_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _assets_present() -> bool:
    return (ROOT / audit.R233_REPORT_REL).is_file() and all(
        (WORKSPACE / rel).is_file() for rel in (
            audit.A_FD_REL,
            audit.EXTRACTED_A_REL / "DxeCore.efi",
            audit.BINARIES_REL / "NpaDxe.efi",
            audit.BINARIES_REL / "GlinkDxe.efi",
        ))


@unittest.skipUnless(_assets_present(), "local A EFI audit inputs are unavailable")
class RpmNpaEbsAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.build_report(WORKSPACE, ROOT)

    def test_actual_a_images_and_callback_ranges_are_exact(self):
        identity = self.report["actual_A_identity"]
        self.assertTrue(identity["fd_sha256_matches"])
        self.assertTrue(identity["r233_pe_identity_matches"])
        self.assertTrue(identity["static_identity_and_probe_match"])
        self.assertIn("unknown", identity["runtime_image_base"])
        for name in ("DxeCore", "GlinkDxe", "NpaDxe"):
            module = identity["modules"][name]
            self.assertTrue(module["sha256_matches"], name)
            self.assertTrue(module["size_matches"], name)
            self.assertTrue(module["probes_match"], name)
            self.assertTrue(module["r233_identity_matches_extracted"], name)
        npa = identity["modules"]["NpaDxe"]
        self.assertEqual(npa["callback"]["rva"], "0x1548")
        self.assertTrue(npa["callback"]["inside_text"])
        self.assertEqual(npa["mq_globals"]["mq_context_pointer_section"], ".data")
        glink = identity["modules"]["GlinkDxe"]
        self.assertEqual(glink["callback"]["rva"], "0x4c18")
        self.assertTrue(glink["callback"]["inside_text"])

    def test_npa_mq_lifecycle_is_single_context_and_separate_queues(self):
        life = self.report["npa_rpm_mq_lifecycle"]
        self.assertTrue(life["initialization"]["single_context"])
        self.assertEqual(life["initialization"]["context_allocation"].split(";")[0], "0x28 bytes")
        self.assertEqual(life["initialization"]["preallocated_free_nodes"], 50)
        self.assertEqual(life["node"]["size"], "0x28")
        queues = {item["name"]: item for item in life["queues"]}
        self.assertEqual(set(queues), {"holding", "in_flight", "completed_unretired", "free"})
        self.assertEqual(queues["holding"]["context_field"], "+0x18")
        self.assertEqual(queues["in_flight"]["context_field"], "+0x10")
        self.assertEqual(queues["completed_unretired"]["context_field"], "+0x08")
        self.assertEqual(queues["free"]["context_field"], "+0x20")
        self.assertIn("not pending count", life["waiter_counter"])
        self.assertIn("never zero", life["sum_policy"])
        self.assertIn("never freed", life["lifetime"])
        backend = life["allocation_backend"]
        self.assertIn("0x18f58", backend["observed"])
        self.assertIn("unknown", backend["provider_identity"])

    def test_isolated_dxecore_compile_smoke_is_recorded_without_becoming_runtime_evidence(self):
        smoke = self.report["dxecore_isolated_build_smoke"]
        self.assertIn("isolated", smoke["performed"])
        self.assertIn("compile-only pass", smoke["result"])
        self.assertIn("not booted", smoke["result"])
        self.assertEqual(smoke["built_dxecore_bytes"], 344064)
        self.assertEqual(smoke["built_dxecore_sha256"],
                         "018e7d4a9c3fe27561558164ca0e926379aa42992c17f609dd96f771e44f53b7")
        self.assertEqual(smoke["build_log_sha256"],
                         "9784d027af1a2a3807e0770c1ab1b86a182ab77e683ec36ba92c3fff00772801")
        self.assertIn("does not prove runtime MQ readability", smoke["limit"])

    def test_dxecore_boundary_is_feasible_but_counts_need_allocator_provenance(self):
        obs = self.report["dxecore_passive_observation"]
        self.assertTrue(obs["static_proof_all_matches"])
        callbacks = obs["actual_A_callback_contract"]
        self.assertEqual(callbacks["npa_callback_rva"], "0x1548")
        self.assertEqual(callbacks["glink_callback_rva"], "0x4c18")
        self.assertFalse(callbacks["npa_reads_mq_in_callback"])
        self.assertFalse(callbacks["npa_waits_for_drain"])
        self.assertIn("runtime_order", callbacks)
        self.assertIn("unknown", callbacks["runtime_order"])
        f = obs["feasibility"]
        self.assertEqual(f["npa_callback_boundary"]["status"], "feasible-offline-contract")
        self.assertIn("0x41c8", f["npa_callback_boundary"]["how"])
        self.assertEqual(f["npa_mq_counts"]["status"],
                         "blocked-until-allocator-backend-and-provenance-validated")
        self.assertIn("ae37b942-457f-4c91-a196-d9669fd347a3", f["npa_mq_counts"]["how"])
        self.assertIn("live-allocation registry", f["npa_mq_counts"]["how"])
        self.assertEqual(f["npa_close_status"]["status"], "not-visible-from-dxecore-boundary")
        self.assertEqual(f["queue_drain"]["status"], "not-proven-by-empty-snapshot")
        self.assertEqual(f["last_access_and_global_exclusion"]["status"],
                         "requires-external-trace-or-contract")
        checks = obs["required_fail_closed_checks"]
        self.assertTrue(any("allocator provenance" in item for item in checks))
        self.assertTrue(any("do not assume NPA-before-GLINK" in item for item in checks))
        self.assertIn("never relabel it as NPA_AFTER",
                      obs["latest_safe_sample_if_after_unreadable"])

    def test_capture_contract_and_gates_remain_offline_only(self):
        contract = self.report["same_boot_capture_contract"]
        self.assertIn("4608", contract["record_header"])
        self.assertIn("boot nonce", contract["fields"])
        self.assertIn("EBS attempt", contract["fields"])
        self.assertIn("unixnu,rpm-ebs-capture-v1", contract["handoff"])
        self.assertIn("remote RPM reset", contract["cannot_prove"])
        self.assertFalse(self.report["gates"]["device_test_ready"])
        self.assertFalse(self.report["gates"]["production_enabled"])
        self.assertFalse(self.report["gates"]["r3_enabled"])
        self.assertFalse(self.report["gates"]["npa_queue_drain_proven"])
        self.assertFalse(self.report["gates"]["rpm_remote_reset_proven"])
        self.assertFalse(self.report["gates"]["fifo_global_exclusion_proven"])

    def test_capture_header_and_host_test_tokens_are_wired_without_runtime_change(self):
        header = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h").read_text(
            encoding="utf-8")
        for token in ("RPM_EBS_CAPTURE_SIZE                     4608u",
                      "RPM_EBS_CAPTURE_COUNT_UNKNOWN            0xffffffffu",
                      "RpmEbsCaptureNormalizeSnapshot",
                      "RpmEbsCaptureRecordBoundary",
                      "RpmEbsCaptureAssess",
                      "NpaDrainProven = 0u",
                      "RemoteResetProven = 0u",
                      "GlobalExclusionProven = 0u"):
            self.assertIn(token, header)
        for forbidden in ("readMmio", "writeMmio", "IODeviceMemory", "IOMemoryMap",
                          "submitV0WithPolicy", "resourceSubmitEnabled"):
            self.assertNotIn(forbidden, header)
        host = (ROOT / "tests/macos/cheeseburger_rpm_ebs_capture_core.cpp").read_text(
            encoding="utf-8")
        for token in ("test_empty_queue_observation_and_order",
                      "test_pending_states_are_separate_raw_counts",
                      "test_snapshot_failures_never_become_zero",
                      "test_missing_corrupt_cross_boot_and_retry",
                      "test_order_duplicates_identity_and_monotonic",
                      "NpaQueuesEmptyObserved == 1u",
                      "NpaUnfinishedObserved == 1u",
                      "PASS: R2.37"):
            self.assertIn(token, host)
        build = (ROOT / "scripts/build-cheeseburger-input.py").read_text(encoding="utf-8")
        self.assertIn("('cheeseburger_rpm_ebs_capture_core', 'RpmEbsCapture.h')", build)


if __name__ == "__main__":
    unittest.main()