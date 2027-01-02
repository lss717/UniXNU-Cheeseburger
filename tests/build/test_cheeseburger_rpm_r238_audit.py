from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r238_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r238_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _assets_present() -> bool:
    return (WORKSPACE / audit.A_FD_REL).is_file()


@unittest.skipUnless(_assets_present(), "local A-main UEFI FD is unavailable")
class RpmR238DalsysAllocAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.build_report(WORKSPACE, ROOT)

    def test_actual_a_main_modules_and_offsets(self):
        r = self.report
        self.assertTrue(r["inputs"]["A_fd_sha256_matches"])
        self.assertTrue(r["inputs"]["decompressed_inner_fv_matches"])
        identity = r["module_identity"]
        for name, size in (("DxeCore", 0x54000), ("DALSys", 0x2e000),
                           ("NpaDxe", 0x1b000), ("GlinkDxe", 0xc000)):
            self.assertTrue(identity[name]["sha256_matches"], name)
            self.assertTrue(identity[name]["size_matches"], name)
            self.assertEqual(identity[name]["body_size"], size, name)
        self.assertEqual(identity["DALSys"]["pe_body_offset_in_decompressed_fv"], "0xf7b08")
        self.assertEqual(identity["NpaDxe"]["pe_body_offset_in_decompressed_fv"], "0x15dcd8")
        self.assertEqual(identity["DxeCore"]["pe_body_offset_in_decompressed_fv"], "0x408")
        self.assertIn("0xf7b0c", r["delegated_offsets"]["DALSys_pe_offset_0xf7b0c_note"])
        self.assertIn("0x15dcdc", r["delegated_offsets"]["NpaDxe_pe_offset_0x15dcdc_note"])

    def test_dalsys_installs_provider_interface_and_binds_gbs(self):
        d = self.report["dalsys_install_protocol"]
        self.assertTrue(d["all_probes_match"])
        self.assertEqual(d["interface_guid_at_0x1b050"],
                         "ae37b942-457f-4c91-a196-d9669fd347a3")
        self.assertTrue(d["guid_matches"])
        self.assertEqual(d["interface_table_rva"], "0x1b090")
        self.assertEqual(d["interface_method_plus8_rva"], "0x145c")
        self.assertEqual(d["gbs_global_rva"], "0x2b3b0")
        self.assertIn("SystemTable+0x60", d["gbs_binding"])
        self.assertIn("0x1f94", d["gbs_binding"])
        self.assertIn("0x14e8..0x1508", d["install_path"])
        self.assertIn("gBS+0x148", d["install_path"])
        self.assertTrue(d["probes"][0]["matches"])

    def test_npa_locate_protocol_second_table_and_osal_methods(self):
        n = self.report["npa_locate_and_osal_table"]
        self.assertTrue(n["all_probes_match"])
        self.assertTrue(n["locate_guid_matches"])
        self.assertEqual(n["locate_guid_bytes"], "42b937ae7f45914ca196d9669fd347a3")
        self.assertEqual(n["locate_out_rva"], "0x18f50")
        self.assertEqual(n["osal_table_out_rva"], "0x18f58")
        self.assertEqual(n["gbs_global_rva"], "0x189c8")
        self.assertIn("0x27bc", n["gbs_binding"])
        self.assertIn("gBS+0x140", n["locate_path"])
        self.assertEqual(len(n["second_table_paths"]), 2)
        self.assertIn("0x12f44..0x12f6c", n["second_table_paths"][0])
        self.assertIn("0x12f88..0x12fb0", n["second_table_paths"][1])
        self.assertIn("DALSys+0x1b0a8", n["dalsys_145c_writes_table"])
        self.assertEqual(n["dalsys_osal_table_rva"], "0x1b0a8")
        self.assertEqual(n["dalsys_osal_table_entries"]["+0x90"], "0x36c8")
        self.assertEqual(n["dalsys_osal_table_entries"]["+0x98"], "0x3700")
        self.assertEqual(n["osal_alloc_method_rva"], "0x36c8")
        self.assertEqual(n["osal_free_method_rva"], "0x3700")

    def test_dalsys_osal_wrappers_reach_actual_dxecore_boot_services(self):
        dx = self.report["actual_A_dxecore_boot_services"]
        self.assertTrue(dx["signature_matches"])
        self.assertEqual(dx["mBootServices_rva"], "0x35000")
        self.assertTrue(dx["all_probes_match"])
        entries = dx["entries"]
        self.assertTrue(entries["+0x40"]["matches"])
        self.assertEqual(entries["+0x40"]["name"], "CoreAllocatePool")
        self.assertEqual(entries["+0x40"]["actual_rva"], "0x79f0")
        self.assertTrue(entries["+0x48"]["matches"])
        self.assertEqual(entries["+0x48"]["actual_rva"], "0x7fe0")
        self.assertTrue(entries["+0x140"]["matches"])
        self.assertTrue(entries["+0x148"]["matches"])
        self.assertIn("Pool.c", dx["source_symbols"]["EDK2_MdeModulePkg_Core_Dxe_Mem_Pool_c"])
        self.assertIn("NotifyFunction", dx["source_symbols"]["EDK2_MdeModulePkg_Core_Dxe_Event_Event_c"])

    def test_npa_wrapper_contract_and_owner_chain(self):
        w = self.report["npa_allocation_wrapper_contract"]
        self.assertEqual(w["user_size_mq_context"], "0x28")
        self.assertEqual(w["tracked_size_mq_context"], "0x2c")
        self.assertEqual(w["user_size_list_header"], "0x18")
        self.assertEqual(w["tracked_size_list_header"], "0x1c")
        self.assertEqual(w["allocation_pool_type"], 4)
        self.assertIn("returns base+4", w["user_pointer_rule"])
        chain = w["expected_return_address_chain_at_CoreAllocatePool"]
        self.assertIn("0x36f0", chain["RA0"])
        self.assertIn("0x12040", chain["RA1"])
        self.assertIn("0xdec8", chain["RA2_context"])
        self.assertIn("0xff54", chain["RA2_list"])
        self.assertIn("0xdf28", chain["RA2_node"])
        self.assertTrue(all(b["matches"] for b in w["bl_checks"]))
        self.assertEqual(w["list_offsets_from_context"]["0_holding"], "+0x18")
        self.assertEqual(w["list_offsets_from_context"]["1_in_flight"], "+0x10")
        self.assertEqual(w["list_offsets_from_context"]["2_completed_unretired"], "+0x08")
        self.assertEqual(w["list_offsets_from_context"]["3_free"], "+0x20")

    def test_alternative_paths_are_audited_and_static_scope_is_honest(self):
        alt = self.report["alternative_paths_checked"]
        self.assertIn("returns -1", alt["npa_osal_alloc_thunk_null"])
        self.assertIn("no direct store", alt["writes_to_npa_18f58"])
        self.assertIn("only at 0x1fbc", alt["dalsys_gbs_single_binding"])
        self.assertIn("MemoryProfileRecord", alt["dxecore_pool_entries"])
        self.assertIn("does not prove runtime", alt["not_a_proof"])
        self.assertTrue(self.report["static_verdict"]["static_path_verified"])
        self.assertIn("DALSys", self.report["static_verdict"]["provider_identity"])
        gates = self.report["gates"]
        for key in ("device_test_ready", "production_enabled", "r3_enabled",
                    "runtime_allocations_observed_on_device", "npa_queue_drain_proven",
                    "rpm_remote_reset_proven", "fifo_global_exclusion_proven"):
            self.assertFalse(gates[key], key)

    def test_prototype_headers_host_test_and_build_wiring(self):
        proto = self.report["prototype"]
        self.assertEqual(proto["allocation_tracker"]["capacity_entries"], 128)
        self.assertEqual(proto["npa_sampler"]["header"],
                         "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsAllocSample.h")
        tracker = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmAllocTracker.h").read_text(
            encoding="utf-8")
        sampler = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsAllocSample.h").read_text(
            encoding="utf-8")
        host = (ROOT / "tests/macos/cheeseburger_rpm_alloc_tracker_core.cpp").read_text(
            encoding="utf-8")
        for token in ("RpmAllocTrackRecordAlloc", "RpmAllocTrackRecordFailure",
                      "RpmAllocTrackRecordFree", "RpmAllocTrackValidate",
                      "RPM_ALLOC_VALIDATE_GENERATION_MISMATCH", "FailClosed",
                      "RPM_ALLOC_TRACKER_CAPACITY"):
            self.assertIn(token, tracker)
        for token in ("RpmEbsAllocCaptureToken", "RpmEbsAllocSample",
                      "RpmEbsAllocStageIsBoundary", "RPM_EBS_ALLOC_FAIL_TOKEN_STALE",
                      "RPM_EBS_ALLOC_FAIL_CONTEXT_OWNER", "RPM_EBS_ALLOC_FAIL_BOOT_MISMATCH"):
            self.assertIn(token, sampler)
        for forbidden in ("AllocatePool (", "malloc", "readMmio", "writeMmio",
                          "submitV0WithPolicy", "resourceSubmitEnabled"):
            self.assertNotIn(forbidden, tracker)
            self.assertNotIn(forbidden, sampler)
        for token in ("test_tracker_lifecycle_and_fail_closed",
                      "test_token_capture_and_allocation_validated_sampling",
                      "test_unproven_pointers_are_never_read_and_unknown_is_not_zero",
                      "test_ebs_retry_uses_fresh_generation_and_last_attempt",
                      "RPM_EBS_STAGE_NPA_BEFORE", "RPM_EBS_CAPTURE_COUNT_UNKNOWN",
                      "PASS: R2.38"):
            self.assertIn(token, host)
        build = (ROOT / "scripts/build-cheeseburger-input.py").read_text(encoding="utf-8")
        self.assertIn("('cheeseburger_rpm_alloc_tracker_core', 'RpmAllocTracker.h')", build)
        self.assertIn("RpmAllocTrackInit", tracker)
        self.assertIn("RPM_EBS_READ_SET", sampler)
        self.assertIn("RpmEbsCaptureNormalizeSnapshot", host)

    def test_isolated_dxecore_build_evidence_when_present(self):
        summary = WORKSPACE / "img/ab-runs/r238-dalsys-alloc-ebs-20261231/build-summary.json"
        if not summary.is_file():
            self.skipTest("isolated Mac build summary is not present on this host")
        b = self.report["prototype"]["isolated_dxecore_build"]
        self.assertIn("compile-only pass", b["result"])
        self.assertEqual(b["built_dxecore_bytes"], 360448)
        self.assertEqual(b["built_dxecore_sha256"],
                         "fe3ccb0b3b77b3d3cd0c6dd500451bfd1bd711d041f299b59c204da555756b8e")
        self.assertEqual(b["build_log_sha256"],
                         "b873c74c34c8bdbbafe240f7df2c992870dff7fc5e79abae797d1c40693a0057")
        self.assertIn("not booted", b["result"])
        self.assertIn("0x392a8", b["tracker_static_symbol"])
        self.assertTrue(any("frame-chain" in x for x in b["generated_code_checks"]))


if __name__ == "__main__":
    unittest.main()
