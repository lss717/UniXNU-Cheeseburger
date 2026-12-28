from pathlib import Path
import json
import hashlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a2b31_uefi_map_and_rpm_handoff_audit as audit  # noqa: E402

EVIDENCE = ROOT / "tools/a540/evidence/20g81-a2b31-uefi-map-and-rpm-handoff-audit.json"
A2B23_COM = (ROOT.parent / "img/ab-runs/"
             "gpu-a2b23-handshake-511901b2-20261228-1137/"
             "on-device-20261228-115843/com.txt")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class CheeseburgerGpuA2B31Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding="utf-8"))

    def test_a2b30_record_separates_delivery_coverage_and_ownership(self):
        path = ROOT / "tools/a540/evidence/20g81-a2b30-on-device.json"
        doc = json.loads(path.read_text(encoding="utf-8"))
        separated = doc["separated_dimensions"]
        self.assertEqual(separated["v2_delivery_and_crc"]["result"], "pass")
        self.assertEqual(separated["final_uefi_memory_map_coverage"]["result"], "miss")
        self.assertEqual(separated["ownership"]["result"], "unknown")
        self.assertFalse(doc["a2b30"]["accepted"])
        self.assertEqual(doc["a2b30"]["match_count"], 0)
        self.assertEqual(doc["a2b30"]["done_result"], "rejected")

    def test_uefi_flow_localizes_non_runtime_mmio_filter(self):
        flow = self.report["uefi_path"]["flow"]
        self.assertTrue(flow["memory_peim_reads_platform_table"])
        self.assertTrue(flow["memory_peim_emits_resource_hob"])
        self.assertTrue(flow["memory_peim_emits_memory_allocation_hob"])
        self.assertTrue(flow["gcd_maps_mmap_io_resource_to_memory_mapped_io"])
        self.assertTrue(flow["gcd_add_sets_runtime_in_capabilities_only"])
        self.assertTrue(flow["gcd_allocate_does_not_set_attributes"])
        self.assertTrue(flow["core_get_memory_map_filters_on_attributes_runtime"])
        self.assertFalse(flow["core_get_memory_map_emits_non_runtime_mmio"])
        self.assertEqual(flow["returned_descriptor_stride"], 48)
        self.assertEqual(flow["runtime_override_hits"], [])

    def test_actual_fd_carries_rpm_platform_entry(self):
        fd = self.report["firmware"]["fd_rpm_entry"]
        self.assertEqual(fd["address"], 0x778000)
        self.assertEqual(fd["length"], 0x8000)
        self.assertEqual(fd["hob_option_ordinal"], 2)
        self.assertEqual(fd["resource_type"], 1)
        self.assertEqual(fd["resource_attribute"], 0x400)
        self.assertEqual(fd["memory_type"], 0xB)
        self.assertEqual(fd["arm_attribute"], 9)
        self.assertEqual(fd["total_occurrences_of_name_string"], 1)
        artifacts = self.report["firmware"]["build_artifacts"]
        self.assertTrue(artifacts["dxe_core_efi_exact_bytes_embedded_in_fd"])
        self.assertTrue(artifacts["static_library_list_has_platform_memory_map"])
        self.assertTrue(artifacts["static_library_list_has_memory_init_pei"])
        self.assertTrue(self.report["firmware"]["boot_image"]["embedded_firmware_matches_fd"])

    def test_real_writer_scenarios_and_stride(self):
        scenarios = self.report["writer_scenarios"]["scenarios"]
        self.assertEqual(self.report["writer_scenarios"]["actual_uefi_returned_stride_tested"], 48)
        self.assertEqual(len(scenarios), 9)
        expected = {
            "absent_nonmatching": (0, 0, 0, "exact-descriptor-absent"),
            "wide_cover_0x770000_0x10000": (1, 0, 1, "exact-descriptor-absent"),
            "xbl_0x778000_0x7000": None,
            "xbl_0x778000_0x8000": (1, 0, 1, "exact-descriptor-absent"),
            "exact_0x778000_0x7000": (1, 1, 1, "none"),
            "boundary_end_at_base": (0, 0, 0, "exact-descriptor-absent"),
            "boundary_start_at_end": (0, 0, 0, "exact-descriptor-absent"),
            "boundary_partial_low": (1, 0, 0, "exact-descriptor-absent"),
            "boundary_partial_high": (1, 0, 0, "exact-descriptor-absent"),
            "stride48_poison_exact": (1, 1, 1, "none"),
        }
        expected.pop("xbl_0x778000_0x7000")
        for name, (matches, exact, cover, blocker) in expected.items():
            parsed = scenarios[name]["xnu_parse"]
            self.assertEqual((parsed["match_count"], parsed["exact"], parsed["cover"],
                              parsed["blocker"]), (matches, exact, cover, blocker), name)
            self.assertEqual(scenarios[name]["encoded_descriptor_size"], 48, name)
            self.assertEqual(parsed["capture"], 1, name)
            self.assertTrue(scenarios[name]["passed"], name)
        # The 0x8000 FD/XBL table entry is a cover, never exact for the 0x7000 target.
        self.assertEqual(scenarios["xbl_0x778000_0x8000"]["raw_matches"][0]["flags"], 3)
        self.assertEqual(scenarios["stride48_poison_exact"]["descriptor_count"], 4)

    def test_a2b23_log_shows_final_done_and_post_unbind_nuance(self):
        cap = self.report["a2b23_handoff"]["capture"]
        self.assertEqual(cap["capture_boot_id_hex"], "020d18ad")
        self.assertEqual(cap["last_diagnostic_scope_close_marker"]["line"], 4915)
        self.assertEqual(cap["last_diagnostic_scope_close_marker"]["unbind"], 1)
        self.assertEqual(cap["last_logged_rpm_marker"]["line"], 4917)
        self.assertEqual(cap["last_logged_rpm_marker"]["bound"], 0)
        self.assertEqual(cap["last_logged_rpm_marker"]["ready"], 1)
        self.assertEqual(len(cap["post_unbind_lines_before_done"]["CB_WV_lines"]), 1)
        self.assertEqual(cap["transport_markers_after_last_done"], [])
        self.assertEqual(cap["w1_sample_lines_after_last_done"], [])

    def test_handoff_source_limits_and_boundaries(self):
        src = self.report["a2b23_handoff"]["source"]
        self.assertTrue(src["probe18_handshake_only"])
        self.assertTrue(src["probe18_other_w1_paths_suppressed"])
        self.assertTrue(src["post_poll_reads_occur_after_poll_scope_unbind"])
        self.assertFalse(src["source_evidence_can_prove_firmware_predecessor_stopped"])
        self.assertFalse(self.report["conclusion"]["rpm_predecessor_release_proven"])
        self.assertFalse(self.report["conclusion"]["firmware_global_exclusion_proven"])
        self.assertFalse(self.report["conclusion"]["gpu_ring_ownership_proven"])
        self.assertFalse(self.report["conclusion"]["next_device_test_worthwhile"])
        self.assertTrue(self.report["conclusion"]["a2b30_gate_remains_closed"])

    def test_synthetic_fd_and_log_parser_edges(self):
        name = b"RPM MSG RAM".ljust(32, b"\x00")
        fields = struct.pack("<QQIIIII", 0x778000, 0x8000, 2, 1, 0x400, 0xB, 9)
        blob = b"\x11" * 16 + name + fields + b"\x00" * 4
        decoded = audit.decode_fd_rpm_entry(blob)
        self.assertEqual(decoded["name_offset"], 16)
        self.assertEqual(decoded["length"], 0x8000)
        with self.assertRaises(RuntimeError):
            audit.decode_fd_rpm_entry(name + b"\x00" * 40)
        text = "\n".join([
            "t=1 CB-RG op=poll bind=1 unbind=1 gen=1 ep=8",
            "t=2 CB-WV n=4 after ready=1",
            "t=3 CB-RP n=4 op=done ready=1 rxTail=48/48 bound=0 gen=1 ep=8",
            "t=4 HB=1 stage=18 err=0",
        ])
        parsed = audit.parse_rpm_handoff_log(text, "USB COM boot=020d18ad seq=5")
        self.assertEqual(parsed["last_logged_rpm_marker"]["line"], 3)
        self.assertEqual(parsed["capture_boot_id_hex"], "020d18ad")
        with self.assertRaises(RuntimeError):
            audit.parse_rpm_handoff_log(text + "\nCB-WV n=5 after\n")

    def test_a2b23_com_hash_matches_external_capture_when_present(self):
        if not A2B23_COM.is_file():
            self.skipTest("external A2b23 capture is not present in this checkout")
        self.assertEqual(sha256(A2B23_COM), self.report["sources"]["a2b23_com_sha256"])

    def test_fastboot_metadata_helper_simulated_output_and_nonzero(self):
        pwsh = shutil.which("pwsh")
        if not pwsh:
            self.skipTest("PowerShell 7 unavailable")
        helper = ROOT / "scripts/invoke-fastboot-boot.ps1"
        with tempfile.TemporaryDirectory(prefix="a2b31-fastboot-") as temporary:
            tmp = Path(temporary)
            image = tmp / "dummy.img"
            image.write_bytes(b"dummy image bytes")
            for simulated_rc in (0, 7):
                run = tmp / f"run-{simulated_rc}"
                output = "Sending 'boot.img' (79468 KB) OKAY\nBooting OKAY\nFinished."
                proc = subprocess.run(
                    [pwsh, "-NoProfile", "-File", str(helper),
                     "-Serial", "16149951", "-Image", str(image), "-RunDir", str(run),
                     "-Simulated", "-SimulatedOutput", output,
                     "-SimulatedError", "warning=test", "-SimulatedExitCode", str(simulated_rc)],
                    text=True, capture_output=True, check=False)
                self.assertEqual(proc.returncode, simulated_rc, proc.stderr)
                record = json.loads((run / "fastboot-boot.json").read_text(encoding="utf-8"))
                self.assertTrue(record["simulated"])
                self.assertEqual(record["exit_code"], simulated_rc)
                self.assertEqual(record["stdout_lines"], output.splitlines())
                self.assertEqual(record["stderr_lines"], ["warning=test"])
                self.assertEqual(record["output"][-1], "stderr=warning=test")
                self.assertEqual((run / "fastboot-boot.stdout.txt").read_text(encoding="utf-8"),
                                 output)
                self.assertEqual((run / "fastboot-boot.exit.txt").read_text(encoding="utf-8").strip(),
                                 str(simulated_rc))

    def test_real_writer_and_parser_rebuild_when_compiler_available(self):
        if not (shutil.which("xcrun") or shutil.which("clang")):
            self.skipTest("host clang unavailable")
        with tempfile.TemporaryDirectory(prefix="a2b31-test-") as temporary:
            result = audit.run_writer_scenarios(Path(temporary))
        self.assertEqual(result["actual_uefi_returned_stride_tested"], 48)
        self.assertTrue(all(x["passed"] for x in result["scenarios"].values()))


if __name__ == "__main__":
    unittest.main()
