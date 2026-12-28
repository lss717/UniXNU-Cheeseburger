from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a2b29_adt_handoff as handoff  # noqa: E402

EVIDENCE = ROOT / "tools/a540/evidence/20g81-a2b29-adt-handoff.json"


class CheeseburgerGpuA2B29Tests(unittest.TestCase):
    def test_real_board_generates_deterministic_adt_with_184_byte_placeholder(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            hardware, meta = handoff.hardware_dtb_bytes(work)
            self.assertEqual(handoff.sha256(hardware), meta["sha256"])
            first, board = handoff.generate_adt(work, hardware)
            second, _ = handoff.generate_adt(work, hardware)
            self.assertEqual(first, second)
            self.assertEqual(board["board"]["name"], "cheeseburger")
            prop = handoff.observation_property(first)
            offset = prop["value_offset"]
            self.assertEqual(prop["length"], 184)
            self.assertEqual(first[offset:offset + 184], bytes(184))
            self.assertGreater(offset, 0)

    def test_updated_fixture_is_source_derived_text_not_firmware(self):
        fixture = json.loads((ROOT / "tests/a540/fixtures/cheeseburger-hardware.json").read_text())
        self.assertEqual(fixture["dtb_sha256"],
                         "199fd26a85a8e29fe5a88891d5d069f9ab753311bf44948a5881126e5cf6ce4a")
        self.assertEqual(fixture["source_dts_sha256"],
                         "828b86e392b1e24838991daacbde544ea22ab1fc497e26a0220fb645ac497a1e")
        self.assertEqual(fixture["soc_dtsi_sha256"],
                         "d4d4a8e5972bbca9888d6ce154a83a3a89afbf460cf42566689e8562e6ef6893")
        self.assertIn("dtb_base64", fixture)

    def test_e2e_report_when_present_keeps_byte_boundary_and_gates(self):
        if not EVIDENCE.is_file():
            self.skipTest("A2b.29 Mac e2e evidence not generated in this checkout")
        report = json.loads(EVIDENCE.read_text(encoding="utf-8"))
        b = report["boundary"]
        self.assertTrue(b["uses_real_board_toml"])
        self.assertTrue(b["uses_actual_darwinboot_adtnode"])
        self.assertTrue(b["uses_actual_darwinboot_write_rpm_observation"])
        self.assertTrue(b["uses_actual_xnu_parser"])
        self.assertFalse(b["hardware"])
        self.assertFalse(b["boot_image"])
        self.assertFalse(b["rpm_mmio"])
        self.assertTrue(report["ordinary_boot"]["unchanged"])
        self.assertFalse(report["ordinary_boot"]["gate"])
        self.assertEqual(report["ordinary_boot"]["xnu_result"], "missing")
        exact = report["command_line_cases"]["exact"]
        self.assertTrue(exact["gate"])
        self.assertEqual(exact["xnu_result"], "ok")
        self.assertTrue(exact["byte_diff"]["changes_only_within_observation"])
        self.assertGreater(exact["byte_diff"]["changed_byte_count"], 0)
        for name in ("missing_w1", "duplicate_w1", "duplicate_flag", "forbidden_sibling"):
            self.assertFalse(report["command_line_cases"][name]["gate"], name)
            self.assertEqual(report["command_line_cases"][name]["byte_diff"]["changed_byte_count"], 0, name)
        self.assertFalse(report["record_checks"]["bad_nonzero_placeholder"]["parsed"])
        self.assertFalse(report["record_checks"]["bad_short_placeholder"]["parsed"])
        self.assertEqual(report["record_checks"]["bad_crc_xnu_parse"]["xnu_result"], "bad-crc")
        self.assertTrue(report["record_checks"]["bad_placeholder_unchanged"])
        self.assertTrue(report["record_checks"]["bad_nonzero_output_unchanged"])
        self.assertTrue(report["record_checks"]["bad_short_output_unchanged"])
        self.assertFalse(report["final_handoff"]["predecessor_handoff_proven"])
        self.assertFalse(report["final_handoff"]["firmware_global_exclusion_proven"])

    def test_full_replay_runs_when_host_compiler_exists(self):
        compiler = shutil.which("xcrun") or shutil.which("clang")
        if not compiler:
            self.skipTest("host clang unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            report = handoff.build_report(Path(temporary))
        self.assertTrue(report["ordinary_boot"]["unchanged"])
        self.assertTrue(report["command_line_cases"]["exact"]["byte_diff"]["changes_only_within_observation"])
        self.assertFalse(report["final_handoff"]["predecessor_handoff_proven"])
        self.assertFalse(report["final_handoff"]["firmware_global_exclusion_proven"])


if __name__ == "__main__":
    unittest.main()