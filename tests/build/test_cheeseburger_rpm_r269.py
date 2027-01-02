from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
MODULE = SCRIPTS / "cheeseburger_rpm_r269_boot_dependency_audit.py"
SPEC = importlib.util.spec_from_file_location("cheeseburger_rpm_r269_boot_dependency_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

WORKSPACE = ROOT.parent
HAVE_ASSETS = all((WORKSPACE / p).is_file() for p in (
    audit.R264_FD,
    audit.A_RESULT,
    audit.B_RESULT,
)) and audit.R233_REPORT.is_file()


@unittest.skipUnless(HAVE_ASSETS, "R2.69 local R2.64/R2.33 boot-dependency assets are unavailable")
class R269BootDependencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.build_report(None)

    def test_current_r264_fd_inventory_and_protocol_refs(self):
        fd = self.report["r264_fd"]
        self.assertEqual(fd["sha256"], "6dee81f5714a869c490e2e25e481b5df93fd6f12991df7ca4f3fed3644dc03f0")
        self.assertEqual(fd["module_count"], 81)
        self.assertEqual(fd["pe_section_count"], 78)
        self.assertEqual(fd["dependency_section_count"], 58)
        self.assertTrue(fd["glink_ffs_present"])
        self.assertTrue(fd["npa_ffs_present"])
        refs = self.report["protocol_and_depex"]
        self.assertEqual(refs["glink_pe_labels"], ["GlinkDxe", "NpaDxe"])
        self.assertEqual(refs["npa_pe_labels"],
                         ["ClockDxe", "NpaDxe", "PmicDxe", "UniXNUDxe", "UsbConfigDxe"])
        self.assertEqual(refs["glink_dep_occurrences"], [])
        self.assertEqual(refs["npa_dep_occurrences"], [])
        self.assertTrue(all(v["matches_r233_A"] for v in self.report["module_identity_crosscheck"].values()))

    def test_archived_report_contains_real_source_review(self):
        report_path = ROOT / "tools/rpm-trace-probe/uefi-rpm-r269-boot-dependency-audit-20270101.json"
        if not report_path.is_file():
            self.skipTest("archived R2.69 report not present")
        report = json.loads(report_path.read_text(encoding="utf-8"))
        source = report["source_review"]
        self.assertTrue(source["available"])
        self.assertEqual(source["dxe_inc_count"], 6)
        self.assertTrue(source["all_platform_dxe_include_both"])
        self.assertTrue(source["cheeseburger_dxe_has_glink"])
        self.assertTrue(source["cheeseburger_dxe_has_npa"])
        self.assertTrue(source["glink_inf_depex_true"])
        self.assertTrue(source["npa_inf_depex_true"])
        self.assertFalse(source["board_dsc_or_fdf_has_explicit_glink_npa_pcd_switch"])
        self.assertEqual(source["source_root"], "/Users/lss/ios16/r241-uefi-main-699bcf1f/edk2-msm8998-186b2512")

    def test_boot_route_evidence_keeps_minimal_removal_unverified(self):
        boot = self.report["observed_boot_records"]
        self.assertTrue(boot["a_main"]["booted_to_springboard"])
        self.assertTrue(boot["b_main"]["stopped_before_xnu_com"])
        routes = self.report["routes"]
        self.assertTrue(routes["instrumented_handoff"]["feasible_offline"])
        self.assertFalse(routes["minimal_boot_without_glink_npa"]["feasible_now"])
        rec = self.report["recommendation"]
        self.assertEqual(rec["route"], "instrumented_handoff")
        self.assertIn("R2.70", rec["r2_70_task"])
        self.assertTrue(rec["entry_conditions"])
        self.assertTrue(rec["acceptance"])
        self.assertTrue(rec["stop_conditions"])
        self.assertFalse(self.report["gates"]["production_enabled"])
        self.assertFalse(self.report["gates"]["r3_authorized"])
        self.assertFalse(self.report["gates"]["modules_deleted"])
        self.assertFalse(self.report["gates"]["firmware_packaged"])


if __name__ == "__main__":
    unittest.main()
