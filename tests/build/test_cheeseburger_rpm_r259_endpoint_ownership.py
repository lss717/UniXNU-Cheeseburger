from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r259_endpoint_ownership.py"
REPORT = ROOT / "tools/rpm-trace-probe/uefi-rpm-r259-ap-tz-endpoint-ownership-20261231.json"
SPEC = importlib.util.spec_from_file_location("rpm_r259_endpoint_ownership", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

WORKSPACE = ROOT.parent
HAVE_ASSETS = all(
    (WORKSPACE / rel).is_file()
    for rel in (
        audit.A2B23_LINES_REL,
        audit.A2B23_JSONL_REL,
        audit.A2B23_SUMMARY_REL,
        audit.R253_JUDGE_REL,
        audit.LINEAGE_GLINK_REL,
    )
)


class R259ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(REPORT.read_text(encoding="utf-8"))

    def test_report_checks_and_core_answer_do_not_overclaim(self):
        self.assertTrue(all(self.data["checks"].values()), {
            key: value for key, value in self.data["checks"].items() if not value
        })
        core = self.data["core_answer"]
        self.assertEqual(core["classification"], "static_consistency_only_runtime_unknown")
        self.assertFalse(self.data["verdict"]["normal_tz_runtime_uses_independent_endpoints_proven"])
        self.assertTrue(self.data["verdict"]["tz_static_own_pair_consistent"])
        self.assertTrue(self.data["verdict"]["tz_may_still_affect_ap_queue_or_shared_state"])
        self.assertFalse(self.data["verdict"]["r3_authorized"])
        self.assertFalse(self.data["verdict"]["production_enabled"])

    def test_endpoint_matrix_separates_live_apss_from_static_tz(self):
        rows = {row["id_name"]: row for row in self.data["endpoint_matrix"]}
        self.assertEqual(set(rows), {"ap2r", "r2ap", "tz2r", "r2tz"})
        self.assertTrue(rows["ap2r"]["live_toc_entry_observed"])
        self.assertTrue(rows["r2ap"]["runtime_binding_observed"])
        self.assertEqual(rows["ap2r"]["live_descriptor_offset"], 0x200)
        self.assertEqual(rows["r2ap"]["live_descriptor_offset"], 0x900)
        for name in ("tz2r", "r2tz"):
            row = rows[name]
            self.assertFalse(row["runtime_binding_observed"])
            self.assertFalse(row["live_toc_entry_observed"])
            self.assertIsNone(row["live_descriptor_offset"])
            self.assertIsNone(row["live_descriptor_range"])
            self.assertIsNone(row["live_data_range"])
            self.assertEqual(row["evidence_grade"], "B_static_consistent_not_runtime")

    def test_cross_boot_boundary_and_pre_ebs_gap_are_explicit(self):
        epochs = self.data["boot_epochs"]
        self.assertEqual(epochs["a2b23"]["boot_id"], 34412717)
        self.assertEqual(epochs["r253"]["boot_ids"], [48858331])
        self.assertFalse(epochs["cross_boot_combination_allowed"])
        self.assertFalse(epochs["same_boot_complete_stack_present"])
        pre = self.data["pre_ebs_observation_sources"]
        self.assertFalse(pre["independent_pre_ebs_tz_or_writer_source_found"])
        self.assertFalse(pre["independent_pre_ebs_trace_source_from_r258"])

    def test_possible_shared_paths_include_tz_conditional_toc_and_non_tz_writers(self):
        paths = {row["path"]: row for row in self.data["possible_paths_that_remain_compatible_with_evidence"]}
        self.assertIn("tz_direct_or_indirect_write_to_shared_apss_indices", paths)
        self.assertIn("tz_conditional_shared_toc_clear_0x77ef00", paths)
        self.assertIn("other_ap_side_writers_xbl_hyp_abl_or_uefi", paths)
        self.assertFalse(paths["tz_direct_or_indirect_write_to_shared_apss_indices"]["affects_ap_queue"].startswith("no"))
        self.assertIn("runtime execution unproven", paths["tz_conditional_shared_toc_clear_0x77ef00"]["status"])

    def test_minimal_plan_uses_existing_toc_words_but_does_not_authorize_probe(self):
        plan = self.data["minimal_verification_plan"]
        cheapest = plan["cheapest_new_offline_observation_to_schedule"]
        self.assertIn("w1RpmReadToc", cheapest["what_changes"])
        self.assertIn("not executed in R2.59", cheapest["status"])
        self.assertIn("full live 12-entry rpm toc", " ".join(plan["minimum_missing_inputs"]).lower())
        self.assertFalse(self.data["verdict"]["diagnostic_image_recommended"])


@unittest.skipUnless(HAVE_ASSETS, "local R2.59 external evidence assets are unavailable")
class R259AssetTests(unittest.TestCase):
    def test_r259_rebuild_matches_committed_checks(self):
        report = audit.audit_workspace(WORKSPACE)
        self.assertTrue(all(report["checks"].values()), {
            key: value for key, value in report["checks"].items() if not value
        })
        self.assertEqual(report["core_answer"], json.loads(REPORT.read_text(encoding="utf-8"))["core_answer"])
        self.assertEqual(report["verdict"], json.loads(REPORT.read_text(encoding="utf-8"))["verdict"])
        self.assertEqual(report["boot_epochs"]["a2b23"]["boot_id"], 34412717)
        self.assertEqual(report["boot_epochs"]["r253"]["boot_ids"], [48858331])


if __name__ == "__main__":
    unittest.main()