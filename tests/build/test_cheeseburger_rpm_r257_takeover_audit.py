from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r257_takeover_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r257_takeover_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

WORKSPACE = ROOT.parent
HAVE_R253 = (
    (WORKSPACE / audit.R253_FD_REL).is_file()
    and (WORKSPACE / audit.R253_JUDGE_REL).is_file()
    and (WORKSPACE / audit.LINEAGE_REL).is_file()
)


class R257LocalTests(unittest.TestCase):
    def test_existing_replay_calibrates_branch_rows(self):
        host = audit._run_existing_host_replay()
        self.assertTrue(host["available"])
        dyn = host["dynamic_cleanup"]
        inf = host["callback_return_inference"]
        self.assertEqual(dyn["positive_model"]["result"], "consistent_with_apss_link_reset_model")
        self.assertTrue(dyn["positive_model"]["model_only"])
        self.assertFalse(dyn["positive_model"]["production_allowed"])
        self.assertEqual(dyn["open_failure"]["result"], "early_open_failure")
        self.assertEqual(dyn["missing_reset_writes"]["result"], "missing_reset_writes")
        self.assertEqual(dyn["post_zero_write"]["result"], "post_zero_write")
        self.assertEqual(dyn["wait_skipped"]["result"], "wait_skipped")
        self.assertEqual(inf["only_callback_return"]["result"], "unknown")
        self.assertEqual(inf["open_failure"]["result"], "returned_before_cleanup_tx")
        self.assertEqual(inf["one_scan_all_zero"]["result"], "single_scan_all_zero_implied")
        self.assertFalse(inf["one_scan_all_zero"]["implies_stable_zero"])
        self.assertFalse(inf["one_scan_all_zero"]["predecessor_handoff_proven"])
        self.assertFalse(inf["one_scan_all_zero"]["global_exclusion_proven"])

    def test_local_xnu_source_gates_and_isolation(self):
        local = audit.verify_local_sources()
        self.assertTrue(local["all_checks"], {
            key: value for key, value in local["checks"].items() if not value
        })
        self.assertTrue(local["checks"]["kPredecessorHandoffProven_false"])
        self.assertTrue(local["checks"]["kFirmwareGlobalExclusionProven_false"])

    def test_branch_table_has_counterexamples(self):
        host = audit._run_existing_host_replay()
        rows = audit._branch_decision_table(host, {})
        self.assertEqual(len(rows), 4)
        for row in rows:
            self.assertTrue(row["allowed_conclusion"])
            self.assertTrue(row["next_step"])
            self.assertTrue(row["counterexample_that_changes_conclusion"])


@unittest.skipUnless(HAVE_R253, "local R2.53 FD/judge/Lineage reference assets are unavailable")
class R257AssetTests(unittest.TestCase):
    def test_r253_glink_identity_and_takeover_report(self):
        report = audit.audit_workspace(WORKSPACE)
        self.assertTrue(all(report["checks"].values()), {
            key: value for key, value in report["checks"].items() if not value
        })
        self.assertTrue(report["glink_binary"]["glink_hash_ok"])
        self.assertEqual(report["glink_binary"]["glink_sha256"], audit.EXPECTED_GLINK)
        self.assertTrue(report["glink_binary"]["glink_text_hash_ok"])
        self.assertEqual(report["baseline"]["r253_fd_sha256"], audit.EXPECTED_R253_FD)
        by_rva = {x["rva"]: x for x in report["glink_binary"]["word_checks"]}
        self.assertEqual(by_rva["0x4cf0"]["decoded"]["target"], 0x4D34)
        self.assertEqual(by_rva["0x4d24"]["decoded"]["target"], 0x4D0C)
        self.assertEqual(by_rva["0x4d30"]["decoded"]["target"], 0x4D28)
        self.assertEqual(by_rva["0x1464"]["decoded"]["target"], 0x4C18)
        verdict = report["verdict"]
        self.assertTrue(verdict["r253_glink_identity_matches_r233_36"])
        self.assertFalse(verdict["existing_evidence_distinguishes_open_early_from_cleanup"])
        self.assertFalse(verdict["existing_same_boot_branch_record_present"])
        self.assertFalse(verdict["predecessor_exit_proven"])
        self.assertFalse(verdict["ap_fifo_global_exclusion_proven"])
        self.assertFalse(verdict["diagnostic_candidate_ready"])
        self.assertFalse(report["minimal_experiment"]["feasible_with_current_materials"])


if __name__ == "__main__":
    unittest.main()
