from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import cheeseburger_rpm_r2122_review as review  # noqa: E402


class R2122ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = review.build_report(ROOT)

    def test_correction_is_explicit_and_manual_review_stays_closed(self):
        corr = self.report["r2121_correction"]
        self.assertIn("false, false, nullptr, 0u", corr["original_r2121_patch_argument"])
        self.assertIn("only in synthetic", corr["synthetic_only_validation"])
        self.assertFalse(corr["r2122_fix"].startswith("capturePreLocal(nonce, tick, false"))
        decision = self.report["handoff_mechanism"]["decision"]
        self.assertFalse(decision["producer_stopped_and_inflight_exit_proven"])
        self.assertFalse(decision["single_context_natural_exit_proven"])
        self.assertFalse(decision["first_version_manual_review_ready"])
        self.assertIn("7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba",
                      decision["minimum_external_input"])

    def test_no_exact_minimal_run_is_reported_as_a_real_gap(self):
        gate = self.report["minimal_gate_evidence"]
        self.assertFalse(gate["exact_minimal_run_available"])
        rows = {row["path"]: row for row in gate["existing_adjacent_verify_inputs"]}
        self.assertEqual(len(rows), 2)
        for row in rows.values():
            if row.get("present"):
                self.assertFalse(row["exact_minimal_rebs_plus_desc"])
        r2110 = next(row for row in rows.values() if "r2110" in row["path"])
        if not r2110.get("present"):
            self.skipTest("local r2110 verify.json is not present in this checkout")
        self.assertTrue(r2110["flags"]["cb-rebs"])
        self.assertTrue(r2110["flags"]["cb-rpm-bundle"])
        self.assertTrue(r2110["flags"]["cb-usbdiag"])
        self.assertFalse(r2110["flags"]["cb-rpm-desc"])

    def test_adjacent_real_output_corrobates_pe_callback_rvas_but_not_minimal_mode(self):
        obs = self.report["minimal_gate_evidence"]["adjacent_real_observations"]
        if not obs["present"]:
            self.skipTest("local R2.112 COM capture is not present in this checkout")
        self.assertTrue(obs["present"])
        rvas = {event["callback_rva"] for event in obs["events"]}
        self.assertIn("0x1548", rvas)
        self.assertIn("0x1464", rvas)
        self.assertIn("usb_diag_pre", obs)
        self.assertIn("cb-usbdiag", obs["usb_diag_pre"]["note"])

    def test_prefix_source_checks_prove_bracket_and_no_new_payload_mapping(self):
        checks = self.report["prefix_contract"]["source_checks"]
        for name, value in checks.items():
            self.assertTrue(value, name)
        contract = self.report["prefix_contract"]
        self.assertIn("No approved payload reader", contract["project_safe_access_finding"])
        self.assertIn("32-bit", contract["linux_reference"]["observed_rules"])
        self.assertTrue(any("kCFlagRxDerivedZero" in text for text in contract["implemented_model"]))

    def test_report_is_json_serializable(self):
        encoded = json.dumps(self.report, ensure_ascii=False)
        self.assertGreater(len(encoded), 1000)


if __name__ == "__main__":
    unittest.main()
