from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_cleanup_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_cleanup_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)
WORKSPACE = ROOT.parent


def _has_assets() -> bool:
    try:
        audit.locate_candidates(WORKSPACE)
        import unicorn  # noqa: F401
        import capstone  # noqa: F401
        return True
    except (FileNotFoundError, ImportError):
        return False


@unittest.skipUnless(_has_assets(), "local rpm.mbn/OTA candidates or Unicorn/Capstone unavailable")
class RpmCleanupAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.analyze(WORKSPACE)

    def test_both_candidates_have_the_expected_packaged_config_chain(self):
        for name in ("ops_200908", "ota_201203"):
            candidate = self.report["candidates"][name]
            config = candidate["config"]
            self.assertEqual(config["lookup_path"], "/dev/core/mproc/glink/ssr")
            self.assertEqual(config["lookup_property"], "config")
            self.assertEqual(config["record_fields"], ["rpm", "apss", "glink_ssr", "RPM"])
            self.assertEqual(config["record_pointer_slots"], ["0x9dd34"])
            self.assertEqual(config["config_block_pointer_slot"], "0x9dca4")
            self.assertEqual(config["config_block_size"], 0x18C)
            self.assertTrue(candidate["static_contract"]["ok"])

    def test_apss_self_cleanup_skips_reply_and_resets_target_only(self):
        for name in ("ops_200908", "ota_201203"):
            rows = {row["case"]["name"]: row for row in
                    self.report["candidates"][name]["replay_cases"]}
            for case_name in ("apss_seq0_registered", "apss_seq7_registered"):
                row = rows[case_name]
                self.assertEqual(row["actual"]["terminal"], "returned_without_response")
                self.assertIsNone(row["actual"]["send_call"])
                self.assertEqual(row["actual"]["reset_writes"], [
                    {"offset": 4, "value": 0},
                    {"offset": 0, "value": 0},
                    {"offset": 0x104, "value": 0},
                    {"offset": 0x100, "value": 0},
                ])

    def test_mpss_takes_the_response_branch(self):
        for name in ("ops_200908", "ota_201203"):
            row = next(row for row in self.report["candidates"][name]["replay_cases"]
                       if row["case"]["name"] == "mpss_seq7_registered")
            self.assertEqual(row["actual"]["terminal"], "response_send_called")
            self.assertEqual(row["actual"]["send_call"], {
                "target_index": 1,
                "size": 12,
                "response_words": [0, 1, 7],
                "payload_hex": "000000000100000007000000",
            })
            self.assertEqual(row["actual"]["reset_writes"], [
                {"offset": 0x204, "value": 0},
                {"offset": 0x200, "value": 0},
                {"offset": 0x304, "value": 0},
                {"offset": 0x300, "value": 0},
            ])

    def test_unregistered_nonzero_short_and_unknown_targets_do_not_reset(self):
        for name in ("ops_200908", "ota_201203"):
            rows = {row["case"]["name"]: row for row in
                    self.report["candidates"][name]["replay_cases"]}
            for case_name in ("apss_seq0_unregistered", "apss_seq7_nonzero_command",
                              "apss_seq7_short_message"):
                self.assertEqual(rows[case_name]["actual"],
                                 {"terminal": "returned_without_response",
                                  "reset_writes": [], "send_call": None})
                self.assertEqual(rows[case_name]["actual"]["reset_writes"], [])
            self.assertEqual(rows["unknown_target_seq7"]["actual"]["terminal"],
                             "binary_assert_0x78")
            self.assertEqual(rows["unknown_target_seq7"]["actual"]["reset_writes"], [])
            self.assertEqual(rows["unknown_target_seq7"]["actual"]["send_call"], None)

    def test_model_never_opens_runtime_gates(self):
        for flag in ("apss_link_reset_proven", "npa_drain_proven",
                     "predecessor_handoff_proven", "global_exclusion_proven",
                     "production_enabled", "r3_enabled"):
            self.assertFalse(self.report["gates"][flag], flag)


if __name__ == "__main__":
    unittest.main()
