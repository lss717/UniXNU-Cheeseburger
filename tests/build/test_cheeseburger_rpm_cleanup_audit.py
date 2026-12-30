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

    def _rows(self, candidate, allocator=None):
        rows = self.report["candidates"][candidate]["replay_cases"]
        if allocator is not None:
            rows = [row for row in rows if row["allocator_condition"] == allocator]
        return {row["case"]["name"]: row for row in rows}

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
            self.assertTrue(candidate["static_contract"]["checks"]
                            ["allocator_head_literal_is_0x90874"])

    def test_apss_self_cleanup_skips_reply_and_resets_target_only(self):
        for name in ("ops_200908", "ota_201203"):
            rows = self._rows(name, "baseline")
            for case_name in ("apss_seq0_registered", "apss_seq7_registered"):
                row = rows[case_name]
                actual = row["actual"]
                self.assertEqual(actual["terminal"], "returned_without_response")
                self.assertIsNone(actual["send_call"])
                self.assertFalse(actual["reaches_send_call_site"])
                self.assertFalse(actual["send_completed"])
                self.assertFalse(actual["peer_received"])
                self.assertEqual(
                    [(w["field"], w["address"], w["value"], w["sequence"])
                     for w in actual["reset_writes"]],
                    [("tx_write_index", 0xA5004, 0, 0),
                     ("tx_read_index", 0xA5000, 0, 1),
                     ("rx_write_index", 0xA5104, 0, 2),
                     ("rx_read_index", 0xA5100, 0, 3)])

    def test_mpss_takes_response_send_call_site_not_completed_send(self):
        for name in ("ops_200908", "ota_201203"):
            row = self._rows(name, "baseline")["mpss_seq7_registered"]
            actual = row["actual"]
            self.assertEqual(actual["terminal"], "response_send_call_reached")
            self.assertEqual(actual["send_call"], {
                "target_index": 1,
                "size": 12,
                "response_words": [0, 1, 7],
                "payload_hex": "000000000100000007000000",
            })
            self.assertTrue(actual["reaches_send_call_site"])
            self.assertFalse(actual["send_completed"])
            self.assertFalse(actual["peer_received"])
            self.assertEqual(
                [(w["field"], w["address"], w["value"], w["sequence"])
                 for w in actual["reset_writes"]],
                [("tx_write_index", 0xA5204, 0, 0),
                 ("tx_read_index", 0xA5200, 0, 1),
                 ("rx_write_index", 0xA5304, 0, 2),
                 ("rx_read_index", 0xA5300, 0, 3)])

    def test_unregistered_nonzero_and_short_cases_do_not_reset(self):
        for name in ("ops_200908", "ota_201203"):
            for allocator in ("baseline", "free12"):
                rows = self._rows(name, allocator)
                for case_name in ("apss_seq0_unregistered", "apss_seq7_nonzero_command",
                                  "apss_seq7_short_message"):
                    actual = rows[case_name]["actual"]
                    self.assertEqual(actual["terminal"], "returned_without_response")
                    self.assertEqual(actual["reset_writes"], [])
                    self.assertIsNone(actual["send_call"])
                    self.assertFalse(actual["reaches_send_call_site"])

    def test_unknown_target_depends_on_allocator_but_never_resets(self):
        for name in ("ops_200908", "ota_201203"):
            baseline = self._rows(name, "baseline")["unknown_target_seq7"]["actual"]
            free12 = self._rows(name, "free12")["unknown_target_seq7"]["actual"]
            self.assertEqual(baseline["terminal"], "binary_assert_0x78")
            self.assertEqual(baseline["reset_writes"], [])
            self.assertIsNone(baseline["send_call"])
            self.assertEqual(free12["terminal"], "response_send_call_reached")
            self.assertEqual(free12["reset_writes"], [])
            self.assertEqual(free12["send_call"], {
                "target_index": -1,
                "size": 12,
                "response_words": [0, 1, 7],
                "payload_hex": "000000000100000007000000",
            })
            self.assertTrue(free12["reaches_send_call_site"])
            self.assertFalse(free12["send_completed"])
            self.assertFalse(free12["peer_received"])

    def test_other_six_cases_are_invariant_across_allocator_conditions(self):
        for name in ("ops_200908", "ota_201203"):
            invariance = self.report["candidates"][name]["allocator_invariance"]
            self.assertTrue(invariance["all_six_shared_cases_identical"])
            self.assertFalse(invariance["cases"]["unknown_target_seq7"]
                             ["identical_across_allocator_conditions"])
            self.assertEqual(self.report["candidates"][name]["case_counts"], {
                "per_allocator_condition": 7,
                "baseline": 7,
                "free12": 7,
                "total": 14,
            })

    def test_model_never_opens_runtime_gates(self):
        for flag in ("apss_link_reset_proven", "npa_drain_proven",
                     "predecessor_handoff_proven", "global_exclusion_proven",
                     "production_enabled", "r3_enabled"):
            self.assertFalse(self.report["gates"][flag], flag)


if __name__ == "__main__":
    unittest.main()
