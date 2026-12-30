from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
SCRIPT = ROOT / "scripts/cheeseburger_cb_rebs_interpret.py"
FIXTURES = ROOT / "tests/fixtures/rpm_ebs"
REAL_DELAYED_LOG = WORKSPACE / "img/com-reboot-77f0645f-delayed.log"

SPEC = importlib.util.spec_from_file_location("cb_rebs_interpret", SCRIPT)
cb = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = cb
SPEC.loader.exec_module(cb)


def fixture(name: str) -> Path:
    return FIXTURES / name


def interpret(path: Path, **kwargs):
    return cb.interpret_bytes(path.read_bytes(), source_name=str(path), **kwargs)


class SyntheticFixtureTests(unittest.TestCase):
    def test_positive_fixture_is_complete_but_limited(self):
        f = interpret(fixture("synthetic_r241_positive.txt"))
        self.assertTrue(f["synthetic_marker"])
        self.assertEqual(f["block_count"], 1)
        b = f["blocks"][0]

        self.assertTrue(b["capture_valid"])
        self.assertTrue(b["record_integrity_valid"])
        self.assertTrue(b["identity_valid"])
        self.assertTrue(b["capture_complete"])
        self.assertTrue(b["report_complete"])
        self.assertEqual(b["callback_order"], "npa_before_glink")
        self.assertTrue(b["allocation_verified"])
        self.assertTrue(b["handoff_status_valid"])
        self.assertTrue(b["status_clean"])
        self.assertTrue(b["acceptance_ready"])
        self.assertEqual(b["contradictions"], [])
        self.assertEqual(b["reasons"], [])
        self.assertEqual(b["warnings"], [])

        npa = b["npa_counts"]
        self.assertEqual(npa["pre"], [0, 0, 0, 50])
        self.assertEqual(npa["post"], [0, 0, 0, 50])
        self.assertTrue(npa["counts_comparable"])
        self.assertEqual(b["verdict"]["empty"], 1)
        self.assertEqual(b["blockers"]["hex"], "00700000")
        self.assertIn("RPM_REMOTE_UNOBSERVED", b["blockers"]["names"])
        self.assertTrue(b["blockers"]["permanent_unobserved_present"])
        self.assertEqual(b["status"]["first_failure"], 0)
        self.assertEqual(b["status"]["final_failure"], 0)
        self.assertEqual(b["status"]["stage_name"], "SEALED")
        self.assertTrue(any("empty=1 is only" in x for x in b["limits"]))

    def test_legacy_missing_efail_keeps_final_failure_unknown(self):
        f = interpret(fixture("synthetic_r241_legacy_missing_efail.txt"))
        b = f["blocks"][0]
        self.assertTrue(b["capture_valid"])
        self.assertTrue(b["handoff_status_valid"])
        self.assertFalse(b["status"]["final_failure_known"])
        self.assertIsNone(b["status"]["final_failure"])
        self.assertIn("efail_missing_legacy_or_truncated", b["warnings"])
        self.assertFalse(b["status_clean"])
        self.assertFalse(b["acceptance_ready"])

    def test_truncated_report_is_not_capture_valid(self):
        f = interpret(fixture("synthetic_r241_truncated.txt"))
        b = f["blocks"][0]
        self.assertFalse(b["capture_valid"])
        self.assertFalse(b["report_complete"])
        self.assertIn("event_lines_count_mismatch", b["reasons"])
        self.assertIn("report_incomplete", b["reasons"])

    def test_duplicate_and_conflicting_markers_are_rejected(self):
        f = interpret(fixture("synthetic_r241_duplicate_conflict.txt"))
        b = f["blocks"][0]
        self.assertFalse(b["capture_valid"])
        self.assertIn("duplicate_slot_marker", b["contradictions"])
        self.assertTrue(b["report_complete"])

    def test_status_slot_mismatch_is_contradiction(self):
        f = interpret(fixture("synthetic_r241_status_mismatch.txt"))
        b = f["blocks"][0]
        self.assertFalse(b["capture_valid"])
        self.assertIn("status_slot_tuple_mismatch", b["contradictions"])

    def test_identity_failure_is_not_mask_by_assess_ok(self):
        f = interpret(fixture("synthetic_r241_bad_identity.txt"))
        b = f["blocks"][0]
        self.assertTrue(b["record_integrity_valid"])
        self.assertEqual(b["assess"]["ok"], 1)
        self.assertFalse(b["identity_valid"])
        self.assertFalse(b["capture_valid"])
        self.assertIn("identity_failed", b["reasons"])

    def test_assess_ok_alone_does_not_override_crc_failure(self):
        raw = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        raw = raw.replace("assess ok=1 fmt=1 sealed=1 crc=1 ident=1 complete=1",
                          "assess ok=1 fmt=1 sealed=1 crc=0 ident=1 complete=1")
        b = cb.interpret_bytes(raw.encode())["blocks"][0]
        self.assertFalse(b["capture_valid"])
        self.assertFalse(b["record_integrity_valid"])
        self.assertIn("assess_crc_invalid", b["reasons"])
        self.assertIn("assess_ok_without_format_sealed_crc", b["contradictions"])

    def test_multiple_boots_are_not_stitched_together(self):
        f = interpret(fixture("synthetic_r241_two_boots.txt"))
        self.assertEqual(f["block_count"], 2)
        self.assertEqual(len(f["blocks"]), 2)
        first, second = f["blocks"]
        self.assertIsNotNone(first["slot"])
        self.assertIsNone(first["status"])
        self.assertIsNone(second["slot"])
        self.assertIsNotNone(second["status"])
        self.assertFalse(first["capture_valid"])
        self.assertFalse(second["capture_valid"])
        self.assertFalse(first["report_complete"])
        self.assertFalse(second["report_complete"])

    def test_timestamp_gap_splits_without_non_cb_separator(self):
        positive = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        lines = [line for line in positive.splitlines() if "CB-REBS" in line]
        first_block = "\n".join(lines[:1])  # one slot with timestamp 100000
        later = "\n".join(lines[1:]).replace("t=100", "t=900")
        raw = ("SYNTHETIC FIXTURE - NOT DEVICE CAPTURE\n" + first_block + "\n" + later + "\n").encode()
        f = cb.interpret_bytes(raw, max_block_gap=10_000)
        self.assertEqual(f["block_count"], 2)
        self.assertIsNotNone(f["blocks"][0]["slot"])
        self.assertIsNone(f["blocks"][0]["status"])
        self.assertIsNotNone(f["blocks"][1]["status"])

    def test_tx_marker_is_joined_but_ctx_field_is_not_corrupted(self):
        raw = fixture("synthetic_r241_positive.txt").read_bytes()
        # Simulate the real delayed capture stream splitting the status token
        # "darwin=1" across a boundary as "da" + tx=<n>\n + "rwin=1".
        raw = raw.replace(b"darwin=1", b"datx=131887602\nrwin=1")
        f = cb.interpret_bytes(raw)
        b = f["blocks"][0]
        self.assertTrue(b["capture_valid"])
        self.assertEqual(b["status"]["darwin_result"], 1)
        self.assertEqual(b["status"]["source_line_start"], 3)
        self.assertEqual(b["status"]["source_line_end"], 4)
        # The trailing "ctx=1" of the npa line must remain a real field, not
        # be interpreted as a transport marker.
        self.assertEqual(b["npa"]["context_stable"], 1)
        self.assertTrue(b["npa"]["counts_comparable"])

    def test_unknown_npa_count_sentinel_is_not_zero(self):
        raw = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        raw = raw.replace(
            "npa pre=0,0,0,50 post=0,0,0,50 waiter=0 msg=9 preV=1 postV=1 ctx=1",
            "npa pre=4294967295,4294967295,4294967295,4294967295 post=4294967295,4294967295,4294967295,4294967295 waiter=4294967295 msg=4294967295 preV=0 postV=0 ctx=0",
        )
        raw = raw.replace(
            "verdict empty=1 unfinished=0 completed=0 waiter=0 blockers=00700000",
            "verdict empty=0 unfinished=0 completed=0 waiter=0 blockers=0070c000",
        )
        f = cb.interpret_bytes(raw.encode())
        b = f["blocks"][0]
        self.assertEqual(b["npa_counts"]["pre"], [None, None, None, None])
        self.assertEqual(b["npa_counts"]["post"], [None, None, None, None])
        self.assertIsNone(b["npa_counts"]["waiter"])
        self.assertIsNone(b["npa_counts"]["message_id"])
        self.assertFalse(b["npa_counts"]["counts_comparable"])
        self.assertFalse(b["acceptance_ready"])

    def test_human_output_keeps_limits_and_unknown_efail(self):
        report = cb.build_report([fixture("synthetic_r241_legacy_missing_efail.txt")])
        text = cb.format_human(report)
        self.assertIn("efail=unknown (efail missing)", text)
        self.assertIn("empty sample != drain/reset/exclusive", text)
        self.assertIn("self-comparison", text)


class CliTests(unittest.TestCase):
    def test_cli_json_and_require_valid(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cb.main([str(fixture("synthetic_r241_positive.txt")), "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["total_capture_valid_blocks"], 1)

        out_old = io.StringIO()
        with contextlib.redirect_stdout(out_old):
            rc_old = cb.main([
                str(fixture("synthetic_r241_truncated.txt")),
                "--json", "--require-valid",
            ])
        self.assertEqual(rc_old, 2)

    def test_missing_file_returns_2(self):
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "does-not-exist.txt"
            with contextlib.redirect_stderr(io.StringIO()):
                rc = cb.main([str(missing)])
        self.assertEqual(rc, 2)


class RealR240LogTests(unittest.TestCase):
    @unittest.skipUnless(REAL_DELAYED_LOG.is_file(), "real delayed log is unavailable")
    def test_real_r240_delayed_log_expected_failure_without_valid_capture(self):
        f = interpret(REAL_DELAYED_LOG)
        self.assertFalse(f["synthetic_marker"])
        self.assertEqual(f["block_count"], 1)
        b = f["blocks"][0]

        self.assertFalse(b["capture_valid"])
        self.assertTrue(b["report_complete"])
        self.assertFalse(b["record_integrity_valid"])
        self.assertIsNone(b["identity_valid"])
        self.assertIsNone(b["allocation_verified"])
        self.assertEqual(b["callback_order"], "unknown")

        self.assertEqual(b["slot"]["present"], 1)
        self.assertEqual(b["slot"]["length"], 4608)
        self.assertEqual(b["slot"]["magic_hex"], "00000000")
        self.assertEqual(b["slot"]["zero"], 1)
        self.assertEqual(b["slot"]["state"], 0)
        self.assertEqual(b["slot"]["events"], 0)
        self.assertEqual(b["slot"]["hdr"], 0)
        self.assertEqual(b["slot"]["assess"], 0)

        status = b["status"]
        self.assertEqual(status["stage"], 6)
        self.assertEqual(status["stage_name"], "EBS_BEGIN")
        self.assertEqual(status["first_failure"], 20)
        self.assertEqual(status["first_failure_name"], "LOAD_RECORD_REJECTED")
        self.assertFalse(status["final_failure_known"])
        self.assertIsNone(status["final_failure"])
        self.assertEqual(status["darwin_result"], 2)
        self.assertEqual(status["darwin_result_name"], "INVALID_ZEROED")
        self.assertEqual(status["darwin_failure"], 22)
        self.assertEqual(status["darwin_failure_name"], "PROTOCOL_NOT_READY")
        self.assertEqual(status["callback_mask"], 0)
        self.assertEqual(status["record_state"], 0)
        self.assertEqual(status["events"], 0)
        self.assertEqual(status["nonce_hex"], "778d89a0031499c9")

        self.assertIsNotNone(b["record_invalid"])
        self.assertIsNone(b["assess"])
        self.assertIsNone(b["npa"])
        self.assertIsNone(b["verdict"])
        self.assertEqual(b["events"], [])
        self.assertIn("efail_missing_legacy_or_truncated", b["warnings"])
        self.assertIn("capture_has_no_valid_record", b["reasons"])

    @unittest.skipUnless(REAL_DELAYED_LOG.is_file(), "real delayed log is unavailable")
    def test_nonce_boundary_source_checks(self):
        review = cb.nonce_boundary_review(ROOT)
        self.assertTrue(all(review["source_checks"].values()), review["source_checks"])
        self.assertTrue(any("self-comparison" in x for x in review["not_independent_or_not_observable"]))
        self.assertTrue(any("does not print the record header nonce" in x for x in review["not_independent_or_not_observable"]))
        self.assertTrue(any("prior-stage writer exited" in x for x in review["not_independent_or_not_observable"]))

    @unittest.skipUnless(REAL_DELAYED_LOG.is_file(), "real delayed log is unavailable")
    def test_real_log_cli_require_valid_returns_2(self):
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cb.main([str(REAL_DELAYED_LOG), "--json", "--require-valid"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
