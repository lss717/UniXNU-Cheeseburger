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
        self.assertEqual(npa["message_id"], 42)
        self.assertEqual([e["flags"] for e in b["events"]],
                         [0x0001, 0x01FD, 0x01FF, 0x0005, 0x0007, 0x0003])
        self.assertEqual(b["event_audit"]["computed_callback_order"], 1)
        self.assertTrue(b["event_audit"]["computed_allocation_verified"])
        self.assertTrue(b["event_audit"]["all_events_visible"])
        self.assertEqual(b["event_audit"]["event_problems"], [])

    def test_optional_diagnostics_are_parsed_without_changing_acceptance(self):
        base = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        lines = base.splitlines()
        insert_at = next(i for i, line in enumerate(lines) if "CB-REBS ev " in line)
        lines[insert_at:insert_at] = [
            "t=100045 CB-REBS diag-gate magic=47414944 ver=1 flags=1 hits=5 rejects=1 last=21 calls=12 cand=6 rej=1 first=10 mask=00000200 blocked=2 filtered=4",
            "t=100046 CB-REBS diag-npa ready=1 failclosed=0 alloc=5 allocfail=0 nextgen=6 nextseq=6 ok=0 failed=2 preTok=10 preSample=0 postTok=10 postSample=16",
        ]
        report = cb.interpret_bytes(("\n".join(lines) + "\n").encode())
        self.assertEqual(report["acceptance_ready_block_count"], 1)
        b = report["blocks"][0]
        self.assertTrue(b["acceptance_ready"])
        self.assertTrue(b["diagnostics"]["present"])
        gate = b["diagnostics"]["gate"]
        self.assertEqual(gate["magic_hex"], "47414944")
        self.assertEqual(gate["gate_hits"], 5)
        self.assertEqual(gate["gate_rejects"], 1)
        self.assertEqual(gate["gate_last_reject"], 21)
        self.assertEqual(gate["alloc_first_reject"], 10)
        self.assertEqual(gate["alloc_reject_mask"], 0x200)
        npa = b["diagnostics"]["npa"]
        self.assertEqual(npa["npa_samples_failed"], 2)
        self.assertEqual(npa["npa_before_token_reason"], 10)
        self.assertEqual(npa["npa_after_sample_reason"], 16)
        self.assertEqual(b["contradictions"], [])

    def test_optional_tracker_diagnostics_are_parsed_without_changing_acceptance(self):
        base = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        lines = base.splitlines()
        insert_at = next(i for i, line in enumerate(lines) if "CB-REBS ev " in line)
        lines[insert_at:insert_at] = [
            "t=100047 CB-REBS diag-tracker magic=32524944 ver=1 tv=2 cap=512 size=36944 ready=1 fc=0 close=0 live=267 peak=267 gen=268 seq=268",
            "t=100048 CB-REBS diag-life alloc=267 allocfail=0 recRej=0 free=3 freeUnk=1 freeDbl=0 reuse=1 evict=2 dup=0 inv=0",
        ]
        b = cb.interpret_bytes(("\n".join(lines) + "\n").encode())["blocks"][0]
        self.assertTrue(b["acceptance_ready"])
        self.assertTrue(b["diagnostics"]["present"])
        self.assertTrue(b["diagnostics"]["tracker_present"])
        tr = b["diagnostics"]["tracker"]
        self.assertEqual(tr["magic_hex"], "32524944")
        self.assertEqual(tr["tracker_capacity"], 512)
        self.assertEqual(tr["tracker_struct_size"], 36944)
        self.assertEqual(tr["tracker_close_reason"], 0)
        self.assertEqual(tr["tracker_live_count"], 267)
        life = b["diagnostics"]["life"]
        self.assertEqual(life["tracker_alloc_success"], 267)
        self.assertEqual(life["tracker_record_reject"], 0)
        self.assertEqual(life["tracker_free_success"], 3)
        self.assertEqual(life["tracker_duplicate_live"], 0)
        self.assertEqual(b["contradictions"], [])

    def test_duplicate_diagnostic_lines_are_rejected_but_old_logs_remain_valid(self):
        old = interpret(fixture("synthetic_r241_positive.txt"))
        self.assertFalse(old["blocks"][0]["diagnostics"]["present"])
        self.assertTrue(old["blocks"][0]["acceptance_ready"])
        base = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        lines = base.splitlines()
        insert_at = next(i for i, line in enumerate(lines) if "CB-REBS ev " in line)
        diag = "t=100045 CB-REBS diag-gate magic=47414944 ver=1 flags=1 hits=5 rejects=0 last=0 calls=12 cand=5 rej=0 first=0 mask=00000000 blocked=2 filtered=4"
        lines[insert_at:insert_at] = [diag, diag]
        b = cb.interpret_bytes(("\n".join(lines) + "\n").encode())["blocks"][0]
        self.assertFalse(b["acceptance_ready"])
        self.assertIn("duplicate_diag_gate_marker", b["contradictions"])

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
        f = interpret(fixture("synthetic_r241_complete_with_post_failure.txt"))
        b = f["blocks"][0]
        self.assertTrue(b["capture_valid"])
        self.assertFalse(b["acceptance_ready"])
        self.assertEqual(b["npa_counts"]["pre"], [0, 0, 0, 50])
        self.assertEqual(b["npa_counts"]["post"], [None, None, None, None])
        self.assertEqual(b["npa_counts"]["post_raw"], [4294967295] * 4)
        self.assertEqual(b["npa_counts"]["waiter_raw"], 0)
        self.assertEqual(b["npa_counts"]["message_id_raw"], 0)
        self.assertIsNone(b["npa_counts"]["waiter"])
        self.assertIsNone(b["npa_counts"]["message_id"])
        self.assertFalse(b["npa_counts"]["counts_comparable"])
        self.assertIn("npa_snapshot_invalid", b["reasons"])
        self.assertIn("allocation_unverified", b["reasons"])
        self.assertEqual(b["blockers"]["hex"], "00708000")
        self.assertEqual(b["contradictions"], [])

    def test_reported_mutations_are_never_acceptance_ready(self):
        base = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        cases = [
            ("boundary_flags_zero", "flags=01fd", "flags=0000",
             "event_present_flag_missing"),
            ("alloc_only_zero", "alloc=1", "alloc=0",
             "assess_allocation_disagrees_with_event_fields"),
            ("order_flip", "order=1", "order=0",
             "assess_order_disagrees_with_event_sequence"),
            ("stage3_fail_nonzero", "stage=3 flags=01ff fail=0",
             "stage=3 flags=01ff fail=7", "event_snapshot_valid_with_failure"),
            ("ctx_without_blocker", "ctx=1", "ctx=0",
             "npa_context_blocker_mismatch"),
            ("nonce_zero", "nonce=1122334455667788",
             "nonce=0000000000000000", "sidecar_nonce_zero_with_assess"),
        ]
        for name, old, new, expected in cases:
            with self.subTest(name=name):
                mutated = base.replace(old, new, 1)
                self.assertNotEqual(mutated, base)
                report = cb.interpret_bytes(mutated.encode())
                self.assertEqual(report["acceptance_ready_block_count"], 0)
                b = report["blocks"][0]
                self.assertFalse(b["acceptance_ready"])
                self.assertIn(expected, b["contradictions"])

    def test_zero_nonce_without_assessment_is_a_failed_handoff_not_cross_boot_contradiction(self):
        raw = "\n".join([
            "SYNTHETIC FIXTURE - NOT DEVICE CAPTURE",
            "t=10 CB-REBS slot present=1 len=4608 magic=00000000 zero=1 state=0 events=0 hdr=0 assess=0 crc=00000000/00000000",
            "t=11 CB-REBS status present=1 decoded=1 proto=0 sig=00000000 ver=0 stage=0 fail=4 efail=4 cb=0 rec=0 ev=0 darwin=2 dfail=22 slot=00000000/1/4608/0 nonce=0000000000000000",
            "t=12 CB-REBS record-invalid header=0 assess=0",
        ]).encode()
        b = cb.interpret_bytes(raw)["blocks"][0]
        self.assertFalse(b["capture_valid"])
        self.assertFalse(b["acceptance_ready"])
        self.assertFalse(b["handoff_status_valid"])
        self.assertEqual(b["contradictions"], [])
        self.assertIn("sidecar_nonce_zero", b["reasons"])

    def test_glink_first_realizable_record_is_accepted(self):
        f = interpret(fixture("synthetic_r241_glink_first.txt"))
        b = f["blocks"][0]
        self.assertTrue(b["capture_valid"])
        self.assertTrue(b["acceptance_ready"])
        self.assertEqual(b["callback_order"], "glink_before_npa")
        self.assertEqual(b["event_audit"]["computed_callback_order"], 0)
        self.assertEqual(b["contradictions"], [])

    def test_no_allocation_is_valid_capture_but_not_ready(self):
        f = interpret(fixture("synthetic_r241_no_allocation.txt"))
        b = f["blocks"][0]
        self.assertTrue(b["capture_valid"])
        self.assertFalse(b["allocation_verified"])
        self.assertFalse(b["acceptance_ready"])
        self.assertIn("allocation_unverified", b["reasons"])
        self.assertEqual(b["contradictions"], [])
        self.assertEqual([e["flags"] for e in b["events"]],
                         [0x0001, 0x00FD, 0x00FF, 0x0005, 0x0007, 0x0003])

    def test_complete_capture_with_post_failure_is_distinct_from_contradiction(self):
        f = interpret(fixture("synthetic_r241_complete_with_post_failure.txt"))
        b = f["blocks"][0]
        self.assertTrue(b["capture_valid"])
        self.assertFalse(b["acceptance_ready"])
        self.assertFalse(b["allocation_verified"])
        self.assertEqual(b["contradictions"], [])
        self.assertEqual(b["events"][2]["flags"], 0x0017)
        self.assertEqual(b["events"][2]["failure"], 9)

    def test_context_change_needs_matching_blocker_and_is_not_ready(self):
        base = fixture("synthetic_r241_positive.txt").read_text(encoding="utf-8")
        mutated = base.replace("ctx=1", "ctx=0", 1)
        bad = cb.interpret_bytes(mutated.encode())["blocks"][0]
        self.assertFalse(bad["capture_valid"])
        self.assertIn("npa_context_blocker_mismatch", bad["contradictions"])

        coherent = mutated.replace("blockers=00700000", "blockers=00710000", 1)
        good = cb.interpret_bytes(coherent.encode())["blocks"][0]
        self.assertTrue(good["capture_valid"])
        self.assertFalse(good["acceptance_ready"])
        self.assertEqual(good["contradictions"], [])
        self.assertIn("CONTEXT_CHANGED", good["blockers"]["names"])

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
