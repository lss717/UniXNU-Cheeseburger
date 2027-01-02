from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import cheeseburger_rpm_r2111_acceptance as acceptance  # noqa: E402
import cheeseburger_cb_rebs_interpret as cb  # noqa: E402
from test_cheeseburger_rpm_r2110_return_w0 import make_text  # noqa: E402

NONCE = 0x1122334455667788


def base_result(*, w0_valid: bool = True, event_count: int = 8,
                event_stored: int | None = None,
                synthetic: bool = False,
                lossless: bool = True) -> dict:
    if event_stored is None:
        event_stored = event_count
    return {
        "raw_verified": True,
        "diagnostic_complete": True,
        "transport_accept": True,
        "synthetic": synthetic,
        "raw_capture_lossless": lossless,
        "capture_window_lossless": lossless,
        "full_boot_capture_from_sequence_1": False,
        "dropped_min": 0,
        "dropped_max": 0,
        "bundle": {
            "valid": True,
            "header": {"boot_nonce": NONCE},
            "ebs": {"event_count": event_count, "event_stored": event_stored},
            "return_w0": {
                "present": True,
                "valid": w0_valid,
                "status": "valid_zero" if w0_valid else "invalid",
                "value": 0 if w0_valid else None,
                "attempt": 1,
                "sequence": 7,
            },
        },
    }


def type6_result(*, matched: bool = True, status: str = "complete_zero") -> dict:
    return {
        "status": status,
        "blockers": [] if matched else ["bundle_ebs_event_count_mismatch"],
        "event_count_binding": {
            "matched": matched,
            "type5_event_count": 8,
            "selected_type6_event_count": 8 if matched else 7,
        },
    }


def observation_result(*, ready: bool = True) -> dict:
    return {"health_window_300s_ready": ready,
            "status": "observed_ge_300s" if ready else "insufficient_span"}


def text_block(*, nonce: str = f"{NONCE:016x}", capture_valid: bool = True,
               value: int = 0, present: bool = True) -> dict:
    return {
        "capture_valid": capture_valid,
        "glink_return_w0": {
            "present": present,
            "valid": present,
            "status": "valid_zero" if present and value == 0 else "valid_nonzero",
            "value": value if present else None,
            "attempt": 1,
            "sequence": 7,
            "nonce_hex": nonce,
        },
    }


class R2111AcceptanceTests(unittest.TestCase):
    def test_type1_log_reconstruction_excludes_interleaved_status_frames(self):
        text = make_text(0)
        midpoint = len(text) // 2
        rows = [
            {"type": 1, "payload_b64": base64.b64encode(text[:midpoint]).decode("ascii")},
            {"type": 3, "payload_b64": base64.b64encode(
                b"HB=10 stage=18 err=0 rdrop=0 mdrop=0 ldrop=0 dtotal=0\n").decode("ascii")},
            {"type": 1, "payload_b64": base64.b64encode(text[midpoint:]).decode("ascii")},
        ]
        with tempfile.TemporaryDirectory(prefix="r2111-type1-") as tmp:
            path = Path(tmp) / "com.txt.jsonl"
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            reconstructed = acceptance.extract_type1_log_text(path)
        self.assertEqual(reconstructed, text)
        report = cb.interpret_bytes(reconstructed, source_name="type1-reconstructed")
        self.assertEqual(report["capture_valid_block_count"], 1, report)
        w0 = report["blocks"][0]["glink_return_w0"]
        self.assertTrue(w0["valid"], w0)
        self.assertEqual(w0["value"], 0)

    def test_binary_ready_does_not_require_text_presence(self):
        result = acceptance.assess_results(
            base_result(), type6_result(), observation_result())
        self.assertTrue(result["binary"]["ready"], result)
        self.assertEqual(result["binary"]["status"], "valid_zero")
        self.assertTrue(result["summary"]["binary_return_w0_ready"])
        self.assertTrue(result["summary"]["strict_capture_window_lossless"])
        self.assertTrue(result["summary"]["observation_window_300s_ready"])
        self.assertFalse(result["summary"]["dual_path_confirmed"])
        self.assertTrue(result["summary"]["binary_only_text_not_observed"])
        self.assertEqual(result["dual_path"]["status"], "unknown")
        self.assertEqual(result["dual_path"]["reason"], "text_not_provided")

    def test_matching_text_confirms_dual_path(self):
        report = {"blocks": [text_block()]}
        result = acceptance.assess_results(
            base_result(), type6_result(), observation_result(),
            report, text_path="com.txt")
        self.assertTrue(result["binary"]["ready"], result)
        self.assertEqual(result["dual_path"]["status"], "matched")
        self.assertTrue(result["summary"]["dual_path_confirmed"])
        self.assertFalse(result["summary"]["dual_path_conflict"])

    def test_text_conflict_or_missing_w0_is_classified_separately(self):
        conflict = acceptance.assess_results(
            base_result(), type6_result(), observation_result(),
            {"blocks": [text_block(value=0x36)]}, text_path="com.txt")
        self.assertTrue(conflict["binary"]["ready"])
        self.assertEqual(conflict["dual_path"]["status"], "conflict")
        self.assertTrue(conflict["summary"]["dual_path_conflict"])
        self.assertFalse(conflict["summary"]["dual_path_confirmed"])

        missing = acceptance.assess_results(
            base_result(), type6_result(), observation_result(),
            {"blocks": [text_block(present=False)]}, text_path="com.txt")
        self.assertTrue(missing["binary"]["ready"])
        self.assertEqual(missing["dual_path"]["status"], "unknown")
        self.assertEqual(missing["dual_path"]["reason"], "text_not_observed")
        self.assertTrue(missing["summary"]["binary_only_text_not_observed"])

        incomplete = acceptance.assess_results(
            base_result(), type6_result(), observation_result(),
            {"blocks": [text_block(capture_valid=False)]}, text_path="com.txt")
        self.assertEqual(incomplete["dual_path"]["status"], "unknown")
        self.assertEqual(incomplete["dual_path"]["reason"], "text_present_but_unusable")
        self.assertFalse(incomplete["summary"]["dual_path_confirmed"])

    def test_text_cannot_upgrade_missing_or_conflicting_binary_evidence(self):
        events_truncated = acceptance.assess_results(
            base_result(event_count=9, event_stored=8), type6_result(),
            observation_result(), {"blocks": [text_block()]}, text_path="com.txt")
        self.assertFalse(events_truncated["binary"]["ready"])
        self.assertIn("type5_event_set_incomplete_or_truncated",
                      events_truncated["binary"]["blockers"])
        self.assertEqual(events_truncated["dual_path"]["status"], "unknown")
        self.assertFalse(events_truncated["summary"]["dual_path_confirmed"])

        binding_bad = acceptance.assess_results(
            base_result(), type6_result(matched=False), observation_result(),
            {"blocks": [text_block()]}, text_path="com.txt")
        self.assertFalse(binding_bad["binary"]["ready"])
        self.assertIn("type6_tail_or_event_count_binding_invalid",
                      binding_bad["binary"]["blockers"])
        self.assertFalse(binding_bad["summary"]["dual_path_confirmed"])

    def test_strict_capture_and_observation_are_independent_summary_flags(self):
        result = acceptance.assess_results(
            base_result(lossless=False), type6_result(), observation_result(ready=False))
        self.assertTrue(result["binary"]["ready"])
        self.assertFalse(result["summary"]["strict_capture_window_lossless"])
        self.assertFalse(result["summary"]["observation_window_300s_ready"])

    def test_real_r2107_capture_is_not_upgraded_to_r2110_evidence(self):
        capture = ROOT.parent / "img/ab-runs/r2106-ondevice-20270102"
        jsonl = capture / "com.txt.jsonl"
        raw = capture / "com.raw"
        text = capture / "com.txt"
        if not jsonl.is_file() or not raw.is_file():
            self.skipTest("R2.107 real capture is unavailable")
        result = acceptance.analyze_capture(jsonl, raw, text if text.is_file() else None)
        self.assertFalse(result["binary"]["ready"])
        self.assertIn("type5_return_w0_missing_or_invalid", result["binary"]["blockers"])
        self.assertEqual(result["dual_path"]["status"], "unknown")
        self.assertEqual(result["observation"]["status"], "insufficient_span")


if __name__ == "__main__":
    unittest.main()
