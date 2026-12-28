"""Host regression for the offline RPM-SMD trace evidence judge.

All vectors here are synthetic records with an explicit source tag; the judge
is also tested to reject synthetic records unless allow_synthetic=True, and to
never claim BT consumer attribution without regulator/clock consumer evidence.
"""
from pathlib import Path
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_trace_evidence.py"
SPEC = importlib.util.spec_from_file_location("rpm_trace_evidence", MODULE)
judge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(judge)

DEADBEEF = 0xDEADBEEF
DEADFEED = 0xDEADFEED


def record(kind, source="synthetic", **kw):
    item = {"kind": kind, "source": source, "ts": 1.0}
    item.update(kw)
    return item


def active_base(source="synthetic", msg_id=7, rsc_type="smpa", rsc_id=3):
    return [
        record("rpm_req", source, ts=1.0, msg_id=msg_id, set="act",
               rsc_type=rsc_type, rsc_id=rsc_id,
               kvps=[{"key": "swen", "nbytes": 4, "value": 1}]),
        record("send_active_set", source, ts=1.1, msg_id=msg_id,
               rsc_type=rsc_type, rsc_id=rsc_id),
    ]


def normal_success(source="synthetic", msg_id=7):
    events = active_base(source, msg_id)
    events += [
        record("ack_recvd", source, ts=1.2, msg_id=msg_id,
               errno=DEADFEED, ctx=0, pid=100, cpu=2),
        record("wait_ret", source, ts=1.3, msg_id=msg_id, ret=0,
               path="normal", pid=100, cpu=2),
        record("regulator", source, ts=1.05, name="pm8998_s3",
               consumer="vendor:bt_wcn3990", comm="bluetooth@1.0-s"),
    ]
    return events


class RpmTraceEvidenceTests(unittest.TestCase):
    def test_proven_normal_success_is_distinct_from_api_only(self):
        events = normal_success()
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["evidence_kind"], "synthetic")
        self.assertTrue(result["waiter_hit"])
        self.assertTrue(result["ack_matched"])
        self.assertEqual(result["actual_errno"], 0)
        self.assertEqual(result["consumer"], "bluetooth")
        self.assertIn("normal-waiter-deadfeed-and-ret0", result["reasons"])

        captured = normal_success(source="captured")
        result = judge.classify(captured)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["evidence_kind"], "captured")

        # Synthetic data is never accepted as captured evidence by default.
        result = judge.classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("synthetic-not-captured", result["reasons"])

    def test_ret_zero_alone_is_only_api_success(self):
        events = active_base()
        events.append(record("wait_ret", ts=1.3, msg_id=7, ret=0,
                             path="normal", pid=100, cpu=2))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertFalse(result["ack_matched"])
        self.assertIn("no-deadfeed-waiter-hit-unproven", result["reasons"])

    def test_msg_id_one_and_standalone_early_returns_are_api_only(self):
        events = [
            record("rpm_req", ts=1.0, msg_id=1, set="slp", rsc_type="smpa",
                   rsc_id=3),
            record("sleep_set", ts=1.05, msg_id=1, rsc_type="smpa", rsc_id=3),
            record("wait_ret", ts=1.1, msg_id=1, ret=0, path="normal"),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("msg-id-1-early-return-no-waiter", result["reasons"])

        result = judge.classify(normal_success(), allow_synthetic=True,
                                standalone=True)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("standalone-early-return-no-waiter", result["reasons"])

        # wait_ret ret=0 without a msg_id cannot be bound to the request.
        events = active_base()
        events.append(record("wait_ret", ts=1.3, ret=0, path="normal"))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("wait-ret-without-msg-id", result["reasons"])

    def test_no_waiter_and_noack_deadbeef_are_not_success(self):
        events = active_base()
        events.append(record("ack_recvd", ts=1.2, msg_id=7, errno=DEADBEEF,
                             ctx=0))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertFalse(result["ack_matched"])
        self.assertIn("deadbeef-no-waiter-not-success", result["reasons"])

        events = active_base()
        events.append(record("ack_recvd", ts=1.2, msg_id=7, errno=DEADBEEF,
                             ctx=0, no_waiter=True))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertFalse(result["ack_matched"])

    def test_sleep_buffering_is_never_active_success(self):
        events = [
            record("rpm_req", ts=1.0, msg_id=7, set="slp", rsc_type="smpa",
                   rsc_id=3, kvps=[{"key": "swen", "nbytes": 4, "value": 0}]),
            record("sleep_set", ts=1.05, msg_id=7, rsc_type="smpa", rsc_id=3),
            record("send_sleep_set", ts=1.1, msg_id=7, rsc_type="smpa",
                   rsc_id=3),
            record("wait_ret", ts=1.2, msg_id=1, ret=0, path="normal"),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertNotEqual(result["outcome"], judge.PROVEN)
        self.assertTrue(result["sleep_buffered"])
        self.assertIn("sleep-buffer-or-flush-not-active-success",
                      result["reasons"])

    def test_nack_and_negative_return_are_failed_not_success(self):
        events = active_base()
        events += [
            record("ack_recvd", ts=1.2, msg_id=7, errno=DEADFEED, ctx=0,
                   pid=100, cpu=2),
            record("wait_ret", ts=1.3, msg_id=7, ret=-22, path="normal",
                   pid=100, cpu=2),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.FAILED)
        self.assertEqual(result["actual_errno"], -22)
        self.assertFalse(result["ack_matched"])

        failed_log = active_base() + [
            record("send_failed", ts=1.2, msg_id=7, ret=-22),
        ]
        result = judge.classify(failed_log, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.FAILED)
        self.assertIn("msm-rpm-send-failed-log", result["reasons"])

    def test_mismatched_ids_or_resources_are_unknown(self):
        # send msg 7, waiter msg 8: no waiter for 7.
        events = active_base()
        events += [
            record("ack_recvd", ts=1.2, msg_id=8, errno=DEADFEED, ctx=0),
            record("wait_ret", ts=1.3, msg_id=8, ret=0, path="normal"),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)

        # DEADFEED pid mismatch with waiter pid cannot be paired.
        events = normal_success()
        returns = [e for e in events if e["kind"] == "wait_ret"]
        returns[0]["pid"] = 999
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("deadfeed-waiter-pid-mismatch", result["reasons"])

        # Resource mismatch between rpm_req and send_active_set.
        events = active_base()
        events[0]["rsc_type"] = "clka"
        events[0]["rsc_id"] = 5
        events += [e for e in normal_success() if e["kind"]
                   in ("ack_recvd", "wait_ret")]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("rpm-req-send-rsc_type-mismatch", result["reasons"])

    def test_lost_duplicate_late_events_are_rejected(self):
        result = judge.classify(normal_success(), allow_synthetic=True,
                                lost_events=1)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("lost-or-overrun-events", result["reasons"])

        events = normal_success()
        events.append(record("ack_recvd", ts=1.21, msg_id=7, errno=DEADFEED,
                             ctx=0, pid=100, cpu=2))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("duplicate-deadfeed-ambiguous", result["reasons"])

        events = normal_success()
        events.append(record("wait_ret", ts=1.4, msg_id=7, ret=0,
                             path="normal", pid=100, cpu=2))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("duplicate-waiter-return-ambiguous", result["reasons"])

        # Late ACK: DEADFEED after the waiter already returned.
        events = normal_success()
        for e in events:
            if e["kind"] == "ack_recvd":
                e["ts"] = 1.4
            if e["kind"] == "wait_ret":
                e["ts"] = 1.3
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("deadfeed-outside-send-wait-window", result["reasons"])

    def test_concurrent_requests_are_ambiguous_unless_single_id(self):
        events = active_base(msg_id=7) + active_base(msg_id=8)
        events += [
            record("ack_recvd", ts=1.2, msg_id=7, errno=DEADFEED, ctx=0,
                   pid=100, cpu=2),
            record("wait_ret", ts=1.3, msg_id=7, ret=0, path="normal",
                   pid=100, cpu=2),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("multiple-active-msg-ids-ambiguous", result["reasons"])

    def test_noirq_requires_process_ack_proof(self):
        events = active_base() + [
            record("wait_ret", ts=1.3, msg_id=7, ret=0, path="noirq",
                   pid=100, cpu=2),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("noirq-ret0-without-process-ack-proof", result["reasons"])

        events = active_base() + [
            record("process_ack", ts=1.2, msg_id=7, errno=0),
            record("wait_ret", ts=1.3, msg_id=7, ret=0, path="noirq",
                   pid=100, cpu=2),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertTrue(result["ack_matched"])

        events = active_base() + [
            record("process_ack", ts=1.2, msg_id=7, errno=-22),
            record("wait_ret", ts=1.3, msg_id=7, ret=-22, path="noirq",
                   pid=100, cpu=2),
        ]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.FAILED)

    def test_synthetic_mixed_unmarked_and_consumer_attribution(self):
        # Mixed sources are never accepted.
        events = normal_success()
        events[0]["source"] = "captured"
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("mixed-captured-and-synthetic", " ".join(result["reasons"]))

        # Missing source mark is rejected.
        events = normal_success()
        del events[0]["source"]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-or-invalid-source", result["reasons"])

        # Proven logic without BT consumer evidence stays unattributed.
        events = [e for e in normal_success() if e["kind"] != "regulator"]
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")


    def test_noack_and_invalid_inputs_never_succeed(self):
        # Even if inconsistent ACK/return records exist, a send marked noack
        # has no waiter and cannot establish a matched ACK success.
        events = normal_success()
        events[1]["noack"] = True
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("noack-request-has-no-waiter", result["reasons"])

        events = active_base()
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("no-waiter-return-record", result["reasons"])

        result = judge.classify("not-a-list", allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertEqual(result["evidence_kind"], "invalid")
        self.assertIn("events-must-be-list-of-objects", result["reasons"])

        events = normal_success()
        events.append("bad-record")
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertEqual(result["evidence_kind"], "invalid")

        result = judge.classify(normal_success(), allow_synthetic=True,
                                lost_events=-1)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("invalid-lost-events-count", result["reasons"])

    def test_consumer_attribution_rejects_wrong_resource_and_shared_use(self):
        # A BT consumer on an unrelated regulator is never attribution.
        events = normal_success()
        for e in events:
            if e["kind"] == "regulator":
                e["name"] = "pm8998_s4"
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

        # S3 regulator evidence cannot attribute a clka:5 clock request.
        events = normal_success()
        for e in events:
            if e["kind"] in ("rpm_req", "send_active_set"):
                e["rsc_type"] = "clka"
                e["rsc_id"] = 5
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

        # A second consumer (or use_count > 1) makes ownership shared.
        events = normal_success()
        events.append(record("regulator", ts=1.06, name="pm8998_s3",
                             consumer="camera", comm="camera@1.0",
                             use_count=2))
        result = judge.classify(events, allow_synthetic=True)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "shared-ambiguous")

    def test_tool_has_no_device_or_subprocess_path(self):
        source = MODULE.read_text(encoding="utf-8")
        for forbidden in ("import subprocess", "import socket", "import ctypes",
                          "os.system", "subprocess.", "fastboot", "adb ",
                          "/dev/mem", "write_text", "open("):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
