"""Host regression for the offline RPM-SMD trace evidence judge.

All vectors here are synthetic records with an explicit source tag.  They
exercise the conservative classification rules; no synthetic vector is
evidence from a device.
"""
from pathlib import Path
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_trace_evidence.py"
SPEC = importlib.util.spec_from_file_location("rpm_trace_evidence", MODULE)
judge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(judge)

DEADBEEF = 0xDEADBEEF
DEADFEED = 0xDEADFEED
BOOT_A = "boot-A"
WINDOW = (0.75, 2.0)


def record(kind, source="synthetic", **kw):
    item = {
        "kind": kind,
        "source": source,
        "ts": 1.0,
        "boot_id": BOOT_A,
        "clock": "global",
    }
    item.update(kw)
    return item


def classify(events, **kw):
    kw.setdefault("allow_synthetic", True)
    kw.setdefault("window", WINDOW)
    kw.setdefault("trace_clock", "global")
    kw.setdefault("lost_events", 0)
    kw.setdefault("overrun", False)
    return judge.classify(events, **kw)


def active_base(source="synthetic", msg_id=7, rsc_type="smpa",
                rsc_id=3, boot_id=BOOT_A):
    return [
        record("rpm_req", source, boot_id=boot_id, ts=1.0, msg_id=msg_id,
               set="act", rsc_type=rsc_type, rsc_id=rsc_id,
               kvps=[{"key": "swen", "nbytes": 4, "value": 1}]),
        record("send_active_set", source, boot_id=boot_id, ts=1.1,
               msg_id=msg_id, rsc_type=rsc_type, rsc_id=rsc_id),
    ]


def wait_pair(source="synthetic", msg_id=7, path="normal", ret=0,
              call_id="call-7", enter_ts=1.15, ret_ts=1.3,
              enter_pid=100, ret_pid=100, enter_cpu=1, ret_cpu=3,
              boot_id=BOOT_A):
    """Return an explicitly paired wait entry and return.

    The return event deliberately has no msg_id: its request identity comes
    only from the unique call_id, never by guessing from the active send.
    """
    return [
        record("wait_enter", source, boot_id=boot_id, ts=enter_ts,
               msg_id=msg_id, path=path, call_id=call_id, pid=enter_pid,
               cpu=enter_cpu),
        record("wait_ret", source, boot_id=boot_id, ts=ret_ts,
               call_id=call_id, ret=ret, pid=ret_pid, cpu=ret_cpu),
    ]


def normal_success(source="synthetic", msg_id=7, boot_id=BOOT_A):
    events = active_base(source, msg_id, boot_id=boot_id)
    events += wait_pair(source, msg_id, call_id=f"call-{msg_id}",
                        boot_id=boot_id)
    events += [
        record("ack_recvd", source, boot_id=boot_id, ts=1.2, msg_id=msg_id,
               errno=DEADFEED, ctx=0, pid=100, cpu=2),
        record("regulator", source, boot_id=boot_id, ts=1.05,
               name="pm8998_s3", consumer="vendor:bt_wcn3990",
               comm="bluetooth@1.0-s"),
    ]
    events.sort(key=lambda e: (e["ts"], e["kind"]))
    return events


class RpmTraceEvidenceTests(unittest.TestCase):
    def test_proven_normal_success_is_distinct_from_api_only(self):
        events = normal_success()
        result = classify(events)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["evidence_kind"], "synthetic")
        self.assertEqual(result["boot_id"], BOOT_A)
        self.assertEqual(result["capture_window"], list(WINDOW))
        self.assertEqual(result["trace_clock"], "global")
        self.assertEqual(result["lost_events"], 0)
        self.assertEqual(result["overrun"], 0)
        self.assertEqual(result["waiter_call_id"], "call-7")
        self.assertTrue(result["waiter_hit"])
        self.assertTrue(result["ack_matched"])
        self.assertEqual(result["actual_errno"], 0)
        self.assertEqual(result["consumer"], "bluetooth")
        self.assertIn("normal-waiter-deadfeed-and-ret0", result["reasons"])

        captured = normal_success(source="captured")
        result = classify(captured, allow_synthetic=False)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["evidence_kind"], "captured")

        # Synthetic data is never accepted as captured evidence by default.
        result = classify(events, allow_synthetic=False)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("synthetic-not-captured", result["reasons"])

    def test_same_thread_may_migrate_cpu_between_waiter_events(self):
        events = normal_success()
        by_kind = {e["kind"]: e for e in events}
        self.assertEqual(by_kind["wait_enter"]["pid"], 100)
        self.assertEqual(by_kind["ack_recvd"]["pid"], 100)
        self.assertEqual(by_kind["wait_ret"]["pid"], 100)
        self.assertEqual(
            {by_kind[k]["cpu"] for k in ("wait_enter", "ack_recvd", "wait_ret")},
            {1, 2, 3},
        )
        self.assertNotIn("msg_id", by_kind["wait_ret"])
        self.assertEqual(classify(events)["outcome"], judge.PROVEN)

    def test_ret_zero_alone_is_only_api_success(self):
        events = active_base() + wait_pair()
        result = classify(events)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertFalse(result["ack_matched"])
        self.assertIn("no-deadfeed-waiter-hit-unproven", result["reasons"])

    def test_msg_id_one_and_standalone_early_returns_are_api_only(self):
        events = [
            record("rpm_req", ts=1.0, msg_id=1, set="slp",
                   rsc_type="smpa", rsc_id=3),
            record("sleep_set", ts=1.05, msg_id=1, rsc_type="smpa",
                   rsc_id=3),
        ] + wait_pair(msg_id=1, call_id="sleep-wait", enter_ts=1.1,
                      ret_ts=1.2)
        result = classify(events)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("msg-id-1-early-return-no-waiter", result["reasons"])

        result = classify(normal_success(), standalone=True)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("standalone-early-return-no-waiter", result["reasons"])

    def test_unpaired_return_cannot_borrow_active_send_msg_id(self):
        events = active_base() + [
            record("wait_ret", ts=1.3, call_id="orphan", ret=0, pid=100,
                   cpu=2),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-wait-entry-pair", result["reasons"])

        # Even a return annotated with msg_id is insufficient when call_id is
        # absent: the return event itself cannot establish the association.
        events = normal_success()
        ret = next(e for e in events if e["kind"] == "wait_ret")
        ret.pop("call_id")
        ret["msg_id"] = 7
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-wait-return-pair", result["reasons"])

    def test_cross_boot_and_missing_capture_context_are_unknown(self):
        events = normal_success()
        events[0]["boot_id"] = "boot-A"
        events[1]["boot_id"] = "boot-A"
        for event in events[2:]:
            event["boot_id"] = "boot-B"
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("mixed-boot-id", result["reasons"])

        events = normal_success()
        del events[0]["boot_id"]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-or-invalid-boot-id", result["reasons"])

        # No implicit/default capture window is allowed for proof.
        result = judge.classify(normal_success(), allow_synthetic=True,
                                trace_clock="global", lost_events=0,
                                overrun=False)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-or-invalid-capture-window", result["reasons"])

    def test_invalid_msg_ids_never_prove(self):
        result = classify(normal_success(msg_id=0))
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("msg-id-0-is-invalid", result["reasons"])

        for bad_id in (-1, 0x100000000):
            result = classify(normal_success(msg_id=bad_id))
            self.assertEqual(result["outcome"], judge.UNKNOWN)
            self.assertIn("invalid-active-msg-id", result["reasons"])

        # The largest valid uint32 id is not rejected by range checking.
        result = classify(normal_success(msg_id=0xFFFFFFFF))
        self.assertEqual(result["outcome"], judge.PROVEN)

    def test_missing_waiter_pid_breaks_proof(self):
        events = normal_success()
        for event in events:
            event.pop("pid", None)
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-waiter-task-pid", result["reasons"])

        events = normal_success()
        ret = next(e for e in events if e["kind"] == "wait_ret")
        ret["pid"] = 999
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("wait-entry-return-pid-mismatch", result["reasons"])

    def test_no_waiter_and_noack_deadbeef_are_not_success(self):
        events = active_base()
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertFalse(result["ack_matched"])

        events = active_base() + wait_pair() + [
            record("ack_recvd", ts=1.2, msg_id=7, errno=DEADBEEF, ctx=0),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertFalse(result["ack_matched"])
        self.assertIn("deadbeef-ack-with-waiter-ambiguous", result["reasons"])

        events = active_base() + wait_pair() + [
            record("ack_recvd", ts=1.2, msg_id=7, errno=DEADBEEF, ctx=0,
                   no_waiter=True),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertFalse(result["ack_matched"])

    def test_sleep_buffering_is_never_active_success(self):
        events = [
            record("rpm_req", ts=1.0, msg_id=7, set="slp",
                   rsc_type="smpa", rsc_id=3,
                   kvps=[{"key": "swen", "nbytes": 4, "value": 0}]),
            record("sleep_set", ts=1.05, msg_id=7, rsc_type="smpa",
                   rsc_id=3),
            record("send_sleep_set", ts=1.1, msg_id=7, rsc_type="smpa",
                   rsc_id=3),
        ] + wait_pair(msg_id=1, call_id="sleep-wait", enter_ts=1.12,
                      ret_ts=1.2)
        result = classify(events)
        self.assertNotEqual(result["outcome"], judge.PROVEN)
        self.assertTrue(result["sleep_buffered"])
        self.assertIn("sleep-buffer-or-flush-not-active-success",
                      result["reasons"])

    def test_nack_and_negative_return_are_failed_not_success(self):
        events = active_base() + wait_pair(ret=-22, call_id="call-neg") + [
            record("ack_recvd", ts=1.2, msg_id=7, errno=DEADFEED, ctx=0,
                   pid=100, cpu=2),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.FAILED)
        self.assertEqual(result["actual_errno"], -22)
        self.assertFalse(result["ack_matched"])

        failed_log = active_base() + [
            record("send_failed", ts=1.2, msg_id=7, ret=-22),
        ]
        result = classify(failed_log)
        self.assertEqual(result["outcome"], judge.FAILED)
        self.assertIn("msm-rpm-send-failed-log", result["reasons"])

    def test_mismatched_ids_or_resources_are_unknown(self):
        events = active_base() + wait_pair(msg_id=8, call_id="call-8") + [
            record("ack_recvd", ts=1.2, msg_id=8, errno=DEADFEED, ctx=0),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)

        events = normal_success()
        ack = next(e for e in events if e["kind"] == "ack_recvd")
        ack["pid"] = 999
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("deadfeed-waiter-pid-mismatch", result["reasons"])

        events = active_base()
        events[0]["rsc_type"] = "clka"
        events[0]["rsc_id"] = 5
        events += [e for e in normal_success()
                   if e["kind"] in ("wait_enter", "ack_recvd", "wait_ret")]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("rpm-req-send-rsc_type-mismatch", result["reasons"])

    def test_lost_duplicate_late_events_are_rejected(self):
        result = classify(normal_success(), lost_events=1)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("lost-or-overrun-events", result["reasons"])

        events = normal_success()
        events.append(record("ack_recvd", ts=1.21, msg_id=7,
                             errno=DEADFEED, ctx=0, pid=100, cpu=4))
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("duplicate-deadfeed-ambiguous", result["reasons"])

        events = normal_success()
        events.append(record("wait_ret", ts=1.4, call_id="call-7", ret=0,
                             pid=100, cpu=4))
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("duplicate-wait-call-ambiguous", result["reasons"])

        # Late ACK: DEADFEED after the paired wait return.
        events = normal_success()
        for event in events:
            if event["kind"] == "ack_recvd":
                event["ts"] = 1.4
            if event["kind"] == "wait_ret":
                event["ts"] = 1.3
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("deadfeed-outside-wait-call-window", result["reasons"])

    def test_concurrent_requests_are_ambiguous(self):
        events = active_base(msg_id=7) + active_base(msg_id=8)
        events += wait_pair(msg_id=7) + [
            record("ack_recvd", ts=1.2, msg_id=7, errno=DEADFEED, ctx=0,
                   pid=100, cpu=2),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("multiple-active-msg-ids-ambiguous", result["reasons"])

    def test_noirq_requires_process_ack_proof(self):
        events = active_base() + wait_pair(path="noirq", call_id="call-noirq")
        result = classify(events)
        self.assertEqual(result["outcome"], judge.API_ONLY)
        self.assertIn("noirq-ret0-without-process-ack-proof",
                      result["reasons"])

        events = active_base() + wait_pair(path="noirq",
                                           call_id="call-noirq") + [
            record("process_ack", ts=1.2, msg_id=7, errno=0),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertTrue(result["ack_matched"])

        events = active_base() + wait_pair(path="noirq", ret=-22,
                                           call_id="call-noirq-neg") + [
            record("process_ack", ts=1.2, msg_id=7, errno=-22),
        ]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.FAILED)

    def test_synthetic_mixed_unmarked_and_consumer_attribution(self):
        events = normal_success()
        events[0]["source"] = "captured"
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("mixed-captured-and-synthetic",
                      " ".join(result["reasons"]))

        events = normal_success()
        del events[0]["source"]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-or-invalid-source", result["reasons"])

        events = [e for e in normal_success() if e["kind"] != "regulator"]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

    def test_ack_evidence_and_consumer_window_are_separate(self):
        events = normal_success()
        regulator = next(e for e in events if e["kind"] == "regulator")
        regulator["ts"] = 1000.0
        result = classify(events, window=(0.9, 1.4))
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

        # A tiny amount outside the explicit window is already outside; there
        # is no fixed grace period.
        events = normal_success()
        regulator = next(e for e in events if e["kind"] == "regulator")
        regulator["ts"] = 1.4000001
        result = classify(events, window=(0.9, 1.4))
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

    def test_noack_and_invalid_inputs_never_succeed(self):
        events = normal_success()
        sends = [e for e in events if e["kind"] == "send_active_set"]
        sends[0]["noack"] = True
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("noack-request-has-no-waiter", result["reasons"])

        result = judge.classify("not-a-list", allow_synthetic=True,
                                window=WINDOW)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertEqual(result["evidence_kind"], "invalid")
        self.assertIn("events-must-be-list-of-objects", result["reasons"])

        events = normal_success()
        events.append("bad-record")
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertEqual(result["evidence_kind"], "invalid")

        result = classify(normal_success(), lost_events=-1)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("invalid-lost-events-count", result["reasons"])

    def test_consumer_attribution_rejects_wrong_resource_and_shared_use(self):
        events = normal_success()
        for event in events:
            if event["kind"] == "regulator":
                event["name"] = "pm8998_s4"
        result = classify(events)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

        events = normal_success()
        for event in events:
            if event["kind"] in ("rpm_req", "send_active_set"):
                event["rsc_type"] = "clka"
                event["rsc_id"] = 5
        result = classify(events)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "unattributed")

        events = normal_success()
        events.append(record("regulator", ts=1.06, name="pm8998_s3",
                             consumer="camera", comm="camera@1.0",
                             use_count=2))
        result = classify(events)
        self.assertEqual(result["outcome"], judge.PROVEN)
        self.assertEqual(result["consumer"], "shared-ambiguous")

    def test_capture_clock_and_loss_metadata_are_required(self):
        result = classify(normal_success(), trace_clock=None)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-trace-clock", result["reasons"])

        result = classify(normal_success(), trace_clock="local")
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("incomparable-trace-clock", result["reasons"])

        events = normal_success()
        del events[0]["clock"]
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-event-clock", result["reasons"])

        events = normal_success()
        events[0]["clock"] = "dmesg"
        result = classify(events)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("mixed-or-mismatched-event-clock", result["reasons"])

        result = classify(normal_success(), lost_events=None)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-lost-events-count", result["reasons"])

        for bad in (-1, "bad"):
            result = classify(normal_success(), lost_events=bad)
            self.assertEqual(result["outcome"], judge.UNKNOWN)
            self.assertIn("invalid-lost-events-count", result["reasons"])

        result = classify(normal_success(), lost_events=1)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("lost-or-overrun-events", result["reasons"])

        result = classify(normal_success(), overrun=None)
        self.assertEqual(result["outcome"], judge.UNKNOWN)
        self.assertIn("missing-overrun-status", result["reasons"])

        for bad in (True, 1):
            result = classify(normal_success(), overrun=bad)
            self.assertEqual(result["outcome"], judge.UNKNOWN)
            self.assertIn("trace-overrun", result["reasons"])

        for bad in (-1, "bad"):
            result = classify(normal_success(), overrun=bad)
            self.assertEqual(result["outcome"], judge.UNKNOWN)
            self.assertIn("invalid-overrun-status", result["reasons"])

        # A complete comparable-clock input still succeeds.  mono is another
        # explicitly comparable trace clock, not a mix with global.
        events = normal_success()
        for event in events:
            event["clock"] = "mono"
        result = classify(events, trace_clock="mono")
        self.assertEqual(result["outcome"], judge.PROVEN)

    def test_nonfinite_timestamps_are_unknown(self):
        for bad_ts in (float("nan"), float("inf"), float("-inf"), None):
            events = normal_success()
            events[0]["ts"] = bad_ts
            result = classify(events)
            self.assertEqual(result["outcome"], judge.UNKNOWN)
            self.assertIn("non-finite-or-missing-event-timestamp",
                          result["reasons"])

    def test_cli_requires_complete_capture_metadata_without_defaults(self):
        payload = {
            "trace_clock": "global",
            "window": list(WINDOW),
            "lost_events": 0,
            "overrun": False,
            "events": normal_success(source="captured"),
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.json"

            path.write_text(json.dumps(payload), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = judge.main([str(path)])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue())["outcome"],
                             judge.PROVEN)

            for field, reason in (
                ("trace_clock", "missing-trace-clock"),
                ("lost_events", "missing-lost-events-count"),
                ("overrun", "missing-overrun-status"),
            ):
                incomplete = json.loads(json.dumps(payload))
                del incomplete[field]
                path.write_text(json.dumps(incomplete), encoding="utf-8")
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = judge.main([str(path)])
                self.assertEqual(rc, 0)
                result = json.loads(out.getvalue())
                self.assertEqual(result["outcome"], judge.UNKNOWN)
                self.assertIn(reason, result["reasons"])

    def test_tool_has_no_device_or_subprocess_path(self):
        source = MODULE.read_text(encoding="utf-8")
        for forbidden in ("import subprocess", "import socket", "import ctypes",
                          "os.system", "subprocess.", "fastboot", "adb ",
                          "/dev/mem", "write_text", "open("):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
