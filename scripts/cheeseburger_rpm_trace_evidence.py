#!/usr/bin/env python3
"""Offline judge for one RPM-SMD trace/serial evidence candidate.

This tool never touches a device.  Every input record must carry
``source="captured"|"synthetic"``, the same non-empty ``boot_id``, a finite
``ts``, and an explicit ``clock``.  Positive proof requires an explicit capture
``window=(start, end)``, an explicit cross-CPU comparable ``trace_clock``
(``global`` or ``mono``), explicit ``lost_events=0`` and ``overrun=False/0``.
There is no implicit tolerance or missing-as-zero default.

A wait kretprobe return has only a call_id and retval.  Its msg_id/path come
only from a unique ``wait_enter`` record sharing that call_id and the same task
pid (common_pid/thread id).  CPU may differ.  A return record's own msg_id is
never used to infer the request.

Results:

  proven_ack_success  same-boot waiter call + matched ACK success proven
  api_success_only    matched wait API returned 0 but ACK success is unproven
  failed              matched negative return or active failure log
  unknown             everything else (missing context, no waiter, noack,
                      sleep, invalid/duplicate/late/out-of-window evidence)

Synthetic records are rejected unless allow_synthetic=True (host regression
only), and the result always records evidence_kind plus the boot/window/call
context used.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

PROVEN = "proven_ack_success"
API_ONLY = "api_success_only"
FAILED = "failed"
UNKNOWN = "unknown"

DEADBEEF = 0xDEADBEEF
DEADFEED = 0xDEADFEED

VALID_SOURCES = {"captured", "synthetic"}
COMPARABLE_TRACE_CLOCKS = {"global", "mono"}


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def _as_number(value: Any) -> float | int | None:
    """Return a finite numeric timestamp (or numeric string) when possible."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return None
        return number if math.isfinite(number) else None
    return None


def _source_kind(records: list[dict[str, Any]]) -> tuple[str, str | None]:
    sources: set[str] = set()
    for record in records:
        source = record.get("source")
        if source not in VALID_SOURCES:
            return "unmarked", "missing-or-invalid-source"
        sources.add(source)
    if not sources:
        return "unmarked", "no-records"
    if sources == {"captured"}:
        return "captured", None
    if sources == {"synthetic"}:
        return "synthetic", None
    return "mixed", "mixed-captured-and-synthetic"


def _valid_uint32(value: Any) -> int | None:
    number = _as_int(value)
    if number is None or number < 0 or number > 0xFFFFFFFF:
        return None
    return number


def _valid_positive_int(value: Any) -> int | None:
    number = _as_int(value)
    if number is None or number <= 0:
        return None
    return number


def _valid_call_id(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    text = str(value).strip()
    return text or None


def _normalize_clock(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    return text or None


def _valid_boot_id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _parse_window(window: Any) -> tuple[float | int, float | int] | None:
    if not isinstance(window, (list, tuple)) or len(window) != 2:
        return None
    start = _as_number(window[0])
    end = _as_number(window[1])
    if start is None or end is None or start >= end:
        return None
    return (start, end)


def _in_window(value: Any, window: tuple[float | int, float | int]) -> bool:
    timestamp = _as_number(value)
    return (timestamp is not None and
            window[0] <= timestamp <= window[1])


def classify(events: list[dict[str, Any]], *,
             allow_synthetic: bool = False,
             lost_events: int | None = None,
             overrun: bool | int | None = None,
             trace_clock: str | None = None,
             standalone: bool = False,
             window: tuple[float | int, float | int] | None = None) -> dict[str, Any]:
    """Classify one candidate RPM transaction from boot-bound trace records.

    Proof requires an explicit capture window and a single boot_id shared by
    every record.  A kretprobe return event is matched to its msg_id only via
    an explicit wait_enter call_id; the return event's own msg_id is never used
    as evidence.  The wait entry and return must have the same task pid; CPU
    equality is not required because a waiting task may migrate CPUs.
    """
    result: dict[str, Any] = {
        "outcome": UNKNOWN,
        "evidence_kind": "invalid",
        "boot_id": None,
        "capture_window": None,
        "trace_clock": None,
        "lost_events": None,
        "overrun": None,
        "msg_id": None,
        "waiter_call_id": None,
        "resource": None,
        "set": None,
        "consumer": "unattributed",
        "ack_matched": False,
        "waiter_hit": False,
        "actual_errno": None,
        "sleep_buffered": False,
        "reasons": [],
    }

    def finish() -> dict[str, Any]:
        return result

    if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
        result["reasons"].append("events-must-be-list-of-objects")
        return finish()
    records = [dict(e) for e in events]

    kind, source_problem = _source_kind(records)
    result["evidence_kind"] = kind
    if source_problem is not None:
        result["reasons"].append(source_problem)
        return finish()
    if kind == "synthetic" and not allow_synthetic:
        result["reasons"].append("synthetic-not-captured")
        return finish()
    if kind == "mixed":
        result["reasons"].append("mixed-captured-and-synthetic-not-allowed")
        return finish()

    boot_ids: set[str] = set()
    for record in records:
        boot_id = _valid_boot_id(record.get("boot_id"))
        if boot_id is None:
            result["reasons"].append("missing-or-invalid-boot-id")
            return finish()
        boot_ids.add(boot_id)
    if len(boot_ids) != 1:
        result["reasons"].append("mixed-boot-id")
        return finish()
    result["boot_id"] = next(iter(boot_ids))

    capture_window = _parse_window(window)
    if capture_window is None:
        result["reasons"].append("missing-or-invalid-capture-window")
        return finish()
    result["capture_window"] = [capture_window[0], capture_window[1]]
    win_start, win_end = capture_window

    clock_text = _normalize_clock(trace_clock)
    if clock_text is None:
        result["reasons"].append("missing-trace-clock")
        return finish()
    if clock_text not in COMPARABLE_TRACE_CLOCKS:
        result["reasons"].append("incomparable-trace-clock")
        return finish()
    result["trace_clock"] = clock_text

    for record in records:
        event_clock = _normalize_clock(record.get("clock"))
        if event_clock is None:
            result["reasons"].append("missing-event-clock")
            return finish()
        if event_clock != clock_text:
            result["reasons"].append("mixed-or-mismatched-event-clock")
            return finish()
        if _as_number(record.get("ts")) is None:
            result["reasons"].append("non-finite-or-missing-event-timestamp")
            return finish()

    if lost_events is None:
        result["reasons"].append("missing-lost-events-count")
        return finish()
    known_lost = _as_int(lost_events)
    if known_lost is None or known_lost < 0:
        result["reasons"].append("invalid-lost-events-count")
        return finish()
    if known_lost > 0:
        result["reasons"].append("lost-or-overrun-events")
        return finish()
    result["lost_events"] = known_lost

    if overrun is None:
        result["reasons"].append("missing-overrun-status")
        return finish()
    if isinstance(overrun, bool):
        overrun_count = 1 if overrun else 0
    else:
        overrun_count = _as_int(overrun)
        if overrun_count is None or overrun_count < 0:
            result["reasons"].append("invalid-overrun-status")
            return finish()
    if overrun_count != 0:
        result["reasons"].append("trace-overrun")
        return finish()
    result["overrun"] = 0

    sends = [e for e in records if e.get("kind") == "send_active_set"]
    sends_sleep = [e for e in records
                   if e.get("kind") in ("send_sleep_set", "sleep_set")]
    rpm_reqs = [e for e in records if e.get("kind") == "rpm_req"]
    wait_enters = [e for e in records if e.get("kind") == "wait_enter"]
    wait_rets = [e for e in records if e.get("kind") == "wait_ret"]
    acks = [e for e in records if e.get("kind") == "ack_recvd"]
    process_acks = [e for e in records if e.get("kind") == "process_ack"]
    failures = [e for e in records if e.get("kind") == "send_failed"]
    power_events = [e for e in records
                    if e.get("kind") in ("regulator", "clock")]

    # Candidate transaction id: active sends take precedence; wait_enter is
    # used only for early-return/sleep-style API-only classification.
    raw_send_ids = [_valid_uint32(e.get("msg_id")) for e in sends]
    if any(value is None for value in raw_send_ids):
        result["reasons"].append("invalid-active-msg-id")
        return finish()
    send_ids = set(raw_send_ids)
    if len(send_ids) > 1:
        result["reasons"].append("multiple-active-msg-ids-ambiguous")
        return finish()
    if len(send_ids) == 1:
        msg_id = next(iter(send_ids))
    else:
        raw_wait_ids = [_valid_uint32(e.get("msg_id")) for e in wait_enters
                        if "msg_id" in e]
        if any(value is None for value in raw_wait_ids):
            result["reasons"].append("invalid-wait-msg-id")
            return finish()
        wait_ids = set(raw_wait_ids)
        if len(wait_ids) > 1:
            result["reasons"].append("multiple-wait-msg-ids-ambiguous")
            return finish()
        msg_id = next(iter(wait_ids)) if wait_ids else None
    result["msg_id"] = msg_id
    if msg_id is None:
        result["reasons"].append("missing-unique-active-msg-id")
        return finish()
    if msg_id == 0:
        result["reasons"].append("msg-id-0-is-invalid")
        return finish()

    if sends_sleep:
        result["sleep_buffered"] = True
        result["reasons"].append("sleep-buffer-or-flush-not-active-success")

    # A matching active failure log is positive failure evidence even if no
    # wait_enter/return pair was captured, provided it is in the same boot and
    # capture window.
    early_failures = [e for e in failures
                      if e.get("msg_id") is None or
                      _valid_uint32(e.get("msg_id")) == msg_id]
    for failure in early_failures:
        if (failure.get("set") in (None, "act") and
                _in_window(failure.get("ts"), capture_window)):
            result["outcome"] = FAILED
            result["reasons"].append("msm-rpm-send-failed-log")
            return finish()

    # The return event carries no msg_id.  Pair it strictly through a unique
    # wait_enter call_id and the same task pid.  CPU may differ.
    this_enters = [e for e in wait_enters
                   if _valid_uint32(e.get("msg_id")) == msg_id]
    if len(this_enters) != 1:
        result["reasons"].append(
            "missing-wait-entry-pair" if not this_enters
            else "duplicate-wait-entry-ambiguous")
        return finish()
    wait_enter = this_enters[0]
    call_id = _valid_call_id(wait_enter.get("call_id"))
    if call_id is None:
        result["reasons"].append("missing-wait-call-id")
        return finish()
    result["waiter_call_id"] = call_id

    same_call_enters = [e for e in wait_enters
                        if _valid_call_id(e.get("call_id")) == call_id]
    same_call_rets = [e for e in wait_rets
                      if _valid_call_id(e.get("call_id")) == call_id]
    if len(same_call_enters) != 1 or len(same_call_rets) != 1:
        result["reasons"].append(
            "duplicate-wait-call-ambiguous" if same_call_enters and same_call_rets
            else "missing-wait-return-pair")
        return finish()
    wait_ret = same_call_rets[0]

    ret_msg_marker = wait_ret.get("msg_id")
    if ret_msg_marker is not None and _valid_uint32(ret_msg_marker) != msg_id:
        result["reasons"].append("wait-return-msg-id-marker-mismatch")
        return finish()

    enter_ts = _as_number(wait_enter.get("ts"))
    ret_ts = _as_number(wait_ret.get("ts"))
    if enter_ts is None or ret_ts is None:
        result["reasons"].append("missing-wait-enter-or-return-timestamp")
        return finish()
    if not (win_start <= enter_ts <= win_end and
            win_start <= ret_ts <= win_end):
        result["reasons"].append("wait-call-outside-capture-window")
        return finish()
    if ret_ts < enter_ts:
        result["reasons"].append("wait-return-before-wait-entry")
        return finish()

    enter_pid = _valid_positive_int(wait_enter.get("pid"))
    ret_pid = _valid_positive_int(wait_ret.get("pid"))
    if enter_pid is None or ret_pid is None:
        result["reasons"].append("missing-waiter-task-pid")
        return finish()
    if enter_pid != ret_pid:
        result["reasons"].append("wait-entry-return-pid-mismatch")
        return finish()

    ret = _as_int(wait_ret.get("ret"))
    if ret is None:
        result["reasons"].append("wait-ret-missing")
        return finish()

    # Early-return branches can only yield API-only (or an inconsistent input
    # for a nonzero return); they can never prove a waiter/ACK.
    if msg_id == 1:
        result["reasons"].append("msg-id-1-early-return-no-waiter")
        if ret == 0:
            result["outcome"] = API_ONLY
        elif ret < 0:
            result["outcome"] = FAILED
            result["actual_errno"] = ret
        return finish()
    if standalone:
        result["reasons"].append("standalone-early-return-no-waiter")
        if ret == 0:
            result["outcome"] = API_ONLY
        elif ret < 0:
            result["outcome"] = FAILED
            result["actual_errno"] = ret
        return finish()

    this_sends = [e for e in sends if _valid_uint32(e.get("msg_id")) == msg_id]
    this_reqs = [e for e in rpm_reqs if _valid_uint32(e.get("msg_id")) == msg_id]
    this_acks = [e for e in acks if _valid_uint32(e.get("msg_id")) == msg_id]
    this_proc = [e for e in process_acks
                 if _valid_uint32(e.get("msg_id")) == msg_id]
    if len(this_sends) != 1:
        result["reasons"].append("send-active-not-unique")
        return finish()
    send = this_sends[0]
    send_ts = _as_number(send.get("ts"))
    if send_ts is None or not (win_start <= send_ts <= win_end):
        result["reasons"].append("active-send-outside-capture-window")
        return finish()
    if send_ts > enter_ts:
        result["reasons"].append("wait-entry-before-send")
        return finish()
    if send.get("set") not in (None, "act") or send.get("active") is False:
        result["reasons"].append("send-not-active")
        return finish()
    if send.get("noack") is True or send.get("wait_for_ack") is False:
        result["reasons"].append("noack-request-has-no-waiter")
        return finish()
    if send.get("rsc_type") is not None and send.get("rsc_id") is not None:
        result["resource"] = f"{send.get('rsc_type')}:{send.get('rsc_id')}"
    result["set"] = "active"

    if len(this_reqs) > 1:
        result["reasons"].append("duplicate-rpm-req")
        return finish()
    if this_reqs:
        req = this_reqs[0]
        if req.get("set") not in (None, "act"):
            result["reasons"].append("rpm-req-not-active")
            return finish()
        for key in ("rsc_type", "rsc_id"):
            if key in req and key in send and req[key] != send[key]:
                result["reasons"].append(f"rpm-req-send-{key}-mismatch")
                return finish()
        req_ts = _as_number(req.get("ts"))
        if req_ts is None or not (win_start <= req_ts <= win_end):
            result["reasons"].append("rpm-req-outside-capture-window")
            return finish()
        if req_ts > send_ts:
            result["reasons"].append("rpm-req-after-send")
            return finish()
    else:
        result["reasons"].append("missing-rpm-req-kvp-record")

    if ret < 0:
        result["outcome"] = FAILED
        result["actual_errno"] = ret
        result["reasons"].append("wait-return-negative-errno")
        return finish()
    if ret != 0:
        result["reasons"].append("wait-return-not-zero")
        return finish()

    path_text = str(wait_enter.get("path") or "").lower()
    normal = path_text in ("normal", "wait_for_ack", "msm_rpm_wait_for_ack")
    noirq = path_text in ("noirq", "wait_for_ack_noirq",
                          "msm_rpm_wait_for_ack_noirq")
    if not normal and not noirq:
        result["outcome"] = API_ONLY
        result["reasons"].append("wait-path-unknown-or-unspecified")
        return finish()

    deadbeef = [a for a in this_acks
                if _as_int(a.get("errno")) == DEADBEEF or
                a.get("no_waiter") is True]

    if normal:
        deadfeed = [a for a in this_acks
                    if _as_int(a.get("errno")) == DEADFEED
                    and _as_int(a.get("ctx", 0)) == 0]
        if len(deadfeed) > 1:
            result["reasons"].append("duplicate-deadfeed-ambiguous")
            return finish()
        if deadbeef:
            result["reasons"].append("deadbeef-ack-with-waiter-ambiguous")
            return finish()
        if not deadfeed:
            result["outcome"] = API_ONLY
            result["reasons"].append("no-deadfeed-waiter-hit-unproven")
            return finish()
        ack = deadfeed[0]
        ack_ts = _as_number(ack.get("ts"))
        ack_pid = _valid_positive_int(ack.get("pid"))
        if ack_ts is None or ack_pid is None:
            result["reasons"].append("deadfeed-missing-timestamp-or-pid")
            return finish()
        if ack_pid != enter_pid:
            result["reasons"].append("deadfeed-waiter-pid-mismatch")
            return finish()
        if not (enter_ts <= ack_ts <= ret_ts):
            result["reasons"].append("deadfeed-outside-wait-call-window")
            return finish()
        if len(this_proc) > 1:
            result["reasons"].append("duplicate-process-ack-ambiguous")
            return finish()
        if this_proc:
            proc_errno = _as_int(this_proc[0].get("errno"))
            proc_ts = _as_number(this_proc[0].get("ts"))
            if proc_errno is None or proc_ts is None:
                result["reasons"].append("process-ack-missing-fields")
                return finish()
            if proc_errno != 0:
                result["reasons"].append("process-ack-nonzero")
                return finish()
            if not (win_start <= proc_ts <= win_end and
                    send_ts <= proc_ts <= ret_ts):
                result["reasons"].append("process-ack-outside-waiter-window")
                return finish()
        result["outcome"] = PROVEN
        result["waiter_hit"] = True
        result["ack_matched"] = True
        result["actual_errno"] = 0
        result["reasons"].append("normal-waiter-deadfeed-and-ret0")
        result["consumer"] = _attribute_bluetooth(
            power_events, result["resource"], capture_window)
        return finish()

    # noirq path: no DEADFEED is emitted by GLINK.  Match a process_ack probe
    # with errno=0 to the same msg_id and a paired noirq wait return.
    if deadbeef:
        result["reasons"].append("deadbeef-ack-with-waiter-ambiguous")
        return finish()
    for ack in this_acks:
        if _as_int(ack.get("errno")) in (DEADBEEF, DEADFEED):
            result["reasons"].append("noirq-unexpected-ack-sentinel")
            return finish()
    if not this_proc:
        result["outcome"] = API_ONLY
        result["reasons"].append("noirq-ret0-without-process-ack-proof")
        return finish()
    if len(this_proc) > 1:
        result["reasons"].append("duplicate-process-ack-ambiguous")
        return finish()
    proc_errno = _as_int(this_proc[0].get("errno"))
    proc_ts = _as_number(this_proc[0].get("ts"))
    if proc_errno is None or proc_ts is None:
        result["reasons"].append("process-ack-missing-fields")
        return finish()
    if not (win_start <= proc_ts <= win_end and
            send_ts <= proc_ts <= ret_ts):
        result["reasons"].append("noirq-process-ack-outside-waiter-window")
        return finish()
    if proc_errno < 0:
        result["outcome"] = FAILED
        result["actual_errno"] = proc_errno
        result["reasons"].append("noirq-process-ack-negative-errno")
        return finish()
    if proc_errno != 0:
        result["reasons"].append("process-ack-nonzero")
        return finish()
    result["outcome"] = PROVEN
    result["waiter_hit"] = True
    result["ack_matched"] = True
    result["actual_errno"] = 0
    result["reasons"].append("noirq-waiter-process-ack-and-ret0")
    result["consumer"] = _attribute_bluetooth(
        power_events, result["resource"], capture_window)
    return finish()


def _attribute_bluetooth(events: list[dict[str, Any]],
                         resource: str | None,
                         capture_window: tuple[float | int, float | int]) -> str:
    """Return bluetooth only with dedicated, non-shared target evidence.

    A tracepoint for an unrelated resource can never be recycled as BT
    evidence.  Multiple consumers, num_users/use_count > 1, or an explicit
    shared marker produce ``shared-ambiguous`` instead of a BT attribution.
    """
    if resource is None:
        return "unattributed"
    rsc_type, _, rsc_id = resource.partition(":")
    targets = {
        ("smpa", "3"): ("regulator", "pm8998_s3"),
        ("clka", "5"): ("clock", "rf_clk2_pin"),
    }
    target = targets.get((rsc_type.lower(), rsc_id))
    if target is None:
        return "unattributed"
    expected_kind, expected_name = target
    matched: list[dict[str, Any]] = []
    for event in events:
        if not _in_window(event.get("ts"), capture_window):
            continue
        if str(event.get("kind") or "").lower() != expected_kind:
            continue
        name = str(event.get("name") or "").lower()
        if expected_name not in name:
            continue
        matched.append(event)
    if not matched:
        return "unattributed"

    bluetooth_seen = False
    shared = False
    for event in matched:
        consumers = event.get("consumers")
        if consumers is None:
            consumers = [event.get("consumer")]
        elif not isinstance(consumers, list):
            consumers = [consumers]
        for raw in consumers:
            text = str(raw or "").strip().lower()
            if not text:
                continue
            if "bt_wcn3990" in text or "bluetooth" in text:
                bluetooth_seen = True
            else:
                shared = True
        comm = str(event.get("comm") or "").lower()
        if comm and "bluetooth" in comm:
            bluetooth_seen = True
        for key in ("use_count", "num_users"):
            count = _as_int(event.get(key))
            if count is not None and count > 1:
                shared = True
        if event.get("shared") is True:
            shared = True

    if shared:
        return "shared-ambiguous"
    return "bluetooth" if bluetooth_seen else "unattributed"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--allow-synthetic", action="store_true")
    args = parser.parse_args(argv)
    data = json.loads(args.input.read_text(encoding="utf-8"))
    events = data.get("events", data if isinstance(data, list) else [])
    result = classify(events,
                      allow_synthetic=args.allow_synthetic,
                      lost_events=(data.get("lost_events")
                                   if isinstance(data, dict) else None),
                      overrun=(data.get("overrun")
                               if isinstance(data, dict) else None),
                      trace_clock=(data.get("trace_clock")
                                   if isinstance(data, dict) else None),
                      standalone=(bool(data.get("standalone", False))
                                  if isinstance(data, dict) else False),
                      window=(data.get("window")
                              if isinstance(data, dict) else None))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
