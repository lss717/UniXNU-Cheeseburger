#!/usr/bin/env python3
"""Offline judge for RPM-SMD trace/serial evidence around BT power votes.

This tool never touches a device.  It consumes a JSON event list whose records
are explicitly marked "source": "captured" or "synthetic" and classifies one
candidate RPM transaction into:

  proven_ack_success  waiter definitely hit + matched ACK success proven
  api_success_only    wait API returned 0 without proof of a waiter/ACK
  failed              matched waiter returned negative errno / NACK
  unknown             anything not uniquely proven (no waiter, noack, sleep,
                      duplicate/late/mismatched events, lost trace, ...)

Only the two explicit success classes distinguish "proven" from "API-only".
Synthetic records are never treated as captured evidence unless the caller
explicitly passes allow_synthetic=True (for host regression only), and the
result always records evidence_kind.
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


def classify(events: list[dict[str, Any]], *,
             allow_synthetic: bool = False,
             lost_events: int = 0,
             standalone: bool = False) -> dict[str, Any]:
    """Classify one candidate transaction (events may contain many msg_ids)."""
    if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
        return {
            "outcome": UNKNOWN,
            "evidence_kind": "invalid",
            "msg_id": None,
            "resource": None,
            "set": None,
            "consumer": "unattributed",
            "ack_matched": False,
            "waiter_hit": False,
            "actual_errno": None,
            "sleep_buffered": False,
            "reasons": ["events-must-be-list-of-objects"],
        }
    records = [dict(e) for e in events]
    # Consider only RPM/regulator relevant records for source marking; consumer
    # attribution events are included too because they are evidence.
    kind, source_problem = _source_kind(records)
    result: dict[str, Any] = {
        "outcome": UNKNOWN,
        "evidence_kind": kind,
        "msg_id": None,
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

    if source_problem is not None:
        result["reasons"].append(source_problem)
        return finish()
    if kind == "synthetic" and not allow_synthetic:
        result["reasons"].append("synthetic-not-captured")
        return finish()
    if kind == "mixed":
        result["reasons"].append("mixed-captured-and-synthetic-not-allowed")
        return finish()
    known_lost = _as_int(lost_events)
    if known_lost is None or known_lost < 0:
        result["reasons"].append("invalid-lost-events-count")
        return finish()
    if known_lost > 0:
        result["reasons"].append("lost-or-overrun-events")
        return finish()

    # Group by msg_id; ignore events without a usable msg_id for the core
    # proof (they cannot be uniquely paired).
    sends = [e for e in records if e.get("kind") == "send_active_set"]
    sends_sleep = [e for e in records if e.get("kind") in
                   ("send_sleep_set", "sleep_set")]
    rpm_reqs = [e for e in records if e.get("kind") == "rpm_req"]
    waits = [e for e in records if e.get("kind") == "wait_ret"]
    acks = [e for e in records if e.get("kind") == "ack_recvd"]
    process_acks = [e for e in records if e.get("kind") == "process_ack"]
    failures = [e for e in records if e.get("kind") == "send_failed"]
    power_events = [e for e in records
                    if e.get("kind") in ("regulator", "clock")]

    # Pick the transaction msg_id: require a unique active send.  If there is
    # no active send, look at wait events to report early-only cases.
    active_msg_ids = {_as_int(e.get("msg_id")) for e in sends}
    active_msg_ids.discard(None)
    if len(active_msg_ids) == 1:
        msg_id = next(iter(active_msg_ids))
    elif len(active_msg_ids) == 0:
        wait_ids = {_as_int(e.get("msg_id")) for e in waits}
        wait_ids.discard(None)
        msg_id = next(iter(wait_ids)) if len(wait_ids) == 1 else None
    else:
        result["reasons"].append("multiple-active-msg-ids-ambiguous")
        return finish()
    result["msg_id"] = msg_id

    # Sleep-only paths can never prove an active RPM success.
    if sends_sleep:
        result["sleep_buffered"] = True
        result["reasons"].append("sleep-buffer-or-flush-not-active-success")
        # Sleep events can never establish active success.  Continue only so an
        # early-return or api-only classification can be reported precisely.

    if msg_id is None:
        result["reasons"].append("missing-unique-active-msg-id")
        return finish()
    if msg_id == 1:
        result["reasons"].append("msg-id-1-early-return-no-waiter")
        if any(_as_int(w.get("ret")) == 0 for w in waits):
            result["outcome"] = API_ONLY
        return finish()
    if standalone:
        result["reasons"].append("standalone-early-return-no-waiter")
        if any(_as_int(w.get("ret")) == 0 for w in waits):
            result["outcome"] = API_ONLY
        return finish()

    this_sends = [e for e in sends if _as_int(e.get("msg_id")) == msg_id]
    this_reqs = [e for e in rpm_reqs if _as_int(e.get("msg_id")) == msg_id]
    this_waits = [e for e in waits if _as_int(e.get("msg_id")) == msg_id]
    this_acks = [e for e in acks if _as_int(e.get("msg_id")) == msg_id]
    this_proc = [e for e in process_acks if _as_int(e.get("msg_id")) == msg_id]
    this_fail = [e for e in failures if _as_int(e.get("msg_id")) in (None, msg_id)]

    # A matching regulator failure is positive failure evidence even when no
    # send_active_set marker exists (for example the buffer write failed).
    if this_fail:
        if any(e.get("set") in (None, "act") for e in this_fail):
            result["outcome"] = FAILED
            result["reasons"].append("msm-rpm-send-failed-log")
            return finish()

    if len(this_sends) != 1:
        result["reasons"].append("send-active-not-unique")
        return finish()
    send = this_sends[0]
    if send.get("set") not in (None, "act") or send.get("active") is False:
        result["reasons"].append("send-not-active")
        return finish()
    if send.get("rsc_type") is not None and send.get("rsc_id") is not None:
        result["resource"] = f"{send.get('rsc_type')}:{send.get('rsc_id')}"
    result["set"] = "active"

    # RPM req pairing: must exist uniquely with same active resource/id when
    # available; when both exist they must agree.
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
        if _as_number(req.get("ts")) is not None and _as_number(send.get("ts")) is not None:
            if _as_number(req.get("ts")) > _as_number(send.get("ts")):
                result["reasons"].append("rpm-req-after-send")
                return finish()
    # If no rpm_req record exists, active send metadata can still be used, but
    # KVP proof is missing; keep going only for API/unknown classification.
    if not this_reqs:
        result["reasons"].append("missing-rpm-req-kvp-record")

    if send.get("noack") is True or send.get("wait_for_ack") is False:
        result["reasons"].append("noack-request-has-no-waiter")
        return finish()

    # 0xDEADBEEF means an ACK without a waiter (or late/duplicate).  If seen for
    # this msg_id, it can never be promoted to proven success.
    deadbeef = [a for a in this_acks
                if _as_int(a.get("errno")) == DEADBEEF or a.get("no_waiter") is True]

    if not this_waits:
        # A wait return with no msg_id cannot be associated with this send.
        unbound_zero = [w for w in waits
                        if _as_int(w.get("msg_id")) is None and
                        _as_int(w.get("ret")) == 0]
        if unbound_zero:
            result["outcome"] = API_ONLY
            result["reasons"].append("wait-ret-without-msg-id")
            return finish()
        # noack or no waiter-return record: a send plus any ACK marker is not
        # proof of an active waitable success.
        result["reasons"].append("no-waiter-return-record")
        if deadbeef:
            result["reasons"].append("deadbeef-no-waiter-not-success")
        return finish()
    if len(this_waits) > 1:
        result["reasons"].append("duplicate-waiter-return-ambiguous")
        return finish()
    wait = this_waits[0]
    ret = _as_int(wait.get("ret"))
    if ret is None:
        result["reasons"].append("wait-ret-missing")
        return finish()
    if wait.get("msg_id") is None:
        if ret == 0:
            result["outcome"] = API_ONLY
            result["reasons"].append("wait-ret-without-msg-id")
        return finish()
    if deadbeef:
        result["reasons"].append("deadbeef-ack-with-waiter-ambiguous")
        return finish()

    # ret < 0 on a non-early msg_id is a matched negative ACK/failure (the
    # early returns are only 0 or -ENOMEM for msg_id 0, already excluded).
    if ret < 0:
        result["outcome"] = FAILED
        result["actual_errno"] = ret
        result["reasons"].append("wait-return-negative-errno")
        return finish()

    # From here ret == 0.  Distinguish normal vs noirq evidence.
    path = str(wait.get("path") or "").lower()
    normal = path in ("normal", "wait_for_ack", "msm_rpm_wait_for_ack")
    noirq = path in ("noirq", "wait_for_ack_noirq",
                     "msm_rpm_wait_for_ack_noirq")
    if not normal and not noirq:
        result["outcome"] = API_ONLY
        result["reasons"].append("wait-path-unknown-or-unspecified")
        return finish()
    if normal and noirq:
        result["reasons"].append("ambiguous-wait-path")
        return finish()

    send_ts = _as_number(send.get("ts"))
    wait_ts = _as_number(wait.get("ts"))
    if send_ts is None or wait_ts is None:
        result["outcome"] = API_ONLY
        result["reasons"].append("missing-timestamp-order")
        return finish()
    if wait_ts < send_ts:
        result["reasons"].append("wait-before-send-ambiguous")
        return finish()

    if normal:
        deadfeed = [a for a in this_acks
                    if _as_int(a.get("errno")) == DEADFEED
                    and _as_int(a.get("ctx", 0)) == 0]
        if len(deadfeed) > 1:
            result["reasons"].append("duplicate-deadfeed-ambiguous")
            return finish()
        if not deadfeed:
            result["outcome"] = API_ONLY
            result["reasons"].append("no-deadfeed-waiter-hit-unproven")
            return finish()
        ack_ts = _as_number(deadfeed[0].get("ts"))
        if ack_ts is None or ack_ts < send_ts or ack_ts > wait_ts:
            result["reasons"].append("deadfeed-outside-send-wait-window")
            return finish()
        if deadfeed[0].get("pid") is not None and wait.get("pid") is not None:
            if deadfeed[0].get("pid") != wait.get("pid"):
                result["reasons"].append("deadfeed-waiter-pid-mismatch")
                return finish()
        if deadfeed[0].get("cpu") is not None and wait.get("cpu") is not None:
            if deadfeed[0].get("cpu") != wait.get("cpu"):
                result["reasons"].append("deadfeed-waiter-cpu-mismatch")
                return finish()
        # Additional process_ack kprobe (if present) must match success and
        # not contradict the waiter return.
        if this_proc:
            if len(this_proc) > 1:
                result["reasons"].append("duplicate-process-ack-ambiguous")
                return finish()
            proc_errno = _as_int(this_proc[0].get("errno"))
            proc_ts = _as_number(this_proc[0].get("ts"))
            if proc_errno is None or proc_errno != 0:
                result["reasons"].append("process-ack-nonzero")
                return finish()
            if proc_ts is not None and (proc_ts < send_ts or proc_ts > wait_ts):
                result["reasons"].append("process-ack-outside-window")
                return finish()
        result["outcome"] = PROVEN
        result["waiter_hit"] = True
        result["ack_matched"] = True
        result["actual_errno"] = 0
        result["reasons"].append("normal-waiter-deadfeed-and-ret0")
        # Consumer attribution (optional, never assumed).
        result["consumer"] = _attribute_bluetooth(power_events,
                                                   result["resource"])
        return finish()

    # noirq path: no DEADFEED trace exists.  A matched ACK requires the
    # process_ack probe to show a matching msg_id with errno 0 (or another
    # captured equivalent explicitly marked process_ack).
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
    if proc_errno != 0:
        result["outcome"] = FAILED
        result["actual_errno"] = proc_errno
        result["reasons"].append("noirq-process-ack-negative-errno")
        return finish()
    if proc_ts < send_ts or proc_ts > wait_ts:
        result["reasons"].append("noirq-process-ack-outside-window")
        return finish()
    if this_acks:
        # Any DEADBEEF/DEADFEED for this msg_id contradicts the noirq model.
        for a in this_acks:
            if _as_int(a.get("errno")) in (DEADBEEF, DEADFEED):
                result["reasons"].append("noirq-unexpected-ack-sentinel")
                return finish()
    result["outcome"] = PROVEN
    result["waiter_hit"] = True
    result["ack_matched"] = True
    result["actual_errno"] = 0
    result["reasons"].append("noirq-waiter-process-ack-and-ret0")
    result["consumer"] = _attribute_bluetooth(power_events,
                                               result["resource"])
    return finish()


def _attribute_bluetooth(events: list[dict[str, Any]],
                         resource: str | None) -> str:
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
                      lost_events=int(data.get("lost_events", 0))
                      if isinstance(data, dict) else 0,
                      standalone=bool(data.get("standalone", False))
                      if isinstance(data, dict) else False)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
