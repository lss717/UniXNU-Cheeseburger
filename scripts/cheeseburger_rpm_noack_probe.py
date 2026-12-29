#!/usr/bin/env python3
"""Offline correlator for the passive RPM-SMD NoWait trace patch.

The parser consumes tracefs text emitted by the review patch in
tools/rpm-trace-probe/lineage-9932c9e3-passive-trace.patch.  It treats
synthetic fixtures, captured legacy traces and same-kernel captured probes as
different evidence classes.  Only the last class can be runtime-eligible.
No device access is performed here.
"""
from __future__ import annotations

import argparse
import json
import math
import re
from collections import Counter
from pathlib import Path

ALLOWED_CLOCKS = {"global", "mono"}
PROBE_KINDS = (
    "rpm_smd_wait_add",
    "rpm_smd_send_result",
    "rpm_smd_wait_enter",
    "rpm_smd_wait_return",
    "rpm_smd_ack_process",
    "rpm_smd_glink_rx_filtered",
    "rpm_smd_reg_request",
    "rpm_smd_reg_aggregate",
    "rpm_smd_reg_send",
    "rpm_smd_clk_vote",
)
CONFIRMED_OUTCOMES = {
    "no_wait_ack_success",
    "no_wait_ack_failure",
    "wait_ack_success",
    "wait_ack_failure",
}

TRACE_LINE = re.compile(
    r"^\s*(\S+)-(\d+)\s+\[(\d+)\]\s+\S+\s+"
    r"([0-9]+\.[0-9]+):\s+([^:]+):\s*(.*)$"
)
PATTERNS = {
    "rpm_smd_wait_add": re.compile(
        r"msg_id:(\d+)\s+delete_on_ack:(\d+)\s+rc:(-?\d+)"
    ),
    "rpm_smd_send_result": re.compile(
        r"msg_id:(\d+)\s+msg_size:(\d+)\s+ret:(-?\d+)"
        r"\s+set:(\d+)\s+noirq:(\d+)\s+noack:(\d+)"
    ),
    "rpm_smd_wait_enter": re.compile(
        r"call_id:(\d+)\s+msg_id:(\d+)\s+noirq:(\d+)"
        r"\s+standalone:(\d+)\s+comm:(.*)$"
    ),
    "rpm_smd_wait_return": re.compile(
        r"call_id:(\d+)\s+msg_id:(\d+)\s+rc:(-?\d+)\s+path:(\d+)"
        r"\s+noirq:(\d+)\s+pre_acked:(\d+)\s+comm:(.*)$"
    ),
    "rpm_smd_ack_process": re.compile(
        r"msg_id:(\d+)\s+err:(-?\d+)\s+had_entry:(\d+)"
        r"\s+matched:(\d+)\s+delete_on_ack:(\d+)\s+deleted:(\d+)"
        r"\s+already_acked:(\d+)"
    ),
    "rpm_smd_glink_rx_filtered": re.compile(
        r"msg_id:(\d+)\s+err:(-?\d+)"
    ),
    "rpm_smd_reg_request": re.compile(
        r"seq:(\d+)\s+name:(\S+)\s+comm:(.*?)\s+pid:(\d+)"
        r"\s+rtype:0x([0-9a-fA-F]+)\s+rid:(\d+)"
        r"\s+modified:0x([0-9a-fA-F]+)\s+enable:(\d+)"
        r"\s+voltage:(\d+)\s+current:(\d+)\s+pcen:(\d+)"
        r"\s+pcmd:(\d+)\s+pcv1:(\d+)\s+bobm:(\d+)"
    ),
    "rpm_smd_reg_aggregate": re.compile(
        r"seq:(\d+)\s+name:(\S+)\s+rtype:0x([0-9a-fA-F]+)"
        r"\s+rid:(\d+)\s+send_a:(\d+)\s+send_s:(\d+)"
        r"\s+mod_a:0x([0-9a-fA-F]+)\s+mod_s:0x([0-9a-fA-F]+)"
        r"\s+wack_a:(\d+)\s+wack_s:(\d+)\s+slp_sent:(\d+)"
        r"\s+before:e(\d+) v(\d+) c(\d+) pe(\d+) pm(\d+) pv1_(\d+)"
        r"\s+after:e(\d+) v(\d+) c(\d+) pe(\d+) pm(\d+) pv1_(\d+)"
    ),
    "rpm_smd_reg_send": re.compile(
        r"seq:(\d+)\s+set:(\d+)\s+noirq:(\d+)\s+noack:(\d+)"
        r"\s+wait_ack:(\d+)\s+msg_id:(\d+)\s+rc:(-?\d+)"
    ),
    "rpm_smd_clk_vote": re.compile(
        r"seq:(\d+)\s+name:(\S+)\s+comm:(.*?)\s+pid:(\d+)"
        r"\s+rtype:0x([0-9a-fA-F]+)\s+rid:(\d+)\s+ctx:(\d+)"
        r"\s+value:(\d+)\s+prev:(\d+)\s+msg_id:(\d+)"
        r"\s+rc:(-?\d+)\s+dedup:(\d+)\s+noirq:(\d+)"
    ),
}
# Backward-compatible old-format patterns are recognised but never upgraded:
# they lack the wait call_id / comm pairing required for a proven outcome.
OLD_PATTERNS = {
    "rpm_smd_wait_return": re.compile(
        r"msg_id:(\d+)\s+rc:(-?\d+)\s+path:(\d+)\s+noirq:(\d+)"
    ),
    "rpm_smd_ack_process": re.compile(
        r"msg_id:(\d+)\s+err:(-?\d+)\s+had_entry:(\d+)"
        r"\s+matched:(\d+)\s+delete_on_ack:(\d+)\s+deleted:(\d+)"
    ),
}

def _field_bool(value: object) -> bool:
    return value is True or value == 1 or value == "1"


def parse_trace_text(text: str) -> list[dict]:
    events: list[dict] = []
    for line in text.splitlines():
        m = TRACE_LINE.match(line)
        if not m:
            continue
        comm, pid, cpu, ts, event, rest = m.groups()
        item = {
            "comm": comm,
            "pid": int(pid),
            "cpu": int(cpu),
            "ts": float(ts),
            "event": event,
            "rest": rest,
            "call_evidence": "captured_legacy" if event in (
                "rpm_smd_send_active_set", "rpm_smd_ack_recvd"
            ) else "captured_probe",
        }
        pm = PATTERNS.get(event)
        if pm:
            g = pm.match(rest)
            if not g:
                item["parse_error"] = "probe printk format mismatch"
            elif event == "rpm_smd_wait_add":
                item.update(msg_id=int(g.group(1)),
                            delete_on_ack=_field_bool(int(g.group(2))),
                            rc=int(g.group(3)), kind="wait_add")
            elif event == "rpm_smd_send_result":
                item.update(msg_id=int(g.group(1)),
                            msg_size=int(g.group(2)), ret=int(g.group(3)),
                            set=int(g.group(4)), noirq=_field_bool(int(g.group(5))),
                            noack=_field_bool(int(g.group(6))),
                            kind="send_result")
            elif event == "rpm_smd_wait_enter":
                item.update(call_id=int(g.group(1)), msg_id=int(g.group(2)),
                            noirq=_field_bool(int(g.group(3))),
                            standalone=_field_bool(int(g.group(4))),
                            comm_ev=g.group(5).strip(), kind="wait_enter")
            elif event == "rpm_smd_wait_return":
                item.update(call_id=int(g.group(1)), msg_id=int(g.group(2)),
                            wait_rc=int(g.group(3)), path=int(g.group(4)),
                            noirq=_field_bool(int(g.group(5))),
                            pre_acked=_field_bool(int(g.group(6))),
                            comm_ev=g.group(7).strip(), kind="wait_return")
            elif event == "rpm_smd_ack_process":
                item.update(msg_id=int(g.group(1)), err=int(g.group(2)),
                            had_entry=_field_bool(int(g.group(3))),
                            matched=_field_bool(int(g.group(4))),
                            delete_on_ack=_field_bool(int(g.group(5))),
                            deleted=_field_bool(int(g.group(6))),
                            already_acked=_field_bool(int(g.group(7))),
                            kind="ack_process")
            elif event == "rpm_smd_glink_rx_filtered":
                item.update(msg_id=int(g.group(1)), err=int(g.group(2)),
                            kind="glink_filtered")
            elif event == "rpm_smd_reg_request":
                item.update(seq=int(g.group(1)), name=g.group(2),
                            comm_ev=g.group(3).strip(), pid_ev=int(g.group(4)),
                            res_type=int(g.group(5), 16), res_id=int(g.group(6)),
                            modified_mask=int(g.group(7), 16),
                            enable=int(g.group(8)), voltage=int(g.group(9)),
                            current=int(g.group(10)), pin_enable=int(g.group(11)),
                            pin_mode=int(g.group(12)), pin_v1=int(g.group(13)),
                            mode_bob=int(g.group(14)), kind="reg_request")
            elif event == "rpm_smd_reg_aggregate":
                item.update(seq=int(g.group(1)), name=g.group(2),
                            res_type=int(g.group(3), 16), res_id=int(g.group(4)),
                            send_active=_field_bool(int(g.group(5))),
                            send_sleep=_field_bool(int(g.group(6))),
                            modified_active=int(g.group(7), 16),
                            modified_sleep=int(g.group(8), 16),
                            wait_ack_active=_field_bool(int(g.group(9))),
                            wait_ack_sleep=_field_bool(int(g.group(10))),
                            sleep_request_sent=_field_bool(int(g.group(11))),
                            before={"enable": int(g.group(12)),
                                    "voltage": int(g.group(13)),
                                    "current": int(g.group(14)),
                                    "pin_enable": int(g.group(15)),
                                    "pin_mode": int(g.group(16)),
                                    "pin_v1": int(g.group(17))},
                            after={"enable": int(g.group(18)),
                                   "voltage": int(g.group(19)),
                                   "current": int(g.group(20)),
                                   "pin_enable": int(g.group(21)),
                                   "pin_mode": int(g.group(22)),
                                   "pin_v1": int(g.group(23))},
                            kind="reg_aggregate")
            elif event == "rpm_smd_reg_send":
                item.update(seq=int(g.group(1)), set=int(g.group(2)),
                            noirq=_field_bool(int(g.group(3))),
                            noack=_field_bool(int(g.group(4))),
                            wait_ack=_field_bool(int(g.group(5))),
                            msg_id=int(g.group(6)), rc=int(g.group(7)),
                            kind="reg_send")
            elif event == "rpm_smd_clk_vote":
                item.update(seq=int(g.group(1)), name=g.group(2),
                            comm_ev=g.group(3).strip(), pid_ev=int(g.group(4)),
                            res_type=int(g.group(5), 16), res_id=int(g.group(6)),
                            context=int(g.group(7)), value=int(g.group(8)),
                            prev_value=int(g.group(9)), msg_id=int(g.group(10)),
                            rc=int(g.group(11)),
                            dedup=_field_bool(int(g.group(12))),
                            noirq=_field_bool(int(g.group(13))),
                            kind="clk_vote")
        else:
            opm = OLD_PATTERNS.get(event)
            if opm:
                g = opm.match(rest)
                if g:
                    item["format_version"] = "v1_old_no_call_id"
                    if event == "rpm_smd_wait_return":
                        item.update(msg_id=int(g.group(1)), wait_rc=int(g.group(2)),
                                    path=int(g.group(3)),
                                    noirq=_field_bool(int(g.group(4))),
                                    kind="wait_return")
                    elif event == "rpm_smd_ack_process":
                        item.update(msg_id=int(g.group(1)), err=int(g.group(2)),
                                    had_entry=_field_bool(int(g.group(3))),
                                    matched=_field_bool(int(g.group(4))),
                                    delete_on_ack=_field_bool(int(g.group(5))),
                                    deleted=_field_bool(int(g.group(6))),
                                    already_acked=False, kind="ack_process")
            elif event == "tracing_mark_write":
                item.update(kind="marker", marker=rest.strip())
            elif event == "rpm_smd_send_active_set":
                mm = re.search(r"msg_id:(\d+)", rest)
                if mm:
                    item.update(msg_id=int(mm.group(1)), kind="legacy_send")
            elif event == "rpm_smd_ack_recvd":
                mm = re.search(r"msg_id:(\d+)", rest)
                if mm:
                    item.update(msg_id=int(mm.group(1)), kind="legacy_ack")
        events.append(item)
    return events

def parse_stats_text(text: str, expected_blocks: int = 8) -> dict:
    pattern = re.compile(
        r"entries:\s*(\d+)\s*\noverrun:\s*(\d+)\s*\n"
        r"commit overrun:\s*(\d+)\s*\nbytes:\s*(\d+)\s*\n"
        r"oldest event ts:\s*[0-9.]+\s*\nnow ts:\s*[0-9.]+\s*\n"
        r"dropped events:\s*(\d+)\s*\nread events:\s*(\d+)"
    )
    result = {
        "present": bool(text.strip()),
        "parse_ok": False,
        "blocks": 0,
        "expected_blocks": expected_blocks,
        "complete": False,
        "parse_error": None,
        "entries": 0,
        "overrun": 0,
        "commit_overrun": 0,
        "dropped_events": 0,
        "read_events": 0,
        "lost_events": 0,
    }
    if not text.strip():
        result["parse_error"] = "empty"
        return result
    matches = list(pattern.finditer(text))
    if not matches:
        result["parse_error"] = "no-complete-cpu-stats-block"
        return result
    norm_text = re.sub(r"\s+", "", text)
    norm_matched = re.sub(r"\s+", "", "".join(m.group(0) for m in matches))
    result["blocks"] = len(matches)
    if norm_text != norm_matched:
        result["parse_error"] = "unparsed-stats-content"
        return result
    for m in matches:
        result["entries"] += int(m.group(1))
        result["overrun"] += int(m.group(2))
        result["commit_overrun"] += int(m.group(3))
        result["dropped_events"] += int(m.group(5))
        result["read_events"] += int(m.group(6))
    result["lost_events"] = (result["overrun"] + result["commit_overrun"] +
                             result["dropped_events"])
    result["parse_ok"] = True
    result["complete"] = (
        expected_blocks > 0 and result["blocks"] == expected_blocks
    )
    return result


def active_clock_from_text(text: str) -> str | None:
    for line in text.splitlines():
        m = re.search(r"\[([A-Za-z0-9_]+)\]", line)
        if m:
            return m.group(1)
    return None


def capture_window_from_markers(events: list[dict]) -> list[float] | None:
    markers = {e.get("marker"): e["ts"] for e in events
               if e.get("kind") == "marker"}
    if "CAPTURE_BEGIN" in markers and "CAPTURE_END" in markers:
        return [markers["CAPTURE_BEGIN"], markers["CAPTURE_END"]]
    return None


def _capture_checks(metadata: dict, events: list[dict]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    boot_id = metadata.get("boot_id")
    if not isinstance(boot_id, str) or not boot_id:
        reasons.append("missing-boot-id")
    clock = metadata.get("trace_clock")
    if clock not in ALLOWED_CLOCKS:
        reasons.append("incomparable-trace-clock")
    window = metadata.get("window")
    if not (isinstance(window, list) and len(window) == 2 and
            all(isinstance(v, (int, float)) and math.isfinite(v) for v in window) and
            window[0] <= window[1]):
        reasons.append("missing-or-invalid-window")
        window = None
    expected_cpus = metadata.get("expected_cpus")
    if type(expected_cpus) is not int or expected_cpus <= 0:
        reasons.append("missing-or-invalid-expected-cpu-count")
    if metadata.get("stats_present") is not True:
        reasons.append("missing-cpu-stats")
    if metadata.get("stats_parse_ok") is not True:
        reasons.append("unparsed-or-empty-cpu-stats")
    stats_blocks = metadata.get("stats_cpu_blocks")
    if type(stats_blocks) is not int or stats_blocks < 0:
        reasons.append("invalid-cpu-stats-block-count")
    elif type(expected_cpus) is int and stats_blocks != expected_cpus:
        reasons.append("incomplete-cpu-stats")
    stats_lost = metadata.get("stats_lost_events")
    if type(stats_lost) is not int or stats_lost < 0:
        reasons.append("missing-or-invalid-stats-lost-events")
    elif stats_lost != 0:
        reasons.append("nonzero-lost-events")
    stats_overrun = metadata.get("stats_overrun")
    if stats_overrun is not True and stats_overrun is not False and type(stats_overrun) is not int:
        reasons.append("missing-or-invalid-stats-overrun")
    elif bool(stats_overrun):
        reasons.append("trace-overrun")
    declared_lost = metadata.get("declared_lost_events")
    if declared_lost is not None:
        if type(declared_lost) is not int or declared_lost < 0:
            reasons.append("invalid-declared-lost-events")
        elif type(stats_lost) is int and declared_lost != stats_lost:
            reasons.append("declared-lost-events-does-not-match-stats")
    if metadata.get("declared_overrun") is True:
        reasons.append("declared-overrun")
    if metadata.get("evidence_class") not in {
        "synthetic_fixture", "captured_legacy", "captured_probe"
    }:
        reasons.append("missing-evidence-class")
    for event in events:
        ts = event.get("ts")
        if not isinstance(ts, (int, float)) or not math.isfinite(ts):
            reasons.append("non-finite-event-timestamp")
            break
        if "boot_id" in event and event["boot_id"] != boot_id:
            reasons.append("cross-boot-event")
            break
        if "clock" in event and event["clock"] != clock:
            reasons.append("mixed-trace-clock-event")
            break
    return not reasons, sorted(set(reasons))


def _inside(event: dict, window: list[float] | None) -> bool:
    if window is None:
        return False
    return window[0] <= event.get("ts", -math.inf) <= window[1]


def _result_base(msg_id: int, metadata: dict, capture_ok: bool,
                 capture_reasons: list[str]) -> dict:
    evidence_class = metadata.get("evidence_class", "unspecified")
    return {
        "msg_id": msg_id,
        "classification": "capture_incomplete",
        "capture_ok": capture_ok,
        "capture_reasons": list(capture_reasons),
        "evidence_class": evidence_class,
        "kernel_identity_matched": metadata.get("kernel_identity_matched") is True,
        "proven_by_probe": False,
        "runtime_eligible": False,
        "reference_only": not (metadata.get("kernel_identity_matched") is True),
        "observed": {},
        "notes": [],
    }


def _classify_one(msg_id: int, all_for_msg: list[dict], metadata: dict,
                  capture_ok: bool, capture_reasons: list[str]) -> dict:
    out = _result_base(msg_id, metadata, capture_ok, capture_reasons)
    window = metadata.get("window")
    inside = [e for e in all_for_msg if _inside(e, window)]
    outside = [e for e in all_for_msg if not _inside(e, window)]
    out["observed"] = {
        "inside_window_events": len(inside),
        "outside_window_events": len(outside),
    }
    if not capture_ok:
        return out
    if outside and not inside:
        out["classification"] = "outside_capture_window"
        return out
    if any(e.get("event") in PROBE_KINDS for e in outside):
        out["classification"] = "probe_event_outside_capture_window"
        return out

    probe = [e for e in inside if e.get("event") in PROBE_KINDS]
    legacy = [e for e in inside if e.get("kind") in ("legacy_send", "legacy_ack")]
    if not probe:
        out["classification"] = (
            "legacy_capture_lacks_probe_fields" if legacy
            else "not_observed_in_window"
        )
        return out

    by_kind: dict[str, list[dict]] = {}
    for e in probe:
        by_kind.setdefault(e["kind"], []).append(e)
    for kind in ("wait_add", "send_result", "ack_process",
                 "glink_filtered", "wait_enter", "wait_return"):
        vals = by_kind.get(kind, [])
        out["observed"][kind + "_count"] = len(vals)
        if len(vals) > 1:
            out["classification"] = "ambiguous_duplicate_probe_events"
            out["notes"].append(f"duplicate-{kind}")
            return out
    out["observed"]["reg_send_count"] = len(by_kind.get("reg_send", []))
    out["observed"]["clk_vote_count"] = len(by_kind.get("clk_vote", []))

    wait = by_kind.get("wait_add", [None])[0]
    send = by_kind.get("send_result", [None])[0]
    ack = by_kind.get("ack_process", [None])[0]
    filtered = by_kind.get("glink_filtered", [None])[0]
    wenter = by_kind.get("wait_enter", [None])[0]
    wret = by_kind.get("wait_return", [None])[0]

    if wait is None:
        if wenter is not None and wret is not None:
            if (wenter.get("call_id") != wret.get("call_id") or
                    wenter.get("msg_id") != msg_id or
                    wret.get("msg_id") != msg_id or
                    wenter.get("noirq") != wret.get("noirq")):
                out["classification"] = "wait_pair_mismatch"
                return out
            if wenter.get("pid") != wret.get("pid") or \
                    wenter.get("comm_ev") != wret.get("comm_ev"):
                out["classification"] = "wait_pair_thread_mismatch"
                return out
            if wret.get("path") in (0, 1, 2, 3):
                out["classification"] = "wait_early_return"
                out["notes"].append(f"wait-path:{wret.get('path')}")
                out["notes"].append(f"wait-rc:{wret.get('wait_rc')}")
                return out
        elif wenter is not None and wret is None:
            out["classification"] = "wait_return_not_observed"
            return out
        elif wenter is None and wret is not None:
            out["classification"] = "wait_enter_not_observed"
            return out
        out["classification"] = "wait_add_not_observed"
        return out

    if send is not None and send["ts"] < wait["ts"]:
        out["classification"] = "send_before_wait_add"
        return out
    if ack is not None and ack["ts"] < wait["ts"]:
        out["classification"] = "causal_order_invalid"
        return out
    if filtered is not None and filtered["ts"] < wait["ts"]:
        out["classification"] = "causal_order_invalid"
        return out
    if wait["rc"] != 0:
        out["classification"] = (
            "glink_filtered_after_wait_add_failure" if filtered is not None
            else "wait_add_failed"
        )
        return out

    # Early-return wait paths are reported explicitly and never treated as
    # an ACK wait result, even when their return code is zero.
    if wenter is not None and wret is not None:
        if (wenter.get("call_id") != wret.get("call_id") or
                wenter.get("msg_id") != wret.get("msg_id") or
                wenter.get("noirq") != wret.get("noirq")):
            out["classification"] = "wait_pair_mismatch"
            return out
        if wenter.get("pid") != wret.get("pid") or \
                wenter.get("comm_ev") != wret.get("comm_ev"):
            out["classification"] = "wait_pair_thread_mismatch"
            return out
        if wret.get("path") in (0, 1, 2, 3):
            out["classification"] = "wait_early_return"
            out["notes"].append(f"wait-path:{wret.get('path')}")
            out["notes"].append(f"wait-rc:{wret.get('wait_rc')}")
            return out

    no_wait = bool(wait.get("delete_on_ack"))
    if no_wait:
        if wenter is not None or wret is not None:
            out["classification"] = "ambiguous_wait_events_on_no_wait"
            return out
        if send is None:
            out["classification"] = "send_result_not_observed"
            return out
        if send["ret"] != send["msg_size"] or send["msg_size"] <= 0:
            out["classification"] = "send_not_accepted"
            return out
        if not send.get("noack"):
            out["classification"] = "send_mode_mismatch"
            return out
        if ack is None:
            out["classification"] = (
                "glink_filtered_no_waiter" if filtered is not None
                else "ack_not_observed_in_window"
            )
            return out
        if not ack.get("matched"):
            out["classification"] = "ack_unmatched_no_waiter"
            return out
        if ack.get("already_acked"):
            out["classification"] = "duplicate_ack_observed"
            return out
        if not ack.get("delete_on_ack"):
            out["classification"] = "ack_delete_flag_mismatch"
            return out
        if not ack.get("deleted"):
            out["classification"] = "delete_not_confirmed"
            return out
        if filtered is not None:
            out["classification"] = "conflicting_ack_and_filtered_events"
            return out
        err = ack.get("err")
        if err == 0:
            out["classification"] = "no_wait_ack_success"
        elif isinstance(err, int) and err < 0:
            out["classification"] = "no_wait_ack_failure"
            out["notes"].append(f"rpm-errno:{err}")
        else:
            out["classification"] = "unexpected_errno_domain"
            return out
    else:
        if wenter is None:
            out["classification"] = "wait_enter_not_observed"
            return out
        if wret is None:
            out["classification"] = "wait_return_not_observed"
            return out
        if wret.get("path") not in (4, 5):
            out["classification"] = "wait_return_path_unknown"
            return out
        if wenter.get("standalone"):
            out["classification"] = "wait_standalone_unexpected_completion"
            return out
        if send is None:
            out["classification"] = "send_result_not_observed"
            return out
        if send["ret"] != send["msg_size"] or send["msg_size"] <= 0:
            out["classification"] = "send_not_accepted"
            return out
        if send.get("noack"):
            out["classification"] = "send_mode_mismatch"
            return out
        if ack is None:
            out["classification"] = (
                "glink_filtered_no_waiter" if filtered is not None
                else "ack_not_observed_in_window"
            )
            return out
        if not ack.get("matched"):
            out["classification"] = "ack_unmatched_no_waiter"
            return out
        if ack.get("already_acked"):
            out["classification"] = "duplicate_ack_observed"
            return out
        if ack.get("delete_on_ack") or ack.get("deleted"):
            out["classification"] = "unexpected_delete_for_wait_ack"
            return out
        if ack["ts"] > wret["ts"]:
            out["classification"] = "ack_after_wait_return"
            return out
        if wret["wait_rc"] != ack.get("err"):
            out["classification"] = "wait_return_mismatch"
            return out
        if wret.get("noirq") and wret.get("path") == 4 and not wret.get("pre_acked"):
            # path 4 is the pre-completed branch; a missing snapshot flag is
            # suspicious but not fatal unless noirq poll path was expected.
            out["notes"].append("path4-pre_acked-flag-false")
        err = ack.get("err")
        if err == 0:
            out["classification"] = "wait_ack_success"
        elif isinstance(err, int) and err < 0:
            out["classification"] = "wait_ack_failure"
            out["notes"].append(f"rpm-errno:{err}")
        else:
            out["classification"] = "unexpected_errno_domain"
            return out

    out["proven_by_probe"] = out["classification"] in CONFIRMED_OUTCOMES
    out["runtime_eligible"] = (
        out["proven_by_probe"]
        and metadata.get("evidence_class") == "captured_probe"
        and metadata.get("kernel_identity_matched") is True
    )
    return out


def _attach_links(transactions: list[dict], events: list[dict]) -> None:
    """Attach explicit seq/msg_id joins for regulator and clock requests.

    Only explicit ids emitted by the patched kernel are joined.  Time
    proximity and PID are never used for attribution; when the ids are
    missing, ambiguous or the aggregate did not send, that is stated.
    """
    reqs = {}
    aggs = {}
    sends_by_msg = {}
    sends_by_seq = {}
    clk_by_msg = {}
    for e in events:
        k = e.get("kind")
        if k == "reg_request":
            reqs.setdefault(e["seq"], []).append(e)
        elif k == "reg_aggregate":
            aggs.setdefault(e["seq"], []).append(e)
        elif k == "reg_send":
            sends_by_msg.setdefault(e.get("msg_id"), []).append(e)
            sends_by_seq.setdefault(e["seq"], []).append(e)
        elif k == "clk_vote" and e.get("msg_id"):
            clk_by_msg.setdefault(e["msg_id"], []).append(e)

    for tx in transactions:
        mid = tx["msg_id"]
        rs = sends_by_msg.get(mid, [])
        if not rs:
            tx["regulator_link"] = {"link_status": "not_observed"}
        elif len(rs) > 1:
            tx["regulator_link"] = {
                "link_status": "ambiguous_multiple_reg_send",
                "msg_id": mid,
            }
        else:
            send = rs[0]
            seq = send["seq"]
            rlist = reqs.get(seq, [])
            alist = aggs.get(seq, [])
            all_seq_sends = sends_by_seq.get(seq, [])
            link = {
                "link_status": "linked",
                "seq": seq,
                "msg_id": mid,
                "set": send.get("set"),
                "noirq": send.get("noirq"),
                "noack": send.get("noack"),
                "wait_ack": send.get("wait_ack"),
                "send_rc": send.get("rc"),
                "reg_send_count_for_aggregate": len(all_seq_sends),
                "aggregate_send_active": None,
                "aggregate_send_sleep": None,
            }
            if len(all_seq_sends) > 1:
                # One aggregate may emit an active and a sleep transaction;
                # both carry the same seq but distinct msg_ids.
                link["link_status"] = "linked_with_aggregate_second_transaction"
            if len(rlist) == 1:
                r = rlist[0]
                link.update({
                    "regulator": r.get("name"),
                    "request_comm": r.get("comm_ev"),
                    "request_pid": r.get("pid_ev"),
                    "request_modified_mask": r.get("modified_mask"),
                    "request_after": {
                        "enable": r.get("enable"),
                        "voltage": r.get("voltage"),
                        "current": r.get("current"),
                        "pin_enable": r.get("pin_enable"),
                        "pin_mode": r.get("pin_mode"),
                        "pin_v1": r.get("pin_v1"),
                        "mode_bob": r.get("mode_bob"),
                    },
                })
            elif not rlist:
                link["link_status"] = "reg_request_not_observed"
            else:
                link["link_status"] = "ambiguous_multiple_reg_request"
            if len(alist) == 1:
                a = alist[0]
                link.update({
                    "aggregate_name": a.get("name"),
                    "aggregate_send_active": a.get("send_active"),
                    "aggregate_send_sleep": a.get("send_sleep"),
                    "aggregate_modified_active": a.get("modified_active"),
                    "aggregate_modified_sleep": a.get("modified_sleep"),
                    "aggregate_wait_ack_active": a.get("wait_ack_active"),
                    "aggregate_wait_ack_sleep": a.get("wait_ack_sleep"),
                    "aggregate_before": a.get("before"),
                    "aggregate_after": a.get("after"),
                })
                if not a.get("send_active") and not a.get("send_sleep"):
                    link["link_status"] = "aggregate_no_send"
                elif send.get("set") == 0 and not a.get("send_active"):
                    link["link_status"] = "send_set_not_marked_by_aggregate"
                elif send.get("set") == 1 and not a.get("send_sleep"):
                    link["link_status"] = "send_set_not_marked_by_aggregate"
            elif not alist:
                link["link_status"] = "reg_aggregate_not_observed"
            else:
                link["link_status"] = "ambiguous_multiple_reg_aggregate"
            tx["regulator_link"] = link

        cs = clk_by_msg.get(mid, [])
        if not cs:
            tx["clock_link"] = {"link_status": "not_observed"}
        elif len(cs) > 1:
            tx["clock_link"] = {"link_status": "ambiguous_multiple_clk_vote"}
        else:
            c = cs[0]
            tx["clock_link"] = {
                "link_status": "linked",
                "seq": c.get("seq"), "name": c.get("name"),
                "comm": c.get("comm_ev"), "pid": c.get("pid_ev"),
                "context": c.get("context"), "value": c.get("value"),
                "prev_value": c.get("prev_value"), "rc": c.get("rc"),
                "dedup": c.get("dedup"), "noirq": c.get("noirq"),
            }


def classify(events: list[dict], msg_ids: list[int] | None, metadata: dict) -> dict:
    capture_ok, reasons = _capture_checks(metadata, events)
    if msg_ids is None:
        msg_ids = sorted({e["msg_id"] for e in events
                          if e.get("event") in PROBE_KINDS and "msg_id" in e})
    transactions = []
    for msg_id in sorted(set(int(x) for x in msg_ids)):
        same = [e for e in events if e.get("msg_id") == msg_id]
        transactions.append(_classify_one(msg_id, same, metadata, capture_ok, reasons))
    _attach_links(transactions, events)
    clk_dedup = sum(1 for e in events
                    if e.get("kind") == "clk_vote" and e.get("dedup"))
    agg_seqs = {}
    wire_seqs = set()
    for e in events:
        if e.get("kind") == "reg_aggregate":
            agg_seqs.setdefault(e["seq"], []).append(e)
        elif e.get("kind") == "reg_send" and e.get("msg_id"):
            wire_seqs.add(e["seq"])
    no_send_aggs = []
    for seq, rows in sorted(agg_seqs.items()):
        if seq not in wire_seqs:
            for row in rows:
                no_send_aggs.append({
                    "seq": seq, "name": row.get("name"),
                    "send_active": row.get("send_active"),
                    "send_sleep": row.get("send_sleep"),
                })
    counts = Counter(item["classification"] for item in transactions)
    return {
        "schema": 1,
        "kind": "cheeseburger-rpm-noack-probe-analysis",
        "evidence_class": metadata.get("evidence_class", "unspecified"),
        "kernel_identity_matched": metadata.get("kernel_identity_matched") is True,
        "capture_integrity": {"ok": capture_ok, "reasons": reasons},
        "capture_stats": {
            "present": metadata.get("stats_present") is True,
            "parse_ok": metadata.get("stats_parse_ok") is True,
            "cpu_blocks": metadata.get("stats_cpu_blocks"),
            "expected_cpus": metadata.get("expected_cpus"),
            "complete": bool(
                metadata.get("stats_parse_ok") is True
                and metadata.get("stats_cpu_blocks") == metadata.get("expected_cpus")
            ),
            "lost_events": metadata.get("stats_lost_events"),
            "overrun": metadata.get("stats_overrun"),
            "declared_lost_events": metadata.get("declared_lost_events"),
        },
        "clock_dedup_votes_not_sent": clk_dedup,
        "regulator_aggregates_without_wire_send": len(no_send_aggs),
        "regulator_aggregate_without_send_detail": no_send_aggs,
        "transaction_count": len(transactions),
        "outcome_counts": dict(sorted(counts.items())),
        "runtime_eligible_count": sum(1 for x in transactions if x["runtime_eligible"]),
        "synthetic_fixture_only": metadata.get("evidence_class") == "synthetic_fixture",
        "transactions": transactions,
    }

def audit_legacy_capture(capture_dir: Path) -> dict:
    trace_text = (capture_dir / "trace_raw.txt").read_text(encoding="utf-8", errors="replace")
    events = parse_trace_text(trace_text)
    stats = parse_stats_text((capture_dir / "trace_stats_raw.txt").read_text(
        encoding="utf-8", errors="replace"), expected_blocks=8)
    clock = active_clock_from_text((capture_dir / "capture_start.txt").read_text(
        encoding="utf-8", errors="replace"))
    window = capture_window_from_markers(events)
    boot_id = (capture_dir / "boot_id_sha256.txt").read_text(encoding="utf-8").strip()
    analyzed = json.loads((capture_dir / "analyzed_transactions.json").read_text(
        encoding="utf-8"))
    txs = list(analyzed.get("bt_resource_transactions", [])) + list(
        analyzed.get("auxiliary_unassigned_requests", []))
    msg_ids = [int(tx["dmesg"]["msg_id"]) for tx in txs]
    metadata = {
        "boot_id": boot_id,
        "trace_clock": clock,
        "window": window,
        "expected_cpus": 8,
        "stats_present": True,
        "stats_parse_ok": stats["parse_ok"],
        "stats_cpu_blocks": stats["blocks"],
        "stats_lost_events": stats["lost_events"],
        "stats_overrun": bool(stats["overrun"] + stats["commit_overrun"]),
        "evidence_class": "captured_legacy",
        "kernel_identity_matched": False,
    }
    result = classify(events, msg_ids, metadata)
    result["legacy_capture"] = {
        "capture_dir": f"img/{capture_dir.name}",
        "new_probe_event_count": sum(
            1 for e in events if e.get("event") in PROBE_KINDS),
        "stats": stats,
        "clock": clock,
        "window": window,
        "boot_id_sha256": boot_id,
        "upgraded_transaction_count": sum(
            1 for x in result["transactions"] if x["proven_by_probe"]),
    }
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trace", type=Path)
    ap.add_argument("--stats", type=Path)
    ap.add_argument("--config", type=Path)
    ap.add_argument("--implied-window-name", action="store_true",
                    help="use CAPTURE_BEGIN/END trace markers when no --window is given")
    ap.add_argument("--boot-id")
    ap.add_argument("--window", nargs=2, type=float)
    ap.add_argument("--expected-cpus", type=int, default=8)
    ap.add_argument("--lost-events", type=int)
    ap.add_argument("--overrun", action="store_true")
    ap.add_argument("--evidence-class", choices=[
        "synthetic_fixture", "captured_legacy", "captured_probe"
    ], default="synthetic_fixture")
    ap.add_argument("--kernel-identity-matched", action="store_true")
    ap.add_argument("--legacy-capture-dir", type=Path)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    if args.legacy_capture_dir:
        result = audit_legacy_capture(args.legacy_capture_dir)
    else:
        if args.trace is None or args.boot_id is None:
            ap.error("--trace and --boot-id are required unless --legacy-capture-dir is used")
        events = parse_trace_text(args.trace.read_text(encoding="utf-8", errors="replace"))
        stats_present = args.stats is not None and args.stats.is_file()
        stats_text = args.stats.read_text(encoding="utf-8", errors="replace") if stats_present else ""
        stats = parse_stats_text(stats_text, expected_blocks=args.expected_cpus)
        clock = active_clock_from_text(
            args.config.read_text(encoding="utf-8", errors="replace")
        ) if args.config else None
        window = list(args.window) if args.window else (
            capture_window_from_markers(events) if args.implied_window_name else None)
        metadata = {
            "boot_id": args.boot_id,
            "trace_clock": clock,
            "window": window,
            "expected_cpus": args.expected_cpus,
            "stats_present": stats_present,
            "stats_parse_ok": stats["parse_ok"] if stats_present else False,
            "stats_cpu_blocks": stats["blocks"] if stats_present else 0,
            "stats_lost_events": stats["lost_events"] if stats_present else None,
            "stats_overrun": bool(stats["overrun"] + stats["commit_overrun"])
                if stats_present else None,
            "declared_lost_events": args.lost_events,
            "declared_overrun": args.overrun,
            "evidence_class": args.evidence_class,
            "kernel_identity_matched": args.kernel_identity_matched,
        }
        result = classify(events, None, metadata)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
