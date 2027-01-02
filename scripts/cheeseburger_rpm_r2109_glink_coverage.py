#!/usr/bin/env python3
"""R2.109 offline coverage model for the GlinkDxe 0x4c18 cleanup callback.

This is a host-only logic model derived from the reviewed GlinkDxe control
flow.  It does not read hardware, does not patch the vendor PE, and does not
create a new firmware producer.  Its purpose is to make the coverage limits of
the existing DxeCore wrapper and a hypothetical Glink-protocol proxy explicit:

* 0x4c18 calls GlinkDxe internals directly: glink_open (0x30f0), the poll
  wrapper 0x3c68 -> xport poll 0x5150, glink_txv (0x34b0), and wait wrapper
  0x3d20 -> xport predicate 0x5610.  None of those calls traverses the
  published Glink protocol table.
* NpaDxe's Glink protocol cache (+0xc70) is lazily resolved with
  LocateProtocol.  A later call through a cached raw pointer can bypass any
  proxy installed after that lookup.
* The REBS record is sealed before DarwinBoot hands it to XNU.  A call after
  seal cannot be appended to the sealed record and must not be interpreted as
  zero.
"""

from __future__ import annotations

from dataclasses import dataclass
import argparse
import json
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

PHASE_INSIDE_GLINK = "inside_glink"
PHASE_RETURN_TO_SEAL = "return_to_seal"
PHASE_SEAL_TO_HANDOFF = "seal_to_handoff"

ROUTE_INTERNAL_DIRECT = "internal_direct"
ROUTE_TABLE = "published_table"
ROUTE_CACHED_RAW = "cached_raw_pointer"

STAGE_PROBE_ENTER = 0x100
STAGE_OPEN_RESULT = 0x101
STAGE_TX_PUBLISH = 0x102
STAGE_WAIT_RESULT = 0x103
STAGE_POST_ACCESS = 0x104
STAGE_PROBE_EXIT = 0x105
STAGE_GLINK_AFTER = 0x5

FLAG_DXE_WRAPPER_ENTER = 0x08000000
BODY_EVENT_STAGES = (STAGE_OPEN_RESULT, STAGE_TX_PUBLISH,
                     STAGE_WAIT_RESULT, STAGE_POST_ACCESS,
                     STAGE_PROBE_EXIT)


@dataclass(frozen=True)
class BranchTrace:
    name: str
    open_ok: bool
    tx_method_calls: int
    tx_publish_calls: int
    wait_entered: bool
    wait_completed: bool
    returned: bool


@dataclass(frozen=True)
class Invocation:
    phase: str
    route: str
    method: str
    method_entered: bool = True
    tx_publish_witness: Optional[bool] = None


TRACES: Dict[str, BranchTrace] = {
    "open_early_return": BranchTrace(
        name="open_early_return", open_ok=False, tx_method_calls=0,
        tx_publish_calls=0, wait_entered=False, wait_completed=False,
        returned=True),
    "tx_wait_complete": BranchTrace(
        name="tx_wait_complete", open_ok=True, tx_method_calls=1,
        tx_publish_calls=1, wait_entered=True, wait_completed=True,
        returned=True),
    "tx_retry_no_return": BranchTrace(
        name="tx_retry_no_return", open_ok=True, tx_method_calls=1,
        tx_publish_calls=0, wait_entered=False, wait_completed=False,
        returned=False),
    "wait_incomplete": BranchTrace(
        name="wait_incomplete", open_ok=True, tx_method_calls=1,
        tx_publish_calls=1, wait_entered=True, wait_completed=False,
        returned=False),
}

# The five 0x4c18 branches in instruction order.  These calls are direct
# internal calls in GlinkDxe, not published Glink-protocol interface calls.
CALLBACK_INTERNAL_CALLS: Tuple[str, ...] = (
    "glink_open:0x30f0",
    "poll_wrapper:0x3c68->xport_poll:0x5150",
    "glink_txv:0x34b0",
    "wait_wrapper:0x3d20->all_zero:0x5610",
)


def existing_observation(trace: BranchTrace) -> Dict[str, object]:
    """What R2.107-style wrapper + type5/type6 observations can establish."""
    if not trace.returned:
        return {
            "wrapper_enter": True,
            "wrapper_return": False,
            "ebs_success": False,
            "record_sealed": False,
            "complete_zero": None,
            "post_return_indices": None,
            "body_event_count": 0,
            "classification": "did_not_return",
        }
    # In both returning branches the externally sampled four indices can be
    # zero: the wait loop in the success path observes all-zero before return,
    # while an open-early path may begin and end with all-zero indices.  The
    # existing sample is not a history of the loop.
    return {
        "wrapper_enter": True,
        "wrapper_return": True,
        "ebs_success": True,
        "record_sealed": True,
        "complete_zero": True,
        "post_return_indices": (0, 0, 0, 0),
        "body_event_count": 0,
        "classification": "returned_branch_not_distinguished",
    }


def proxy_observation(
    invocations: Iterable[Invocation],
    proxy_installed_before_cache: bool,
) -> Dict[str, object]:
    """Model a hypothetical DxeCore protocol-table proxy.

    A proxy can observe a real published-table call only when it was installed
    before the consumer cached the interface.  It cannot observe GlinkDxe's
    own direct calls or a call made through an already cached raw pointer.  A
    table call after REBS seal can set an in-memory diagnostic bit, but cannot
    alter the sealed REBS record; that is reported as lost forever, not zero.
    """
    result = {
        "method_entries": 0,
        "recorded_before_seal": 0,
        "missed_internal_direct": 0,
        "missed_cached_raw": 0,
        "missed_no_proxy": 0,
        "lost_after_seal": 0,
        "post_seal_unobservable": 0,
        "tx_publish_observed": False,
        "unknown_after_seal": False,
    }
    for inv in invocations:
        if inv.phase == PHASE_SEAL_TO_HANDOFF:
            result["unknown_after_seal"] = True
        if inv.route == ROUTE_INTERNAL_DIRECT:
            result["missed_internal_direct"] += 1
            if inv.phase == PHASE_SEAL_TO_HANDOFF:
                result["post_seal_unobservable"] += 1
            continue
        if inv.route == ROUTE_CACHED_RAW:
            result["missed_cached_raw"] += 1
            if inv.phase == PHASE_SEAL_TO_HANDOFF:
                result["post_seal_unobservable"] += 1
            continue
        if not proxy_installed_before_cache:
            result["missed_no_proxy"] += 1
            if inv.phase == PHASE_SEAL_TO_HANDOFF:
                result["post_seal_unobservable"] += 1
            continue
        # Only a genuine published-table lookup reaches here.
        result["method_entries"] += 1
        if inv.phase == PHASE_SEAL_TO_HANDOFF:
            result["lost_after_seal"] += 1
        else:
            result["recorded_before_seal"] += 1
        # The proxy may know the call occurred; it does not by itself prove
        # that the xport tail write at 0x4ec0 actually executed.
        if inv.tx_publish_witness is True:
            result["tx_publish_observed"] = True
    return result


def analyze_r2107_events(events: Sequence[Dict[str, object]]) -> Dict[str, object]:
    """Classify the actual R2.107 event shape without upgrading it.

    R2.107 contains GLINK_BEFORE (stage 4), one wrapper-origin PROBE_ENTER
    (stage 0x100 with FLAG_DXE_WRAPPER_ENTER), GLINK_AFTER (stage 5), and
    EBS_SUCCESS.  It has no OPEN_RESULT / TX_PUBLISH / WAIT_RESULT /
    POST_ACCESS / PROBE_EXIT body events.
    """
    stages = [int(e.get("stage", 0)) for e in events]
    wrapper_entries = [
        e for e in events
        if int(e.get("stage", 0)) == STAGE_PROBE_ENTER
        and (int(e.get("flags", 0)) & FLAG_DXE_WRAPPER_ENTER) != 0
    ]
    body_events = [s for s in stages if s in BODY_EVENT_STAGES]
    returned = STAGE_GLINK_AFTER in stages
    out = {
        "glink_after_present": returned,
        "wrapper_probe_enter_count": len(wrapper_entries),
        "body_event_stages": body_events,
        "body_evidence_present": bool(body_events),
    }
    if returned and not body_events:
        out["branch_state"] = "returned_unresolved"
        out["possible_branches"] = [
            "open_early_return_or_open_failure",
            "open_success_then_glink_txv_returns_zero_and_wait_all_zero",
        ]
    elif returned and body_events:
        out["branch_state"] = "body_evidence_available_for_assessor"
        out["possible_branches"] = []
    else:
        out["branch_state"] = "did_not_return_unresolved_stage"
        out["possible_branches"] = [
            "poll_wait_incomplete",
            "glink_txv_retry_loop",
            "wait_loop_incomplete",
        ]
    return out


def load_r2107_events_from_bundle_parse(path: Path) -> Tuple[List[Dict[str, object]], Dict[str, object]]:
    """Load only the reviewed REBS event list from an R2.107 bundle report.

    The JSON parser output is host-side evidence derived from the captured
    type5 bundle.  It is not a hardware register snapshot.  Refuse a file that
    does not expose the expected bundle/ebs/events shape so a missing field is
    never silently treated as zero events.
    """
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("bundle parse root must be an object")
    bundle = payload.get("bundle")
    if not isinstance(bundle, dict) or bundle.get("valid") is not True:
        raise ValueError("bundle parse does not contain a valid bundle")
    ebs = bundle.get("ebs")
    if not isinstance(ebs, dict):
        raise ValueError("bundle parse has no ebs object")
    raw_events = ebs.get("events")
    if not isinstance(raw_events, list) or not raw_events:
        raise ValueError("bundle parse has no non-empty ebs.events list")
    events: List[Dict[str, object]] = []
    for index, item in enumerate(raw_events):
        if not isinstance(item, dict):
            raise ValueError(f"ebs.events[{index}] is not an object")
        for field in ("sequence", "stage", "flags", "attempt", "tick"):
            if field not in item:
                raise ValueError(f"ebs.events[{index}] lacks {field}")
        events.append(dict(item))
    metadata = {
        "source_kind": "r2107_type5_bundle_parse_events",
        "bundle_valid": True,
        "diagnostic_complete": bool(bundle.get("diagnostic_complete")),
        "event_count": len(events),
        "raw_verified": bool(payload.get("raw_verified")),
        "capture_window_lossless": bool(payload.get("capture_window_lossless")),
        "synthetic": bool(payload.get("synthetic")),
    }
    return events, metadata


def coverage_matrix() -> List[Dict[str, str]]:
    return [
        {
            "window": "inside_0x4c18",
            "invoke_notify_wrapper": "enter/return only; no open_result, TX publish, or wait result",
            "protocol_proxy": "cannot see 0x30f0/0x3c68/0x34b0/0x3d20 internal direct calls",
            "current_r2107": "wrapper-origin PROBE_ENTER only; no body events",
            "body_evidence_required": "GlinkDxe interior producer or matching source-built instrumentation",
        },
        {
            "window": "return_to_seal",
            "invoke_notify_wrapper": "can count later wrapped callbacks; R2.107 after_entries=0",
            "protocol_proxy": "only genuine table calls before seal if installed before cache; cached/internal missed",
            "current_r2107": "no body events; cannot infer branch from callback return",
            "body_evidence_required": "pre-seal producer plus explicit cache/identity model",
        },
        {
            "window": "sealed_to_handoff",
            "invoke_notify_wrapper": "cannot write into sealed REBS; late wrapper entries flagged separately only if hook still alive",
            "protocol_proxy": "post-seal call cannot be backfilled; invocation observation must not be reported as zero",
            "current_r2107": "REBS is sealed before handoff; no late event field exists",
            "body_evidence_required": "independent preallocated unsealed sidecar and DarwinBoot/XNU readback",
        },
    ]


def suggested_decision() -> Dict[str, object]:
    return {
        "protocol_proxy": "stop",
        "reason": "it cannot observe 0x4c18 internal direct calls, can miss cached raw pointers, and cannot write post-seal evidence into sealed REBS",
        "minimum_missing_evidence": [
            "glink_open return/result inside 0x4c18",
            "actual xport TX publication at 0x4ec0 (not merely +0x28 entry or return zero)",
            "wait predicate entry and all-zero completion/timeout outcome",
            "any Glink call after REBS seal, in an independent unsealed handoff buffer",
        ],
        "next_step": "obtain matching instrumentable GlinkDxe source/build or an approved external trace; otherwise keep unknown and R3/production closed",
    }


def build_report(
    events: Optional[Sequence[Dict[str, object]]] = None,
    event_source: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    open_early = existing_observation(TRACES["open_early_return"])
    tx_complete = existing_observation(TRACES["tx_wait_complete"])
    wait_incomplete = existing_observation(TRACES["wait_incomplete"])
    internal_only = proxy_observation(
        [Invocation(PHASE_INSIDE_GLINK, ROUTE_INTERNAL_DIRECT, m)
         for m in CALLBACK_INTERNAL_CALLS],
        True)
    table_call = proxy_observation(
        [Invocation(PHASE_INSIDE_GLINK, ROUTE_TABLE, "glink_txv:0x28",
                    tx_publish_witness=False)],
        True)
    cached_call = proxy_observation(
        [Invocation(PHASE_RETURN_TO_SEAL, ROUTE_CACHED_RAW,
                    "glink_txv:0x28", tx_publish_witness=False)],
        True)
    post_seal = proxy_observation(
        [Invocation(PHASE_SEAL_TO_HANDOFF, ROUTE_TABLE, "glink_txv:0x28",
                    tx_publish_witness=False)],
        True)
    report = {
        "schema": 1,
        "kind": "cheeseburger-rpm-r2109-glink-cleanup-coverage-model",
        "scope": "host-only coverage/discrimination model; no hardware or vendor-PE change",
        "existing_observation_open_early": open_early,
        "existing_observation_tx_wait_complete": tx_complete,
        "existing_observation_wait_incomplete": wait_incomplete,
        "open_early_and_tx_wait_complete_indistinguishable": open_early == tx_complete,
        "wait_incomplete_is_did_not_return": wait_incomplete["classification"] == "did_not_return",
        "proxy_internal_direct": internal_only,
        "proxy_real_table_call": table_call,
        "proxy_cached_raw_call": cached_call,
        "proxy_post_seal_call": post_seal,
        "coverage_matrix": coverage_matrix(),
        "decision": suggested_decision(),
        "r2107_event_analysis": analyze_r2107_events(events) if events is not None else None,
        "r2107_event_source": event_source,
    }
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--r2107-bundle-parse",
        type=Path,
        help="R2.107 bundle parse JSON; reads only bundle.ebs.events for analysis",
    )
    parser.add_argument("--output", type=Path, help="write JSON report instead of stdout")
    args = parser.parse_args(argv)
    events = None
    source = None
    if args.r2107_bundle_parse is not None:
        events, source = load_r2107_events_from_bundle_parse(args.r2107_bundle_parse)
    rendered = json.dumps(build_report(events, source), indent=2) + "\n"
    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
