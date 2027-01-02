#!/usr/bin/env python3
"""R2.111 offline acceptance view for the R2.110 W0 binary evidence.

This is a cross-check/reporting tool only.  It never talks to a device, opens
a COM port, builds an image, or authorizes RPM operations.

The report keeps four evidence layers separate:

* type-5/type-6 binary evidence (same boot, event-count binding, return W0);
* strict raw/JSONL capture integrity;
* the same-boot 300 second observation window and HB span;
* optional XNU text confirmation (which can be missing because COM attaches
  after the bounded text report window).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import cheeseburger_cb_rebs_interpret as cb
import cheeseburger_rpm_r2105_tail_diag as tail
import cheeseburger_rpm_r2111_observation as observation
import cheeseburger_rpm_r297_bundle as bundle


def extract_type1_log_text(jsonl: Path) -> bytes:
    """Reconstruct the XNU console text from UXNL1 type-1 log frames only.

    Flattened com.txt also contains type-3 HB/status payloads interleaved with
    kernel log text.  Those status records can split a CB-REBS line group even
    though no XNU text was lost.  The original JSONL preserves frame types, so
    dual-path text checks use type-1 log frames as the canonical text source.
    """
    rows = bundle.decode_jsonl_rows(jsonl)
    return b"".join(
        bytes(row.get("_payload", b"")) for row in rows
        if int(row.get("type", 0)) == bundle.uxlog.FRAME_TYPE_LOG)


def assess_results(base: dict[str, Any], type6: dict[str, Any],
                   observation_result: dict[str, Any],
                   text_report: dict[str, Any] | None = None,
                   text_path: str | None = None) -> dict[str, Any]:
    bundle_info = base.get("bundle") if isinstance(base.get("bundle"), dict) else {}
    header = bundle_info.get("header") if isinstance(bundle_info.get("header"), dict) else {}
    ebs = bundle_info.get("ebs") if isinstance(bundle_info.get("ebs"), dict) else {}
    w0 = bundle_info.get("return_w0") if isinstance(bundle_info.get("return_w0"), dict) else {}
    binary_blockers: list[str] = []

    if not base.get("raw_verified"):
        binary_blockers.append("raw_not_verified")
    if not base.get("diagnostic_complete"):
        binary_blockers.append("type5_diagnostic_incomplete")
    if not base.get("transport_accept"):
        binary_blockers.append("type5_transport_not_accepted")
    if base.get("synthetic"):
        binary_blockers.append("type5_synthetic_input")
    if not bundle_info.get("valid"):
        binary_blockers.append("type5_bundle_invalid")
    if not w0.get("valid"):
        binary_blockers.append("type5_return_w0_missing_or_invalid")

    event_count = ebs.get("event_count")
    event_stored = ebs.get("event_stored")
    event_count_exact = (
        isinstance(event_count, int) and isinstance(event_stored, int) and
        event_count >= 0 and event_count == event_stored and
        event_count <= bundle.MAX_EVENTS)
    if not event_count_exact:
        binary_blockers.append("type5_event_set_incomplete_or_truncated")

    type6_binding = type6.get("event_count_binding") or {}
    type6_ready = bool(
        type6.get("status") in ("complete_zero", "complete_nonzero_after_glink") and
        type6_binding.get("matched") is True and
        not type6.get("blockers"))
    if not type6_ready:
        binary_blockers.append("type6_tail_or_event_count_binding_invalid")

    binary_ready = not binary_blockers
    binary_status = "unknown"
    if binary_ready:
        binary_status = "valid_zero" if w0.get("value") == 0 else "valid_nonzero"

    binary = {
        "status": binary_status,
        "ready": binary_ready,
        "blockers": sorted(set(binary_blockers)),
        "type5": {
            "valid": bool(bundle_info.get("valid")),
            "diagnostic_complete": bool(base.get("diagnostic_complete")),
            "transport_accept": bool(base.get("transport_accept")),
            "raw_verified": bool(base.get("raw_verified")),
            "synthetic": bool(base.get("synthetic")),
            "event_count": event_count,
            "event_stored": event_stored,
            "max_events": bundle.MAX_EVENTS,
            "event_count_exact": event_count_exact,
        },
        "return_w0": {
            "present": bool(w0.get("present")),
            "valid": bool(w0.get("valid")),
            "status": w0.get("status", "missing"),
            "value": w0.get("value") if w0.get("valid") else None,
            "attempt": w0.get("attempt"),
            "sequence": w0.get("sequence"),
        },
        "type6": {
            "status": type6.get("status", "invalid_or_missing"),
            "ready": type6_ready,
            "event_count_binding": type6_binding,
            "blockers": type6.get("blockers", []),
            "scope": ("Type-6 is an independent wrapper-tail record; its EbsEventCount "
                      "must match the finalized type-5 EventCount exactly."),
        },
    }

    target_nonce = int(header.get("boot_nonce", 0) or 0)
    target_nonce_hex = f"{target_nonce:016x}" if target_nonce else None
    text_summary: dict[str, Any] = {
        "requested": text_path is not None,
        "provided": text_report is not None,
        "path": text_path,
        "target_nonce_hex": target_nonce_hex,
        "block_count": 0,
        "observed_for_same_boot": False,
        "observation_count": 0,
        "other_boot_observation_count": 0,
        "unbound_observation_count": 0,
        "conflicts": [],
        "unusable_reasons": [],
    }
    dual: dict[str, Any] = {
        "status": "unknown",
        "confirmed": False,
        "reason": "binary_evidence_not_ready",
    }

    if not binary_ready:
        dual = {"status": "unknown", "confirmed": False,
                "reason": "binary_evidence_not_ready"}
    elif text_report is None:
        dual = {"status": "unknown", "confirmed": False,
                "reason": ("text_missing_or_unreadable" if text_path is not None
                           else "text_not_provided")}
    else:
        blocks = text_report.get("blocks", [])
        text_summary["block_count"] = len(blocks)
        target_observations: list[tuple[dict[str, Any], dict[str, Any]]] = []
        for block in blocks:
            item = block.get("glink_return_w0") if isinstance(block, dict) else None
            if not isinstance(item, dict) or not item.get("present"):
                continue
            text_summary["observation_count"] += 1
            nonce = item.get("nonce_hex")
            if nonce is None:
                text_summary["unbound_observation_count"] += 1
                continue
            if target_nonce_hex is not None and str(nonce).lower() == target_nonce_hex:
                target_observations.append((block, item))
            else:
                text_summary["other_boot_observation_count"] += 1

        text_summary["observed_for_same_boot"] = bool(target_observations)
        if not target_observations:
            if text_summary["unbound_observation_count"]:
                dual = {"status": "unknown", "confirmed": False,
                        "reason": "text_w0_missing_nonce_binding"}
            elif text_summary["other_boot_observation_count"]:
                dual = {"status": "unknown", "confirmed": False,
                        "reason": "text_only_for_other_boot"}
            else:
                dual = {"status": "unknown", "confirmed": False,
                        "reason": "text_not_observed"}
        else:
            expected = {
                "valid": bool(w0.get("valid")),
                "status": w0.get("status"),
                "value": w0.get("value") if w0.get("valid") else None,
                "attempt": w0.get("attempt"),
                "sequence": w0.get("sequence"),
            }
            matched = 0
            unusable = 0
            for block, item in target_observations:
                if not block.get("capture_valid"):
                    text_summary["unusable_reasons"].append("text_block_capture_invalid")
                    unusable += 1
                    continue
                actual = {
                    "valid": bool(item.get("valid")),
                    "status": item.get("status"),
                    "value": item.get("value") if item.get("valid") else None,
                    "attempt": item.get("attempt"),
                    "sequence": item.get("sequence"),
                }
                if actual != expected:
                    text_summary["conflicts"].append({
                        "expected": expected,
                        "actual": actual,
                    })
                else:
                    matched += 1

            if text_summary["conflicts"]:
                dual = {"status": "conflict", "confirmed": False,
                        "reason": "text_binary_w0_mismatch"}
            elif unusable:
                dual = {"status": "unknown", "confirmed": False,
                        "reason": "text_present_but_unusable"}
            elif matched:
                dual = {"status": "matched", "confirmed": True,
                        "reason": "same_boot_text_matches_binary"}
            else:
                dual = {"status": "unknown", "confirmed": False,
                        "reason": "text_w0_not_comparable"}

    strict_lossless = bool(
        base.get("raw_capture_lossless") and
        base.get("capture_window_lossless") and
        base.get("raw_verified"))
    summary = {
        "binary_return_w0_ready": binary_ready,
        "binary_return_w0_status": binary_status,
        "strict_capture_window_lossless": strict_lossless,
        "observation_window_300s_ready": bool(
            observation_result.get("health_window_300s_ready")),
        "dual_path_confirmed": bool(dual.get("confirmed")),
        "dual_path_conflict": dual.get("status") == "conflict",
        "binary_only_text_not_observed": bool(
            binary_ready and dual.get("status") == "unknown" and
            dual.get("reason") in ("text_not_observed", "text_not_provided",
                                    "text_missing_or_unreadable",
                                    "text_w0_missing_nonce_binding",
                                    "text_only_for_other_boot")),
    }
    return {
        "schema": 1,
        "scope": ("offline evidence classification only; never authorizes R3, "
                  "production RPM ownership, FIFO exclusion, or peer reset claims"),
        "binary": binary,
        "strict_capture": {
            "ready": strict_lossless,
            "raw_verified": bool(base.get("raw_verified")),
            "capture_window_lossless": bool(base.get("capture_window_lossless")),
            "raw_capture_lossless": bool(base.get("raw_capture_lossless")),
            "full_boot_capture_from_sequence_1": bool(
                base.get("full_boot_capture_from_sequence_1")),
            "transport_accept": bool(base.get("transport_accept")),
            "diagnostic_complete": bool(base.get("diagnostic_complete")),
            "dropped_min": base.get("dropped_min"),
            "dropped_max": base.get("dropped_max"),
        },
        "observation": observation_result,
        "text": text_summary,
        "dual_path": dual,
        "summary": summary,
    }


def analyze_capture(jsonl: Path, raw: Path | None = None,
                    text: Path | None = None) -> dict[str, Any]:
    base = bundle.parse_jsonl(jsonl, raw)
    type6 = tail.assess_capture(jsonl, raw)
    observation_result = observation.analyze_jsonl(jsonl)
    text_report = None
    text_path = None
    type1_text = extract_type1_log_text(jsonl)
    if b"CB-REBS" in type1_text:
        text_path = f"{jsonl}#type1-log-frames"
        text_report = cb.interpret_bytes(type1_text, source_name=text_path)
    elif text is not None:
        text_path = str(text)
        if text.is_file():
            text_report = cb.interpret_bytes(text.read_bytes(), source_name=text_path)
    result = assess_results(base, type6, observation_result, text_report, text_path)
    result["inputs"] = {
        "jsonl": str(jsonl),
        "raw": None if raw is None else str(raw),
        "text_file": None if text is None else str(text),
        "text_source": text_path,
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", type=Path, required=True)
    parser.add_argument("--raw", type=Path)
    parser.add_argument("--text", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = analyze_capture(args.jsonl, args.raw, args.text)
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0 if result["summary"]["binary_return_w0_ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
