#!/usr/bin/env python3
"""R2.105 offline parser/correlator for independent post-GLINK tail evidence.

Type-6 UXNL1 records are a separate 96-byte diagnostic satellite.  They do
not modify or extend the existing 1560-byte type-5 bundle or its DOT1 trailer.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import zlib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "unixnu"))
import cheeseburger_rpm_r297_bundle as bundle  # noqa: E402

FRAME_TYPE_RPM_TAIL_DIAG = 6
MAGIC = 0x36543252
VERSION = 1
HEADER_SIZE = 48
SIZE = 96
CRC_OFFSET = 92
RAW_SIZE = 20
BUNDLE_SIZE = 1560

FLAG_VALID = 1 << 0
FLAG_HOOK_RAN = 1 << 1
FLAG_NON_TARGET_SEEN = 1 << 2
FLAG_NESTED_SEEN = 1 << 3
FLAG_GLINK_ENTER_SEEN = 1 << 4
FLAG_GLINK_RETURN_SEEN = 1 << 5
FLAG_EBS_SUCCESS_SEEN = 1 << 6
FLAG_OUTER_AT_GLINK = 1 << 7
FLAG_DEPTH_OVERFLOW = 1 << 8
FLAG_COUNTER_OVERFLOW = 1 << 9
FLAG_SEALED = 1 << 10
FLAG_DUPLICATE_GLINK = 1 << 11
FLAG_REENTER_AFTER_SEAL = 1 << 12
FLAG_INCONSISTENT = 1 << 13

REQUIRED_COMPLETE = (FLAG_VALID | FLAG_HOOK_RAN | FLAG_GLINK_ENTER_SEEN |
                     FLAG_GLINK_RETURN_SEEN | FLAG_EBS_SUCCESS_SEEN |
                     FLAG_SEALED)
INVALID_FLAGS = (FLAG_DEPTH_OVERFLOW | FLAG_COUNTER_OVERFLOW |
                 FLAG_DUPLICATE_GLINK | FLAG_REENTER_AFTER_SEAL |
                 FLAG_INCONSISTENT)
ZERO_FORBIDDEN = FLAG_OUTER_AT_GLINK | INVALID_FLAGS

RECORD_FLAG_BUNDLE_REF = 1 << 0
RECORD_FLAG_NO_POINTERS = 1 << 1
RECORD_FLAG_SEALED = 1 << 2
RECORD_FLAG_SYNTHETIC = 1 << 3

RAW_FMT = "<IHHHHBBBBBBH"
RECORD_FMT = "<IHHIIIIIIQII20sIIIIIII"

CB_NAMES = {0: "none", 1: "usb", 2: "npa", 3: "glink", 4: "other"}
TPL_NAMES = {0: "none", 1: "callback", 2: "notify", 3: "other"}


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def parse_raw(raw: bytes) -> dict[str, Any]:
    vals = struct.unpack(RAW_FMT, raw)
    keys = ("magic", "version", "flags", "after_entries", "outer_resumes",
            "depth_at_glink_enter", "depth_at_glink_return",
            "depth_at_ebs_success", "max_depth_after_glink",
            "first_after_kind", "first_after_tpl", "attempt")
    raw_dict = dict(zip(keys, vals))
    blockers: list[str] = []
    if raw_dict["magic"] != 0x31525445 or raw_dict["version"] != 1:
        blockers.append("raw_magic_version")
    flags = raw_dict["flags"]
    if (flags & REQUIRED_COMPLETE) != REQUIRED_COMPLETE:
        blockers.append("raw_not_complete")
    if flags & INVALID_FLAGS:
        blockers.append("raw_invalid_flags")
    if raw_dict["first_after_kind"] not in CB_NAMES:
        blockers.append("first_after_kind")
    if raw_dict["first_after_tpl"] not in TPL_NAMES:
        blockers.append("first_after_tpl")
    zero_valid = bool(
        not blockers and
        raw_dict["after_entries"] == 0 and
        raw_dict["outer_resumes"] == 0 and
        raw_dict["depth_at_glink_enter"] == 1 and
        raw_dict["depth_at_glink_return"] == 1 and
        raw_dict["depth_at_ebs_success"] == 0 and
        raw_dict["max_depth_after_glink"] == 0 and
        raw_dict["first_after_kind"] == 0 and
        raw_dict["first_after_tpl"] == 0 and
        1 <= raw_dict["attempt"] <= 4 and
        (flags & ZERO_FORBIDDEN) == 0)
    nonzero = bool(
        not blockers and
        (raw_dict["after_entries"] != 0 or
         raw_dict["outer_resumes"] != 0 or
         raw_dict["depth_at_glink_enter"] > 1 or
         raw_dict["max_depth_after_glink"] != 0))
    if not zero_valid and not nonzero and not blockers:
        blockers.append("raw_zero_conditions")
    return {
        "raw": raw_dict,
        "flags": flags,
        "zero_valid": zero_valid,
        "nonzero_after_glink": nonzero,
        "blockers": sorted(set(blockers)),
    }


def parse_tail_payload(payload: bytes, outer: dict[str, Any] | None = None) -> dict[str, Any]:
    blockers: list[str] = []
    contradictions: list[str] = []
    if len(payload) != SIZE:
        return {"valid": False, "status": "invalid", "blockers": ["size"],
                "contradictions": [], "payload": {}}
    v = struct.unpack(RECORD_FMT, payload)
    names = ("magic", "version", "header_size", "total_size", "flags",
             "boot_id", "attempt", "bundle_crc32", "bundle_size", "boot_nonce",
             "bundle_header_flags", "bundle_failure_mask", "tail_raw",
             "ebs_state", "ebs_attempts_used", "ebs_event_count",
             "ebs_callback_mask", "reserved0", "reserved1", "crc32")
    rec = dict(zip(names, v))
    actual_crc = crc32(payload[:CRC_OFFSET])
    envelope_valid = (
        rec["magic"] == MAGIC and rec["version"] == VERSION and
        rec["header_size"] == HEADER_SIZE and rec["total_size"] == SIZE and
        rec["crc32"] == actual_crc)
    if not envelope_valid:
        blockers.append("envelope_crc_or_header")
    required_record_flags = (RECORD_FLAG_BUNDLE_REF |
                             RECORD_FLAG_NO_POINTERS |
                             RECORD_FLAG_SEALED)
    if (rec["flags"] & required_record_flags) != required_record_flags:
        blockers.append("record_flags")
    if rec["boot_id"] == 0 or rec["boot_nonce"] == 0 or rec["attempt"] == 0:
        blockers.append("identity_zero")
    if rec["bundle_size"] != BUNDLE_SIZE or rec["bundle_crc32"] == 0:
        blockers.append("bundle_reference")
    if rec["reserved0"] or rec["reserved1"]:
        contradictions.append("reserved_nonzero")
    parsed_raw = parse_raw(rec["tail_raw"])
    if parsed_raw["raw"]["attempt"] != rec["attempt"]:
        contradictions.append("tail_attempt_mismatch")
    blockers.extend(parsed_raw["blockers"])
    if outer is not None:
        if int(outer.get("type", -1)) != FRAME_TYPE_RPM_TAIL_DIAG:
            blockers.append("outer_type")
        if int(outer.get("boot_id", 0)) != rec["boot_id"]:
            contradictions.append("outer_boot_id")
        if int(outer.get("boot_id", 0)) == 0:
            blockers.append("outer_boot_id_zero")
    else:
        blockers.append("outer_missing")
    two = rec["tail_raw"]
    valid = bool(envelope_valid and not blockers and not contradictions)
    status = "invalid"
    if valid and parsed_raw["zero_valid"]:
        status = "complete_zero"
    elif valid and parsed_raw["nonzero_after_glink"]:
        status = "complete_nonzero_after_glink"
    return {
        "valid": valid,
        "status": status,
        "blockers": sorted(set(blockers)),
        "contradictions": sorted(set(contradictions)),
        "crc_stored": rec["crc32"],
        "crc_actual": actual_crc,
        "boot_id": rec["boot_id"],
        "boot_nonce": rec["boot_nonce"],
        "attempt": rec["attempt"],
        "bundle_crc32": rec["bundle_crc32"],
        "bundle_size": rec["bundle_size"],
        "bundle_header_flags": rec["bundle_header_flags"],
        "bundle_failure_mask": rec["bundle_failure_mask"],
        "ebs_state": rec["ebs_state"],
        "ebs_attempts_used": rec["ebs_attempts_used"],
        "ebs_event_count": rec["ebs_event_count"],
        "ebs_callback_mask": rec["ebs_callback_mask"],
        "synthetic": bool(rec["flags"] & RECORD_FLAG_SYNTHETIC),
        "first_after_kind": CB_NAMES.get(parsed_raw["raw"]["first_after_kind"], "invalid"),
        "first_after_tpl": TPL_NAMES.get(parsed_raw["raw"]["first_after_tpl"], "invalid"),
        "tail": parsed_raw,
    }


def assess_capture(jsonl: Path, raw: Path | None = None) -> dict[str, Any]:
    base = bundle.parse_jsonl(jsonl, raw)
    rows = bundle.decode_jsonl_rows(jsonl)
    tail_rows = [r for r in rows
                 if int(r.get("type", 0)) == FRAME_TYPE_RPM_TAIL_DIAG]
    blockers: list[str] = []
    if not base.get("bundle", {}).get("valid"):
        blockers.append("type5_bundle_invalid")
    if not base.get("diagnostic_complete"):
        blockers.append("type5_diagnostic_incomplete")
    if len(tail_rows) == 0:
        blockers.append("tail_record_missing")
    bundle_payloads = [r.get("_payload", b"") for r in rows
                       if int(r.get("type", 0)) == bundle.uxlog.FRAME_TYPE_RPM_BUNDLE
                       and not r.get("_payload_decode_error")]
    unique_bundle_payloads = list(dict.fromkeys(bundle_payloads))
    if len(unique_bundle_payloads) != 1:
        blockers.append("bundle_not_unique")
    parsed_tail: list[dict[str, Any]] = []
    for row in tail_rows:
        if row.get("_payload_decode_error"):
            parsed_tail.append({"valid": False, "status": "invalid",
                                "blockers": ["payload_base64"],
                                "outer_boot_id": int(row.get("boot_id", 0))})
            continue
        item = parse_tail_payload(row["_payload"], {
            "type": int(row.get("type", 0)),
            "boot_id": int(row.get("boot_id", 0)),
            "sequence": int(row.get("sequence", 0)),
        })
        item["outer_boot_id"] = int(row.get("boot_id", 0))
        item["sequence"] = int(row.get("sequence", 0))
        parsed_tail.append(item)

    chosen_bundle = unique_bundle_payloads[0] if len(unique_bundle_payloads) == 1 else b""
    bundle_info = base.get("bundle", {}) if isinstance(base.get("bundle"), dict) else {}
    header = bundle_info.get("header", {}) if isinstance(bundle_info.get("header"), dict) else {}
    ebs = bundle_info.get("ebs", {}) if isinstance(bundle_info.get("ebs"), dict) else {}
    expected_boot_id = int(header.get("boot_id", 0))
    expected_nonce = int(header.get("boot_nonce", 0))
    expected_attempt = int(ebs.get("success_attempt", 0))
    expected_bundle_crc = crc32(chosen_bundle[:bundle.CRC_OFFSET]) if chosen_bundle else 0
    expected_header_flags = int(header.get("flags", 0))
    expected_failure_mask = int(header.get("failure_mask", 0))
    expected_ebs_state = int(ebs.get("state", 0))
    expected_attempts_used = int(ebs.get("attempts_used", 0))
    expected_event_count = int(ebs.get("event_count", 0))
    expected_callback_mask = int(ebs.get("callback_mask", 0))

    matching: list[dict[str, Any]] = []
    for item in parsed_tail:
        if (item.get("boot_id") == expected_boot_id and
                item.get("attempt") == expected_attempt):
            binding_mismatches = []
            if item.get("bundle_header_flags") != expected_header_flags:
                binding_mismatches.append("bundle_header_flags_mismatch")
            if item.get("bundle_failure_mask") != expected_failure_mask:
                binding_mismatches.append("bundle_failure_mask_mismatch")
            if item.get("ebs_state") != expected_ebs_state:
                binding_mismatches.append("bundle_ebs_state_mismatch")
            if item.get("ebs_attempts_used") != expected_attempts_used:
                binding_mismatches.append("bundle_ebs_attempts_used_mismatch")
            if item.get("ebs_event_count") != expected_event_count:
                binding_mismatches.append("bundle_ebs_event_count_mismatch")
            if item.get("ebs_callback_mask") != expected_callback_mask:
                binding_mismatches.append("bundle_ebs_callback_mask_mismatch")
            if (item.get("boot_nonce") != expected_nonce or
                    item.get("bundle_crc32") != expected_bundle_crc or
                    item.get("bundle_size") != bundle.SIZE or
                    binding_mismatches):
                item = dict(item)
                item["valid"] = False
                item["status"] = "mismatch"
                added = ["bundle_binding_mismatch"] if (
                    item.get("boot_nonce") != expected_nonce or
                    item.get("bundle_crc32") != expected_bundle_crc or
                    item.get("bundle_size") != bundle.SIZE) else []
                item["blockers"] = sorted(set(
                    item.get("blockers", []) + added + binding_mismatches))
            matching.append(item)

    if not matching:
        blockers.append("tail_record_for_success_attempt_missing")
    unique_matching_payloads = {bytes(t.get("tail_raw", b"")) for t in matching}
    if len(unique_matching_payloads) > 1:
        blockers.append("conflicting_tail_records")
    selected = matching[0] if matching else None
    if selected is not None:
        blockers.extend(selected.get("blockers", []))
        blockers.extend(selected.get("contradictions", []))
    if selected is not None and not blockers and selected["status"] == "complete_zero":
        status = "complete_zero"
    elif selected is not None and not blockers and selected["status"] == "complete_nonzero_after_glink":
        status = "complete_nonzero_after_glink"
    elif selected is not None and selected.get("status") == "mismatch":
        status = "mismatch"
    else:
        status = "invalid_or_missing"

    return {
        "schema": 1,
        "status": status,
        "body_zero_evidence_valid": status == "complete_zero",
        "after_glink_activity_observed": status == "complete_nonzero_after_glink",
        "evidence_grade": ("model_only" if selected and selected.get("synthetic")
                           else "captured_candidate"),
        "hardware_evidence_ready": bool(
            status in ("complete_zero", "complete_nonzero_after_glink") and
            selected and not selected.get("synthetic")),
        "scope": ("Only DxeCore InvokeNotify wrapper entries/exits in this same boot/attempt; "
                  "zero excludes wrapper-observed callbacks and outer-wrapper continuation after "
                  "GLINK return when all validity conditions hold. It does not exclude interrupts, "
                  "other CPU cores, direct intra-callback calls, remote RPM state, or AP FIFO exclusion."),
        "blockers": sorted(set(blockers)),
        "type5": {
            "valid": bool(base.get("bundle", {}).get("valid")),
            "diagnostic_complete": bool(base.get("diagnostic_complete")),
            "raw_verified": bool(base.get("raw_verified")),
            "synthetic": bool(base.get("synthetic")),
            "boot_id": expected_boot_id,
            "boot_nonce": expected_nonce,
            "success_attempt": expected_attempt,
            "bundle_crc32": expected_bundle_crc,
            "event_count": expected_event_count,
            "event_stored": int(ebs.get("event_stored", 0)),
            "ebs_state": expected_ebs_state,
            "attempts_used": expected_attempts_used,
            "callback_mask": expected_callback_mask,
        },
        "event_count_binding": {
            "type5_event_count": expected_event_count,
            "selected_type6_event_count": None if selected is None else selected.get("ebs_event_count"),
            "matched": bool(
                selected is not None and
                selected.get("ebs_event_count") == expected_event_count),
            "scope": ("Type-5 EventCount includes every REBS event stored in the bundle, "
                      "including optional stage 0x106; type-6 EbsEventCount is copied from "
                      "the same finalized bundle and must match exactly."),
        },
        "return_w0": bundle_info.get("return_w0"),
        "tail_records": parsed_tail,
        "selected": selected,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jsonl", type=Path, required=True)
    ap.add_argument("--raw", type=Path)
    ap.add_argument("--report", type=Path)
    args = ap.parse_args()
    result = assess_capture(args.jsonl, args.raw)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if result["status"] in ("complete_zero", "complete_nonzero_after_glink") else 1


if __name__ == "__main__":
    raise SystemExit(main())
