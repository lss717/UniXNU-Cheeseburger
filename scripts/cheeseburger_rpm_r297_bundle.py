#!/usr/bin/env python3
"""R2.97 offline parser for the same-boot RPM trace bundle (UXNL1 type 5).

The bundle is a bounded diagnostic summary only.  A complete bundle correlates
already-captured USB/REBS/CB-RAD observations; it does not prove remote RPM
reset, AP FIFO exclusion, or permission to issue VERSION/OPEN/resource traffic.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "unixnu"))
import cheeseburger_rpm_r293_usb_diag as usbdiag  # noqa: E402
import log as uxlog  # noqa: E402

MAGIC = 0x52323937
VERSION = 1
HEADER_SIZE = 64
SIZE = 1560
MAX_EVENTS = 8
CRC_OFFSET = 1556
EXPECTED_USB_CONTROLLER_SHA256 = usbdiag.EXPECTED_USB_CONFIG_SHA256

FLAG_USB_PRESENT = 1 << 0
FLAG_USB_VALID = 1 << 1
FLAG_USB_CALLBACK = 1 << 2
FLAG_EBS_PRESENT = 1 << 3
FLAG_EBS_VALID = 1 << 4
FLAG_EBS_ORDER = 1 << 5
FLAG_RAD_POSTEBS = 1 << 6
FLAG_RAD_FIRST = 1 << 7
FLAG_RAD_PRELOCAL = 1 << 8
FLAG_NONCE_MATCH = 1 << 9
FLAG_DIAG_COMPLETE = 1 << 10
FLAG_NO_FW_ACTIONS = 1 << 11

FAIL_USB_MISSING = 1 << 0
FAIL_USB_INVALID = 1 << 1
FAIL_USB_CALLBACK = 1 << 2
FAIL_EBS_MISSING = 1 << 3
FAIL_EBS_INVALID = 1 << 4
FAIL_EBS_ORDER = 1 << 5
FAIL_EVENT_TRUNCATED = 1 << 6
FAIL_RAD_MISSING = 1 << 7
FAIL_RAD_INVALID = 1 << 8
FAIL_NONCE_MISMATCH = 1 << 9
FAIL_BOOT_ID_MISSING = 1 << 10
FAIL_OFFER = 1 << 11
FAIL_EBS_COVERAGE = 1 << 12

PART_NOT_SELECTED = 0
PART_MISSING = 1
PART_INVALID = 2
PART_VALID = 3

AP_NOT_OBSERVED = 0
AP_VALID = 1
AP_INVALID = 2
AP_GATE_SKIPPED = 3
AP_ACCESS_BUSY = 4

AP_FLAG_VALID = 1 << 0
AP_FLAG_TX_VALID = 1 << 1
AP_FLAG_RX_VALID = 1 << 2
AP_FLAG_TX_STABLE = 1 << 3
AP_FLAG_RX_STABLE = 1 << 4
AP_FLAGS_REQUIRED = 0x1F

EBS_ORDER_UNKNOWN = 0
EBS_ORDER_NPA_FIRST = 1
EBS_ORDER_GLINK_FIRST = 2

NPA_PRE_VALID = 1 << 0
NPA_POST_VALID = 1 << 1
NPA_CONTEXT_STABLE = 1 << 2
NPA_ALLOC_VERIFIED = 1 << 3
NPA_QUEUES_EMPTY = 1 << 4
NPA_UNFINISHED = 1 << 5
NPA_COMPLETED_UNRETIRED = 1 << 6
NPA_WAITER_ACTIVE = 1 << 7
NPA_COUNTS_COMPARABLE = 1 << 8
UNKNOWN_COUNT = 0xFFFFFFFF

STAGE_NPA_BEFORE = 2
STAGE_NPA_AFTER = 3
STAGE_GLINK_BEFORE = 4
STAGE_GLINK_AFTER = 5

HEADER_FMT = "<IHHIIIIIIIIQQQ"
EBS_FMT = "<28IQ"
EVENT_FMT = "<IIIIIIIIQQ"
AP_FMT = "<22IQ"


def crc32(data: bytes) -> int:
    value = 0xFFFFFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0xEDB88320 & (0 - (value & 1)))
    return value ^ 0xFFFFFFFF


def _unpack_header(payload: bytes) -> dict[str, Any]:
    values = struct.unpack_from(HEADER_FMT, payload, 0)
    names = (
        "magic", "version", "header_size", "total_size", "flags", "failure_mask",
        "boot_id", "usb_status", "ebs_status", "radar_status", "reserved0",
        "boot_nonce", "sample_timer", "reserved1",
    )
    return dict(zip(names, values))


def _unpack_ebs(raw: bytes) -> dict[str, Any]:
    v = struct.unpack(EBS_FMT, raw)
    return {
        "status": v[0], "flags": v[1], "failure": v[2],
        "final_failure": v[3], "stage": v[4], "state": v[5],
        "callback_mask": v[6], "event_count": v[7], "event_stored": v[8],
        "attempts_used": v[9], "success_attempt": v[10], "order": v[11],
        "count_before": list(v[12:16]), "count_after": list(v[16:20]),
        "waiter_before": v[20], "waiter_after": v[21],
        "message_id_before": v[22], "message_id_after": v[23],
        "context_stable": v[24], "npa_flags": v[25],
        "blockers": v[26], "reserved": v[27], "boot_nonce": v[28],
    }


def _unpack_event(raw: bytes) -> dict[str, Any]:
    v = struct.unpack(EVENT_FMT, raw)
    return {
        "sequence": v[0], "attempt": v[1], "stage": v[2], "flags": v[3],
        "failure_reason": v[4], "waiter_first": v[5],
        "message_id_first": v[6], "allocation_generation": v[7],
        "tick": v[8], "callback_address": v[9],
    }


def _unpack_ap(raw: bytes) -> dict[str, Any]:
    v = struct.unpack(AP_FMT, raw)
    return {
        "phase": v[0], "status": v[1], "gate": v[2], "change_class": v[3],
        "delta_mask": v[4], "local_ops": v[5], "local_ops_delta": v[6],
        "reads": v[7], "tx_offset": v[8], "tx_bytes": v[9],
        "rx_offset": v[10], "rx_bytes": v[11], "tx_read": v[12],
        "tx_write": v[13], "rx_read": v[14], "rx_write": v[15],
        "tx_read2": v[16], "tx_write2": v[17], "rx_read2": v[18],
        "rx_write2": v[19], "validity_flags": v[20], "toc_rc": v[21],
        "nonce": v[22],
    }


def _event_required_mask(events: list[dict[str, Any]]) -> int:
    mask = 0
    for event in events:
        stage = event["stage"]
        if STAGE_NPA_BEFORE <= stage <= STAGE_GLINK_AFTER:
            mask |= 1 << (stage - STAGE_NPA_BEFORE)
    return mask


def parse_bundle(payload: bytes, outer: dict[str, Any] | None = None) -> dict[str, Any]:
    """Parse and cross-check one 1560-byte type-5 payload.

    The result keeps independent booleans for envelope validity, complete
    same-boot diagnostic correlation, and the source capture's zero-loss state.
    """
    blockers: list[str] = []
    contradictions: list[str] = []
    if len(payload) != SIZE:
        return {"valid": False, "diagnostic_complete": False,
                "blockers": ["size"], "contradictions": [], "payload": {}}
    header = _unpack_header(payload)
    stored_crc = struct.unpack_from("<I", payload, CRC_OFFSET)[0]
    actual_crc = crc32(payload[:CRC_OFFSET])
    envelope_valid = (
        header["magic"] == MAGIC and header["version"] == VERSION and
        header["header_size"] == HEADER_SIZE and
        header["total_size"] == SIZE and stored_crc == actual_crc)
    if not envelope_valid:
        blockers.append("envelope")

    usb_raw = payload[64:704]
    ebs_raw = payload[704:824]
    event_raw = payload[824:1208]
    ap_raw = payload[1208:1496]
    usb = usbdiag.parse_record(usb_raw)
    ebs = _unpack_ebs(ebs_raw)
    events = [_unpack_event(event_raw[i * 48:(i + 1) * 48])
              for i in range(MAX_EVENTS)]
    aps = [_unpack_ap(ap_raw[i * 96:(i + 1) * 96]) for i in range(3)]

    usb_structure_ok = not usb.get("issues")
    required_usb_flags = (usbdiag.FLAG_READ_ONLY |
                          usbdiag.FLAG_NO_HANDOFF_RECORD |
                          usbdiag.FLAG_NO_POST_EBS_FW_SERVICES)
    usb_required_flags_ok = (
        (usb.get("flags", 0) & required_usb_flags) == required_usb_flags)
    usb_synthetic = bool(
        (usb.get("flags", 0) & usbdiag.FLAG_SYNTHETIC) or
        (usb.get("source_mask", 0) &
         (usbdiag.SOURCE_HOST_MODEL | usbdiag.SOURCE_SYNTHETIC)))
    usb_identity_ok = (
        usb.get("usb_image_sha256") == EXPECTED_USB_CONTROLLER_SHA256)
    cb = usb.get("callback", {})
    cb_need = (usbdiag.CALLBACK_FLAG_IDENTITY_VERIFIED |
               usbdiag.CALLBACK_FLAG_BEFORE_CAPTURED |
               usbdiag.CALLBACK_FLAG_AFTER_CAPTURED)
    usb_callback_ok = bool(
        usb_structure_ok and cb.get("state") == usbdiag.CALLBACK_RETURNED and
        cb.get("failure") == usbdiag.FAIL_NONE and
        cb.get("enter_count") == 1 and cb.get("return_count") == 1 and
        (cb.get("flags", 0) & cb_need) == cb_need)
    usb_valid = usb_structure_ok and usb_required_flags_ok and usb_identity_ok
    expected_usb_status = (PART_VALID if usb_valid else
                           PART_INVALID if any(usb_raw) else PART_MISSING)
    if header["usb_status"] != expected_usb_status:
        contradictions.append("usb_status_mismatch")
    if bool(header["flags"] & FLAG_USB_PRESENT) != bool(any(usb_raw)):
        contradictions.append("usb_present_flag_mismatch")
    if bool(header["flags"] & FLAG_USB_VALID) != usb_valid:
        contradictions.append("usb_valid_flag_mismatch")
    if bool(header["flags"] & FLAG_USB_CALLBACK) != usb_callback_ok:
        contradictions.append("usb_callback_flag_mismatch")
    if not usb_callback_ok and not (header["failure_mask"] & FAIL_USB_CALLBACK):
        contradictions.append("usb_callback_failure_undeclared")
    if not usb_valid and not (header["failure_mask"] &
                              (FAIL_USB_MISSING | FAIL_USB_INVALID)):
        contradictions.append("usb_failure_undeclared")

    ebs_nonzero = any(ebs_raw)
    ebs_declared_valid = ebs["status"] == PART_VALID
    ebs_basic_valid = bool(
        ebs_declared_valid and ebs["boot_nonce"] != 0 and
        ebs["order"] in (EBS_ORDER_NPA_FIRST, EBS_ORDER_GLINK_FIRST))
    expected_ebs_status = (
        PART_VALID if ebs_basic_valid else
        PART_INVALID if ebs_nonzero else PART_MISSING)
    if header["ebs_status"] != expected_ebs_status:
        contradictions.append("ebs_status_mismatch")
    if ebs["event_stored"] > MAX_EVENTS:
        contradictions.append("ebs_event_stored_overflow")
    if ebs["event_stored"] != min(ebs["event_count"], MAX_EVENTS):
        contradictions.append("ebs_event_stored_mismatch")
    used_events = events[:min(ebs["event_stored"], MAX_EVENTS)]
    if any(e["sequence"] != i + 1 for i, e in enumerate(used_events)):
        contradictions.append("ebs_event_sequence")
    if ebs_basic_valid:
        if _event_required_mask(used_events) != 0xF:
            contradictions.append("ebs_event_coverage")
    if bool(header["flags"] & FLAG_EBS_PRESENT) != ebs_nonzero:
        contradictions.append("ebs_present_flag_mismatch")
    if bool(header["flags"] & FLAG_EBS_VALID) != ebs_basic_valid:
        contradictions.append("ebs_valid_flag_mismatch")
    if bool(header["flags"] & FLAG_EBS_ORDER) != (
            ebs["order"] in (EBS_ORDER_NPA_FIRST, EBS_ORDER_GLINK_FIRST)):
        contradictions.append("ebs_order_flag_mismatch")
    if ebs_basic_valid:
        before = ebs["count_before"]
        after = ebs["count_after"]
        flags = ebs["npa_flags"]
        if bool(flags & NPA_COUNTS_COMPARABLE) != bool(
                flags & NPA_PRE_VALID and flags & NPA_POST_VALID):
            contradictions.append("npa_comparability_mismatch")
        known_after = all(v != UNKNOWN_COUNT for v in after[:3])
        if known_after:
            derived_empty = after[0] == 0 and after[1] == 0 and after[2] == 0
            if bool(flags & NPA_QUEUES_EMPTY) != derived_empty:
                contradictions.append("npa_empty_mismatch")
            derived_unfinished = after[0] != 0 or after[1] != 0
            if bool(flags & NPA_UNFINISHED) != derived_unfinished:
                contradictions.append("npa_unfinished_mismatch")
            derived_completed = after[2] != 0
            if bool(flags & NPA_COMPLETED_UNRETIRED) != derived_completed:
                contradictions.append("npa_completed_mismatch")
        if bool(flags & NPA_WAITER_ACTIVE) != (ebs["waiter_after"] != 0):
            contradictions.append("npa_waiter_mismatch")

    expected_radar: list[int] = []
    for index, ap in enumerate(aps):
        expected_phase = index + 1
        if ap["phase"] != expected_phase:
            contradictions.append(f"ap{index}_phase")
        valid = (ap["status"] == AP_VALID and
                 ap["validity_flags"] == AP_FLAGS_REQUIRED)
        if ap["status"] == AP_VALID and not valid:
            contradictions.append(f"ap{index}_valid_flags")
        expected_radar.append(ap["status"])
        phase_flag = 1 << (6 + index)
        if bool(header["flags"] & phase_flag) != valid:
            contradictions.append(f"ap{index}_flag")
    if all(v == AP_VALID for v in expected_radar):
        expected_header_radar = PART_VALID
    elif any(v in (AP_INVALID, AP_GATE_SKIPPED, AP_ACCESS_BUSY)
             for v in expected_radar):
        expected_header_radar = PART_INVALID
    else:
        expected_header_radar = PART_MISSING
    if header["radar_status"] != expected_header_radar:
        contradictions.append("radar_status_mismatch")

    usb_nonce = usb.get("boot_nonce", 0) if usb_valid else 0
    ebs_nonce = ebs["boot_nonce"] if ebs_basic_valid else 0
    common_nonce = usb_nonce if usb_nonce and usb_nonce == ebs_nonce else 0
    if bool(header["flags"] & FLAG_NONCE_MATCH) != bool(common_nonce):
        contradictions.append("nonce_match_flag")
    if header["boot_nonce"] != common_nonce:
        contradictions.append("header_nonce")
    if common_nonce:
        for index, ap in enumerate(aps):
            if ap["status"] == AP_VALID and ap["nonce"] != common_nonce:
                contradictions.append(f"ap{index}_nonce")
    if not common_nonce and not (header["failure_mask"] & FAIL_NONCE_MISMATCH):
        contradictions.append("nonce_failure_undeclared")
    if header["boot_id"] == 0 and not (header["failure_mask"] & FAIL_BOOT_ID_MISSING):
        contradictions.append("boot_id_failure_undeclared")
    if header["boot_id"] != 0 and (header["failure_mask"] & FAIL_BOOT_ID_MISSING):
        contradictions.append("boot_id_failure_spurious")

    if ebs_basic_valid and ebs["event_count"] > MAX_EVENTS:
        if not (header["failure_mask"] & FAIL_EVENT_TRUNCATED):
            contradictions.append("event_truncation_undeclared")
    if not ebs_basic_valid and ebs_nonzero:
        if not (header["failure_mask"] & FAIL_EBS_INVALID):
            contradictions.append("ebs_invalid_failure_undeclared")
    if ebs_basic_valid and _event_required_mask(used_events) != 0xF:
        if not (header["failure_mask"] & FAIL_EBS_COVERAGE):
            contradictions.append("ebs_coverage_failure_undeclared")
    if expected_header_radar != PART_VALID:
        need = FAIL_RAD_MISSING if expected_header_radar == PART_MISSING else FAIL_RAD_INVALID
        if not (header["failure_mask"] & need):
            contradictions.append("radar_failure_undeclared")

    required_flags = (FLAG_USB_VALID | FLAG_USB_CALLBACK | FLAG_EBS_VALID |
                      FLAG_EBS_ORDER | FLAG_RAD_POSTEBS | FLAG_RAD_FIRST |
                      FLAG_RAD_PRELOCAL | FLAG_NONCE_MATCH)
    derived_complete = (
        envelope_valid and not contradictions and
        header["failure_mask"] == 0 and
        (header["flags"] & required_flags) == required_flags and
        header["boot_id"] != 0 and header["boot_nonce"] != 0 and
        bool(header["flags"] & FLAG_NO_FW_ACTIONS))
    if bool(header["flags"] & FLAG_DIAG_COMPLETE) != derived_complete:
        contradictions.append("diag_complete_flag")
    if header["failure_mask"] != 0:
        blockers.append("failure_mask_nonzero")
    if contradictions:
        blockers.append("contradiction")
    if outer is not None:
        if int(outer.get("type", -1)) != uxlog.FRAME_TYPE_RPM_BUNDLE:
            blockers.append("outer_type")
        if int(outer.get("boot_id", 0)) != header["boot_id"]:
            blockers.append("outer_boot_id")
        if int(outer.get("boot_id", 0)) == 0:
            blockers.append("outer_boot_id_zero")
        if int(outer.get("flags", 0)) != uxlog.FLAG_INCREMENTAL:
            blockers.append("outer_flags")
    else:
        blockers.append("outer_header_missing")

    return {
        "valid": bool(envelope_valid and not contradictions),
        "diagnostic_complete": bool(derived_complete and outer is not None and
                                    not blockers),
        "envelope_valid": bool(envelope_valid),
        "crc_stored": stored_crc,
        "crc_actual": actual_crc,
        "blockers": sorted(set(blockers)),
        "contradictions": sorted(set(contradictions)),
        "header": header,
        "synthetic": usb_synthetic,
        "usb": {
            "structure_ok": usb_structure_ok,
            "required_flags_ok": usb_required_flags_ok,

            "identity_ok": usb_identity_ok,
            "callback_complete": usb_callback_ok,
            "nonce": usb.get("boot_nonce", 0),
            "issues": usb.get("issues", []),
        },
        "ebs": {**ebs, "events": used_events},
        "ap": aps,
    }


def parse_jsonl(path: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        row["_line"] = line_number
        rows.append(row)
    if not rows:
        return {"diagnostic_complete": False, "raw_capture_lossless": False,
                "blockers": ["empty_jsonl"]}

    boot_ids = {int(row.get("boot_id", 0)) for row in rows}
    blockers: list[str] = []
    if len(boot_ids) != 1 or 0 in boot_ids:
        blockers.append("cross_boot_or_zero_boot_id")
    boot_id = next(iter(boot_ids)) if len(boot_ids) == 1 else 0

    sequence_gaps: list[dict[str, int]] = []
    duplicate_sequences: list[int] = []
    dropped_samples: list[int] = []
    previous_sequence: int | None = None
    for row in sorted(rows, key=lambda r: (int(r.get("sequence", 0)), r["_line"])):
        sequence = int(row.get("sequence", 0))
        dropped_samples.append(int(row.get("dropped_bytes", 0)))
        if previous_sequence is not None:
            if sequence == previous_sequence:
                duplicate_sequences.append(sequence)
            elif sequence != ((previous_sequence + 1) & 0xFFFFFFFF):
                sequence_gaps.append({"after": previous_sequence, "next": sequence,
                                      "line": row["_line"]})
        previous_sequence = sequence

    bundle_rows = [r for r in rows
                   if int(r.get("type", 0)) == uxlog.FRAME_TYPE_RPM_BUNDLE]
    payloads = []
    for row in bundle_rows:
        try:
            payloads.append(base64.b64decode(row.get("payload_b64", ""), validate=True))
        except Exception:
            blockers.append("payload_base64")
            payloads.append(b"")
    unique_payloads = list(dict.fromkeys(payloads))
    if not bundle_rows:
        blockers.append("bundle_missing")
        return {"diagnostic_complete": False, "raw_capture_lossless": False,
                "boot_id": boot_id, "blockers": sorted(set(blockers)),
                "bundle_count": 0, "unique_bundle_count": 0}
    if len(unique_payloads) != 1:
        blockers.append("multiple_conflicting_bundles")
        parsed: dict[str, Any] = {"valid": False, "diagnostic_complete": False,
                                  "blockers": ["multiple_conflicting_bundles"]}
    else:
        chosen = next((row for row in bundle_rows
                       if base64.b64decode(row.get("payload_b64", "")) == unique_payloads[0]),
                      bundle_rows[0])
        parsed = parse_bundle(unique_payloads[0], chosen)
        blockers.extend(parsed.get("blockers", []))

    raw_lossless = (
        not sequence_gaps and all(v == 0 for v in dropped_samples) and
        not any(int(r.get("dropped_bytes", 0)) != 0 for r in rows))
    result = {
        "schema": 1,
        "boot_id": boot_id,
        "boot_ids": sorted(boot_ids),
        "row_count": len(rows),
        "bundle_count": len(bundle_rows),
        "unique_bundle_count": len(unique_payloads),
        "sequence_gaps": sequence_gaps,
        "duplicate_sequences": duplicate_sequences,
        "dropped_min": min(dropped_samples),
        "dropped_max": max(dropped_samples),
        "raw_capture_lossless": bool(raw_lossless),
        "diagnostic_complete": bool(parsed.get("diagnostic_complete")) and
                               "cross_boot_or_zero_boot_id" not in blockers,
        "blockers": sorted(set(blockers)),
        "bundle": parsed,
        "scope": "diagnostic correlation only; never proves remote reset or AP FIFO exclusion",
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = parse_jsonl(args.jsonl)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if (result.get("diagnostic_complete") and
                 not result.get("bundle", {}).get("synthetic")) else 1


if __name__ == "__main__":
    raise SystemExit(main())