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
STAGE_GLINK_RETURN_W0 = 0x106

FLAG_GLINK_RETURN_W0_VALID = 0x10000000
GLINK_RETURN_W0_META = 0x57300101  # magic 0x5730, ABI v1, valid bit

HEADER_FMT = "<IHHIIIIIIIIQQQ"
EBS_FMT = "<28IQ"
EVENT_FMT = "<IIIIIIIIQQ"
AP_FMT = "<22IQ"

ORDER_MAGIC = 0x31544F44
ORDER_VERSION = 1
ORDER_KIND_COUNT = 7
ORDER_FMT = "<8I7I"
ORDER_FLAG_INITIALIZED = 1 << 0
ORDER_FLAG_OVERFLOW = 1 << 1
ORDER_FLAG_DUPLICATE = 1 << 2
ORDER_FLAG_NESTED = 1 << 3
ORDER_FLAG_INVALID_ARGUMENT = 1 << 4
ORDER_FLAG_ATTEMPT_ORDER = 1 << 5
ORDER_FLAG_NESTING_OVERFLOW = 1 << 6
ORDER_FLAG_RETRY = 1 << 7
ORDER_ERROR_MASK = (ORDER_FLAG_OVERFLOW | ORDER_FLAG_DUPLICATE |
                    ORDER_FLAG_INVALID_ARGUMENT | ORDER_FLAG_ATTEMPT_ORDER |
                    ORDER_FLAG_NESTING_OVERFLOW)
ORDER_SEQUENCE_MASK = 0x7FFFFFFF
ORDER_NESTED_BIT = 0x80000000
ORDER_KIND_NAMES = (
    "usb_enter", "usb_return", "npa_enter", "npa_return",
    "glink_enter", "glink_return", "ebs_success",
)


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


def _unpack_order(raw: bytes) -> dict[str, Any]:
    v = struct.unpack(ORDER_FMT, raw)
    return {
        "magic": v[0], "version": v[1], "flags": v[2], "attempt": v[3],
        "next_sequence": v[4], "attempt_mask": v[5],
        "complete_mask": v[6], "observed_mask": v[7],
        "sequence_raw": list(v[8:15]),
    }


def _order_relation(a_enter: int, a_return: int,
                    b_enter: int, b_return: int) -> str:
    if not (a_enter and a_return and b_enter and b_return):
        return "unknown"
    if a_return < b_enter:
        return "a_before_b"
    if b_return < a_enter:
        return "b_before_a"
    if a_enter < b_enter < b_return < a_return:
        return "b_inside_a"
    if b_enter < a_enter < a_return < b_return:
        return "a_inside_b"
    return "interleaved"


def _assess_order(raw: bytes, envelope_valid: bool,
                  ebs: dict[str, Any], header: dict[str, Any]) -> dict[str, Any]:
    """Independently assess the R2.100 ordered callback extension.

    This summary is deliberately not folded into the legacy bundle validity
    or diagnostic_complete flags. It can only establish relative callback
    windows; it never proves remote cleanup, request ownership, or FIFO
    exclusion.
    """
    result: dict[str, Any] = {
        "present": any(raw), "valid": False, "contradictions": [],
        "attempt": 0, "flags": 0, "next_sequence": 0,
        "attempt_mask": 0, "complete_mask": 0, "observed_mask": 0,
        "sequence": {}, "ordered": [], "relations": {
            "usb_vs_npa": "unknown", "usb_vs_glink": "unknown",
            "npa_vs_glink": "unknown",
        },
        "usb_npa_interpretation": "Order diagnostic is absent or invalid; no attribution conclusion.",
        "npa_glink_matches_ebs_order": None,
        "proves_remote_cleanup": False,
        "proves_ap_fifo_exclusion": False,
        "proves_request_ownership": False,
        "scope": "relative callback windows only; never proves cleanup completion, request ownership, remote reset or global FIFO exclusion",
    }
    if not any(raw):
        result["blocked_reason"] = "not_present"
        return result
    order = _unpack_order(raw)
    result.update({k: order[k] for k in ("flags", "attempt", "next_sequence",
                                         "attempt_mask", "complete_mask",
                                         "observed_mask")})
    bad: list[str] = []
    if not envelope_valid:
        bad.append("envelope_invalid")
    if order["magic"] != ORDER_MAGIC or order["version"] != ORDER_VERSION:
        bad.append("magic_version")
    if (order["flags"] & ORDER_FLAG_INITIALIZED) == 0:
        bad.append("not_initialized")
    if order["flags"] & ORDER_ERROR_MASK:
        bad.append("error_flags")
    attempt = order["attempt"]
    if attempt < 1 or attempt > 4:
        bad.append("attempt_range")
    bit = 1 << (attempt - 1) if 1 <= attempt <= 4 else 0
    if bit == 0 or not (order["attempt_mask"] & bit):
        bad.append("attempt_mask")
    if bit == 0 or not (order["complete_mask"] & bit):
        bad.append("complete_mask")
    if order["attempt_mask"] & ~0x0F:
        bad.append("attempt_mask_range")
    if order["complete_mask"] & ~order["attempt_mask"]:
        bad.append("complete_mask_range")
    if attempt and ebs.get("success_attempt") != attempt:
        bad.append("success_attempt_mismatch")
    if attempt and int(ebs.get("attempts_used", 0)) < attempt:
        bad.append("attempts_used_mismatch")
    if order["attempt_mask"]:
        used = max(i + 1 for i in range(4) if order["attempt_mask"] & (1 << i))
        if order["attempt_mask"] != (1 << used) - 1:
            bad.append("attempt_mask_not_contiguous")
        if int(ebs.get("attempts_used", 0)) != used:
            bad.append("attempts_used_mask_mismatch")

    seq: dict[str, dict[str, Any]] = {}
    seen: set[int] = set()
    observed = 0
    nested_seen = False
    for index, name in enumerate(ORDER_KIND_NAMES):
        word = int(order["sequence_raw"][index])
        value = word & ORDER_SEQUENCE_MASK
        nested = bool(word & ORDER_NESTED_BIT)
        if word & ~(ORDER_SEQUENCE_MASK | ORDER_NESTED_BIT):
            bad.append(f"{name}_reserved_bits")
        if value == 0:
            bad.append(f"{name}_missing")
        else:
            observed |= 1 << index
            if value in seen:
                bad.append(f"{name}_duplicate_sequence")
            seen.add(value)
            if nested:
                nested_seen = True
                if name == "ebs_success":
                    bad.append("ebs_success_nested")
        seq[name] = {"raw": word, "value": value, "nested": nested}
    result["sequence"] = seq
    if observed != (1 << ORDER_KIND_COUNT) - 1:
        bad.append("observed_not_complete")
    if order["observed_mask"] != observed:
        bad.append("observed_mask_mismatch")
    if nested_seen and not (order["flags"] & ORDER_FLAG_NESTED):
        bad.append("nested_flag_missing")
    # The compact flags cover all attempts retained by the full REBS record;
    # an earlier failed/nested attempt may therefore set NESTED while the
    # selected successful attempt has no nested event of its own.

    values = [seq[name]["value"] for name in ORDER_KIND_NAMES if seq[name]["value"]]
    max_sequence = max(values) if values else 0
    if order["next_sequence"] == 0 or order["next_sequence"] <= max_sequence:
        bad.append("next_sequence")
    if order["next_sequence"] > ORDER_SEQUENCE_MASK + 1:
        bad.append("next_sequence_range")
    if len(seen) != len(values):
        bad.append("duplicate_sequences")

    if observed == (1 << ORDER_KIND_COUNT) - 1:
        for enter, leave in (("usb_enter", "usb_return"),
                             ("npa_enter", "npa_return"),
                             ("glink_enter", "glink_return")):
            if seq[enter]["value"] >= seq[leave]["value"]:
                bad.append(f"{enter}_{leave}_order")
        ebs_seq = seq["ebs_success"]["value"]
        if any(ebs_seq <= seq[name]["value"] for name in ORDER_KIND_NAMES[:-1]):
            bad.append("ebs_success_not_last")
        result["ordered"] = [
            {"kind": name, "sequence": seq[name]["value"],
             "nested": seq[name]["nested"]}
            for name in sorted(ORDER_KIND_NAMES,
                               key=lambda n: seq[n]["value"] if seq[n]["value"] else 1 << 60)
        ]
        result["relations"] = {
            "usb_vs_npa": _order_relation(
                seq["usb_enter"]["value"], seq["usb_return"]["value"],
                seq["npa_enter"]["value"], seq["npa_return"]["value"]),
            "usb_vs_glink": _order_relation(
                seq["usb_enter"]["value"], seq["usb_return"]["value"],
                seq["glink_enter"]["value"], seq["glink_return"]["value"]),
            "npa_vs_glink": _order_relation(
                seq["npa_enter"]["value"], seq["npa_return"]["value"],
                seq["glink_enter"]["value"], seq["glink_return"]["value"]),
        }
        nested_pairs = (
            ("usb_vs_npa", ("usb_enter", "usb_return"),
             ("npa_enter", "npa_return")),
            ("usb_vs_glink", ("usb_enter", "usb_return"),
             ("glink_enter", "glink_return")),
            ("npa_vs_glink", ("npa_enter", "npa_return"),
             ("glink_enter", "glink_return")),
        )
        for relation_name, a_names, b_names in nested_pairs:
            relation = result["relations"][relation_name]
            inner = None
            if relation == "a_inside_b":
                inner = a_names
            elif relation == "b_inside_a":
                inner = b_names
            if inner is not None:
                if not all(seq[name]["nested"] for name in inner):
                    bad.append(f"{relation_name}_nested_bit_missing")

        npa_glink = result["relations"]["npa_vs_glink"]
        if npa_glink == "a_before_b":
            matches = ebs.get("order") == EBS_ORDER_NPA_FIRST
        elif npa_glink == "b_before_a":
            matches = ebs.get("order") == EBS_ORDER_GLINK_FIRST
        else:
            matches = None
        result["npa_glink_matches_ebs_order"] = matches
        if matches is False:
            bad.append("npa_glink_order_mismatch")

        usb_npa = result["relations"]["usb_vs_npa"]
        interpretations = {
            "a_before_b": (
                "USB callback returned before the NPA callback entered; the "
                "NPA before/after snapshots occur later and cannot by themselves "
                "prove that this USB callback issued the observed NPA activity."
            ),
            "b_before_a": (
                "NPA callback returned before the USB callback entered; those "
                "NPA snapshots cannot include requests issued synchronously by "
                "this later USB callback."
            ),
            "b_inside_a": (
                "NPA callback ran inside the USB callback window; temporal "
                "nesting is proven, but counts alone do not assign ownership."
            ),
            "a_inside_b": (
                "USB callback ran inside the NPA callback window; the NPA AFTER "
                "snapshot may include synchronous USB effects, but counts alone "
                "do not prove request origin or causation."
            ),
            "interleaved": (
                "USB and NPA enter/return intervals interleave; no simple "
                "before/after or containment attribution is justified."
            ),
        }
        result["usb_npa_interpretation"] = interpretations.get(
            usb_npa, "Relative USB/NPA ordering is unknown.")
    if bad:
        result["contradictions"] = sorted(set(bad))
        result["blocked_reason"] = result["contradictions"][0]
    else:
        result["valid"] = True
    return result


def _event_required_mask(events: list[dict[str, Any]]) -> int:
    mask = 0
    for event in events:
        stage = event["stage"]
        if STAGE_NPA_BEFORE <= stage <= STAGE_GLINK_AFTER:
            mask |= 1 << (stage - STAGE_NPA_BEFORE)
    return mask


def _assess_return_w0(events: list[dict[str, Any]],
                      ebs: dict[str, Any], header: dict[str, Any],
                      envelope_valid: bool, ebs_basic_valid: bool) -> dict[str, Any]:
    """Assess the build-specific W0 residue without changing legacy validity."""
    result: dict[str, Any] = {
        "present": False,
        "valid": False,
        "status": "missing",
        "value": None,
        "zero": None,
        "abi_version": 1,
        "attempt": None,
        "sequence": None,
        "blockers": [],
    }
    blockers: list[str] = []
    matches = [ev for ev in events if ev["stage"] == STAGE_GLINK_RETURN_W0]
    if not matches:
        result["blockers"] = blockers
        return result
    result["present"] = True
    result["status"] = "invalid"
    if len(matches) != 1:
        blockers.append("duplicate_w0_event")
    ev = matches[0]
    result["attempt"] = ev["attempt"]
    result["sequence"] = ev["sequence"]
    if not envelope_valid:
        blockers.append("bundle_envelope_invalid")
    if not ebs_basic_valid or ebs.get("status") != PART_VALID:
        blockers.append("ebs_not_valid")
    if ebs.get("event_count", 0) > MAX_EVENTS:
        blockers.append("event_stream_truncated")
    if header.get("boot_nonce", 0) == 0 or ebs.get("boot_nonce") != header.get("boot_nonce"):
        blockers.append("boot_nonce_binding")
    if ebs.get("success_attempt") != ev["attempt"]:
        blockers.append("attempt_mismatch")
    if ev["flags"] != (1 | FLAG_GLINK_RETURN_W0_VALID):
        blockers.append("w0_flags_or_valid_bit")
    if ev["failure_reason"] != 0:
        blockers.append("w0_failure_nonzero")
    if ev["message_id_first"] != GLINK_RETURN_W0_META:
        blockers.append("w0_meta_or_version")
    if ev["callback_address"] == 0:
        blockers.append("w0_callback_missing")

    attempt = ebs.get("success_attempt")
    before = [x for x in events
              if x["stage"] == STAGE_GLINK_BEFORE and x["attempt"] == attempt]
    after = [x for x in events
             if x["stage"] == STAGE_GLINK_AFTER and x["attempt"] == attempt]
    success = [x for x in events
               if x["stage"] == 6 and x["attempt"] == attempt]
    if len(before) != 1 or len(after) != 1 or len(success) != 1:
        blockers.append("glink_return_window")
    elif not (
            before[0]["sequence"] < after[0]["sequence"] <
            ev["sequence"] < success[0]["sequence"]
            and before[0]["tick"] <= after[0]["tick"] <= ev["tick"] <=
            success[0]["tick"]):
        blockers.append("w0_order")
    if len(after) == 1 and (after[0]["flags"] & 0x2) == 0:
        blockers.append("glink_return_not_marked_returned")
    if not blockers:
        value = int(ev["waiter_first"]) & 0xFFFFFFFF
        result.update({
            "valid": True,
            "status": "valid_zero" if value == 0 else "valid_nonzero",
            "value": value,
            "zero": value == 0,
        })
    else:
        result["value"] = None
        result["zero"] = None
    result["blockers"] = blockers
    return result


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
    order_raw = payload[1496:1556]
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
        "order_diagnostics": _assess_order(order_raw, envelope_valid, ebs, header),
        "ap": aps,
        "return_w0": _assess_return_w0(used_events, ebs, header,
                                       envelope_valid, ebs_basic_valid),
    }


def _frame_key(frame: dict[str, Any]) -> tuple:
    payload = frame.get("payload", frame.get("_payload", b""))
    return (int(frame.get("type", -1)), int(frame.get("flags", 0)),
            int(frame.get("boot_id", 0)), int(frame.get("sequence", 0)),
            int(frame.get("dropped_bytes", 0)), bytes(payload))


def decode_jsonl_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        payload_text = row.get("payload_b64", "")
        try:
            payload = base64.b64decode(payload_text, validate=True)
        except Exception:
            payload = b""
            row["_payload_decode_error"] = True
        row["_line"] = line_number
        row["_payload"] = payload
        rows.append(row)
    return rows


def parse_raw_exact(raw: bytes) -> tuple[list[dict[str, Any]], int, bool, str | None]:
    """Parse a raw UTF-8-free UXNL1 stream from byte 0 with no skipped bytes.

    parse_usb_frame verifies version, header length, payload length and the
    outer CRC-16 for every record.  Exact consumption means no leading/trailing
    junk or truncated tail is silently ignored.
    """
    frames: list[dict[str, Any]] = []
    offset = 0
    while offset < len(raw):
        parsed = uxlog.parse_usb_frame(raw, offset)
        if parsed is None:
            return frames, offset, False, "invalid-or-truncated-frame"
        frame, end = parsed
        if end <= offset:
            return frames, offset, False, "zero-length-progress"
        frames.append(frame)
        offset = end
    return frames, offset, offset == len(raw), None


def _analyze_arrival(rows: list[dict[str, Any]]) -> dict[str, Any]:
    boot_ids = sorted({int(r.get("boot_id", 0)) for r in rows})
    single_boot = len(boot_ids) == 1 and boot_ids[0] != 0
    sequence_gaps: list[dict[str, int]] = []
    out_of_order: list[dict[str, int]] = []
    conflicting_duplicates: list[dict[str, Any]] = []
    duplicate_identical: list[dict[str, Any]] = []
    dropped_changes: list[dict[str, int]] = []
    seen: dict[tuple[int, int], tuple] = {}
    first_seq: int | None = None
    last_seq: int | None = None
    previous_boot: int | None = None
    previous_seq: int | None = None
    previous_dropped: int | None = None
    contiguous = True
    monotonic = True

    for row in rows:
        boot = int(row.get("boot_id", 0))
        seq = int(row.get("sequence", 0))
        dropped = int(row.get("dropped_bytes", 0))
        key = _frame_key(row)
        if first_seq is None:
            first_seq = seq
        if previous_seq is not None and previous_boot == boot and previous_dropped is not None and dropped != previous_dropped:
            dropped_changes.append({"after": previous_seq, "next": seq,
                                    "from": previous_dropped, "to": dropped,
                                    "line": row.get("_line", 0)})
        if previous_boot is not None and boot != previous_boot:
            contiguous = False
            monotonic = False
            previous_seq = None
            previous_dropped = None
        known = seen.get((boot, seq))
        if known is not None:
            if known == key:
                duplicate_identical.append({"sequence": seq, "line": row.get("_line", 0)})
                continue
            conflicting_duplicates.append({"sequence": seq, "line": row.get("_line", 0)})
            monotonic = False
            contiguous = False
            continue
        seen[(boot, seq)] = key
        if previous_boot == boot and previous_seq is not None:
            expected = (previous_seq + 1) & 0xFFFFFFFF
            if seq != expected:
                if seq < previous_seq:
                    out_of_order.append({"after": previous_seq, "next": seq,
                                         "line": row.get("_line", 0)})
                    monotonic = False
                else:
                    sequence_gaps.append({"after": previous_seq, "next": seq,
                                          "line": row.get("_line", 0)})
                contiguous = False
        previous_boot = boot
        previous_seq = seq
        previous_dropped = dropped
        last_seq = seq

    return {
        "boot_ids": boot_ids,
        "single_boot": single_boot,
        "first_sequence": first_seq,
        "last_sequence": last_seq,
        "window_contiguous": contiguous,
        "arrival_monotonic": monotonic,
        "sequence_gaps": sequence_gaps,
        "out_of_order": out_of_order,
        "conflicting_duplicates": conflicting_duplicates,
        "duplicate_identical": duplicate_identical,
        "dropped_changes": dropped_changes,
    }


def parse_jsonl(path: Path, raw_path: Path | None = None) -> dict[str, Any]:
    rows = decode_jsonl_rows(path)
    if not rows:
        return {"diagnostic_complete": False, "transport_accept": False,
                "raw_verified": False, "blockers": ["empty_jsonl"]}

    arrival = _analyze_arrival(rows)
    blocks: list[str] = []
    if not arrival["single_boot"]:
        blocks.append("cross_boot_or_zero_boot_id")
    if arrival["conflicting_duplicates"]:
        blocks.append("conflicting_duplicate_sequence")
    if not arrival["arrival_monotonic"]:
        blocks.append("non_monotonic_arrival_order")
    payload_errors = [r for r in rows if r.get("_payload_decode_error")]
    if payload_errors:
        blocks.append("payload_base64")

    raw_verified = False
    raw_report: dict[str, Any] = {
        "provided": False,
        "verified": False,
        "exact_consumption": False,
        "matches_jsonl": False,
        "decoded_frames": 0,
        "bytes": 0,
    }
    if raw_path is not None:
        raw_bytes = raw_path.read_bytes()
        raw_frames, consumed, raw_exact, raw_error = parse_raw_exact(raw_bytes)
        normalized_json = [
            {"type": int(r.get("type", 0)), "flags": int(r.get("flags", 0)),
             "boot_id": int(r.get("boot_id", 0)),
             "sequence": int(r.get("sequence", 0)),
             "dropped_bytes": int(r.get("dropped_bytes", 0)),
             "payload": bytes(r.get("_payload", b""))}
            for r in rows
        ]
        matches = (len(raw_frames) == len(normalized_json) and
                   all(_frame_key(a) == _frame_key(b)
                       for a, b in zip(raw_frames, normalized_json)))
        raw_verified = bool(raw_exact and matches and not raw_error)
        raw_report.update({
            "provided": True,
            "verified": raw_verified,
            "exact_consumption": bool(raw_exact),
            "consumed_bytes": consumed,
            "bytes": len(raw_bytes),
            "decoded_frames": len(raw_frames),
            "matches_jsonl": bool(matches),
            "error": raw_error,
        })
        if raw_error:
            blocks.append("raw_" + raw_error.replace("-", "_"))
        if not raw_exact and not raw_error:
            blocks.append("raw_not_exactly_consumed")
        if not matches:
            blocks.append("raw_jsonl_mismatch")

    bundle_rows = [r for r in rows
                   if int(r.get("type", 0)) == uxlog.FRAME_TYPE_RPM_BUNDLE]
    payloads: list[bytes] = []
    for row in bundle_rows:
        if not row.get("_payload_decode_error"):
            payloads.append(row.get("_payload", b""))
    unique_payloads = list(dict.fromkeys(payloads))
    bundle_copy_sequences = [int(r.get("sequence", 0)) for r in bundle_rows]
    if not bundle_rows:
        blocks.append("bundle_missing")
        parsed: dict[str, Any] = {
            "valid": False,
            "diagnostic_complete": False,
            "blockers": ["bundle_missing"],
        }
    elif len(unique_payloads) != 1:
        blocks.append("multiple_conflicting_bundles")
        parsed = {"valid": False, "diagnostic_complete": False,
                  "blockers": ["multiple_conflicting_bundles"]}
    else:
        chosen = next((r for r in bundle_rows
                       if r.get("_payload", b"") == unique_payloads[0]), bundle_rows[0])
        parsed = parse_bundle(unique_payloads[0], {
            "type": int(chosen.get("type", 0)),
            "flags": int(chosen.get("flags", 0)),
            "boot_id": int(chosen.get("boot_id", 0)),
            "sequence": int(chosen.get("sequence", 0)),
        })
        blocks.extend(parsed.get("blockers", []))

    dropped_samples = [int(r.get("dropped_bytes", 0)) for r in rows]
    window_lossless = bool(
        arrival["window_contiguous"] and arrival["arrival_monotonic"] and
        not arrival["conflicting_duplicates"] and arrival["single_boot"] and
        arrived_zero(dropped_samples))
    raw_capture_lossless = bool(raw_verified and window_lossless)
    full_boot_capture = bool(
        raw_verified and arrival["single_boot"] and
        arrival["first_sequence"] == 1 and window_lossless)
    synthetic = bool(parsed.get("synthetic", False))
    raw_mismatch = bool(any(
        b in blocks for b in ("raw_jsonl_mismatch",)))
    diagnostic_complete = bool(
        parsed.get("diagnostic_complete") and arrival["single_boot"] and
        arrival["arrival_monotonic"] and
        not arrival["conflicting_duplicates"] and
        not payload_errors and not raw_mismatch)
    transport_accept = bool(diagnostic_complete and raw_verified and not synthetic)
    result = {
        "schema": 2,
        "boot_id": arrival["boot_ids"][0] if arrival["single_boot"] else 0,
        "boot_ids": arrival["boot_ids"],
        "row_count": len(rows),
        "first_sequence": arrival["first_sequence"],
        "last_sequence": arrival["last_sequence"],
        "window_contiguous": arrival["window_contiguous"],
        "arrival_monotonic": arrival["arrival_monotonic"],
        "full_boot_capture_from_sequence_1": full_boot_capture,
        "capture_window_lossless": window_lossless,
        "raw_capture_lossless": raw_capture_lossless,
        "raw_verified": raw_verified,
        "raw": raw_report,
        "sequence_gaps": arrival["sequence_gaps"],
        "out_of_order": arrival["out_of_order"],
        "duplicate_identical": arrival["duplicate_identical"],
        "conflicting_duplicates": arrival["conflicting_duplicates"],
        "dropped_min": min(dropped_samples),
        "dropped_max": max(dropped_samples),
        "dropped_changes": arrival["dropped_changes"],
        "bundle_count": len(bundle_rows),
        "bundle_copy_sequences": bundle_copy_sequences,
        "unique_bundle_count": len(unique_payloads),
        "synthetic": synthetic,
        "diagnostic_complete": diagnostic_complete,
        "transport_accept": transport_accept,
        "blockers": sorted(set(blocks)),
        "bundle": parsed,
        "scope": "diagnostic correlation only; never proves remote reset or AP FIFO exclusion",
    }
    return result


def arrived_zero(samples: list[int]) -> bool:
    return bool(samples) and all(value == 0 for value in samples)

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", type=Path, required=True)
    parser.add_argument("--raw", type=Path,
                        help="exact raw UXNL1 byte stream for CRC/order verification")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = parse_jsonl(args.jsonl, args.raw)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if result.get("transport_accept") else 1


if __name__ == "__main__":
    raise SystemExit(main())
