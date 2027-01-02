#!/usr/bin/env python3
"""R2.121 offline CLQ1 parser/validator; no device or RPM access.

Parses the independent 640-byte CLQ1 record and its bounded CB-CLQ1 COM text
envelope. It validates integrity, same-boot fields, explicit missing-value
flags, two independent TOC observations, ring wrap arithmetic, and stale
VERSION_ACK versus normal remote VERSION requests. It never authorizes
VERSION/OPEN, resource submissions, R3, or production RPM.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zlib
from typing import Any

SCHEMA = 1
ROUND = "R2.122"
RECORD_BYTES = 640
HEADER_BYTES = 0x60
CRC_OFFSET = 0x278
PREFIX_OFFSET = 0x178
PREFIX_CAPACITY = 256
EXPECTED_LAYOUT = (0x200, 0x6F8, 0x900, 0x6F8)

OFF = {
    "magic": 0x000, "version": 0x004, "header_size": 0x006,
    "total_size": 0x008, "flags": 0x00C, "failure": 0x010,
    "source_mask": 0x014, "boot_nonce": 0x018, "boot_id": 0x020,
    "attempt": 0x028, "ebs_status": 0x02C, "a_tick": 0x030,
    "b_tick": 0x038, "c_tick": 0x040, "protocol_handles": 0x048,
    "unique_interfaces": 0x04A, "glink_image_size": 0x04C,
    "a_flags": 0x050, "b_flags": 0x054, "c_flags": 0x058,
    "reserved0": 0x05C, "glink_instance_sha": 0x060,
    "glink_interface_sha": 0x080, "npa_instance_sha": 0x0A0,
    "usb_image_sha": 0x0C0, "toc_sha": 0x0E0,
    "toc_second_sha": 0x100, "tx_offset": 0x120,
    "tx_length": 0x124, "rx_offset": 0x128, "rx_length": 0x12C,
    "tx_read_first": 0x130, "tx_write_first": 0x134,
    "rx_read_first": 0x138, "rx_write_first": 0x13C,
    "tx_read_second": 0x140, "tx_write_second": 0x144,
    "rx_read_second": 0x148, "rx_write_second": 0x14C,
    "local_write_ops": 0x150, "prefix_length": 0x154,
    "prefix_sha": 0x158, "prefix": PREFIX_OFFSET,
    "crc32": CRC_OFFSET, "reserved_tail": 0x27C,
}

MAGIC = 0x31514C43
VERSION = 1

FLAG_A = 1 << 0
FLAG_B_COPY = 1 << 1
FLAG_C_RECORDED = 1 << 2
FLAG_C_COMPLETE = 1 << 3
FLAG_SEALED = 1 << 4

A_RHE1_VALID = 1 << 0
A_NONCE = 1 << 1
A_ATTEMPT = 1 << 2
A_FIXED_PIN = 1 << 3
A_PROTOCOL_HANDLES = 1 << 4
A_UNIQUE_INTERFACE = 1 << 5
A_GLINK_INSTANCE = 1 << 6
A_GLINK_INTERFACE = 1 << 7
A_NPA_INSTANCE = 1 << 8
A_USB_IMAGE = 1 << 9
A_PRE_EBS_TICK = 1 << 10

B_RHE1_POST_EBS = 1 << 0
B_EBS_SUCCESS = 1 << 1
B_COPY_ONLY = 1 << 2
B_ATTEMPT_MATCH = 1 << 3

C_TOC1 = 1 << 0
C_TOC2 = 1 << 1
C_TOC_STRUCTURAL = 1 << 2
C_TOC_STABLE = 1 << 3
C_DESC1 = 1 << 4
C_DESC2 = 1 << 5
C_AP_STABLE = 1 << 6
C_LOCAL_OPS_ZERO = 1 << 7
C_TX_EMPTY = 1 << 8
C_PEER_MOVED = 1 << 9
C_RX_DERIVED_ZERO = 1 << 10
# Backward source alias for the unchanged wire bit.  Semantics are derived
# empty, not an observed zero-length payload.
C_RX_EMPTY = C_RX_DERIVED_ZERO
C_PREFIX_OBSERVED = 1 << 11
C_PREFIX_COMPLETE = 1 << 12
C_PREFIX_NO_ACK = 1 << 13
C_PEER_VERSION_REQUEST = 1 << 14
C_PREQUEUED_ACK = 1 << 15
C_PREFIX_MALFORMED = 1 << 16
C_RX_OVERFLOW = 1 << 17

SOURCE_RHE1_A = 1 << 0
SOURCE_RHE1_B = 1 << 1
SOURCE_TOC_FIRST = 1 << 2
SOURCE_TOC_SECOND = 1 << 3
SOURCE_DESC_FIRST = 1 << 4
SOURCE_DESC_SECOND = 1 << 5
SOURCE_RX_PREFIX = 1 << 6
SOURCE_BOOT_ID = 1 << 7

FAIL = {
    0: "none", 1: "rhe1-invalid", 2: "rhe1-ebs-not-success",
    3: "fixed-pin-mismatch", 4: "binding-mismatch",
    5: "toc-read1", 6: "toc-read2", 7: "toc-invalid",
    8: "toc-layout", 9: "toc-changed", 10: "desc-invalid",
    11: "local-ops", 12: "ap-changed", 13: "tx-pending",
    14: "prefix-unavailable", 15: "prefix-truncated",
    16: "prefix-length", 17: "prefix-capacity",
    18: "prefix-malformed", 19: "prequeued-ack", 20: "peer-moved",
    21: "prefix-read-failed",
}

FALSIFIER_FAILURES = {
    3: "fixed_pin_mismatch", 4: "binding_mismatch",
    8: "toc_layout_mismatch", 9: "toc_changed_during_window",
    12: "ap_owned_index_changed_without_local_ops",
    13: "preexisting_tx_pending", 18: "rx_prefix_malformed",
    19: "prequeued_version_ack",
}

INSUFFICIENT_FAILURES = {
    1: "rhe1_invalid", 2: "post_ebs_success_not_proven",
    5: "toc_read1_missing", 6: "toc_read2_missing",
    7: "toc_invalid", 10: "descriptor_sample_invalid",
    11: "local_write_ops_nonzero", 14: "rx_prefix_not_observed",
    15: "rx_prefix_truncated", 16: "rx_prefix_length_mismatch",
    17: "rx_prefix_capacity_exceeded", 20: "peer_owned_movement_non_atomic",
    21: "rx_prefix_read_failed",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u16(raw: bytes, off: int) -> int:
    return struct.unpack_from("<H", raw, off)[0]


def _u32(raw: bytes, off: int) -> int:
    return struct.unpack_from("<I", raw, off)[0]


def _u64(raw: bytes, off: int) -> int:
    return struct.unpack_from("<Q", raw, off)[0]


def _hex32(raw: bytes, off: int) -> str:
    return raw[off:off + 32].hex()


def parse_record(raw: bytes) -> dict[str, Any]:
    issues: list[str] = []
    if len(raw) != RECORD_BYTES:
        return {"format_valid": False, "issues": [f"size_not_{RECORD_BYTES}"], "raw": raw}
    failure = _u32(raw, OFF["failure"])
    v: dict[str, Any] = {
        "magic": _u32(raw, OFF["magic"]),
        "version": _u16(raw, OFF["version"]),
        "header_size": _u16(raw, OFF["header_size"]),
        "total_size": _u32(raw, OFF["total_size"]),
        "flags": _u32(raw, OFF["flags"]),
        "failure": failure,
        "failure_name": FAIL.get(failure, "unknown"),
        "source_mask": _u32(raw, OFF["source_mask"]),
        "boot_nonce": _u64(raw, OFF["boot_nonce"]),
        "boot_id": _u64(raw, OFF["boot_id"]),
        "attempt": _u32(raw, OFF["attempt"]),
        "ebs_status": _u32(raw, OFF["ebs_status"]),
        "a_tick": _u64(raw, OFF["a_tick"]),
        "b_tick": _u64(raw, OFF["b_tick"]),
        "c_tick": _u64(raw, OFF["c_tick"]),
        "protocol_handles": _u16(raw, OFF["protocol_handles"]),
        "unique_interfaces": _u16(raw, OFF["unique_interfaces"]),
        "glink_image_size": _u32(raw, OFF["glink_image_size"]),
        "a_flags": _u32(raw, OFF["a_flags"]),
        "b_flags": _u32(raw, OFF["b_flags"]),
        "c_flags": _u32(raw, OFF["c_flags"]),
        "reserved0": _u32(raw, OFF["reserved0"]),
        "glink_instance_sha256": _hex32(raw, OFF["glink_instance_sha"]),
        "glink_interface_sha256": _hex32(raw, OFF["glink_interface_sha"]),
        "npa_instance_sha256": _hex32(raw, OFF["npa_instance_sha"]),
        "usb_image_sha256": _hex32(raw, OFF["usb_image_sha"]),
        "toc_sha256": _hex32(raw, OFF["toc_sha"]),
        "toc_second_sha256": _hex32(raw, OFF["toc_second_sha"]),
        "tx_offset": _u32(raw, OFF["tx_offset"]),
        "tx_length": _u32(raw, OFF["tx_length"]),
        "rx_offset": _u32(raw, OFF["rx_offset"]),
        "rx_length": _u32(raw, OFF["rx_length"]),
        "tx_read_first": _u32(raw, OFF["tx_read_first"]),
        "tx_write_first": _u32(raw, OFF["tx_write_first"]),
        "rx_read_first": _u32(raw, OFF["rx_read_first"]),
        "rx_write_first": _u32(raw, OFF["rx_write_first"]),
        "tx_read_second": _u32(raw, OFF["tx_read_second"]),
        "tx_write_second": _u32(raw, OFF["tx_write_second"]),
        "rx_read_second": _u32(raw, OFF["rx_read_second"]),
        "rx_write_second": _u32(raw, OFF["rx_write_second"]),
        "local_write_ops": _u32(raw, OFF["local_write_ops"]),
        "prefix_length": _u32(raw, OFF["prefix_length"]),
        "prefix_sha256": _hex32(raw, OFF["prefix_sha"]),
        "prefix_hex": raw[PREFIX_OFFSET:PREFIX_OFFSET + PREFIX_CAPACITY].hex(),
        "stored_crc32": _u32(raw, OFF["crc32"]),
        "reserved_tail": _u32(raw, OFF["reserved_tail"]),
        "actual_crc32": zlib.crc32(raw[:CRC_OFFSET]) & 0xFFFFFFFF,
    }
    if v["magic"] != MAGIC:
        issues.append("magic")
    if v["version"] != VERSION:
        issues.append("version")
    if v["header_size"] != HEADER_BYTES:
        issues.append("header_size")
    if v["total_size"] != RECORD_BYTES:
        issues.append("total_size")
    if v["reserved0"] != 0:
        issues.append("reserved0_nonzero")
    if v["reserved_tail"] != 0:
        issues.append("reserved_tail_nonzero")
    if v["stored_crc32"] != v["actual_crc32"]:
        issues.append("crc32")
    v["format_valid"] = not issues
    v["issues"] = issues
    v["raw"] = raw
    return v


def assess_record(
    record: dict[str, Any] | bytes,
    *,
    expected_boot_id: int | None = None,
    expected_nonce: int | None = None,
    expected_attempt: int | None = None,
    source_kind: str = "record_only",
) -> dict[str, Any]:
    v = parse_record(record) if isinstance(record, (bytes, bytearray)) else record
    issues: list[dict[str, Any]] = []

    def add(severity: str, code: str, detail: str = "") -> None:
        issues.append({"severity": severity, "code": code, "detail": detail})

    if not v.get("format_valid"):
        add("falsified", "record_format_or_crc_invalid", ",".join(v.get("issues", [])))
        return _assessment(v, issues, source_kind, expected_boot_id,
                           expected_nonce, expected_attempt)

    flags = int(v["flags"])
    af, bf, cf = int(v["a_flags"]), int(v["b_flags"]), int(v["c_flags"])
    source = int(v["source_mask"])
    failure = int(v["failure"])
    if failure in FALSIFIER_FAILURES:
        add("falsified", FALSIFIER_FAILURES[failure], f"record failure={failure}")
    elif failure in INSUFFICIENT_FAILURES:
        add("insufficient_evidence", INSUFFICIENT_FAILURES[failure], f"record failure={failure}")
    elif failure != 0:
        add("insufficient_evidence", "unknown_record_failure", str(failure))

    for bit, name in (
        (A_RHE1_VALID, "a_rhe1_valid"), (A_NONCE, "a_nonce"),
        (A_ATTEMPT, "a_attempt"), (A_FIXED_PIN, "a_fixed_pin"),
        (A_PROTOCOL_HANDLES, "a_protocol_handles"),
        (A_UNIQUE_INTERFACE, "a_unique_interface"),
        (A_GLINK_INSTANCE, "a_glink_instance"),
        (A_GLINK_INTERFACE, "a_glink_interface"),
        (A_NPA_INSTANCE, "a_npa_instance"), (A_USB_IMAGE, "a_usb_image"),
    ):
        if not (af & bit):
            add("insufficient_evidence", f"{name}_missing")
    if int(v["unique_interfaces"]) != 1:
        add("falsified" if int(v["unique_interfaces"]) > 1 else "insufficient_evidence",
            "unique_protocol_interface_not_one", str(v["unique_interfaces"]))
    if int(v["protocol_handles"]) == 0:
        add("insufficient_evidence", "protocol_handles_zero")
    if ((af & A_GLINK_INSTANCE) and v["glink_instance_sha256"] == "00" * 32) or \
            ((af & A_GLINK_INTERFACE) and v["glink_interface_sha256"] == "00" * 32) or \
            ((af & A_NPA_INSTANCE) and v["npa_instance_sha256"] == "00" * 32) or \
            ((af & A_USB_IMAGE) and v["usb_image_sha256"] == "00" * 32):
        add("falsified", "a_identity_flag_with_zero_digest")
    if (af & A_RHE1_VALID) and int(v["glink_image_size"]) != 0xC000:
        add("falsified", "glink_image_size_mismatch")

    for bit, name in (
        (B_RHE1_POST_EBS, "b_rhe1_post_ebs_missing"),
        (B_EBS_SUCCESS, "b_ebs_success_missing"),
        (B_COPY_ONLY, "b_copy_only_missing"),
        (B_ATTEMPT_MATCH, "b_attempt_match_missing"),
    ):
        if not (bf & bit):
            add("insufficient_evidence", name)
    if int(v["ebs_status"]) != 0:
        add("falsified", "ebs_status_nonzero", str(v["ebs_status"]))

    common_required_c = (
        (C_TOC1, "c_toc1_missing"), (C_TOC2, "c_toc2_missing"),
        (C_TOC_STRUCTURAL, "c_toc_structural_missing"),
        (C_TOC_STABLE, "c_toc_stable_missing"),
        (C_DESC1, "c_desc1_missing"), (C_DESC2, "c_desc2_missing"),
        (C_AP_STABLE, "c_ap_stable_missing"),
        (C_LOCAL_OPS_ZERO, "c_local_ops_zero_missing"),
        (C_TX_EMPTY, "c_tx_empty_missing"),
    )
    for bit, name in common_required_c:
        if not (cf & bit):
            add("insufficient_evidence", name)
    if int(v["local_write_ops"]) != 0:
        add("falsified", "local_write_ops_nonzero", str(int(v["local_write_ops"])))
    if cf & C_PREQUEUED_ACK:
        add("falsified", "prequeued_version_ack")
    if cf & C_PREFIX_MALFORMED:
        add("falsified", "rx_prefix_malformed")
    if cf & C_PEER_MOVED:
        add("insufficient_evidence", "peer_owned_index_changed_during_window")
    if cf & C_RX_OVERFLOW:
        add("insufficient_evidence", "rx_queue_exceeds_256_byte_prefix")

    layout = (int(v["tx_offset"]), int(v["tx_length"]),
              int(v["rx_offset"]), int(v["rx_length"]))
    if layout != EXPECTED_LAYOUT:
        add("falsified", "ap_layout_mismatch_pvt1", str(layout))
    tx_len, rx_len = layout[1], layout[3]
    for name in (
        "tx_read_first", "tx_write_first", "rx_read_first", "rx_write_first",
        "tx_read_second", "tx_write_second", "rx_read_second", "rx_write_second",
    ):
        value = int(v[name])
        limit = tx_len if name.startswith("tx") else rx_len
        if limit == 0 or value >= limit or (value & 7) != 0:
            add("falsified", "ap_index_out_of_bounds_or_unaligned", f"{name}={value}")

    rx_queued: int | None = None
    tx_pending: int | None = None
    ap_changed = False
    peer_changed = False
    if tx_len > 0 and rx_len > 0:
        tx_pending = (int(v["tx_write_first"]) - int(v["tx_read_first"])) % tx_len
        rx_queued_first = (int(v["rx_write_first"]) - int(v["rx_read_first"])) % rx_len
        rx_queued_second = (int(v["rx_write_second"]) - int(v["rx_read_second"])) % rx_len
        rx_queued = rx_queued_first
        if tx_pending != 0:
            add("falsified", "preexisting_tx_pending", f"{tx_pending} bytes")
            if cf & C_TX_EMPTY:
                add("falsified", "c_tx_empty_contradiction")
        if rx_queued_first != rx_queued_second:
            add("insufficient_evidence", "rx_queue_changed_during_window")
        if rx_queued > PREFIX_CAPACITY:
            add("insufficient_evidence", "rx_queue_exceeds_prefix_capacity", str(rx_queued))
        ap_changed = (int(v["tx_write_first"]) != int(v["tx_write_second"]) or
                      int(v["rx_read_first"]) != int(v["rx_read_second"]))
        peer_changed = (int(v["tx_read_first"]) != int(v["tx_read_second"]) or
                        int(v["rx_write_first"]) != int(v["rx_write_second"]))
        if ap_changed:
            add("falsified", "ap_owned_index_changed_without_local_ops")
            if cf & C_AP_STABLE:
                add("falsified", "c_ap_stable_contradiction")
        if peer_changed:
            add("insufficient_evidence", "peer_owned_index_changed_during_window")

    observed = bool(cf & C_PREFIX_OBSERVED)
    derived_zero = bool(cf & C_RX_DERIVED_ZERO)
    prefix_complete = bool(cf & C_PREFIX_COMPLETE)
    prefix_no_ack = bool(cf & C_PREFIX_NO_ACK)
    prefix_len = int(v["prefix_length"])
    prefix_hex = bytes.fromhex(v["prefix_hex"])
    prefix_digest = v["prefix_sha256"]
    zero_digest = "00" * 32
    prefix_has_data = prefix_len != 0 or prefix_digest != zero_digest or any(prefix_hex)
    observed_complete_ok = False
    derived_zero_ok = False

    if observed and derived_zero:
        add("falsified", "rx_derived_zero_and_prefix_observed_conflict")
    if observed:
        if not (source & SOURCE_RX_PREFIX):
            add("insufficient_evidence", "rx_prefix_source_mask_missing")
    elif prefix_has_data:
        add("falsified", "rx_prefix_payload_without_observed_flag")
    if not observed and (prefix_complete or prefix_no_ack):
        add("falsified", "rx_prefix_completion_without_observation")

    if derived_zero:
        if prefix_complete or prefix_no_ack:
            add("falsified", "rx_derived_zero_claims_payload_processing")
        if prefix_has_data:
            add("falsified", "rx_derived_zero_has_payload_bytes")
        if rx_queued is None:
            add("insufficient_evidence", "rx_queue_not_derivable")
        elif rx_queued != 0:
            add("falsified", "rx_derived_zero_for_nonempty_queue", str(rx_queued))
        elif not observed:
            derived_zero_ok = True

    if observed:
        if not prefix_complete:
            add("insufficient_evidence", "c_prefix_complete_missing")
        if not prefix_no_ack:
            add("insufficient_evidence", "c_prefix_no_ack_missing")
        if prefix_len > PREFIX_CAPACITY:
            add("insufficient_evidence", "rx_prefix_length_out_of_range", str(prefix_len))
        else:
            prefix_bytes = prefix_hex[:prefix_len]
            if any(prefix_hex[prefix_len:]):
                add("falsified", "rx_prefix_hidden_bytes_present")
            if sha256(prefix_bytes) != prefix_digest:
                add("falsified", "rx_prefix_digest_mismatch")
            if (prefix_len & 7) != 0:
                add("falsified", "rx_prefix_not_frame_aligned")
            malformed = False
            saw_ack = False
            for offset in range(0, len(prefix_bytes) - 7, 8):
                word0, word1 = struct.unpack_from("<II", prefix_bytes, offset)
                version = word0 >> 16
                command = word0 & 0xFFFF
                if version != 1 or command > 1 or (command == 1 and word1 != 0):
                    add("falsified", "rx_prefix_malformed_frame", f"off={offset}")
                    malformed = True
                elif command == 1:
                    add("falsified", "prequeued_version_ack", f"off={offset}")
                    saw_ack = True
            if rx_queued is None:
                add("insufficient_evidence", "rx_queue_not_derivable")
            elif rx_queued == 0:
                add("falsified", "rx_prefix_observed_for_empty_queue")
            else:
                if prefix_len != rx_queued:
                    add("insufficient_evidence", "rx_prefix_length_mismatch",
                        f"len={prefix_len} queued={rx_queued}")
                if (prefix_complete and prefix_no_ack and prefix_len == rx_queued and
                        not malformed and not saw_ack and not peer_changed and
                        not (cf & C_PREQUEUED_ACK) and not (cf & C_PREFIX_MALFORMED)):
                    observed_complete_ok = True
    elif not derived_zero:
        if rx_queued is None:
            add("insufficient_evidence", "rx_queue_not_derivable")
        elif rx_queued == 0:
            add("insufficient_evidence", "c_rx_derived_zero_missing")
        else:
            add("insufficient_evidence", "c_prefix_observed_missing")

    if v["toc_sha256"] != v["toc_second_sha256"]:
        add("falsified", "toc_digest_mismatch")
    if (v["toc_sha256"] == zero_digest or
            ((cf & C_TOC2) and v["toc_second_sha256"] == zero_digest)):
        add("insufficient_evidence", "toc_digest_missing")
    if not ((flags & FLAG_A) and (flags & FLAG_B_COPY)):
        add("insufficient_evidence", "a_or_b_presence_flag_missing")
    if not (flags & FLAG_C_RECORDED):
        add("insufficient_evidence", "c_not_recorded")

    common_mask = 0
    for bit, _name in common_required_c:
        common_mask |= bit
    complete_logic = derived_zero_ok or observed_complete_ok
    if (flags & FLAG_C_COMPLETE) and not (
            (cf & common_mask) == common_mask and complete_logic and
            not peer_changed and not ap_changed):
        add("falsified", "complete_flag_inconsistent_with_c_flags")
    if (flags & FLAG_C_COMPLETE) and failure != 0:
        add("falsified", "complete_record_with_nonzero_failure", str(failure))

    for bit in (SOURCE_RHE1_A, SOURCE_RHE1_B, SOURCE_TOC_FIRST,
                SOURCE_TOC_SECOND, SOURCE_DESC_FIRST, SOURCE_DESC_SECOND):
        if not (source & bit):
            add("insufficient_evidence", f"source_mask_missing_0x{bit:02x}")

    if expected_boot_id is not None and int(v["boot_id"]) != int(expected_boot_id):
        add("falsified", "boot_id_binding_mismatch")
    if expected_nonce is not None and int(v["boot_nonce"]) != int(expected_nonce):
        add("falsified", "boot_nonce_binding_mismatch")
    if expected_attempt is not None and int(v["attempt"]) != int(expected_attempt):
        add("falsified", "attempt_binding_mismatch")
    source_kind = str(source_kind)
    if source_kind not in {"synthetic_only", "captured_uxnl1_jsonl", "text_only", "record_only"}:
        add("insufficient_evidence", "source_kind_unknown")
    if source_kind == "captured_uxnl1_jsonl" and (
            expected_boot_id is None or expected_nonce is None or expected_attempt is None):
        add("insufficient_evidence", "capture_binding_not_supplied")
    return _assessment(v, issues, source_kind, expected_boot_id,
                       expected_nonce, expected_attempt)


def _assessment(v: dict[str, Any], issues: list[dict[str, Any]],
                source_kind: str, expected_boot_id: int | None,
                expected_nonce: int | None, expected_attempt: int | None) -> dict[str, Any]:
    falsified = [i for i in issues if i["severity"] == "falsified"]
    insufficient = [i for i in issues if i["severity"] == "insufficient_evidence"]
    classification = ("falsified" if falsified else
                      "insufficient_evidence" if insufficient else
                      "ready_for_human_review")
    return {
        "schema": 1, "classification": classification,
        "record_format_valid": bool(v.get("format_valid")),
        "record_crc": {"stored": v.get("stored_crc32"), "actual": v.get("actual_crc32")},
        "binding": {
            "boot_id": v.get("boot_id"), "boot_nonce": v.get("boot_nonce"),
            "attempt": v.get("attempt"),
            "expected_boot_id": expected_boot_id,
            "expected_nonce": expected_nonce,
            "expected_attempt": expected_attempt,
        },
        "source_kind": source_kind, "source_is_real_capture": False,
        "source_label_only": True,
        "rx_evidence": {
            "derived_queue_zero": bool(int(v.get("c_flags", 0)) & C_RX_DERIVED_ZERO),
            "payload_observed": bool(int(v.get("c_flags", 0)) & C_PREFIX_OBSERVED),
            "prefix_complete": bool(int(v.get("c_flags", 0)) & C_PREFIX_COMPLETE),
            "prefix_no_ack": bool(int(v.get("c_flags", 0)) & C_PREFIX_NO_ACK),
            "prefix_length": v.get("prefix_length"),
        },
        "captured_material_ready_for_human_review": False,
        "hardware_handoff_ready": False, "version_send_authorized": False,
        "open_authorized": False, "resource_vote_authorized": False,
        "production_gate_changed": False, "r3_authorized": False,
        "writer_exclusivity_proven": False, "remote_cleanup_proven": False,
        "producer_stop_proven": False, "peer_ack_proven": False,
        "issues": issues, "blockers": [i["code"] for i in issues],
        "falsifiers": [i["code"] for i in falsified],
        "insufficient": [i["code"] for i in insufficient],
        "caveats": [
            "CLQ1 is diagnostic evidence only; it never authorizes VERSION/OPEN or R3.",
            "Stable indices and a clean prefix do not prove global AP FIFO exclusion.",
            "A normal remote VERSION request is not a VERSION_ACK.",
            "Derived queue zero is index arithmetic only; payload is unread and prefixObserved stays false.",
            "Non-empty RX without a reviewed read-only prefix provider remains unknown, never empty.",
            "B post-EBS success and copy-only flags do not prove producer stop.",
        ],
    }


def _parse_kv(line: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for token in line.split():
        if "=" in token:
            key, value = token.split("=", 1)
            result[key] = value
    return result


def parse_console_text(
    text: str,
    *,
    expected_boot_id: int | None = None,
    expected_nonce: int | None = None,
    expected_attempt: int | None = None,
    source_kind: str = "text_only",
) -> dict[str, Any]:
    headers: list[dict[str, str]] = []
    ends: list[dict[str, str]] = []
    chunks: dict[int, bytes] = {}
    conflicts: list[str] = []
    skipped: list[dict[str, str]] = []
    for line in text.splitlines():
        match = re.search(r"CB-CLQ1\s+(.*)$", line)
        if match is None:
            continue
        body = match.group(1).strip()
        if body.startswith("hdr"):
            headers.append(_parse_kv(body))
        elif body.startswith("end"):
            ends.append(_parse_kv(body))
        elif body.startswith("skip"):
            skipped.append(_parse_kv(body))
        elif body.startswith("chunk"):
            kv = _parse_kv(body)
            try:
                off = int(kv["off"], 0)
                length = int(kv["len"], 0)
                data = bytes.fromhex(kv.get("hex", ""))
            except (KeyError, ValueError):
                conflicts.append("bad_chunk_header")
                continue
            if length != 64 or len(data) != length:
                conflicts.append(f"chunk_length:{off}")
                continue
            if off in chunks and chunks[off] != data:
                conflicts.append(f"chunk_conflict:{off}")
            else:
                chunks[off] = data
    if not headers:
        return {
            "present": False, "skipped": skipped, "complete": False,
            "reason": "no_cb_clq1_header", "conflicts": conflicts,
            "assessment": None,
        }
    if any(h != headers[0] for h in headers[1:]):
        conflicts.append("conflicting_headers")
    if len(ends) != 1:
        conflicts.append("end_missing_or_duplicate")
    elif any(e != ends[0] for e in ends[1:]):
        conflicts.append("conflicting_ends")
    elif int(ends[0].get("admission", "1"), 0) != 0:
        conflicts.append("end_admission_nonzero")
    required_offsets = list(range(0, RECORD_BYTES, 64))
    missing = [off for off in required_offsets if off not in chunks]
    if missing:
        conflicts.append("missing_chunks:" + ",".join(str(x) for x in missing))
    raw = b"".join(chunks.get(off, b"") for off in required_offsets)
    parsed = parse_record(raw) if len(raw) == RECORD_BYTES else None
    hdr = headers[0]
    if parsed is not None:
        header_checks = {
            "valid": 1 if parsed["format_valid"] else 0,
            "fail": parsed["failure"], "flags": parsed["flags"],
            "a": parsed["a_flags"], "b": parsed["b_flags"], "c": parsed["c_flags"],
            "nonce": f"{parsed['boot_nonce']:016x}",
            "bootid": f"{parsed['boot_id']:08x}",
            "attempt": parsed["attempt"], "ebsret": parsed["ebs_status"],
            "handles": parsed["protocol_handles"], "unique": parsed["unique_interfaces"],
            "imgsize": parsed["glink_image_size"], "source": parsed["source_mask"],
            "prefix": parsed["prefix_length"],
            "crc": f"{parsed['stored_crc32']:08x}/{parsed['actual_crc32']:08x}",
        }
        for key, expected in header_checks.items():
            raw = hdr.get(key)
            if isinstance(expected, str):
                matches = (raw == expected)
            else:
                try:
                    if key in {"flags", "a", "b", "c", "source", "nonce", "bootid"}:
                        actual = int(raw, 16) if raw is not None else None
                    else:
                        actual = int(raw, 0) if raw is not None else None
                    matches = (actual == expected)
                except (TypeError, ValueError):
                    matches = False
            if not matches:
                conflicts.append(f"header_mismatch:{key}")
    assessment = assess_record(
        parsed if parsed is not None else raw,
        expected_boot_id=expected_boot_id,
        expected_nonce=expected_nonce,
        expected_attempt=expected_attempt,
        source_kind=source_kind,
    )
    if conflicts:
        assessment["classification"] = "falsified"
        assessment["issues"].append({
            "severity": "falsified", "code": "console_envelope_invalid",
            "detail": ",".join(conflicts),
        })
        assessment["blockers"].append("console_envelope_invalid")
    return {
        "present": True, "complete": not conflicts,
        "reason": "complete" if not conflicts else "console_envelope_invalid",
        "conflicts": conflicts, "skipped": skipped,
        "record": parsed, "assessment": assessment,
    }


def parse_jsonl_file(
    path: Path,
    *,
    expected_nonce: int | None = None,
    expected_attempt: int | None = None,
) -> dict[str, Any]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]
    by_boot: dict[int, list[dict[str, Any]]] = {}
    order: list[int] = []
    for row in rows:
        if int(row.get("type", 0)) != 1:
            continue
        boot = int(row.get("boot_id", 0))
        if boot not in by_boot:
            by_boot[boot] = []
            order.append(boot)
        by_boot[boot].append(row)
    results = []
    for boot in order:
        group = by_boot[boot]
        unique_rows: list[dict[str, Any]] = []
        seen: dict[int, str] = {}
        conflict = False
        for row in group:
            seq = int(row.get("sequence", 0))
            payload = row.get("payload_b64", "")
            if seq in seen:
                if seen[seq] != payload:
                    conflict = True
                continue
            seen[seq] = payload
            unique_rows.append(row)
        seqs = [int(r.get("sequence", 0)) for r in unique_rows]
        text = b"".join(
            base64.b64decode(row.get("payload_b64", ""), validate=True)
            for row in unique_rows
        ).decode("ascii", errors="replace")
        result = parse_console_text(
            text, expected_boot_id=boot, expected_nonce=expected_nonce,
            expected_attempt=expected_attempt,
            source_kind="captured_uxnl1_jsonl",
        )
        result["boot_id"] = boot
        result["frame_count"] = len(unique_rows)
        result["sequences"] = seqs
        result["sequence_gaps"] = [
            [a, b] for a, b in zip(seqs, seqs[1:]) if b != a + 1
        ]
        result["duplicate_conflict"] = conflict
        result["dropped_bytes_nonzero"] = any(
            int(r.get("dropped_bytes", 0)) != 0 for r in group)
        if conflict or result["dropped_bytes_nonzero"]:
            result["complete"] = False
            if result.get("assessment"):
                result["assessment"]["classification"] = "falsified"
                result["assessment"]["blockers"].append("uxnl1_source_integrity")
        results.append(result)
    return {"schema": SCHEMA, "source": str(path), "boot_groups": results,
            "boot_count": len(results), "cross_boot_merge": False}


def _arg_total(tokens: list[str]) -> int:
    return len(" ".join(tokens).encode("ascii")) + 1


def audit_gate_contract(native_source: str, r2118_report: dict[str, Any] | None) -> dict[str, Any]:
    conflict_match = re.search(
        r"const char \*conflictArgs\[\]\s*=\s*\{(.*?)\};", native_source, re.S)
    conflict_args = re.findall(r'"([^"]+)"', conflict_match.group(1)) if conflict_match else []
    markers = {
        "desc_present_early_return": bool(re.search(
            r"if\s*\(!descPresent\s*&&\s*!bundlePresent\)\s*return;", native_source)),
        "desc_exact_uses_cb_rpm_desc": "RpmEbsBootArgIsOne(PE_boot_args(), \"cb-rpm-desc\")" in native_source,
        "bundle_exact_uses_cb_rpm_bundle": "RpmEbsBootArgIsOne(PE_boot_args(), \"cb-rpm-bundle\")" in native_source,
        "exact_is_desc_or_bundle": "const bool exact = descExact || bundleExact;" in native_source,
        "cb_rebs_is_gate_input": "const bool cbReBs = RpmEbsBootArgIsOne(PE_boot_args(), \"cb-rebs\");" in native_source,
        "layout_cache_reused": "gRpmDescLayoutKnown" in native_source and
                               "if (!gRpmDescLayoutKnown)" in native_source,
        "phase_postebs_calls": native_source.count('w1RpmDescDiagPhase("postebs"'),
        "phase_first_calls": native_source.count('w1RpmDescDiagPhase("first"'),
        "phase_prelocal_calls": native_source.count('w1RpmDescDiagPhase("prelocal"'),
        "rpm_diag_arg_present_blocks_other_paths": bool(re.search(
            r"const bool rpmDiagArgPresent\s*=\s*rpmTocArgPresent\s*\|\|\s*rpmDescArgPresent\s*\|\|\s*rpmBundleArgPresent;",
            native_source, re.S)),
        "rpm_diag_arg_present_blocks_bt": "if (!rpmDiagArgPresent)" in native_source,
        "rpm_diag_arg_present_blocks_w1": "!a2b14_guard_selected && !rpmDiagArgPresent" in native_source,
        "rpm_diag_arg_present_blocks_a2b24": "GateDecision::Run && !rpmDiagArgPresent" in native_source,
        "desc_conflict_args": conflict_args,
    }
    cases = [
        ("none", False, False, False, False),
        ("cb-rebs only", True, False, False, False),
        ("cb-rebs + cb-rpm-desc=1", True, True, False, False),
        ("cb-rpm-desc=1 only", False, True, False, False),
        ("cb-rebs + cb-rpm-desc=0", True, False, False, False),
        ("cb-rebs + cb-rpm-bundle=1", True, False, True, False),
        ("cb-rebs + desc + bundle", True, True, True, False),
        ("cb-rebs + desc + conflict", True, True, False, True),
    ]
    matrix = []
    for name, rebs, desc, bundle, other in cases:
        desc_present = desc or bundle
        desc_exact = desc
        bundle_exact = bundle
        exact = desc_exact or bundle_exact
        gate_run = desc_present and exact and rebs and not other
        matrix.append({
            "name": name, "cb_rebs": rebs, "cb_rpm_desc": desc,
            "cb_rpm_bundle": bundle, "other_conflict": other,
            "desc_present": desc_present, "exact": exact,
            "existing_gate_run": gate_run,
            "existing_toc_reads_max": 1 if gate_run else 0,
            "layout_cache_would_reuse": bool(gate_run and desc_present),
            "clq1_requires_both_exact_tokens": rebs and desc and not other,
        })
    tokens = list(((r2118_report or {}).get("candidate") or {}).get("args", {}).get("tokens", []))
    base_bytes = int(((r2118_report or {}).get("candidate") or {}).get("args", {}).get(
        "bytes_with_nul", _arg_total(tokens) if tokens else 993))
    def budget(add: list[str]) -> dict[str, Any]:
        out = list(tokens)
        for token in add:
            if token not in out:
                out.append(token)
        total = _arg_total(out)
        return {"added": add, "bytes_with_nul": total, "margin": 1024 - total, "fits": total <= 1024}
    return {
        "source_markers": markers,
        "entrypoints": {
            "postebs": 'w1RpmDescDiagPhase("postebs", ..., false)',
            "first": 'w1RpmDescDiagPhase("first", ..., true)',
            "prelocal": 'w1RpmDescDiagPhase("prelocal", ..., true)',
            "toc_diag": "w1RpmTocDiagnosticOnce() (separate cb-rpm-toc gate)",
            "bt_w1_a2b24_guard": "rpmDiagArgPresent suppresses BT, raw w1 and A2b24 paths when cb-rpm-desc/bundle/toc is present",
            "desc_conflict_args": conflict_args,
        },
        "gate_matrix": matrix,
        "budget": {
            "base_r2118": {"bytes_with_nul": base_bytes, "margin": 1024 - base_bytes},
            "add_cb_rpm_desc": budget(["cb-rpm-desc=1"]),
            "add_cb_rpm_bundle": budget(["cb-rpm-bundle=1"]),
            "add_cb_rpm_desc_and_bundle": budget(["cb-rpm-desc=1", "cb-rpm-bundle=1"]),
            "add_cb_rpm_desc_and_usbdiag": budget(["cb-rpm-desc=1", "cb-usbdiag=1"]),
            "add_cb_rpm_desc_and_toc": budget(["cb-rpm-desc=1", "cb-rpm-toc=1"]),
        },
        "conclusion": {
            "cb_rebs_alone_does_not_run_c_path": True,
            "cb_rebs_plus_desc_is_existing_legal_c_gate": True,
            "existing_path_reuses_cached_layout_and_is_not_two_toc_reads": True,
            "clq1_must_reuse_existing_gate_and_perform_two_fresh_reads": True,
            "no_new_boot_arg_is_added_by_clq1": True,
        },
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hex", help="640-byte CLQ1 record as hex")
    parser.add_argument("--log", type=Path, help="text log containing CB-CLQ1 lines")
    parser.add_argument("--jsonl", type=Path, help="UXNL1 JSONL capture")
    parser.add_argument("--gate-audit", action="store_true",
                        help="emit the existing Native C gate and boot-arg budget audit")
    parser.add_argument("--native-source", type=Path,
                        default=root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp")
    parser.add_argument("--r2118", type=Path,
                        default=root / "tools/rpm-trace-probe/uefi-rpm-r2118-handoff-evidence-20270102.json")
    parser.add_argument("--expected-boot-id", type=lambda s: int(s, 0))
    parser.add_argument("--expected-nonce", type=lambda s: int(s, 0))
    parser.add_argument("--expected-attempt", type=lambda s: int(s, 0))
    parser.add_argument("--source-kind", default="record_only")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.gate_audit:
        r2118 = json.loads(args.r2118.read_text(encoding="utf-8")) if args.r2118.is_file() else None
        result: Any = audit_gate_contract(
            args.native_source.read_text(encoding="utf-8", errors="replace"), r2118)
    elif args.hex:
        result = assess_record(bytes.fromhex(args.hex),
                               expected_boot_id=args.expected_boot_id,
                               expected_nonce=args.expected_nonce,
                               expected_attempt=args.expected_attempt,
                               source_kind=args.source_kind)
    elif args.log:
        result = parse_console_text(
            args.log.read_text(encoding="utf-8", errors="replace"),
            expected_boot_id=args.expected_boot_id,
            expected_nonce=args.expected_nonce,
            expected_attempt=args.expected_attempt,
            source_kind=args.source_kind)
    elif args.jsonl:
        result = parse_jsonl_file(args.jsonl, expected_nonce=args.expected_nonce,
                                  expected_attempt=args.expected_attempt)
    else:
        parser.error("one of --hex, --log, --jsonl, or --gate-audit is required")
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
