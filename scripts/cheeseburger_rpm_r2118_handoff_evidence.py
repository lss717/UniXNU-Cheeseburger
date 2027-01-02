#!/usr/bin/env python3
"""R2.118 offline parser/assessment for the independent local handoff record.

This is a diagnostic-only 256-byte record. It is not the 40-byte cold handoff
ABI, not the 64-byte USB FirmwareStop record, and not a ninth REBS event.
The parser never promotes the record to VERSION/OPEN or production admission.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any
import zlib

PROPERTY = "unixnu,rpm-handoff-evidence-v1"
MAGIC = 0x31454852
VERSION = 1
SIZE = 256
HEADER_SIZE = 64
CRC_OFFSET = 252

STAGE_NONE = 0
STAGE_PRE_EBS = 1
STAGE_POST_EBS_SUCCESS = 2
STAGE_FAILED = 3

FLAG_PRE_EBS_READY = 1 << 0
FLAG_PROTOCOL_HANDLES = 1 << 1
FLAG_UNIQUE_INTERFACE = 1 << 2
FLAG_MULTI_HANDLE_SAME_IFACE = 1 << 3
FLAG_LOADED_IMAGE_VALID = 1 << 4
FLAG_IMAGE_PIN_VALID = 1 << 5
FLAG_INSTANCE_DIGEST_VALID = 1 << 6
FLAG_INTERFACE_DIGEST_VALID = 1 << 7
FLAG_MEMORY_MAP_VALID = 1 << 8
FLAG_POST_EBS_WRITTEN = 1 << 9
FLAG_EBS_CALL_RETURNED_SUCCESS = 1 << 10
FLAG_TOC_UNAVAILABLE = 1 << 11
FLAG_LOCAL_QUEUE_UNOBSERVED = 1 << 12

SOURCE_PRE_EBS_BOOT_SERVICES = 1 << 0
SOURCE_POST_EBS_LOCAL = 1 << 1
SOURCE_MEMORY_MAP = 1 << 2
SOURCE_LOADED_IMAGE = 1 << 3
SOURCE_REBS_NONCE = 1 << 4
SOURCE_READY_MASK = (
    SOURCE_PRE_EBS_BOOT_SERVICES | SOURCE_POST_EBS_LOCAL |
    SOURCE_MEMORY_MAP | SOURCE_LOADED_IMAGE | SOURCE_REBS_NONCE)
ENUMERATION_FLAG_MASK = (
    FLAG_PROTOCOL_HANDLES | FLAG_UNIQUE_INTERFACE |
    FLAG_MULTI_HANDLE_SAME_IFACE)
KNOWN_FLAGS = (
    FLAG_PRE_EBS_READY | FLAG_PROTOCOL_HANDLES | FLAG_UNIQUE_INTERFACE |
    FLAG_MULTI_HANDLE_SAME_IFACE | FLAG_LOADED_IMAGE_VALID |
    FLAG_IMAGE_PIN_VALID | FLAG_INSTANCE_DIGEST_VALID |
    FLAG_INTERFACE_DIGEST_VALID | FLAG_MEMORY_MAP_VALID |
    FLAG_POST_EBS_WRITTEN | FLAG_EBS_CALL_RETURNED_SUCCESS |
    FLAG_TOC_UNAVAILABLE | FLAG_LOCAL_QUEUE_UNOBSERVED)

UNKNOWN_PRODUCER_STOP = 1 << 0
UNKNOWN_LOCAL_FENCE = 1 << 1
UNKNOWN_UNIQUE_WRITER = 1 << 2
UNKNOWN_RX_PREFIX = 1 << 3
UNKNOWN_NEXT_MESSAGE_ID = 1 << 4
UNKNOWN_FULL_TOC_DIGEST = 1 << 5
UNKNOWN_LOCAL_QUEUE = 1 << 6
UNKNOWN_ALL = 0x7F

FAILURE_NAMES = {
    0: "none", 1: "not-run", 2: "gate-disabled", 3: "slot-missing",
    4: "slot-invalid", 5: "protocol-not-found", 6: "protocol-invalid",
    7: "handle-enumeration", 8: "handle-limit", 9: "handle-protocol",
    10: "no-handles", 11: "multiple-interfaces",
    12: "loaded-image-not-found", 13: "loaded-image-ambiguous",
    14: "loaded-image-invalid", 15: "map-range-invalid",
    16: "image-pin-mismatch", 17: "destination-invalid",
    18: "nonce-missing", 19: "ebs-return-failed", 20: "crc-bad",
}

PRE_EBS_MARKER = 0x31524550
POST_EBS_MARKER = 0x31534550
GLINK_IMAGE_SIZE = 0xC000
GLINK_INTERFACE_RVA = 0x9090
EXPECTED_IMAGE_PIN_SHA256 = bytes.fromhex(
    "87b36db92130203649951497834f0e19a7d42f1bc411137ba4032e7f288ff3ef")

OFF_MAGIC = 0x00
OFF_VERSION = 0x04
OFF_HEADER_SIZE = 0x06
OFF_TOTAL_SIZE = 0x08
OFF_FLAGS = 0x0C
OFF_FAILURE = 0x10
OFF_STAGE = 0x14
OFF_BOOT_NONCE = 0x18
OFF_ATTEMPT = 0x20
OFF_PROTOCOL_HANDLE_COUNT = 0x24
OFF_UNIQUE_INTERFACE_COUNT = 0x28
OFF_GLINK_IMAGE_SIZE = 0x2C
OFF_PRE_EBS_TICK = 0x30
OFF_REBS_PROTOCOL_STATE = 0x38
OFF_REBS_PROTOCOL_STAGE = 0x3C
OFF_IMAGE_PIN_SHA256 = 0x40
OFF_INSTANCE_SHA256 = 0x60
OFF_INTERFACE_SHA256 = 0x80
OFF_TOC_SHA256 = 0xA0
OFF_TOC_STATUS = 0xC0
OFF_TOC_READ_COUNT = 0xC4
OFF_LOCAL_QUEUE_STATUS = 0xC8
OFF_ENUMERATION_FLAGS = 0xCC
OFF_PRE_EBS_MARKER = 0xD0
OFF_POST_EBS_MARKER = 0xD4
OFF_EBS_RETURN_STATUS = 0xD8
OFF_EBS_ATTEMPTS_USED = 0xDC
OFF_POST_EBS_SAMPLED = 0xE0
OFF_SOURCE_MASK = 0xE4
OFF_UNKNOWN_MASK = 0xE8
OFF_RESERVED0 = 0xEC
OFF_RESERVED1 = 0xF0
OFF_RESERVED2 = 0xF4
OFF_RESERVED3 = 0xF8
OFF_CRC32 = 0xFC

READY_FLAGS = (
    FLAG_PRE_EBS_READY | FLAG_PROTOCOL_HANDLES | FLAG_UNIQUE_INTERFACE |
    FLAG_LOADED_IMAGE_VALID | FLAG_IMAGE_PIN_VALID |
    FLAG_INSTANCE_DIGEST_VALID | FLAG_INTERFACE_DIGEST_VALID |
    FLAG_MEMORY_MAP_VALID | FLAG_POST_EBS_WRITTEN |
    FLAG_EBS_CALL_RETURNED_SUCCESS
)
REQUIRED_RECORD_FLAGS = READY_FLAGS | FLAG_TOC_UNAVAILABLE | FLAG_LOCAL_QUEUE_UNOBSERVED


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u16(raw: bytes, off: int) -> int:
    return struct.unpack_from("<H", raw, off)[0]


def _u32(raw: bytes, off: int) -> int:
    return struct.unpack_from("<I", raw, off)[0]


def _u64(raw: bytes, off: int) -> int:
    return struct.unpack_from("<Q", raw, off)[0]


def parse_record(raw: bytes) -> dict[str, Any]:
    parsed: dict[str, Any] = {
        "bytes": len(raw), "magic": None, "version": None,
        "header_size": None, "total_size": None, "flags": 0,
        "failure": None, "failure_name": "missing", "stage": None,
        "boot_nonce": None, "attempt": None, "protocol_handle_count": None,
        "unique_interface_count": None, "glink_image_size": None,
        "pre_ebs_tick": None, "rebs_protocol_state": None,
        "rebs_protocol_stage": None, "image_pin_sha256": None,
        "instance_sha256": None, "interface_sha256": None,
        "toc_sha256": None, "toc_status": None, "toc_read_count": None,
        "local_queue_status": None, "enumeration_flags": None,
        "pre_ebs_marker": None, "post_ebs_marker": None,
        "ebs_return_status": None, "ebs_attempts_used": None,
        "post_ebs_sampled": None, "source_mask": None, "unknown_mask": None,
        "reserved": [0, 0, 0, 0], "stored_crc32": None,
        "actual_crc32": None, "format_valid": False, "issues": [],
    }
    if len(raw) != SIZE:
        parsed["issues"].append("size_not_256")
        return parsed
    parsed.update({
        "magic": _u32(raw, OFF_MAGIC), "version": _u16(raw, OFF_VERSION),
        "header_size": _u16(raw, OFF_HEADER_SIZE),
        "total_size": _u32(raw, OFF_TOTAL_SIZE),
        "flags": _u32(raw, OFF_FLAGS), "failure": _u32(raw, OFF_FAILURE),
        "stage": _u32(raw, OFF_STAGE), "boot_nonce": _u64(raw, OFF_BOOT_NONCE),
        "attempt": _u32(raw, OFF_ATTEMPT),
        "protocol_handle_count": _u32(raw, OFF_PROTOCOL_HANDLE_COUNT),
        "unique_interface_count": _u32(raw, OFF_UNIQUE_INTERFACE_COUNT),
        "glink_image_size": _u32(raw, OFF_GLINK_IMAGE_SIZE),
        "pre_ebs_tick": _u64(raw, OFF_PRE_EBS_TICK),
        "rebs_protocol_state": _u32(raw, OFF_REBS_PROTOCOL_STATE),
        "rebs_protocol_stage": _u32(raw, OFF_REBS_PROTOCOL_STAGE),
        "image_pin_sha256": raw[OFF_IMAGE_PIN_SHA256:OFF_IMAGE_PIN_SHA256 + 32].hex(),
        "instance_sha256": raw[OFF_INSTANCE_SHA256:OFF_INSTANCE_SHA256 + 32].hex(),
        "interface_sha256": raw[OFF_INTERFACE_SHA256:OFF_INTERFACE_SHA256 + 32].hex(),
        "toc_sha256": raw[OFF_TOC_SHA256:OFF_TOC_SHA256 + 32].hex(),
        "toc_status": _u32(raw, OFF_TOC_STATUS),
        "toc_read_count": _u32(raw, OFF_TOC_READ_COUNT),
        "local_queue_status": _u32(raw, OFF_LOCAL_QUEUE_STATUS),
        "enumeration_flags": _u32(raw, OFF_ENUMERATION_FLAGS),
        "pre_ebs_marker": _u32(raw, OFF_PRE_EBS_MARKER),
        "post_ebs_marker": _u32(raw, OFF_POST_EBS_MARKER),
        "ebs_return_status": _u32(raw, OFF_EBS_RETURN_STATUS),
        "ebs_attempts_used": _u32(raw, OFF_EBS_ATTEMPTS_USED),
        "post_ebs_sampled": _u32(raw, OFF_POST_EBS_SAMPLED),
        "source_mask": _u32(raw, OFF_SOURCE_MASK),
        "unknown_mask": _u32(raw, OFF_UNKNOWN_MASK),
        "reserved": [_u32(raw, OFF_RESERVED0), _u32(raw, OFF_RESERVED1),
                     _u32(raw, OFF_RESERVED2), _u32(raw, OFF_RESERVED3)],
        "stored_crc32": _u32(raw, OFF_CRC32),
        "actual_crc32": zlib.crc32(raw[:CRC_OFFSET]) & 0xFFFFFFFF,
    })
    parsed["failure_name"] = FAILURE_NAMES.get(parsed["failure"], "invalid")
    parsed["format_valid"] = (
        parsed["magic"] == MAGIC and parsed["version"] == VERSION and
        parsed["header_size"] == HEADER_SIZE and
        parsed["total_size"] == SIZE and
        parsed["stored_crc32"] == parsed["actual_crc32"] and
        not any(parsed["reserved"]))
    if parsed["magic"] != MAGIC: parsed["issues"].append("magic")
    if parsed["version"] != VERSION: parsed["issues"].append("version")
    if parsed["header_size"] != HEADER_SIZE: parsed["issues"].append("header_size")
    if parsed["total_size"] != SIZE: parsed["issues"].append("total_size")
    if parsed["stored_crc32"] != parsed["actual_crc32"]: parsed["issues"].append("crc32")
    if any(parsed["reserved"]): parsed["issues"].append("reserved_nonzero")
    return parsed


def assess_record(parsed: dict[str, Any]) -> dict[str, Any]:
    issues: list[str] = []
    issues.extend(parsed.get("issues") or [])
    if not parsed.get("format_valid") and not issues:
        issues.append("format_invalid")
    nonce = parsed.get("boot_nonce") or 0
    if nonce == 0: issues.append("boot_nonce_zero")
    if parsed.get("failure") != 0:
        issues.append("producer_failure:" + str(parsed.get("failure_name")))
    if parsed.get("stage") != STAGE_POST_EBS_SUCCESS:
        issues.append("stage_not_post_ebs_success")
    if parsed.get("pre_ebs_marker") != PRE_EBS_MARKER:
        issues.append("pre_ebs_marker_invalid")
    if parsed.get("post_ebs_marker") != POST_EBS_MARKER:
        issues.append("post_ebs_marker_invalid")
    attempt = parsed.get("attempt")
    if not isinstance(attempt, int) or not (1 <= attempt <= 3):
        issues.append("attempt_out_of_range")
    if parsed.get("ebs_attempts_used") != attempt:
        issues.append("attempts_used_mismatch")
    if parsed.get("post_ebs_sampled") != 1:
        issues.append("post_ebs_sample_not_recorded")
    if parsed.get("ebs_return_status") != 0:
        issues.append("ebs_return_status_not_success")
    handles = parsed.get("protocol_handle_count")
    unique = parsed.get("unique_interface_count")
    if not isinstance(handles, int) or handles < 1:
        issues.append("protocol_handle_count_invalid")
    if unique != 1: issues.append("unique_interface_count_not_one")
    flags = parsed.get("flags") or 0
    if flags & ~KNOWN_FLAGS:
        issues.append(f"unknown_flags_set:0x{flags & ~KNOWN_FLAGS:x}")
    missing_flags = REQUIRED_RECORD_FLAGS & ~flags
    if missing_flags: issues.append(f"required_flags_missing:0x{missing_flags:x}")
    enum_flags = parsed.get("enumeration_flags")
    if not isinstance(enum_flags, int) or (enum_flags & ~ENUMERATION_FLAG_MASK):
        issues.append("enumeration_flags_invalid")
    elif enum_flags != (flags & ENUMERATION_FLAG_MASK):
        issues.append("enumeration_flags_disagree_with_flags")
    if parsed.get("source_mask") != SOURCE_READY_MASK:
        issues.append("source_mask_not_complete")
    if isinstance(handles, int) and handles > 1:
        if not (flags & FLAG_MULTI_HANDLE_SAME_IFACE):
            issues.append("multiple_handles_same_interface_flag_missing")
    elif flags & FLAG_MULTI_HANDLE_SAME_IFACE:
        issues.append("single_handle_marked_multiple")
    if parsed.get("glink_image_size") != GLINK_IMAGE_SIZE:
        issues.append("glink_image_size_invalid")
    try:
        pin = bytes.fromhex(parsed.get("image_pin_sha256") or "")
    except ValueError:
        pin = b""
    if pin != EXPECTED_IMAGE_PIN_SHA256:
        issues.append("image_pin_digest_mismatch")
    for key in ("instance_sha256", "interface_sha256"):
        try:
            digest = bytes.fromhex(parsed.get(key) or "")
        except ValueError:
            digest = b""
        if len(digest) != 32 or not any(digest):
            issues.append(key + "_missing")
    if parsed.get("unknown_mask") != UNKNOWN_ALL:
        issues.append("unknown_mask_not_explicit_all")
    if parsed.get("toc_status") != 0 or parsed.get("toc_read_count") != 0:
        issues.append("toc_claimed_without_same_boot_reader")
    if parsed.get("local_queue_status") != 0:
        issues.append("local_queue_claimed_without_capture")
    if (parsed.get("toc_sha256") or "").strip("0"):
        issues.append("toc_digest_nonzero_despite_unavailable")
    return {
        "protocol_instance_evidence_ready": not issues,
        "issues": issues, "failure_name": parsed.get("failure_name"),
        "handle_count": handles, "unique_interface_count": unique,
        "multiple_handles_same_interface": bool(
            isinstance(handles, int) and handles > 1 and unique == 1),
        "pre_ebs_to_post_ebs_ordered": bool(
            parsed.get("pre_ebs_marker") == PRE_EBS_MARKER and
            parsed.get("post_ebs_marker") == POST_EBS_MARKER and
            parsed.get("post_ebs_sampled") == 1),
        "ebs_call_success": bool(
            parsed.get("stage") == STAGE_POST_EBS_SUCCESS and
            parsed.get("ebs_return_status") == 0 and
            (flags & FLAG_EBS_CALL_RETURNED_SUCCESS)),
        "producer_stopped": "unknown", "local_fence_at_cold_finish": "unknown",
        "unique_successor_writer": "unknown", "rx_initial_prefix": "unknown",
        "next_message_id": "unknown", "full_toc_digest": "unknown",
        "local_queue": "unknown", "hardware_handoff_ready": False,
        "version_only_review_ready": False, "r3_authorized": False,
    }


def parse_cb_lines(text: str) -> dict[str, Any]:
    text = re.sub(r"tx=\d+\r?\n", "", text)
    chunks: dict[int, bytes] = {}
    conflicts: list[int] = []
    chunk_errors: list[str] = []
    headers: list[dict[str, str]] = []
    ends: list[dict[str, str]] = []
    for line in text.splitlines():
        if "CB-HEV hdr" in line:
            body = line.split("CB-HEV hdr", 1)[1]
            fields = dict(token.split("=", 1) for token in body.split() if "=" in token)
            headers.append(fields)
            continue
        if "CB-HEV end" in line:
            body = line.split("CB-HEV end", 1)[1]
            fields = dict(token.split("=", 1) for token in body.split() if "=" in token)
            ends.append(fields)
            continue
        match = re.search(
            r"CB-HEV chunk off=(\d+) len=(\d+) hex=([0-9a-fA-F]+)", line)
        if not match:
            if "CB-HEV chunk" in line:
                chunk_errors.append("malformed_chunk")
            continue
        off = int(match.group(1)); length = int(match.group(2))
        try: raw = bytes.fromhex(match.group(3))
        except ValueError:
            chunk_errors.append(f"bad_hex:{off}")
            continue
        if len(raw) != length or off % 16 or off + length > SIZE:
            chunk_errors.append(f"bad_range:{off}:{length}")
            continue
        if off in chunks and chunks[off] != raw:
            conflicts.append(off); continue
        chunks[off] = raw
    assembled = bytearray(); cursor = 0
    for off in sorted(chunks):
        if off != cursor: break
        assembled.extend(chunks[off]); cursor += len(chunks[off])
    record_complete = cursor == SIZE and not conflicts and not chunk_errors
    if not record_complete:
        return {
            "complete": False, "record_complete": False, "bytes": cursor,
            "chunks": sorted(chunks), "conflicts": sorted(set(conflicts)),
            "chunk_errors": sorted(set(chunk_errors)),
            "headers": len(headers), "end_seen": bool(ends),
            "console_issues": ["record_incomplete"], "record_sha256": None,
            "parsed": None, "assessment": None,
        }
    raw = bytes(assembled)
    parsed = parse_record(raw)
    console_issues: list[str] = []
    if not headers:
        console_issues.append("header_missing")
    elif any(header != headers[0] for header in headers[1:]):
        console_issues.append("header_conflict")
    if not ends:
        console_issues.append("end_missing")
    elif any(end.get("admission") != "0" or end.get("r3") != "0" for end in ends):
        console_issues.append("end_not_diagnostic_only")
    if headers:
        header = headers[0]
        expected = {
            "chosen": "1", "present": "1", "len": str(SIZE),
            "zero": "0", "valid": "1", "fail": str(parsed["failure"]),
            "stage": str(parsed["stage"]),
            "nonce": f"{parsed['boot_nonce']:016x}",
            "attempt": str(parsed["attempt"]),
            "handles": str(parsed["protocol_handle_count"]),
            "unique": str(parsed["unique_interface_count"]),
            "imgsize": str(parsed["glink_image_size"]),
            "flags": f"{parsed['flags']:08x}",
            "enum": f"{parsed['enumeration_flags']:08x}",
            "source": f"{parsed['source_mask']:08x}",
            "unknown": f"{parsed['unknown_mask']:08x}",
            "toc": f"{parsed['toc_status']}/{parsed['toc_read_count']}",
            "queue": str(parsed["local_queue_status"]),
            "pre": f"{parsed['pre_ebs_marker']:08x}",
            "post": f"{parsed['post_ebs_marker']:08x}",
            "ebsret": str(parsed["ebs_return_status"]),
            "used": str(parsed["ebs_attempts_used"]),
            "sampled": str(parsed["post_ebs_sampled"]),
            "crc": f"{parsed['stored_crc32']:08x}/{parsed['actual_crc32']:08x}",
        }
        if any(header.get(key) != value for key, value in expected.items()):
            console_issues.append("header_fields_mismatch")
    complete = not console_issues
    return {
        "complete": complete, "record_complete": True, "bytes": SIZE,
        "chunks": sorted(chunks), "conflicts": [],
        "chunk_errors": [], "headers": len(headers), "end_seen": bool(ends),
        "console_issues": sorted(set(console_issues)),
        "record_sha256": sha256(raw), "parsed": parsed,
        "assessment": assess_record(parsed),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", type=Path, help="raw 256-byte record")
    parser.add_argument("--console", type=Path, help="captured CB-HEV text")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.record:
        raw = args.record.read_bytes()
        parsed = parse_record(raw)
        report = {"record_sha256": sha256(raw), "parsed": parsed,
                  "assessment": assess_record(parsed)}
    elif args.console:
        report = parse_cb_lines(args.console.read_text(encoding="utf-8", errors="replace"))
    else:
        parser.error("--record or --console required")
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        with args.output.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    else: print(text, end="")
    return 0 if report.get("complete", True) and (
        report.get("assessment") or {}).get("protocol_instance_evidence_ready") else 2


if __name__ == "__main__":
    raise SystemExit(main())
