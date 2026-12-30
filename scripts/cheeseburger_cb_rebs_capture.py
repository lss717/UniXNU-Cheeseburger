#!/usr/bin/env python3
"""R2.50 offline single-capture validator for CB-REBS over UXNL1 JSONL."""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import cheeseburger_cb_rebs_interpret as cb  # noqa: E402
from unixnu import log as uxlog  # noqa: E402

FRAME_TYPE_LOG = uxlog.FRAME_TYPE_LOG
FRAME_TYPE_MARKER = uxlog.FRAME_TYPE_MARKER
FRAME_TYPE_STATUS = uxlog.FRAME_TYPE_STATUS
TYPE_NAMES = {FRAME_TYPE_LOG: "log", FRAME_TYPE_MARKER: "marker", FRAME_TYPE_STATUS: "status"}
KNOWN_FLAGS = uxlog.FLAG_INCREMENTAL | uxlog.FLAG_FULL | uxlog.FLAG_PANIC | uxlog.FLAG_GAP
REQUIRED_FIELDS = ("boot_id", "sequence", "dropped_bytes", "type", "flags", "source", "payload_b64")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u32(value: Any, name: str, errors: list[dict[str, Any]], line: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 0xFFFFFFFF):
        errors.append({"jsonl_line": line, "error": f"invalid_{name}", "value": repr(value)})
        return None
    return value


def _u16(value: Any, name: str, errors: list[dict[str, Any]], line: int) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 0xFFFF):
        errors.append({"jsonl_line": line, "error": f"invalid_{name}", "value": repr(value)})
        return None
    return value


def parse_jsonl_capture(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        return {"path": str(path), "bytes": len(raw), "sha256": sha256_bytes(raw),
                "rows": [], "errors": [{"jsonl_line": None, "error": "invalid_utf8", "detail": str(error)}],
                "invalid_lines": [], "line_count": 0}
    lines = text.splitlines()
    frames: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    invalid_lines: set[int] = set()
    for line_no, line in enumerate(lines, 1):
        if not line.strip():
            errors.append({"jsonl_line": line_no, "error": "blank_jsonl_line"})
            invalid_lines.add(line_no)
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            errors.append({"jsonl_line": line_no, "error": "invalid_json", "detail": str(error)})
            invalid_lines.add(line_no)
            continue
        if not isinstance(record, dict):
            errors.append({"jsonl_line": line_no, "error": "row_not_object"})
            invalid_lines.add(line_no)
            continue
        missing = [field for field in REQUIRED_FIELDS if field not in record]
        if missing:
            errors.append({"jsonl_line": line_no, "error": "missing_fields", "fields": missing})
            invalid_lines.add(line_no)
            continue
        boot_id = _u32(record.get("boot_id"), "boot_id", errors, line_no)
        sequence = _u32(record.get("sequence"), "sequence", errors, line_no)
        dropped = _u32(record.get("dropped_bytes"), "dropped_bytes", errors, line_no)
        frame_type = _u16(record.get("type"), "type", errors, line_no)
        flags = _u16(record.get("flags"), "flags", errors, line_no)
        source = record.get("source")
        b64 = record.get("payload_b64")
        if source != "usb":
            errors.append({"jsonl_line": line_no, "error": "source_not_usb", "value": repr(source)})
        if frame_type not in TYPE_NAMES:
            errors.append({"jsonl_line": line_no, "error": "unknown_frame_type", "value": frame_type})
        if flags is not None and (flags & ~KNOWN_FLAGS):
            errors.append({"jsonl_line": line_no, "error": "unknown_frame_flags", "value": flags})
        if flags is not None:
            if (flags & uxlog.FLAG_INCREMENTAL) and (flags & uxlog.FLAG_FULL):
                errors.append({"jsonl_line": line_no, "error": "incremental_and_full_both_set"})
            if frame_type == FRAME_TYPE_LOG and not (flags & (uxlog.FLAG_INCREMENTAL | uxlog.FLAG_FULL)):
                errors.append({"jsonl_line": line_no, "error": "log_frame_without_incremental_or_full"})
        payload = None
        if not isinstance(b64, str):
            errors.append({"jsonl_line": line_no, "error": "payload_b64_not_string"})
        else:
            try:
                payload = base64.b64decode(b64.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError) as error:
                errors.append({"jsonl_line": line_no, "error": "invalid_payload_b64", "detail": str(error)})
        if payload is not None and len(payload) > uxlog.USB_MAX_PAYLOAD:
            errors.append({"jsonl_line": line_no, "error": "payload_too_large", "bytes": len(payload)})
        local_errors = [e for e in errors if e.get("jsonl_line") == line_no]
        if local_errors:
            invalid_lines.add(line_no)
            continue
        assert boot_id is not None and sequence is not None and dropped is not None
        assert frame_type is not None and flags is not None and payload is not None
        frames.append({
            "jsonl_line": line_no, "boot_id": boot_id, "sequence": sequence,
            "dropped_bytes": dropped, "type": frame_type, "flags": flags,
            "source": source, "payload": payload, "payload_sha256": sha256_bytes(payload),
            "received_at": record.get("received_at"), "host_ms": record.get("host_ms"),
        })
    return {"path": str(path), "bytes": len(raw), "sha256": sha256_bytes(raw),
            "rows": frames, "errors": errors, "invalid_lines": sorted(invalid_lines),
            "line_count": len(lines)}

def _frame_fingerprint(frame: dict[str, Any]) -> tuple[Any, ...]:
    return (frame["type"], frame["flags"], frame["dropped_bytes"], frame["payload"])


def _frame_public(frame: dict[str, Any]) -> dict[str, Any]:
    out = {"jsonl_line": frame["jsonl_line"], "boot_id": frame["boot_id"],
           "sequence": frame["sequence"], "type": frame["type"],
           "type_name": TYPE_NAMES.get(frame["type"], "unknown"),
           "flags": frame["flags"], "dropped_bytes": frame["dropped_bytes"],
           "payload_bytes": len(frame["payload"]),
           "payload_sha256": frame["payload_sha256"]}
    if frame.get("received_at") is not None:
        out["received_at"] = frame["received_at"]
    if frame.get("host_ms") is not None:
        out["host_ms"] = frame["host_ms"]
    return out


def analyze_sequence(frames: list[dict[str, Any]]) -> dict[str, Any]:
    """Apply producer sequence semantics across all frame types in receive order."""
    seen: dict[tuple[int, int], dict[str, Any]] = {}
    dedup: list[dict[str, Any]] = []
    exact_duplicates: list[dict[str, Any]] = []
    duplicate_conflicts: list[dict[str, Any]] = []
    for frame in frames:
        key = (frame["boot_id"], frame["sequence"])
        fingerprint = _frame_fingerprint(frame)
        if key in seen:
            previous = seen[key]
            if (previous["fingerprint"] == fingerprint and dedup and
                    dedup[-1]["boot_id"] == frame["boot_id"] and
                    dedup[-1]["sequence"] == frame["sequence"]):
                exact_duplicates.append({
                    "jsonl_line": frame["jsonl_line"],
                    "original_jsonl_line": previous["jsonl_line"],
                    "boot_id": frame["boot_id"], "sequence": frame["sequence"],
                    "reason": "adjacent_identical_frame_replay"})
                continue
            duplicate_conflicts.append({
                "jsonl_line": frame["jsonl_line"],
                "original_jsonl_line": previous["jsonl_line"],
                "boot_id": frame["boot_id"], "sequence": frame["sequence"],
                "reason": "same_boot_sequence_different_payload_or_metadata"})
            continue
        seen[key] = {"fingerprint": fingerprint, "jsonl_line": frame["jsonl_line"]}
        dedup.append(frame)

    boot_ids = sorted({frame["boot_id"] for frame in dedup})
    boot_changes: list[dict[str, Any]] = []
    sequence_gaps: list[dict[str, Any]] = []
    reset_or_reorder: list[dict[str, Any]] = []
    dropped_changes: list[dict[str, Any]] = []
    dropped_resets: list[dict[str, Any]] = []
    gap_flag_frames: list[dict[str, Any]] = []
    for index in range(1, len(dedup)):
        prev, cur = dedup[index - 1], dedup[index]
        if cur["boot_id"] != prev["boot_id"]:
            boot_changes.append({"jsonl_line": cur["jsonl_line"],
                                 "previous_sequence": prev["sequence"],
                                 "sequence": cur["sequence"],
                                 "previous_boot_id": prev["boot_id"],
                                 "boot_id": cur["boot_id"]})
            continue
        expected = (prev["sequence"] + 1) & 0xFFFFFFFF
        if cur["sequence"] != expected:
            delta = (cur["sequence"] - prev["sequence"]) & 0xFFFFFFFF
            item = {"jsonl_line": cur["jsonl_line"], "boot_id": cur["boot_id"],
                    "previous_sequence": prev["sequence"], "expected_sequence": expected,
                    "sequence": cur["sequence"]}
            if delta >= 0x80000000:
                reset_or_reorder.append(item)
            else:
                item["missing_frames"] = delta - 1
                sequence_gaps.append(item)
        if cur["dropped_bytes"] < prev["dropped_bytes"]:
            dropped_resets.append({"jsonl_line": cur["jsonl_line"], "boot_id": cur["boot_id"],
                                   "previous_sequence": prev["sequence"],
                                   "sequence": cur["sequence"],
                                   "previous_dropped_bytes": prev["dropped_bytes"],
                                   "dropped_bytes": cur["dropped_bytes"]})
        elif cur["dropped_bytes"] > prev["dropped_bytes"]:
            dropped_changes.append({"jsonl_line": cur["jsonl_line"], "boot_id": cur["boot_id"],
                                    "previous_sequence": prev["sequence"],
                                    "sequence": cur["sequence"],
                                    "previous_dropped_bytes": prev["dropped_bytes"],
                                    "dropped_bytes": cur["dropped_bytes"],
                                    "delta": cur["dropped_bytes"] - prev["dropped_bytes"]})
        if cur["flags"] & uxlog.FLAG_GAP:
            gap_flag_frames.append({"jsonl_line": cur["jsonl_line"],
                                    "boot_id": cur["boot_id"], "sequence": cur["sequence"]})
    sequence_ok = not duplicate_conflicts and not sequence_gaps and not reset_or_reorder
    lossless = not dropped_changes and not dropped_resets and not gap_flag_frames
    return {"dedup": dedup, "boot_ids": boot_ids, "single_boot": len(boot_ids) == 1,
            "boot_changes": boot_changes, "exact_duplicates": exact_duplicates,
            "duplicate_conflicts": duplicate_conflicts, "sequence_gaps": sequence_gaps,
            "reset_or_reorder": reset_or_reorder, "dropped_bytes_changes": dropped_changes,
            "dropped_bytes_resets": dropped_resets, "gap_flag_frames": gap_flag_frames,
            "sequence_ok": sequence_ok, "lossless_during_capture": lossless,
            "first_sequence": dedup[0]["sequence"] if dedup else None,
            "last_sequence": dedup[-1]["sequence"] if dedup else None}


def parse_raw_frames(raw_path: Path) -> dict[str, Any]:
    raw = raw_path.read_bytes()
    decoder = uxlog.UsbStreamDecoder()
    frames = list(decoder.feed(raw))
    consumed = sum(uxlog.USB_HEADER + len(frame["payload"]) for frame in frames)
    exact = consumed == len(raw) and len(decoder.buffer) == 0
    return {"path": str(raw_path), "bytes": len(raw), "sha256": sha256_bytes(raw),
            "frames": frames, "decoded_count": len(frames), "consumed_bytes": consumed,
            "unconsumed_bytes": len(raw) - consumed,
            "buffer_tail_bytes": len(decoder.buffer), "exact_consumption": exact}


def default_events_path(jsonl_path: Path) -> Path:
    name = jsonl_path.name
    base = name[:-6] if name.endswith(".jsonl") else name
    return jsonl_path.with_name(base + ".events.jsonl")


def load_events_sidecar(path: Path | None, *, explicit: bool = False) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {"provided": bool(explicit), "path": str(path) if explicit else None,
                "ok": False if explicit else None,
                "errors": [{"error": "events_file_missing"}] if explicit else [],
                "event_count": 0, "event_names": [], "events": [],
                "capture_start_count": 0, "open_count": 0, "disconnect_count": 0,
                "port_changed_count": 0, "reconnect_observed": None}
    raw = path.read_bytes()
    errors: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        return {"provided": True, "path": str(path), "sha256": sha256_bytes(raw),
                "ok": False, "errors": [{"error": "invalid_utf8", "detail": str(error)}],
                "event_count": 0, "event_names": [], "events": [],
                "capture_start_count": 0, "open_count": 0, "disconnect_count": 0,
                "port_changed_count": 0, "reconnect_observed": True}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            errors.append({"line": number, "error": "blank_event_line"})
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as error:
            errors.append({"line": number, "error": "invalid_json", "detail": str(error)})
            continue
        if not isinstance(event, dict) or not isinstance(event.get("event"), str):
            errors.append({"line": number, "error": "invalid_event_object"})
            continue
        events.append(event)
    names = [event["event"] for event in events]
    reconnect = bool(names.count("disconnect") or names.count("port-changed") or
                     names.count("open") > 1 or names.count("capture-start") > 1)
    if not events and not errors:
        errors.append({"error": "empty_events_file"})
    return {"provided": True, "path": str(path), "sha256": sha256_bytes(raw),
            "ok": not errors, "errors": errors, "event_count": len(events),
            "event_names": names, "events": events,
            "capture_start_count": names.count("capture-start"),
            "open_count": names.count("open"), "disconnect_count": names.count("disconnect"),
            "port_changed_count": names.count("port-changed"),
            "reconnect_observed": reconnect}


def evaluate_strict_events(events: dict[str, Any], frames: list[dict[str, Any]]) -> dict[str, Any]:
    """Strict acceptance uses the actual non-reconnect collector event sequence."""
    reasons: list[str] = []
    event_errors = [item.get("error") for item in events.get("errors", []) if isinstance(item, dict)]
    if not events.get("provided") or "events_file_missing" in event_errors:
        reasons.append("events_sidecar_missing")
    elif not events.get("ok"):
        reasons.append("events_sidecar_empty_or_invalid")
    else:
        names = list(events.get("event_names", []))
        if names != ["capture-start", "open"]:
            reasons.append("events_not_exact_capture_start_open")
        if events.get("reconnect_observed"):
            reasons.append("capture_reconnect_observed")
        event_rows = list(events.get("events", []))
        valid_shape = True
        for event in event_rows:
            name = event.get("event")
            timestamp = event.get("time")
            if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
                valid_shape = False
            if name in ("capture-start", "open") and not (isinstance(event.get("port"), str) and event.get("port")):
                valid_shape = False
        if not valid_shape:
            reasons.append("events_time_or_port_invalid")
        elif frames:
            capture_start_time = event_rows[0]["time"]
            open_time = event_rows[1]["time"]
            if capture_start_time > open_time:
                reasons.append("events_capture_start_after_open")
            received = [frame.get("received_at") for frame in frames]
            host_ms = [frame.get("host_ms") for frame in frames]
            timing_ok = all(
                not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)
                for value in received)
            host_ok = all(
                not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)
                for value in host_ms)
            if not timing_ok or not host_ok:
                reasons.append("frame_capture_timing_missing")
            else:
                if frames[0]["received_at"] + 1.0 < open_time:
                    reasons.append("first_frame_precedes_open_event")
                if any(received[i] < received[i - 1] - 1e-9 for i in range(1, len(received))):
                    reasons.append("frame_received_at_not_monotonic")
                if any(host_ms[i] < host_ms[i - 1] for i in range(1, len(host_ms))):
                    reasons.append("frame_host_ms_not_monotonic")
        else:
            reasons.append("no_frames_for_event_binding")
    unique = list(dict.fromkeys(reasons))
    return {
        "ok": not unique, "reasons": unique,
        "expected_event_sequence": ["capture-start", "open"],
        "observed_event_sequence": list(events.get("event_names", [])),
        "provided": bool(events.get("provided")),
        "reconnect_observed": events.get("reconnect_observed"),
    }

def _split_physical_lines_with_frames(data: bytes, byte_frames: list[int]) -> list[tuple[str, set[int]]]:
    """Split LF/CRLF/CR lines while retaining the JSONL frame that supplied each line."""
    filtered = bytearray()
    filtered_frames: list[int] = []
    for byte, frame_line in zip(data, byte_frames):
        if byte == 0:
            continue
        filtered.append(byte)
        filtered_frames.append(frame_line)
    lines: list[tuple[str, set[int]]] = []
    current = bytearray()
    frames: set[int] = set()
    index = 0
    while index < len(filtered):
        byte = filtered[index]
        if byte == 0x0D:
            index += 2 if index + 1 < len(filtered) and filtered[index + 1] == 0x0A else 1
            lines.append((current.decode("utf-8", "replace"), frames))
            current = bytearray()
            frames = set()
            continue
        if byte == 0x0A:
            index += 1
            lines.append((current.decode("utf-8", "replace"), frames))
            current = bytearray()
            frames = set()
            continue
        current.append(byte)
        frames.add(filtered_frames[index])
        index += 1
    if current:
        lines.append((current.decode("utf-8", "replace"), frames))
    return lines


def normalize_lines_with_provenance(data: bytes, byte_frames: list[int]) -> list[dict[str, Any]]:
    """Same visible tx= marker joining as the text interpreter, with frame provenance."""
    physical = _split_physical_lines_with_frames(data, byte_frames)
    logical: list[dict[str, Any]] = []
    pending_prefix: str | None = None
    pending_frames: set[int] = set()
    pending_start = 0
    for number, (text, frame_set) in enumerate(physical, 1):
        line = text
        line_frames = set(frame_set)
        if pending_prefix is not None:
            line = pending_prefix + line
            line_frames |= pending_frames
            start = pending_start
            pending_prefix = None
            pending_frames = set()
        else:
            start = number
        marker = re.search(r"tx=\d+$", line)
        if marker is not None and re.search(r"(?:^|\s)ctx=[01]$", line):
            marker = None
        if marker is not None:
            prefix = line[:marker.start()]
            if prefix.strip():
                pending_prefix = prefix
                pending_frames = line_frames
                pending_start = start
            continue
        logical.append({"text": line, "line_start": start, "line_end": number,
                        "frame_lines": sorted(line_frames)})
    if pending_prefix is not None:
        logical.append({"text": pending_prefix, "line_start": pending_start,
                        "line_end": len(physical) or pending_start,
                        "frame_lines": sorted(pending_frames)})
    return logical


def _frame_range_summary(frames: list[dict[str, Any]], start: int, end: int,
                         invalid_lines: set[int]) -> dict[str, Any]:
    by_line = {frame["jsonl_line"]: frame for frame in frames}
    span_rows = [frame for frame in frames if start <= frame["jsonl_line"] <= end]
    invalid_in_span = sorted(line for line in invalid_lines if start <= line <= end)
    missing_lines = sorted(line for line in range(start, end + 1)
                           if line not in by_line and line not in invalid_lines)
    span_analysis = analyze_sequence(span_rows)
    dropped_values = sorted({frame["dropped_bytes"] for frame in span_rows})
    boot_ids = sorted({frame["boot_id"] for frame in span_rows})
    gap_flags = [frame["jsonl_line"] for frame in span_rows if frame["flags"] & uxlog.FLAG_GAP]
    return {"span_rows": span_rows,
            "frame_range_complete": not invalid_in_span and not missing_lines,
            "invalid_jsonl_lines_in_range": invalid_in_span,
            "missing_jsonl_lines_in_range": missing_lines,
            "span_analysis": span_analysis,
            "span_sequence_ok": span_analysis["sequence_ok"],
            "span_dropped_values": dropped_values,
            "span_boot_ids": boot_ids,
            "span_gap_flags": gap_flags}

def interpret_capture_file(jsonl_path: Path, *, raw_path: Path | None = None,
                           events_path: Path | None = None, use_auto_events: bool = True,
                           max_block_gap: int = 1_000_000) -> dict[str, Any]:
    parsed = parse_jsonl_capture(jsonl_path)
    frames = parsed["rows"]
    invalid_lines = set(parsed["invalid_lines"])
    seq = analyze_sequence(frames)
    dedup = seq["dedup"]

    events_explicit = events_path is not None
    if events_path is None and use_auto_events:
        candidate = default_events_path(jsonl_path)
        events_path = candidate if candidate.is_file() else None
    events = load_events_sidecar(events_path, explicit=events_explicit)
    if raw_path is None:
        raw_info = {"provided": False, "verified": None}
    elif not raw_path.is_file():
        raw_info = {"provided": True, "path": str(raw_path), "verified": False,
                    "errors": [{"error": "raw_file_missing"}]}
    else:
        try:
            raw_parsed = parse_raw_frames(raw_path)
            expected = [(f["boot_id"], f["sequence"], f["type"], f["flags"],
                         f["dropped_bytes"], f["payload"]) for f in frames]
            actual = [(f["boot_id"], f["sequence"], f["type"], f["flags"],
                       f["dropped_bytes"], f["payload"]) for f in raw_parsed["frames"]]
            raw_info = {key: value for key, value in raw_parsed.items() if key != "frames"}
            raw_info["provided"] = True
            raw_info["jsonl_frame_count"] = len(expected)
            raw_info["matches_jsonl"] = actual == expected
            raw_info["verified"] = bool(raw_parsed["exact_consumption"] and actual == expected)
        except OSError as error:
            raw_info = {"provided": True, "path": str(raw_path), "verified": False,
                        "errors": [{"error": "raw_file_unreadable", "detail": str(error)}]}

    raw_verified = None if not raw_info.get("provided") else raw_info.get("verified")
    reconnect = events.get("reconnect_observed")
    events_ok = events.get("ok", True) is not False and not bool(reconnect)
    strict_events = evaluate_strict_events(events, frames)
    capture_sequence_ok = bool(seq["sequence_ok"])
    capture_session_ok = bool(not parsed["errors"] and seq["single_boot"] and
                              capture_sequence_ok and raw_verified is not False and events_ok)
    capture_lossless = bool(seq["lossless_during_capture"])
    strict_common_reasons: list[str] = []
    if parsed["errors"]:
        strict_common_reasons.append("capture_schema_errors")
    if not seq["single_boot"]:
        strict_common_reasons.append("cross_boot_frames_in_capture")
    if not capture_sequence_ok:
        strict_common_reasons.append("capture_sequence_not_continuous")
    if not capture_lossless:
        strict_common_reasons.append("capture_not_lossless_during_capture")
    if not raw_info.get("provided"):
        strict_common_reasons.append("raw_frames_required")
    else:
        raw_errors = [item.get("error") for item in raw_info.get("errors", []) if isinstance(item, dict)]
        if "raw_file_missing" in raw_errors:
            strict_common_reasons.append("raw_frames_file_missing")
        elif raw_info.get("verified") is not True:
            strict_common_reasons.append("raw_frames_not_verified")
    strict_common_reasons.extend(strict_events["reasons"])

    stream = bytearray()
    byte_frames: list[int] = []
    full_resets: list[int] = []
    for frame in dedup:
        if frame["type"] != FRAME_TYPE_LOG:
            continue
        if frame["flags"] & uxlog.FLAG_FULL:
            stream.clear()
            byte_frames.clear()
            full_resets.append(frame["jsonl_line"])
        stream.extend(frame["payload"])
        byte_frames.extend([frame["jsonl_line"]] * len(frame["payload"]))
    stream_bytes = bytes(stream)

    logical = normalize_lines_with_provenance(stream_bytes, byte_frames)
    parsed_lines = cb.parse_logical_lines(logical)
    groups = cb.group_parsed_lines(parsed_lines, max_block_gap=max_block_gap)
    blocks = [cb._interpret_block(group, index + 1) for index, group in enumerate(groups)]

    for block, group in zip(blocks, groups):
        contributing = sorted({line for entry in group for line in entry.get("frame_lines", [])})
        if contributing:
            range_info = _frame_range_summary(frames, min(contributing), max(contributing), invalid_lines)
            span_rows = range_info["span_rows"]
            start = span_rows[0]["jsonl_line"] if span_rows else None
            end = span_rows[-1]["jsonl_line"] if span_rows else None
            span_sequence_ok = range_info["span_sequence_ok"]
            dropped_values = range_info["span_dropped_values"]
            boot_ids = range_info["span_boot_ids"]
            gap_flags = range_info["span_gap_flags"]
            frame_range_complete = range_info["frame_range_complete"]
        else:
            span_rows = []
            start = end = None
            span_sequence_ok = False
            dropped_values = []
            boot_ids = []
            gap_flags = []
            frame_range_complete = False

        issues: list[str] = []
        if not contributing:
            issues.append("no_frame_provenance_for_block")
        if parsed["errors"]:
            issues.append("capture_schema_errors")
        if not seq["single_boot"]:
            issues.append("cross_boot_frames_in_capture")
        if not capture_sequence_ok:
            issues.append("capture_sequence_not_continuous")
        if raw_verified is False:
            issues.append("raw_frames_mismatch")
        if reconnect:
            issues.append("capture_reconnect_observed")
        if not frame_range_complete:
            issues.append("block_frame_range_incomplete")
        if not span_sequence_ok:
            issues.append("block_sequence_not_continuous")
        if len(boot_ids) != 1:
            issues.append("block_spans_multiple_boot_ids")
        if len(dropped_values) > 1:
            issues.append("dropped_bytes_changed_inside_block")
        if gap_flags:
            issues.append("gap_flag_inside_block")
        source_consistent = not issues
        single_capture_ready = bool(block["acceptance_ready"] and source_consistent and
                                    capture_lossless and events_ok and raw_verified is not False)
        if not capture_lossless:
            issues.append("capture_not_lossless_during_capture")
        if not block["acceptance_ready"]:
            issues.append("semantic_capture_not_acceptance_ready")
        block["semantic_acceptance_ready"] = block["acceptance_ready"]
        block["source_consistency"] = {
            "checked": True, "source_consistent": source_consistent,
            "single_capture_ready": single_capture_ready,
            "frame_jsonl_line_start": start, "frame_jsonl_line_end": end,
            "contributing_jsonl_lines": contributing,
            "frame_count_in_span": len(span_rows),
            "sequence_start": span_rows[0]["sequence"] if span_rows else None,
            "sequence_end": span_rows[-1]["sequence"] if span_rows else None,
            "boot_ids": boot_ids, "dropped_bytes_values": dropped_values,
            "sequence_ok": span_sequence_ok,
            "frames": [_frame_public(frame) for frame in span_rows], "issues": issues}
        block["single_capture_ready"] = single_capture_ready

    for block in blocks:
        reasons = list(strict_common_reasons)
        if len(blocks) == 0:
            reasons.append("no_cb_rebs_report")
        elif len(blocks) > 1:
            reasons.append("multiple_cb_rebs_reports")
        if not block["capture_valid"]:
            reasons.append("semantic_capture_not_valid")
        if not block["acceptance_ready"]:
            reasons.append("semantic_acceptance_not_ready")
        if not block["source_consistency"]["source_consistent"]:
            reasons.append("block_source_not_consistent")
            reasons.extend(issue for issue in block["source_consistency"]["issues"]
                           if issue not in ("capture_not_lossless_during_capture",
                                            "semantic_capture_not_acceptance_ready"))
        unique_reasons = list(dict.fromkeys(reasons))
        block["strict_acceptance_ready"] = not unique_reasons
        block["strict_acceptance"] = {"ready": not unique_reasons,
                                      "reasons": unique_reasons}
        block["source_consistency"]["strict_acceptance_ready"] = not unique_reasons

    strict_block_count = sum(1 for block in blocks if block["strict_acceptance_ready"])
    if strict_block_count == 1:
        strict_reasons: list[str] = []
    elif len(blocks) == 0:
        strict_reasons = list(dict.fromkeys(strict_common_reasons + ["no_cb_rebs_report"]))
    elif len(blocks) > 1:
        strict_reasons = list(dict.fromkeys(strict_common_reasons + ["multiple_cb_rebs_reports"]))
    else:
        strict_reasons = list(blocks[0]["strict_acceptance"]["reasons"]) if blocks else ["no_cb_rebs_report"]
    strict_acceptance = {
        "ready": strict_block_count == 1,
        "reasons": strict_reasons,
        "requires": {
            "unique_complete_report": len(blocks) == 1 and blocks[0]["acceptance_ready"],
            "raw_frames_verified": raw_info.get("provided") is True and raw_info.get("verified") is True,
            "events_sidecar_strict": strict_events["ok"],
            "events_reconnect_free": events.get("reconnect_observed") is False,
            "capture_lossless": capture_lossless,
            "single_boot": seq["single_boot"],
            "capture_sequence_ok": capture_sequence_ok,
            "semantic_acceptance_ready": len(blocks) == 1 and blocks[0]["acceptance_ready"],
            "block_source_consistent": len(blocks) == 1 and blocks[0]["source_consistency"]["source_consistent"],
        },
        "events": strict_events,
    }

    capture_integrity = {
        "input_mode": "uxnl1_jsonl_single_capture",
        "source_file": str(jsonl_path), "source_bytes": parsed["bytes"],
        "source_sha256": parsed["sha256"], "jsonl_rows": parsed["line_count"],
        "valid_frames": len(frames), "schema_ok": not parsed["errors"],
        "schema_errors": parsed["errors"], "boot_ids": seq["boot_ids"],
        "single_boot": seq["single_boot"], "boot_changes": seq["boot_changes"],
        "sequence_scope": "global_all_frame_types",
        "frame_type_counts": {TYPE_NAMES[key]: sum(1 for f in dedup if f["type"] == key)
                              for key in TYPE_NAMES},
        "first_sequence": seq["first_sequence"], "last_sequence": seq["last_sequence"],
        "capture_started_midstream": (seq["first_sequence"] != 1
                                      if seq["first_sequence"] is not None else None),
        "sequence_gaps": seq["sequence_gaps"], "reset_or_reorder": seq["reset_or_reorder"],
        "duplicate_conflicts": seq["duplicate_conflicts"],
        "exact_duplicate_replays": seq["exact_duplicates"],
        "capture_sequence_ok": capture_sequence_ok,
        "dropped_bytes_initial": dedup[0]["dropped_bytes"] if dedup else None,
        "dropped_bytes_final": dedup[-1]["dropped_bytes"] if dedup else None,
        "dropped_bytes_changes": seq["dropped_bytes_changes"],
        "dropped_bytes_resets": seq["dropped_bytes_resets"],
        "gap_flag_frames": seq["gap_flag_frames"],
        "capture_lossless_during_capture": capture_lossless,
        "full_snapshot_resets": full_resets,
        "raw_frames": raw_info,
        "events_sidecar": events, "strict_events": strict_events,
        "capture_session_ok": capture_session_ok,
        "capture_source_ok": bool(capture_session_ok and capture_lossless),
    }
    marker_match = cb.SYNTHETIC_MARKER_RE.search(stream_bytes[:4096].decode("utf-8", "replace"))
    return {
        "schema": cb.SCHEMA, "tool": "cheeseburger_cb_rebs_capture.py",
        "input_mode": "uxnl1_jsonl_single_capture", "source_consistency_checked": True,
        "source": str(jsonl_path), "bytes": parsed["bytes"], "sha256": parsed["sha256"],
        "synthetic_marker": bool(marker_match), "capture_integrity": capture_integrity,
        "reassembled_log_payload_bytes": len(stream_bytes),
        "reassembled_log_payload_sha256": sha256_bytes(stream_bytes),
        "logical_line_count": len(logical), "block_count": len(blocks),
        "capture_valid_block_count": sum(1 for b in blocks if b["capture_valid"]),
        "acceptance_ready_block_count": sum(1 for b in blocks if b["acceptance_ready"]),
        "semantic_acceptance_ready_block_count": sum(1 for b in blocks if b["acceptance_ready"]),
        "source_consistent_block_count": sum(1 for b in blocks if b["source_consistency"]["source_consistent"]),
        "single_capture_ready_block_count": sum(1 for b in blocks if b["single_capture_ready"]),
        "strict_acceptance": strict_acceptance,
        "strict_acceptance_ready_block_count": strict_block_count,
        "blocks": blocks, "nonce_boundary_review": cb.nonce_boundary_review(),
        "limits": [
            "boot_id is the UXNL1 producer capture-session id, not a cryptographic identity and not a substitute for record-header versus status-sidecar nonce comparison",
            "frame sidecar provenance does not prevent deliberate forgery of JSONL",
            "non-log frames consume the same global sequence space but do not contribute CB-REBS text bytes",
            "capture starting midstream is allowed when all observed frames after the first are contiguous",
            "acceptance_ready is semantic only; single_capture_ready additionally requires source-consistent frames and a lossless capture",
        ],
    }


def format_human(report: dict[str, Any]) -> str:
    cap = report["capture_integrity"]
    lines = [
        f"CB-REBS UXNL1 capture report: {report['source']} bytes={report['bytes']} sha256={report['sha256']}",
        f"  input_mode={report['input_mode']} source_consistency_checked=yes",
        f"  rows={cap['jsonl_rows']} valid_frames={cap['valid_frames']} schema_ok={cap['schema_ok']} "
        f"boot_ids={cap['boot_ids']} single_boot={cap['single_boot']}",
        f"  sequence_scope={cap['sequence_scope']} first={cap['first_sequence']} last={cap['last_sequence']} "
        f"midstream={cap['capture_started_midstream']} sequence_ok={cap['capture_sequence_ok']} "
        f"lossless={cap['capture_lossless_during_capture']}",
        f"  frame_types={cap['frame_type_counts']} exact_replays={len(cap['exact_duplicate_replays'])} "
        f"duplicate_conflicts={len(cap['duplicate_conflicts'])} gaps={len(cap['sequence_gaps'])} "
        f"dropped_bytes_changes={len(cap['dropped_bytes_changes'])}",
        f"  raw_frames={cap['raw_frames'].get('verified')} "
        f"events_reconnect={cap['events_sidecar'].get('reconnect_observed')}",
        f"  source_consistent_blocks={report['source_consistent_block_count']} "
        f"single_capture_ready_blocks={report['single_capture_ready_block_count']} "
        f"strict_acceptance_ready_blocks={report['strict_acceptance_ready_block_count']}",
        f"  strict_acceptance_ready={report['strict_acceptance']['ready']} "
        f"reasons={','.join(report['strict_acceptance']['reasons']) or 'none'}", "",
    ]
    wrapper = {"files": [report], "total_blocks": report["block_count"],
               "total_capture_valid_blocks": report["capture_valid_block_count"],
               "total_acceptance_ready_blocks": report["acceptance_ready_block_count"],
               "input_mode": report["input_mode"]}
    lines.append(cb.format_human(wrapper))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_jsonl", type=Path, help="capture-sidecar JSONL from unixnu log com/decode")
    parser.add_argument("--raw-frames", type=Path, help="optional raw UXNL1 byte stream saved with --raw-output")
    parser.add_argument("--events-jsonl", type=Path, help="optional capture event sidecar")
    parser.add_argument("--max-block-gap", type=int, default=1_000_000)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--require-valid", action="store_true",
                        help="exit 2 unless at least one CB-REBS block is semantically capture-valid")
    parser.add_argument("--require-single-capture", action="store_true",
                        help="diagnostic gate: exit 2 unless at least one block has single_capture_ready=true (raw/events optional)")
    parser.add_argument("--require-strict-acceptance", action="store_true",
                        help="strict acceptance gate: require raw+valid events, unique complete report, lossless capture and semantic readiness; exit 2 otherwise")
    args = parser.parse_args(argv)
    try:
        report = interpret_capture_file(args.capture_jsonl, raw_path=args.raw_frames,
                                        events_path=args.events_jsonl,
                                        max_block_gap=args.max_block_gap)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else format_human(report))
    if args.require_strict_acceptance and not report["strict_acceptance"]["ready"]:
        reasons = ", ".join(report["strict_acceptance"]["reasons"]) or "strict acceptance requirements not met"
        print(f"strict acceptance failed: {reasons}", file=sys.stderr)
        return 2
    if args.require_valid and report["capture_valid_block_count"] == 0:
        print("require-valid failed: no semantically capture-valid CB-REBS block", file=sys.stderr)
        return 2
    if args.require_single_capture and report["single_capture_ready_block_count"] == 0:
        print("require-single-capture failed: no diagnostic single_capture_ready block", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
