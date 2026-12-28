#!/usr/bin/env python3
"""Read-only Android Bluetooth controller/firmware selection capture.

The tool never changes radios, settings, rfkill, partitions, mounts, or
firmware.  Capture reads current-boot dmesg, a bounded logcat tail and an
on-device firmware digest list, extracts only whitelisted controller/version
fields and TLV/NVM selection outcomes in memory, and writes a sanitized JSON
summary.  Raw logs, addresses, pairing records and device serials are never
persisted.  Only an already-authorized `su` may be requested explicitly with
--privileged for the same fixed read-only allow-list.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from cheeseburger_bt_power_probe import (  # noqa: E402
    ProbeError,
    _redact,
    _run_process,
    _source_status,
)

SCHEMA = 1
KIND = "cheeseburger-bt-firmware-evidence"
DEFAULT_B0_MANIFEST = ROOT.parent / "img" / "b0-bt-analysis" / "bluetooth-b0-audit.json"
MAX_CAPTURE_BYTES = 2_000_000

# Fixed, audited read-only commands.  No command toggles Bluetooth, writes
# settings, clears logs, changes firmware, mounts a filesystem or accesses RPM.
BOOT_ID_CMD = "cat /proc/sys/kernel/random/boot_id"
DMESG_CMD = "dmesg"
LOGCAT_CMD = "logcat -d -b all -v threadtime -t 12000"
FW_SHA_CMD = (
    "find /vendor/bt_firmware /vendor/firmware /vendor/firmware_mnt/image "
    "-maxdepth 2 -type f \\( -iname '*.bin' -o -iname '*.tlv' \\) "
    "-exec sha256sum {} + 2>/dev/null"
)

FIELD_RE = {
    "product": re.compile(
        r"(?i)\bproduct(?:_id|_name|\s+id|\s+name)\s*[:=]\s*([A-Za-z0-9_.-]{1,64})"),
    "soc": re.compile(
        r"(?i)\bsoc(?:_id|\s+id|\s+version)\s*[:=]\s*([A-Za-z0-9_.-]{1,64})"),
    "rom": re.compile(
        r"(?i)\brom(?:_ver|\s+build\s+version|\s+version|\s+build)\s*[:=]\s*([A-Za-z0-9_.-]{1,64})"),
    "patch": re.compile(
        r"(?i)\bpatch(?:_ver|\s+version|\s+level)\s*[:=]\s*([A-Za-z0-9_.-]{1,64})"),
    "controller_version": re.compile(
        r"(?i)\b(?:rome|controller|fw)\s+version\s*(?:is\s*)?[:=]?\s*(0x[0-9a-f]+|\d+)"),
}
CHIPSET_VERSION_RE = re.compile(
    r"(?i)\bchipset\s+version\s*\(\s*(0x[0-9a-f]+|\d+)\s*\)")
FIRMWARE_BUILD_RE = re.compile(
    r"(?i)\bBT\s+SoC\s+FW\s+SU\s+Build\s+info:\s*([A-Za-z0-9_.-]{1,64}(?:,\s*\d{1,4})?)")
FILE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9][A-Za-z0-9_.-]{1,100}\.(?:tlv|bin|nvm))")
CONTEXT_RE = re.compile(
    r"(?i)(qca|btqca|hci_qca|bluetooth|btfw|btfm|rampatch|firmware|nvm|wcn3990|vendor\.qti\.bluetooth)")
FAIL_RE = re.compile(
    r"(?i)(\bfail(?:ed|ure)?\b|\berror\b|\berr\s*=|\bENOENT\b|not\s+found|denied|invalid|mismatch|timeout|timed\s+out)")
SUCCESS_RE = re.compile(
    r"(?i)(\bsuccess(?:ful|fully)?\b|\bloaded\b|\bdownloaded\b|download\s+complete|setup\s+on\s+uart\s+is\s+completed|\bcomplete(?:d)?\b)")
FILE_OPEN_SUCCESS_RE = re.compile(r"(?i)\bfile\s+open\b.*\b(?:succeeded|success)\b")
DOWNLOAD_SUCCESS_RE = re.compile(
    r"(?i)(\bdownload\s+tlv\s+file\s+successfully\b|\bfirmware\s+download\s+succeded\b|\bfirmware\s+download\s+succeeded\b)")
DOWNLOAD_FAILURE_RE = re.compile(
    r"(?i)\b(?:download\s+tlv\s+file|firmware\s+download)\b.*\b(?:fail(?:ed|ure)?|error)\b")
ATTEMPT_RE = re.compile(
    r"(?i)(\brequest(?:ing|ed)?\b|\bload(?:ing)?\b|\bdownload(?:ing)?\b|\bopen(?:ing)?\b|\bstart(?:ing)?\b|\bselected\b|\btrying\b)")
DMESG_RE = re.compile(r"^\s*\[\s*(\d+(?:\.\d+)?)\]\s*(.*)$")
LOGCAT_RE = re.compile(
    r"^(\d\d-\d\d\s+\d\d:\d\d:\d\d(?:\.\d+)?)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]{1,80}):\s*(.*)$")
ISO_RE = re.compile(
    r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\s+(.*)$")


class EvidenceError(Exception):
    pass


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def normalize_value(value: str) -> str:
    token = value.strip().lower()
    try:
        if token.startswith("0x"):
            number = int(token, 16)
        elif re.fullmatch(r"\d+", token):
            number = int(token, 10)
        else:
            return token[:64]
    except ValueError:
        return token[:64]
    return f"0x{number:08x}" if number >= 0 else token[:64]


def sanitize_tag(tag: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.@-]", "_", tag or "")[:64]
    return cleaned or "unknown"


def infer_role(filename: str) -> str:
    lower = filename.casefold()
    if "nvm" in lower or re.search(r"(?:cr|ap)?nv\d", lower):
        return "nvm"
    if "btfw" in lower or "rampatch" in lower or "patch" in lower or lower.startswith("fw"):
        return "patch"
    return "unknown"


def infer_outcome(message: str) -> str:
    if FAIL_RE.search(message):
        return "failed"
    if FILE_OPEN_SUCCESS_RE.search(message):
        return "opened"
    if SUCCESS_RE.search(message):
        return "success"
    if ATTEMPT_RE.search(message):
        return "attempted"
    return "unknown"


def infer_download_outcome(message: str) -> str | None:
    if DOWNLOAD_FAILURE_RE.search(message):
        return "failed"
    if DOWNLOAD_SUCCESS_RE.search(message):
        return "success"
    return None


def extract_field_scope(message: str) -> str:
    if re.search(
        r"(?i)\bcurrent\s+(?:product\s+id|patch\s+version|rom\s+build\s+version|soc\s+version)\b",
        message,
    ):
        return "controller_current"
    if re.search(
        r"(?i)\b(?:product\s+id|rom\s+build\s+version|patch\s+version)\b",
        message,
    ) and not re.search(r"(?i)\bcurrent\b", message):
        return "firmware_header"
    return "controller_reported"


def extract_fields(message: str, tag: str | None = None) -> dict[str, str]:
    context = bool(CONTEXT_RE.search(message)) or bool(
        tag and CONTEXT_RE.search(tag)
    ) or bool(re.search(
        r"(?i)\bcurrent\s+(?:product\s+id|patch\s+version|rom\s+build\s+version|soc\s+version)\b",
        message,
    ))
    if not context:
        return {}
    result: dict[str, str] = {}
    for field, regex in FIELD_RE.items():
        match = regex.search(message)
        if match:
            result[field] = normalize_value(match.group(1))
    return result


def extract_filenames(message: str, has_controller_fields: bool) -> list[str]:
    names = []
    seen = set()
    has_context = has_controller_fields or bool(CONTEXT_RE.search(message))
    for match in FILE_RE.finditer(message):
        name = PurePosixPath(match.group(1)).name
        if not has_context and infer_role(name) == "unknown":
            continue
        key = name.casefold()
        if key not in seen:
            seen.add(key)
            names.append(name)
    return names


def parse_log_line(raw: str, source: str) -> dict[str, Any] | None:
    line = raw.rstrip("\r\n")
    timestamp = None
    message = line
    tag = None
    if source == "dmesg":
        match = DMESG_RE.match(line)
        if match:
            timestamp = {"kind": "dmesg_seconds", "value": float(match.group(1))}
            message = match.group(2)
    elif source == "logcat":
        match = LOGCAT_RE.match(line)
        if match:
            timestamp = {"kind": "logcat_threadtime", "value": match.group(1).replace("  ", " ")}
            tag = sanitize_tag(match.group(5))
            message = match.group(6)
    else:
        match = ISO_RE.match(line)
        if match:
            timestamp = {"kind": "iso_utc", "value": match.group(1)}
            message = match.group(2)
    fields = extract_fields(message, tag)
    filenames = extract_filenames(message, bool(fields))
    chipset_match = CHIPSET_VERSION_RE.search(message)
    chipset_version = normalize_value(chipset_match.group(1)) if chipset_match else None
    build_match = FIRMWARE_BUILD_RE.search(message)
    firmware_build = None
    if build_match:
        firmware_build = re.sub(r"\s+", " ", build_match.group(1)).replace(" ,", ",")[:80]
    download_outcome = infer_download_outcome(message)
    if not fields and not filenames and not chipset_version and not firmware_build and not download_outcome:
        return None
    return {
        "timestamp": timestamp,
        "tag": tag,
        "message_internal": message,
        "fields": fields,
        "field_scope": extract_field_scope(message) if fields else None,
        "filenames": filenames,
        "chipset_version": chipset_version,
        "firmware_build": firmware_build,
        "download_outcome": download_outcome,
    }


def in_window(event: dict[str, Any], filters: dict[str, Any]) -> bool:
    ts = event.get("timestamp")
    if not filters or ts is None:
        return True
    kind = ts["kind"]
    value = ts["value"]
    if kind == "dmesg_seconds":
        start = filters.get("dmesg_start_seconds")
        end = filters.get("dmesg_end_seconds")
        return (start is None or value >= start) and (end is None or value <= end)
    if kind == "logcat_threadtime":
        start = filters.get("logcat_start")
        end = filters.get("logcat_end")
        return (start is None or value >= start) and (end is None or value <= end)
    if kind == "iso_utc":
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            start = datetime.fromisoformat(filters["utc_start"].replace("Z", "+00:00")) if filters.get("utc_start") else None
            end = datetime.fromisoformat(filters["utc_end"].replace("Z", "+00:00")) if filters.get("utc_end") else None
            return (start is None or parsed >= start) and (end is None or parsed <= end)
        except (ValueError, TypeError):
            return False
    return True


def extract_events(text: str, source: str, filters: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    events = []
    rejected = 0
    for raw in text.splitlines():
        parsed = parse_log_line(raw, source)
        if parsed is None:
            continue
        if not in_window(parsed, filters):
            rejected += 1
            continue
        message = parsed.pop("message_internal")
        fields = parsed["fields"]
        field_scope = parsed["field_scope"]
        filenames = parsed["filenames"]
        chipset_version = parsed["chipset_version"]
        firmware_build = parsed["firmware_build"]
        download_outcome = parsed["download_outcome"]
        outcome = infer_outcome(message)
        if download_outcome:
            events.append({
                "source": source,
                "timestamp": parsed["timestamp"],
                "tag": parsed["tag"],
                "kind": "firmware_download_outcome",
                "load_result": download_outcome,
            })
        if filenames:
            event_extra = {
                key: value for key, value in (
                    ("chipset_version", chipset_version),
                    ("firmware_build", firmware_build),
                ) if value
            }
            for filename in filenames:
                events.append({
                    "source": source,
                    "timestamp": parsed["timestamp"],
                    "tag": parsed["tag"],
                    "kind": "firmware_selection",
                    "role": infer_role(filename),
                    "filename": filename,
                    "load_result": outcome,
                    "field_scope": field_scope,
                    **event_extra,
                    **fields,
                })
        elif fields:
            events.append({
                "source": source,
                "timestamp": parsed["timestamp"],
                "tag": parsed["tag"],
                "kind": (
                    "firmware_header"
                    if field_scope == "firmware_header"
                    else "controller_version"
                ),
                "load_result": outcome if outcome != "unknown" else "observed",
                "field_scope": field_scope,
                "chipset_version": chipset_version,
                "firmware_build": firmware_build,
                **fields,
            })
        elif chipset_version or firmware_build:
            events.append({
                "source": source,
                "timestamp": parsed["timestamp"],
                "tag": parsed["tag"],
                "kind": "controller_identity",
                "load_result": "observed",
                "chipset_version": chipset_version,
                "firmware_build": firmware_build,
            })
    return events, rejected


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise EvidenceError(f"cannot read JSON {path}: {exc}") from exc


def load_b0_candidates(path: Path | None) -> list[dict[str, Any]]:
    if path is None or not path.is_file():
        return []
    data = _load_json(path)
    rows = []
    containers = data.get("containers") if isinstance(data, dict) else None
    if not isinstance(containers, list):
        return []
    for container in containers:
        version = str(container.get("version") or "unknown")
        for item in container.get("files") or []:
            raw_path = item.get("path") or item.get("name")
            digest = item.get("sha256")
            if not raw_path or not digest:
                continue
            name = PurePosixPath(str(raw_path)).name
            rows.append({
                "manifest": "b0",
                "container_version": version,
                "name": name,
                "sha256": str(digest).lower(),
                "size": item.get("size"),
                "role": infer_role(name),
            })
    return rows


def parse_device_sha_output(text: str) -> list[dict[str, Any]]:
    rows = []
    seen = set()
    for raw in text.splitlines():
        match = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", raw.strip())
        if not match:
            continue
        name = PurePosixPath(match.group(2)).name
        key = (name.casefold(), match.group(1).lower())
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "name": name,
            "sha256": match.group(1).lower(),
            "role": infer_role(name),
        })
    return rows


def _normalize_device_manifest(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, str):
        return parse_device_sha_output(value)
    if isinstance(value, dict) and isinstance(value.get("files"), list):
        value = value["files"]
    if not isinstance(value, list):
        return []
    rows = []
    for item in value:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or (PurePosixPath(str(item.get("path", ""))).name if item.get("path") else None)
        digest = item.get("sha256")
        if not name or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            continue
        rows.append({"name": str(name), "sha256": digest.lower(), "role": infer_role(str(name))})
    return rows

def analyze_bundle(
    sources: Sequence[dict[str, Any]],
    *,
    expected_boot_id_sha256: str | None,
    filters: dict[str, Any] | None = None,
    b0_candidates: Sequence[dict[str, Any]] | None = None,
    device_manifest: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    filters = dict(filters or {})
    expected = expected_boot_id_sha256.lower() if expected_boot_id_sha256 else None
    b0_candidates = list(b0_candidates or [])
    device_manifest = _normalize_device_manifest(list(device_manifest or []))

    events: list[dict[str, Any]] = []
    rejected_sessions: list[dict[str, Any]] = []
    session_matched_sources = []
    rejected_time = 0
    for source in sources:
        name = str(source.get("source") or "unknown")
        text = str(source.get("text") or "")
        source_hash = source.get("boot_id_sha256")
        source_hash = str(source_hash).lower() if source_hash else None
        if expected is not None:
            if source_hash is None:
                rejected_sessions.append({"source": name, "reason": "missing_boot_session"})
                continue
            if source_hash != expected:
                rejected_sessions.append({"source": name, "reason": "different_boot_session"})
                continue
        session_matched_sources.append(name)
        parsed, rejected = extract_events(text, name, filters)
        events.extend(parsed)
        rejected_time += rejected

    field_keys = ("product", "soc", "rom", "patch", "controller_version")
    field_values_by_scope: dict[str, dict[str, list[str]]] = {
        "controller": {key: [] for key in field_keys},
        "firmware_header": {key: [] for key in field_keys},
    }
    controller_identity_values: list[str] = []
    firmware_build_values: list[str] = []
    for event in events:
        scope = (
            "firmware_header"
            if event.get("field_scope") == "firmware_header"
            else "controller"
        )
        for field in field_keys:
            value = event.get(field)
            if value is not None and value not in field_values_by_scope[scope][field]:
                field_values_by_scope[scope][field].append(value)
        identity = event.get("chipset_version")
        if identity and identity not in controller_identity_values:
            controller_identity_values.append(identity)
        build = event.get("firmware_build")
        if build and build not in firmware_build_values:
            firmware_build_values.append(build)
    for scoped in field_values_by_scope.values():
        for values in scoped.values():
            values.sort()
    controller_identity_values.sort()
    firmware_build_values.sort()
    controller_field_values = field_values_by_scope["controller"]
    firmware_header_field_values = field_values_by_scope["firmware_header"]
    if any(controller_field_values.values()):
        field_values = controller_field_values
    else:
        field_values = firmware_header_field_values

    b0_by_name: dict[str, list[dict[str, Any]]] = {}
    for row in b0_candidates:
        key = str(row.get("name", "")).casefold()
        if key:
            b0_by_name.setdefault(key, []).append(row)
    dev_by_name: dict[str, list[dict[str, Any]]] = {}
    for row in device_manifest:
        key = str(row.get("name", "")).casefold()
        if key:
            dev_by_name.setdefault(key, []).append(row)

    global_download_events = [
        (index, event)
        for index, event in enumerate(events)
        if event.get("kind") == "firmware_download_outcome"
    ]
    actual: dict[str, dict[str, Any]] = {}
    for event_index, event in enumerate(events):
        if event.get("kind") != "firmware_selection":
            continue
        name = str(event["filename"])
        key = name.casefold()
        row = actual.setdefault(key, {
            "name": name,
            "role": event.get("role") or infer_role(name),
            "observations": 0,
            "successes": 0,
            "open_successes": 0,
            "failures": 0,
            "attempts": 0,
            "open_events": [],
            "field_values": {k: [] for k in ("product", "soc", "rom", "patch")},
        })
        row["observations"] += 1
        result = event.get("load_result")
        if result == "success":
            row["successes"] += 1
        elif result == "opened":
            row["open_successes"] += 1
            row["open_events"].append((event.get("source"), event_index))
        elif result == "failed":
            row["failures"] += 1
        elif result in ("attempted", "unknown"):
            row["attempts"] += 1
        for field in row["field_values"]:
            value = event.get(field)
            if value is not None and value not in row["field_values"][field]:
                row["field_values"][field].append(value)

    candidate_conflicts = []
    for name, rows in b0_by_name.items():
        digests = sorted({str(row["sha256"]).lower() for row in rows})
        if len(digests) > 1:
            candidate_conflicts.append({"name": name, "source": "b0", "digests": digests})
    for name, rows in dev_by_name.items():
        digests = sorted({str(row["sha256"]).lower() for row in rows})
        if len(digests) > 1:
            candidate_conflicts.append({"name": name, "source": "device", "digests": digests})

    actual_rows = []
    for key in sorted(actual):
        row = actual[key]
        for field in row["field_values"]:
            row["field_values"][field].sort()
        global_success_after_open = False
        global_failure_after_open = False
        for source, open_index in row["open_events"]:
            later_outcomes = [
                (outcome_index, outcome)
                for outcome_index, outcome in global_download_events
                if outcome.get("source") == source and outcome_index > open_index
            ]
            if later_outcomes:
                latest = later_outcomes[-1][1].get("load_result")
                if latest == "success":
                    global_success_after_open = True
                elif latest == "failed":
                    global_failure_after_open = True
        if row["successes"] and row["failures"]:
            row["load_result"] = "mixed_success_failure"
            row["load_result_basis"] = "conflicting_file_records"
        elif row["successes"]:
            row["load_result"] = "success"
            row["load_result_basis"] = "explicit_file_load_success"
        elif row["failures"]:
            row["load_result"] = "failed"
            row["load_result_basis"] = "explicit_file_load_failure"
        elif row["open_successes"] and global_success_after_open and global_failure_after_open:
            row["load_result"] = "mixed_success_failure"
            row["load_result_basis"] = "conflicting_global_download_outcomes"
        elif row["open_successes"] and global_failure_after_open:
            row["load_result"] = "failed"
            row["load_result_basis"] = "global_download_failure_after_open"
        elif row["open_successes"] and global_success_after_open and not global_failure_after_open:
            row["load_result"] = "success"
            row["load_result_basis"] = "global_download_success_after_open"
        elif row["open_successes"]:
            row["load_result"] = "attempted"
            row["load_result_basis"] = "file_open_only"
        elif row["attempts"]:
            row["load_result"] = "attempted"
            row["load_result_basis"] = "attempt_only"
        else:
            row["load_result"] = "unknown"
            row["load_result_basis"] = "no_outcome"
        if row["open_successes"] and row["failures"]:
            row["open_result"] = "mixed"
        elif row["open_successes"]:
            row["open_result"] = "success"
        elif row["failures"]:
            row["open_result"] = "failed"
        else:
            row["open_result"] = "unknown"
        row.pop("open_events", None)
        b0_rows = b0_by_name.get(key, [])
        b0_digests = sorted({str(item["sha256"]).lower() for item in b0_rows})
        dev_digests = sorted({str(item["sha256"]).lower() for item in dev_by_name.get(key, [])})

        if len(b0_digests) > 1:
            binding = "candidate_conflict"
        elif b0_digests and dev_digests and any(d in b0_digests for d in dev_digests):
            binding = "device_digest_matches_b0_candidate"
        elif b0_digests and dev_digests:
            binding = "device_digest_differs_from_b0"
        elif b0_digests and not dev_digests:
            binding = "device_digest_unavailable"
        else:
            binding = "not_in_b0_candidate"
        row["b0_candidate_digests"] = b0_digests
        row["device_digests"] = dev_digests
        row["device_digest_available"] = bool(dev_digests)
        row["candidate_binding"] = binding
        actual_rows.append(row)

    successful_by_role: dict[str, list[str]] = {"patch": [], "nvm": [], "unknown": []}
    file_outcome_conflicts = []
    for row in actual_rows:
        if row["load_result"] == "mixed_success_failure":
            file_outcome_conflicts.append(row["name"])
        if row["load_result"] == "success":
            successful_by_role.setdefault(row["role"], []).append(row["name"])
    selection_conflicts = []
    for role, names in successful_by_role.items():
        if len({name.casefold() for name in names}) > 1:
            selection_conflicts.append({"role": role, "names": sorted(names)})

    field_conflicts_by_scope = {
        scope: {
            key: values for key, values in scoped.items() if len(values) > 1
        }
        for scope, scoped in field_values_by_scope.items()
    }
    field_conflicts: dict[str, list[str]] = {}
    for conflicts_for_scope in field_conflicts_by_scope.values():
        field_conflicts.update(conflicts_for_scope)
    matching_events = [
        event for event in events
        if event.get("kind") in (
            "firmware_selection", "controller_version",
            "controller_identity", "firmware_header",
        )
    ]
    conflicts = bool(
        candidate_conflicts
        or field_conflicts
        or selection_conflicts
        or file_outcome_conflicts
    )
    if not sources:
        status = "no_log_sources"
    elif expected is not None and not session_matched_sources:
        status = "session_not_verified"
    elif not matching_events:
        status = "no_matching_controller_firmware_records"
    elif conflicts:
        status = "conflicting_evidence"
    else:
        status = "controller_firmware_records_extracted"

    return {
        "schema": SCHEMA,
        "kind": KIND,
        "status": status,
        "privacy": {
            "raw_logs_persisted": False,
            "raw_log_line_persisted": False,
            "boot_id_persisted": False,
            "device_serial_persisted": False,
            "addresses_or_pairing_persisted": False,
            "extracted_fields_allowlisted": True,
        },
        "session": {
            "expected_boot_id_sha256": expected,
            "matched_sources": session_matched_sources,
            "rejected_sources": rejected_sessions,
            "verified": bool(expected and session_matched_sources),
        },
        "time_window": {
            "filters": filters,
            "rejected_outside_window_records": rejected_time,
        },
        "field_values": field_values,
        "controller_field_values": controller_field_values,
        "firmware_header_field_values": firmware_header_field_values,
        "field_values_by_scope": field_values_by_scope,
        "field_conflicts": field_conflicts,
        "field_conflicts_by_scope": field_conflicts_by_scope,
        "controller_identity_values": controller_identity_values,
        "firmware_build_values": firmware_build_values,
        "events": events,
        "actual_runtime_files": actual_rows,
        "observed_loaded_files": [
            row["name"] for row in actual_rows if row["load_result"] == "success"
        ],
        "b0_candidate_inventory_separate": [
            {
                "name": row.get("name"),
                "sha256": row.get("sha256"),
                "container_version": row.get("container_version"),
                "role": row.get("role"),
            }
            for row in b0_candidates
        ],
        "device_firmware_manifest": device_manifest,
        "candidate_conflicts": candidate_conflicts,
        "selection_conflicts": selection_conflicts,
        "file_outcome_conflicts": file_outcome_conflicts,
        "candidate_matches_are_not_runtime_load_claims": True,
        "usable_for_controller_selection_claim": bool(
            status == "controller_firmware_records_extracted" and expected and session_matched_sources
        ),
    }

run_process = _run_process


def _adb_argv(adb: Sequence[str], serial: str | None, command: str,
              privileged: bool) -> list[str]:
    argv = list(adb)
    if serial:
        argv.extend(["-s", serial])
    argv.append("shell")
    if privileged:
        command = "su -c " + shlex.quote(command)
    argv.append(command)
    return argv


def _source_meta(result: Any, serial: str | None) -> dict[str, Any]:
    stderr = getattr(result, "stderr", b"") or b""
    err = _redact(stderr.decode("utf-8", "replace"), serial).strip()[:300]
    return {
        "returncode": getattr(result, "returncode", None),
        "timed_out": bool(getattr(result, "timed_out", False)),
        "truncated": bool(getattr(result, "truncated", False)),
        "stderr": err or None,
    }


def _run_shell(adb: Sequence[str], serial: str | None, command: str, *,
               privileged: bool, timeout: float, max_bytes: int):
    return run_process(
        _adb_argv(adb, serial, command, privileged),
        timeout=timeout,
        max_bytes=max_bytes,
    )


def capture_evidence(
    *,
    adb: Sequence[str],
    serial: str | None = None,
    privileged: bool = False,
    timeout: float = 30.0,
    max_bytes: int = MAX_CAPTURE_BYTES,
    filters: dict[str, Any] | None = None,
    b0_manifest_path: Path | None = DEFAULT_B0_MANIFEST,
) -> dict[str, Any]:
    """Run the fixed read-only capture and return only sanitized evidence."""
    filters = dict(filters or {})
    started = now_utc()
    boot_result = _run_shell(adb, serial, BOOT_ID_CMD, privileged=privileged,
                             timeout=timeout, max_bytes=4096)
    boot_raw = (boot_result.stdout or b"").decode("utf-8", "replace").strip() if boot_result.returncode == 0 else ""
    session_hash = sha256_text(boot_raw) if boot_raw else None

    dmesg_result = _run_shell(adb, serial, DMESG_CMD, privileged=privileged,
                              timeout=timeout, max_bytes=max_bytes)
    logcat_result = _run_shell(adb, serial, LOGCAT_CMD, privileged=privileged,
                               timeout=timeout, max_bytes=max_bytes)
    firmware_result = _run_shell(adb, serial, FW_SHA_CMD, privileged=privileged,
                                 timeout=timeout, max_bytes=max_bytes)
    finished = now_utc()

    dmesg_text = (dmesg_result.stdout or b"").decode("utf-8", "replace") if dmesg_result.returncode == 0 else ""
    logcat_text = (logcat_result.stdout or b"").decode("utf-8", "replace") if logcat_result.returncode == 0 else ""
    firmware_text = (firmware_result.stdout or b"").decode("utf-8", "replace") if firmware_result.returncode == 0 else ""

    device_manifest = parse_device_sha_output(firmware_text)
    candidates = load_b0_candidates(b0_manifest_path)
    sources = []
    if dmesg_text:
        sources.append({"source": "dmesg", "boot_id_sha256": session_hash, "text": dmesg_text})
    if logcat_text:
        sources.append({"source": "logcat", "boot_id_sha256": session_hash, "text": logcat_text})
    analysis = analyze_bundle(
        sources,
        expected_boot_id_sha256=session_hash,
        filters=filters,
        b0_candidates=candidates,
        device_manifest=device_manifest,
    )

    return {
        "schema": SCHEMA,
        "kind": KIND,
        "mode": "capture",
        "captured_utc": finished,
        "capture_window_utc": {"start": started, "end": finished},
        "device_identity": {
            "boot_id_sha256": session_hash,
            "boot_id_persisted": False,
            "device_serial_persisted": False,
        },
        "read_only_allow_list": [
            "cat /proc/sys/kernel/random/boot_id",
            "dmesg",
            "logcat -d -b all -v threadtime -t 12000",
            FW_SHA_CMD,
        ],
        "privileged_su_used": bool(privileged),
        "sources": {
            "boot_id": {
                "status": _source_status(boot_result, has_content=bool(boot_raw)),
                **_source_meta(boot_result, serial),
            },
            "dmesg": {
                "status": _source_status(dmesg_result, has_content=bool(dmesg_text)),
                **_source_meta(dmesg_result, serial),
            },
            "logcat": {
                "status": _source_status(logcat_result, has_content=bool(logcat_text)),
                **_source_meta(logcat_result, serial),
            },
            "device_firmware_digest_list": {
                "status": _source_status(firmware_result, has_content=bool(device_manifest)),
                **_source_meta(firmware_result, serial),
            },
        },
        "b0_manifest": {
            "path": str(b0_manifest_path) if b0_manifest_path else None,
            "candidate_rows": len(candidates),
        },
        "analysis": analysis,
    }


def _load_device_manifest(path: Path | None) -> list[dict[str, Any]]:
    if path is None or not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.casefold() == ".json":
        try:
            return _normalize_device_manifest(json.loads(text))
        except json.JSONDecodeError:
            return _normalize_device_manifest(text)
    return _normalize_device_manifest(text)


def analyze_files(
    *,
    session_hash: str,
    input_boot_session: str | None,
    dmesg_paths: Sequence[Path],
    logcat_paths: Sequence[Path],
    filters: dict[str, Any] | None = None,
    b0_manifest_path: Path | None = DEFAULT_B0_MANIFEST,
    device_manifest_path: Path | None = None,
) -> dict[str, Any]:
    source_hash = (input_boot_session or session_hash).lower()
    sources = []
    for path in dmesg_paths:
        sources.append({
            "source": "dmesg",
            "boot_id_sha256": source_hash,
            "text": path.read_text(encoding="utf-8", errors="replace"),
        })
    for path in logcat_paths:
        sources.append({
            "source": "logcat",
            "boot_id_sha256": source_hash,
            "text": path.read_text(encoding="utf-8", errors="replace"),
        })
    candidates = load_b0_candidates(b0_manifest_path)
    device_manifest = _load_device_manifest(device_manifest_path)
    analysis = analyze_bundle(
        sources,
        expected_boot_id_sha256=session_hash,
        filters=filters,
        b0_candidates=candidates,
        device_manifest=device_manifest,
    )
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "mode": "offline-analyze",
        "captured_utc": now_utc(),
        "input_sources": {
            "session_hash": session_hash.lower(),
            "input_boot_session": source_hash,
            "dmesg_files": [str(path) for path in dmesg_paths],
            "logcat_files": [str(path) for path in logcat_paths],
        },
        "b0_manifest": {"path": str(b0_manifest_path) if b0_manifest_path else None,
                        "candidate_rows": len(candidates)},
        "device_firmware_manifest_rows": len(device_manifest),
        "analysis": analysis,
    }


def analyze_power_snapshots(
    paths: Sequence[Path],
    *,
    expected_boot_id_sha256: str | None = None,
    b0_candidates: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Scan already-redacted B3c power snapshots without recreating raw logs."""
    sources = []
    snapshot_rows = []
    inferred = None
    for path in paths:
        data = _load_json(path)
        identity = data.get("device_identity") if isinstance(data, dict) else None
        boot_hash = identity.get("boot_id_sha256") if isinstance(identity, dict) else None
        if boot_hash and inferred is None:
            inferred = str(boot_hash).lower()
        logs = data.get("logs") if isinstance(data, dict) else None
        snapshot_rows.append({"path": str(path), "boot_id_sha256": boot_hash})
        if not isinstance(logs, dict):
            continue
        for source in ("dmesg", "logcat"):
            block = logs.get(source)
            if not isinstance(block, dict):
                continue
            lines = block.get("matching_lines")
            if not isinstance(lines, list):
                continue
            sources.append({
                "source": source,
                "boot_id_sha256": boot_hash,
                "text": "\n".join(str(line) for line in lines if isinstance(line, str)),
            })
    expected = (expected_boot_id_sha256 or inferred or "").lower() or None
    analysis = analyze_bundle(
        sources,
        expected_boot_id_sha256=expected,
        b0_candidates=b0_candidates or [],
        device_manifest=[],
    )
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "mode": "offline-b3c-power-snapshot-scan",
        "captured_utc": now_utc(),
        "input_snapshots": snapshot_rows,
        "analysis": analysis,
    }
def _adb_from_arg(value: str) -> list[str]:
    if os.name == "nt":
        return [value]
    return shlex.split(value) or ["adb"]


def _add_window_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--dmesg-start-seconds", type=float)
    parser.add_argument("--dmesg-end-seconds", type=float)
    parser.add_argument("--logcat-start", help="inclusive 'MM-DD HH:MM:SS.mmm'")
    parser.add_argument("--logcat-end", help="inclusive 'MM-DD HH:MM:SS.mmm'")
    parser.add_argument("--utc-start", help="inclusive ISO-8601 UTC for ISO log lines")
    parser.add_argument("--utc-end", help="inclusive ISO-8601 UTC for ISO log lines")


def _filters_from_args(args: argparse.Namespace) -> dict[str, Any]:
    return {
        key: getattr(args, key)
        for key in ("dmesg_start_seconds", "dmesg_end_seconds",
                    "logcat_start", "logcat_end", "utc_start", "utc_end")
        if getattr(args, key, None) is not None
    }


def _write_json(path: Path | None, value: dict[str, Any]) -> None:
    text = json.dumps(value, indent=2, sort_keys=False) + "\n"
    if path is None:
        print(text, end="")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    cap = sub.add_parser("capture", help="fixed read-only Android capture")
    cap.add_argument("--output", type=Path, required=True)
    cap.add_argument("--serial", help="adb -s value; never persisted")
    cap.add_argument("--adb", default="adb")
    cap.add_argument("--privileged", action="store_true",
                     help="use already-authorized su for the same fixed read-only commands")
    cap.add_argument("--timeout", type=float, default=30.0)
    cap.add_argument("--max-bytes", type=int, default=MAX_CAPTURE_BYTES)
    cap.add_argument("--b0-manifest", type=Path,
                     default=DEFAULT_B0_MANIFEST if DEFAULT_B0_MANIFEST.is_file() else None)
    _add_window_args(cap)

    ana = sub.add_parser("analyze", help="offline sanitized analysis of saved logs")
    ana.add_argument("--session-hash")
    ana.add_argument("--power-snapshot", action="append", type=Path, default=[],
                       help="already-redacted B3c power snapshot JSON")
    ana.add_argument("--input-boot-session",
                     help="boot-id hash for supplied files (defaults to --session-hash)")
    ana.add_argument("--dmesg", action="append", type=Path, default=[])
    ana.add_argument("--logcat", action="append", type=Path, default=[])
    ana.add_argument("--b0-manifest", type=Path,
                     default=DEFAULT_B0_MANIFEST if DEFAULT_B0_MANIFEST.is_file() else None)
    ana.add_argument("--device-manifest", type=Path,
                     help="JSON list/object or sha256sum output gathered read-only")
    ana.add_argument("--output", type=Path)
    _add_window_args(ana)

    args = parser.parse_args(argv)
    try:
        if args.mode == "capture":
            result = capture_evidence(
                adb=_adb_from_arg(args.adb), serial=args.serial,
                privileged=args.privileged, timeout=args.timeout,
                max_bytes=args.max_bytes, filters=_filters_from_args(args),
                b0_manifest_path=args.b0_manifest,
            )
            _write_json(args.output, result)
            return 0
        if args.power_snapshot:
            if args.dmesg or args.logcat or args.input_boot_session:
                raise EvidenceError("--power-snapshot cannot be mixed with raw log inputs")
            candidates = load_b0_candidates(args.b0_manifest)
            result = analyze_power_snapshots(
                args.power_snapshot,
                expected_boot_id_sha256=args.session_hash,
                b0_candidates=candidates,
            )
        else:
            if not args.session_hash:
                raise EvidenceError("--session-hash is required for raw log analysis")
            result = analyze_files(
                session_hash=args.session_hash,
                input_boot_session=args.input_boot_session,
                dmesg_paths=args.dmesg, logcat_paths=args.logcat,
                filters=_filters_from_args(args),
                b0_manifest_path=args.b0_manifest,
                device_manifest_path=args.device_manifest,
            )
        _write_json(args.output, result)
        return 0
    except (EvidenceError, ProbeError, OSError) as exc:
        print(f"BT firmware evidence failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
