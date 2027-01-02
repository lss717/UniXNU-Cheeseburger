#!/usr/bin/env python3
"""R2.111 host-side same-boot observation-window check.

The capture deadline in unixnu log starts when the collector starts, before
COM enumeration/open completes.  This checker therefore measures the actual
same-boot observation window from the first decoded frame through the last
decoded frame, and independently from decoded heartbeat (HB) frames.  It does
not alter capture behavior and does not prove any RPM/AP FIFO state.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re
from typing import Any

import cheeseburger_rpm_r297_bundle as bundle

REQUIRED_OBSERVATION_SECONDS = 300.0
HB_REQUIRED_KEYS = ("HB", "stage", "err", "rdrop", "mdrop", "ldrop", "dtotal")
HB_KV_RE = re.compile(rb"([A-Za-z][A-Za-z0-9_]*)=([0-9]+)")


def _valid_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(float(value)) or float(value) < 0:
        return None
    return float(value)


def _hb_fields(payload: bytes) -> dict[str, int] | None:
    first = payload.splitlines()[0] if payload.splitlines() else payload
    if not first.startswith(b"HB="):
        return None
    fields = {name.decode("ascii"): int(value) for name, value in HB_KV_RE.findall(first)}
    if any(key not in fields for key in HB_REQUIRED_KEYS):
        return None
    return fields


def analyze_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    blockers: list[str] = []
    if not rows:
        return {
            "schema": 1,
            "status": "unknown",
            "health_window_300s_ready": False,
            "required_seconds": REQUIRED_OBSERVATION_SECONDS,
            "blockers": ["empty_jsonl"],
            "scope": "same-boot host observation window only; no RPM/AP FIFO conclusion",
        }

    boot_values: list[int] = []
    for index, row in enumerate(rows, 1):
        boot = row.get("boot_id")
        if isinstance(boot, bool) or not isinstance(boot, int) or boot == 0:
            blockers.append(f"boot_id_invalid_line_{index}")
            boot_values = []
            break
        boot_values.append(boot)

    boot_ids = sorted(set(boot_values)) if boot_values else []
    if len(boot_ids) > 1:
        blockers.append("multiple_boot_ids")
    source_all_usb = all(row.get("source") == "usb" for row in rows)
    if not source_all_usb:
        blockers.append("source_rows_not_uniform_usb")

    timed: list[tuple[int, dict[str, Any], float]] = []
    timing_invalid = False
    for index, row in enumerate(rows, 1):
        host_ms = _valid_number(row.get("host_ms"))
        if host_ms is None:
            blockers.append(f"host_ms_missing_or_invalid_line_{index}")
            timing_invalid = True
            continue
        timed.append((index, row, host_ms))

    monotonic = True
    previous = None
    for _, _, host_ms in timed:
        if previous is not None and host_ms < previous:
            monotonic = False
            break
        previous = host_ms
    if not monotonic:
        blockers.append("host_ms_non_monotonic")

    hb_rows: list[tuple[int, dict[str, Any], float, dict[str, int]]] = []
    hb_present_unparsed = False
    for index, row in enumerate(rows, 1):
        if int(row.get("type", 0)) != bundle.uxlog.FRAME_TYPE_STATUS:
            continue
        payload = bytes(row.get("_payload", b""))
        if not payload.startswith(b"HB="):
            continue
        host_ms = _valid_number(row.get("host_ms"))
        fields = _hb_fields(payload)
        if host_ms is None or fields is None:
            hb_present_unparsed = True
            continue
        hb_rows.append((index, row, host_ms, fields))

    if not hb_rows:
        blockers.append("hb_frames_missing_or_unparsed")
    elif hb_present_unparsed:
        blockers.append("hb_frame_timing_or_fields_invalid")

    first = timed[0] if timed else None
    last = timed[-1] if timed else None
    frame_span = None if first is None or last is None else (last[2] - first[2]) / 1000.0
    hb_span = None
    if hb_rows:
        hb_span = (hb_rows[-1][2] - hb_rows[0][2]) / 1000.0

    hb_errors: list[dict[str, int | str]] = []
    hb_all_clean = bool(hb_rows)
    for index, row, _, fields in hb_rows:
        bad = []
        if fields["err"] != 0:
            bad.append("err")
        for key in ("rdrop", "mdrop", "ldrop", "dtotal"):
            if fields[key] != 0:
                bad.append(key)
        if bad:
            hb_all_clean = False
            hb_errors.append({
                "line": index,
                "sequence": int(row.get("sequence", 0)),
                "fields": ",".join(bad),
            })

    same_boot = bool(len(boot_ids) == 1 and boot_values and len(boot_values) == len(rows))
    timing_complete = (not timing_invalid and monotonic and same_boot)
    frame_span_ge_300 = bool(timing_complete and frame_span is not None
                             and frame_span >= REQUIRED_OBSERVATION_SECONDS)
    hb_span_ge_300 = bool(timing_complete and hb_span is not None
                          and len(hb_rows) >= 2 and hb_span >= REQUIRED_OBSERVATION_SECONDS)
    if frame_span is not None and not frame_span_ge_300:
        blockers.append("valid_frame_span_below_300s")
    if hb_span is not None and not hb_span_ge_300:
        blockers.append("hb_span_below_300s")
    if hb_errors:
        blockers.append("hb_unhealthy_entries")

    if (not timing_complete or len(boot_ids) != 1 or not hb_rows or
            hb_present_unparsed or not source_all_usb):
        status = "unknown"
    elif not frame_span_ge_300 or not hb_span_ge_300:
        status = "insufficient_span"
    elif not hb_all_clean:
        status = "unhealthy"
    else:
        status = "observed_ge_300s"

    ready = bool(status == "observed_ge_300s")
    return {
        "schema": 1,
        "status": status,
        "health_window_300s_ready": ready,
        "required_seconds": REQUIRED_OBSERVATION_SECONDS,
        "same_boot": same_boot,
        "boot_id": boot_ids[0] if same_boot else 0,
        "boot_ids": boot_ids,
        "row_count": len(rows),
        "timing_source": "jsonl.host_ms (monotonic since collector start)",
        "source_rows_uniform_usb": source_all_usb,
        "first_valid_frame": None if first is None else {
            "line": first[0],
            "sequence": int(first[1].get("sequence", 0)),
            "type": int(first[1].get("type", 0)),
            "host_ms": first[2],
            "capture_offset_seconds": first[2] / 1000.0,
        },
        "last_valid_frame": None if last is None else {
            "line": last[0],
            "sequence": int(last[1].get("sequence", 0)),
            "type": int(last[1].get("type", 0)),
            "host_ms": last[2],
            "capture_offset_seconds": last[2] / 1000.0,
        },
        "valid_frame_span_seconds": frame_span,
        "valid_frame_span_ge_300s": frame_span_ge_300,
        "hb_count": len(hb_rows),
        "hb_first_host_ms": None if not hb_rows else hb_rows[0][2],
        "hb_last_host_ms": None if not hb_rows else hb_rows[-1][2],
        "hb_span_seconds": hb_span,
        "hb_span_ge_300s": hb_span_ge_300,
        "hb_all_clean": hb_all_clean,
        "hb_errors": hb_errors,
        "blockers": sorted(set(blockers)),
        "scope": ("same-boot host observation window only; it does not prove "
                  "RPM cleanup, AP FIFO exclusion, or device-side health"),
    }


def analyze_jsonl(path: Path) -> dict[str, Any]:
    rows = bundle.decode_jsonl_rows(path)
    result = analyze_rows(rows)
    result["jsonl"] = str(path)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = analyze_jsonl(args.jsonl)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if result["health_window_300s_ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
