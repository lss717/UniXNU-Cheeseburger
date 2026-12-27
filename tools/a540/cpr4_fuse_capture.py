#!/usr/bin/env python3
"""Validate a masked, five-row CPR4 fuse capture and derive model inputs.

The hardware read is intentionally not implemented here.  A capture is
accepted only when it carries target identity, exact fuse-window metadata and
an explicit access proof.  The report contains only named fields, never the
raw 64-bit fuse rows.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

EXPECTED_BOARD = "oneplus,cheeseburger"
EXPECTED_CHIP_ID = 0x05040001
EXPECTED_FUSE_BASE = 0x00784000
EXPECTED_FUSE_SIZE = 0x1000
EXPECTED_ROWS = (39, 41, 65, 66, 100)
EXPECTED_ROW_KEYS = {str(row) for row in EXPECTED_ROWS}
OFFSET_STEP_UV = 10000
OFFSET_BITS = 4
AGING_INIT_BITS = 8
FUSED_MAP = (0, 0, 0, 0, 1, 2, 3, 4)


class CaptureError(ValueError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise CaptureError(message)


def parse_u64(value, what: str) -> int:
    if isinstance(value, bool):
        raise CaptureError(f"{what}: boolean is not an integer")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = int(value, 0)
        except ValueError as exc:
            raise CaptureError(f"{what}: invalid integer {value!r}") from exc
    else:
        raise CaptureError(f"{what}: invalid integer type")
    require(0 <= parsed <= 0xffffffffffffffff, f"{what}: outside 64-bit unsigned range")
    return parsed


def require_exact_keys(value: dict, keys: set[str], what: str) -> None:
    require(isinstance(value, dict), f"{what} must be an object")
    actual = set(value)
    require(actual == keys, f"{what} keys are {sorted(actual)}, expected {sorted(keys)}")


def bits(row: int, low: int, high: int) -> int:
    require(0 <= low <= high < 64, f"invalid bit range {low}:{high}")
    return (row >> low) & ((1 << (high - low + 1)) - 1)


def load_json_no_duplicates(text: str, what: str) -> dict:
    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise CaptureError(f"{what}: duplicate key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(text, object_pairs_hook=reject_duplicates)
    except json.JSONDecodeError as exc:
        raise CaptureError(f"{what}: invalid JSON: {exc}") from exc
    require(isinstance(value, dict), f"{what}: top level must be an object")
    return value


def signed_magnitude(raw: int, bit_length: int, step: int) -> int:
    require(0 <= raw < (1 << bit_length), f"raw value {raw} does not fit {bit_length} bits")
    sign_bit = 1 << (bit_length - 1)
    magnitude = raw & (sign_bit - 1)
    return (-magnitude if raw & sign_bit else magnitude) * step


def extract_fields(rows: dict) -> dict:
    require(isinstance(rows, dict), "rows must be an object")
    require(set(rows) == EXPECTED_ROW_KEYS,
            "capture must contain exactly rows 39, 41, 65, 66 and 100; region scan rejected")
    parsed = {int(key): parse_u64(value, f"rows[{key}]") for key, value in rows.items()}

    fusing_rev = bits(parsed[39], 48, 50)
    limitation = bits(parsed[41], 46, 47)
    init_voltage_raw = [
        bits(parsed[65], 39, 43),
        bits(parsed[65], 34, 38),
        bits(parsed[65], 29, 33),
        bits(parsed[65], 24, 28),
    ]
    offset_voltage_raw = [
        bits(parsed[65], 56, 59),
        bits(parsed[65], 52, 55),
        bits(parsed[65], 48, 51),
        bits(parsed[65], 44, 47),
    ]
    aging_init_quot_diff_raw = (
        bits(parsed[65], 60, 63) | (bits(parsed[66], 0, 3) << 4)
    )
    force_highest_corner = bits(parsed[100], 45, 45)

    offset_voltage_uv = [
        signed_magnitude(raw, OFFSET_BITS, OFFSET_STEP_UV)
        for raw in offset_voltage_raw
    ]
    fused_adjustment = []
    for mapped in FUSED_MAP:
        fused_adjustment.append(0 if mapped == 0 else offset_voltage_uv[mapped - 1])
    return {
        "fusing_rev": fusing_rev,
        "limitation": limitation,
        "init_voltage_raw": init_voltage_raw,
        "offset_voltage_raw": offset_voltage_raw,
        "offset_voltage_uv": offset_voltage_uv,
        "aging_init_quot_diff_raw": aging_init_quot_diff_raw,
        "aging_init_quot_diff": signed_magnitude(
            aging_init_quot_diff_raw, AGING_INIT_BITS, 1),
        "force_highest_corner": force_highest_corner,
        "fused_closed_loop_adjustment_by_corner_uv": fused_adjustment,
        "fused_monotonic_direction": (
            "increasing" if any(value > 0 for value in fused_adjustment)
            else "decreasing"
        ),
    }


def normalize_decoded_fields(decoded: dict) -> dict:
    required = {
        "fusing_rev", "limitation", "init_voltage_raw", "offset_voltage_raw",
        "aging_init_quot_diff_raw", "force_highest_corner",
    }
    require(isinstance(decoded, dict), "decoded_fields must be an object")
    require(set(decoded) == required,
            f"decoded_fields keys are {sorted(decoded)}, expected {sorted(required)}")

    def integer(value, what, maximum):
        require(isinstance(value, int) and not isinstance(value, bool),
                f"decoded_fields.{what}: expected integer")
        require(0 <= value <= maximum,
                f"decoded_fields.{what}: outside 0..{maximum}")
        return value

    def integer_list(value, what, maximum, count):
        require(isinstance(value, list) and len(value) == count,
                f"decoded_fields.{what}: expected {count} integers")
        return [integer(item, f"{what}[{index}]", maximum)
                for index, item in enumerate(value)]

    fusing_rev = integer(decoded["fusing_rev"], "fusing_rev", 7)
    limitation = integer(decoded["limitation"], "limitation", 3)
    init_voltage = integer_list(decoded["init_voltage_raw"], "init_voltage_raw", 31, 4)
    offset_voltage = integer_list(decoded["offset_voltage_raw"], "offset_voltage_raw", 15, 4)
    aging_raw = integer(decoded["aging_init_quot_diff_raw"],
                        "aging_init_quot_diff_raw", 0xff)
    force_highest = integer(decoded["force_highest_corner"],
                            "force_highest_corner", 1)
    offset_uv = [signed_magnitude(raw, OFFSET_BITS, OFFSET_STEP_UV)
                 for raw in offset_voltage]
    fused_adjustment = [0 if mapped == 0 else offset_uv[mapped - 1]
                        for mapped in FUSED_MAP]
    return {
        "fusing_rev": fusing_rev,
        "limitation": limitation,
        "init_voltage_raw": init_voltage,
        "offset_voltage_raw": offset_voltage,
        "offset_voltage_uv": offset_uv,
        "aging_init_quot_diff_raw": aging_raw,
        "aging_init_quot_diff": signed_magnitude(aging_raw, AGING_INIT_BITS, 1),
        "force_highest_corner": force_highest,
        "fused_closed_loop_adjustment_by_corner_uv": fused_adjustment,
        "fused_monotonic_direction": (
            "increasing" if any(value > 0 for value in fused_adjustment)
            else "decreasing"
        ),
    }


def _proof_int(access: dict, key: str) -> int:
    require(key in access, f"access.{key} is missing")
    return parse_u64(access[key], f"access.{key}")


def access_blockers(capture: dict) -> list[str]:
    access = capture.get("access")
    if not isinstance(access, dict):
        return ["access-proof-missing"]
    blockers = []
    if access.get("board") != EXPECTED_BOARD:
        blockers.append("wrong-board")
    try:
        if _proof_int(access, "chip_id") != EXPECTED_CHIP_ID:
            blockers.append("wrong-chip-id")
        if _proof_int(access, "dtb_fuse_base") != EXPECTED_FUSE_BASE:
            blockers.append("wrong-fuse-base")
        if _proof_int(access, "dtb_fuse_size") != EXPECTED_FUSE_SIZE:
            blockers.append("wrong-fuse-size")
        if _proof_int(access, "writes") != 0:
            blockers.append("writes-not-zero")
    except CaptureError:
        blockers.append("access-integer-invalid")
    if not isinstance(access.get("mapping_owner"), str) or not access["mapping_owner"].strip():
        blockers.append("mapping-owner-missing")
    if access.get("access_mode") != "read-only":
        blockers.append("access-mode-not-read-only")
    if access.get("xpu_tz_read_permission_proven") is not True:
        blockers.append("xpu-tz-permission-unproven")
    if access.get("single_owner_no_race") is not True:
        blockers.append("single-owner-unproven")
    if access.get("region_scan") is not False:
        blockers.append("region-scan-prohibited")
    rows_requested = access.get("rows_requested")
    if not isinstance(rows_requested, list) or sorted(rows_requested) != list(EXPECTED_ROWS):
        blockers.append("rows-requested-not-exact-five")
    return blockers


def cross_check_blockers(fields: dict, observation: dict | None) -> list[str]:
    if observation is None:
        return []
    blockers = []
    observed = observation.get("observed", observation)
    if fields["fusing_rev"] != observed.get("fusing_revision"):
        blockers.append("cross-check-fusing-revision")
    observed_limitation = observed.get("limitation_value")
    if observed_limitation in (0, 1):
        if fields["limitation"] not in (0, 1):
            blockers.append("cross-check-limitation")
    elif fields["limitation"] != observed_limitation:
        blockers.append("cross-check-limitation")
    if fields["init_voltage_raw"] != observed.get("reconstructed_init_voltage_raw"):
        blockers.append("cross-check-init-voltage")
    if fields["force_highest_corner"] != observed.get("force_highest_corner"):
        blockers.append("cross-check-force-highest")
    return blockers


def qualify_capture(capture: dict, observation: dict | None = None) -> dict:
    require(isinstance(capture, dict), "capture must be an object")
    has_rows = "rows" in capture
    has_decoded = "decoded_fields" in capture
    require(has_rows != has_decoded,
            "capture must contain exactly one of rows or decoded_fields")
    if has_rows:
        fields = extract_fields(capture["rows"])
        source_mode = "rows"
    else:
        fields = normalize_decoded_fields(capture["decoded_fields"])
        source_mode = "decoded-fields"
    blockers = access_blockers(capture)
    blockers.extend(cross_check_blockers(fields, observation))
    accepted = not blockers
    model_input = None
    if accepted:
        model_input = {
            "available": True,
            "fusing_rev": fields["fusing_rev"],
            "init_voltage": fields["init_voltage_raw"],
            "limitation_present": True,
            "limitation": fields["limitation"],
            "force_highest_corner_present": True,
            "force_highest_corner": fields["force_highest_corner"],
            "offset_voltage_present": True,
            "offset_voltage": fields["offset_voltage_raw"],
            "aging_init_quot_diff_present": True,
            "aging_init_quot_diff": fields["aging_init_quot_diff_raw"],
            "aging_measured_quot_diff_present": False,
            "aging_measured_quot_diff": 0,
        }
    return {
        "schema": 1,
        "source_mode": source_mode,
        "status": "accepted" if accepted else "blocked",
        "accepted_for_model": accepted,
        "blockers": blockers,
        "fields": fields,
        "offset_zero_candidate_matches_log_absence": all(
            value == 0 for value in fields["offset_voltage_raw"]),
        "model_input": model_input,
        "raw_rows_included": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", required=True, type=Path)
    parser.add_argument("--android-observation", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    capture = load_json_no_duplicates(args.capture.read_text(encoding="utf-8"), "capture")
    observation = None
    if args.android_observation:
        observation = load_json_no_duplicates(
            args.android_observation.read_text(encoding="utf-8"), "android observation")
    report = qualify_capture(capture, observation)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"PASS/FAIL: status={report['status']} blockers={len(report['blockers'])}")
    return 0 if report["accepted_for_model"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
