#!/usr/bin/env python3
"""Bridge real CB-GA2B7 COM lines to the CPR4 capture validator.

The kernel adapter intentionally logs only decoded fields, not raw 64-bit fuse
rows.  This bridge parses one complete, ordered probe sequence and passes a
``decoded_fields`` capture to ``cpr4_fuse_capture.qualify_capture()``.  It never
invents an access proof: without an independently supplied evidence-backed ``--access-proof``
the validator returns blocked/access-proof-missing and ``model_input`` stays
null.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "a540"))

import cpr4_fuse_capture as capture  # noqa: E402

EXPECTED_STAGES = ("gate", "board", "resource", "fuse", "init", "offset",
                   "aging", "summary", "done")
DECIMAL = re.compile(r"^[0-9]+$")
SIGNED_DECIMAL = re.compile(r"^-?[0-9]+$")
HEX = re.compile(r"^[0-9a-fA-F]+$")
HEX2 = re.compile(r"^[0-9a-fA-F]{2}$")
FUSE_RESULTS = {
    "ok", "fusing-revision-mismatch", "limitation-mismatch",
    "init-voltage-mismatch", "force-highest-mismatch",
}


def _tokens(line: str) -> tuple[str, dict[str, str]]:
    fields = line.split()
    if not fields:
        raise ValueError("empty CB-GA2B7 record")
    parsed = {}
    for item in fields:
        if "=" not in item:
            if "stage" in item:
                raise ValueError("stage is not key=value")
            raise ValueError(f"malformed token {item!r}")
        key, value = item.split("=", 1)
        if not key or key in parsed:
            raise ValueError(f"duplicate or invalid key {key!r}")
        parsed[key] = value
    stage = parsed.pop("stage", None)
    if stage is None:
        raise ValueError("record has no stage")
    return stage, parsed


def parse_records(text: str) -> list[tuple[str, dict[str, str], int]]:
    records = []
    for match in re.finditer(r"CB-GA2B7\s+([^\r\n]*)", text):
        stage, fields = _tokens(match.group(1).strip())
        records.append((stage, fields, text[:match.start()].count("\n") + 1))
    return records


def _decimal(value: str | None, name: str) -> int:
    if value is None or not DECIMAL.fullmatch(value):
        raise ValueError(f"{name}: expected decimal, got {value!r}")
    return int(value, 10)


def _signed_decimal(value: str | None, name: str) -> int:
    if value is None or not SIGNED_DECIMAL.fullmatch(value):
        raise ValueError(f"{name}: expected signed decimal, got {value!r}")
    return int(value, 10)


def _hex(value: str | None, name: str) -> int:
    if value is None or not HEX.fullmatch(value):
        raise ValueError(f"{name}: expected hex without 0x, got {value!r}")
    return int(value, 16)


def _fields_from_records(records: list[tuple[str, dict[str, str], int]]) -> tuple[dict, dict]:
    if not records:
        raise ValueError("no CB-GA2B7 records")
    stages = [stage for stage, _, _ in records]
    if any(stage == "gate" and fields.get("result") == "skip"
           for stage, fields, _ in records):
        reason = next((fields.get("reason", "unknown")
                       for stage, fields, _ in records
                       if stage in ("gate", "board", "resource", "map") and
                       fields.get("result") == "skip"), "skip")
        raise ValueError(f"probe-skipped:{reason}")
    if len(stages) != len(EXPECTED_STAGES):
        if stages.count("gate") > 1:
            raise ValueError("cross-boot-or-duplicate-sequence")
        if len(set(stages)) != len(stages):
            raise ValueError("duplicate-stage")
        raise ValueError("truncated-or-extra-stages:" + ",".join(stages))
    if tuple(stages) != EXPECTED_STAGES:
        if stages.count("gate") > 1:
            raise ValueError("cross-boot-or-duplicate-sequence")
        raise ValueError("stage-order-mismatch:" + ",".join(stages))

    by_stage = {stage: fields for stage, fields, _ in records}
    gate = by_stage["gate"]
    if gate.get("source") != "bootarg" or _decimal(gate.get("arg"), "gate.arg") != 1 \
            or gate.get("result") != "open":
        raise ValueError("gate-not-open")
    board = by_stage["board"]
    if _decimal(board.get("ok"), "board.ok") != 1 or board.get("result") != "ok":
        raise ValueError("board-gate-not-ok")
    resource = by_stage["resource"]
    if resource.get("source") != "dtb-digest" or resource.get("result") != "ok":
        raise ValueError("resource-gate-not-ok")
    if _hex(resource.get("base"), "resource.base") != 0x00784000 or \
            _hex(resource.get("size"), "resource.size") != 0x1000 or \
            _decimal(resource.get("rows"), "resource.rows") != 5:
        raise ValueError("resource-description-mismatch")

    fuse = by_stage["fuse"]
    if fuse.get("result") not in FUSE_RESULTS:
        raise ValueError("fuse-result-invalid")
    init = by_stage["init"]
    offset = by_stage["offset"]
    aging = by_stage["aging"]
    summary = by_stage["summary"]
    done = by_stage["done"]

    init_parts = init.get("raw", "").split("/")
    if len(init_parts) != 4:
        raise ValueError("init-raw-count")
    init_raw = [_decimal(part, "init.raw") for part in init_parts]
    offset_parts = offset.get("raw", "").split("/")
    uv_parts = offset.get("uv", "").split("/")
    if len(offset_parts) != 4 or len(uv_parts) != 4:
        raise ValueError("offset-raw-count")
    offset_raw = [_hex(part, "offset.raw") for part in offset_parts]
    offset_uv = [_signed_decimal(part, "offset.uv") for part in uv_parts]
    if any(value > 15 for value in offset_raw):
        raise ValueError("offset-raw-range")
    if aging.get("raw") is None or not HEX2.fullmatch(aging["raw"]):
        raise ValueError("aging.raw: expected two hex digits")
    aging_raw = int(aging["raw"], 16)
    aging_diff = _signed_decimal(aging.get("diff"), "aging.diff")

    if _decimal(summary.get("reads"), "summary.reads") != 5 or \
            _decimal(summary.get("writes"), "summary.writes") != 0 or \
            _decimal(summary.get("zero"), "summary.zero") not in (0, 1):
        raise ValueError("summary-counter-mismatch")
    if _decimal(done.get("reads"), "done.reads") != 5 or \
            _decimal(done.get("writes"), "done.writes") != 0:
        raise ValueError("done-counter-mismatch")
    if not (fuse.get("result") == summary.get("result") == done.get("result")):
        raise ValueError("result-status-mismatch")
    zero = _decimal(summary.get("zero"), "summary.zero")
    if zero != int(all(value == 0 for value in offset_raw)):
        raise ValueError("zero-flag-mismatch")

    expected_uv = [capture.signed_magnitude(raw, 4, 10000) for raw in offset_raw]
    if expected_uv != offset_uv:
        raise ValueError("offset-uv-decode-mismatch")
    if capture.signed_magnitude(aging_raw, 8, 1) != aging_diff:
        raise ValueError("aging-diff-decode-mismatch")
    if any(value > 31 for value in init_raw):
        raise ValueError("init-raw-range")

    decoded = {
        "fusing_rev": _decimal(fuse.get("rev"), "fuse.rev"),
        "limitation": _decimal(fuse.get("lim"), "fuse.lim"),
        "init_voltage_raw": init_raw,
        "offset_voltage_raw": offset_raw,
        "aging_init_quot_diff_raw": aging_raw,
        "force_highest_corner": _decimal(fuse.get("force"), "fuse.force"),
    }
    observed = {
        "gate_result": gate["result"],
        "board_ok": 1,
        "resource_ok": 1,
        "base": 0x00784000,
        "size": 0x1000,
        "reported_rows": 5,
        "fuse_result": fuse["result"],
        "summary_result": summary["result"],
        "done_result": done["result"],
        "reads": 5,
        "writes": 0,
        "offset_zero": bool(zero),
        "offset_voltage_uv": offset_uv,
        "aging_init_quot_diff": aging_diff,
    }
    return decoded, observed


def bridge_com(text: str, observation: dict | None = None,
               access_proof: dict | None = None) -> dict:
    try:
        records = parse_records(text)
        decoded, observed = _fields_from_records(records)
    except ValueError as exc:
        return {
            "schema": 1,
            "source_kind": "cb-ga2b7-com",
            "status": "blocked",
            "blockers": [str(exc)],
            "fields": None,
            "model_input": None,
            "observed_gate": None,
        }
    capture_input = {
        "schema": 2,
        "source_kind": "cb-ga2b7-com",
        "decoded_fields": decoded,
        "observed_gate": observed,
    }
    if access_proof is not None:
        capture_input["access"] = access_proof
    result = capture.qualify_capture(capture_input, observation)
    result["source_kind"] = "cb-ga2b7-com"
    result["observed_gate"] = observed
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--com", required=True, type=Path)
    parser.add_argument("--android-observation", type=Path)
    parser.add_argument("--access-proof", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    text = args.com.read_text(encoding="utf-8", errors="replace")
    observation = None
    if args.android_observation:
        observation = json.loads(
            args.android_observation.read_text(encoding="utf-8"))
    access = None
    if args.access_proof:
        access = json.loads(args.access_proof.read_text(encoding="utf-8"))
    report = bridge_com(text, observation, access)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"status={report['status']} blockers={len(report['blockers'])}")
    return 0 if report["accepted_for_model"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
