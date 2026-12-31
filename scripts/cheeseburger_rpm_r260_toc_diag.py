#!/usr/bin/env python3
"""Host-side parser for the R2.60 read-only RPM TOC diagnostic log.

It consumes only CB-RTC lines from a captured serial/COM extraction. Unrelated
log lines are ignored. The parser never opens a device or maps memory.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))
import cheeseburger_cb_rebs_interpret as capture_interpreter  # noqa: E402

SEED = 0x811C9DC5
MAGIC = 0x67727430
MAX_ENTRIES = 20
AP_TX = 0x61703272
AP_RX = 0x72326170
TZ_TX = 0x747A3272
TZ_RX = 0x7232747A
TOC_OFFSET = 0x6F00

STATUS_NAMES = {
    0: "ok", 1: "bad-magic", 2: "bad-count", 3: "bad-entry",
    4: "misaligned", 5: "overflow", 6: "out-of-bounds",
    7: "duplicate-id", 8: "overlap",
}
DECISION_NAMES = {
    0: "invalid", 1: "ap-partial", 2: "tz-partial", 3: "tz-conflict-ap",
    4: "tz-conflict-other", 5: "tz-present-separate", 6: "tz-not-listed",
}
GATE_NAMES = {
    0: "disabled", 1: "run", 2: "conflict", 3: "missing-cb-rebs",
    4: "missing-nonce",
}

BEGIN_RE = re.compile(
    r"CB-RTC begin=1 tag=260 nonce=([0-9a-fA-F]{16}) magic=([0-9a-fA-F]{8}) "
    r"count=(\d+) rows=(\d+) ap=(\d+) status=(\d+) decision=(\d+) sum=([0-9a-fA-F]{8})"
)
ROW_RE = re.compile(
    r"CB-RTC i=(\d+) id=([0-9a-fA-F]{8}) off=([0-9a-fA-F]+) size=([0-9a-fA-F]+)"
)
END_RE = re.compile(
    r"CB-RTC end=1 tag=260 nonce=([0-9a-fA-F]{16}) rows=(\d+) "
    r"status=(\d+) decision=(\d+) sum=([0-9a-fA-F]{8})"
)
SKIP_RE = re.compile(
    r"CB-RTC skip=1 tag=260 nonce=([0-9a-fA-F]{16}) gate=([a-z-]+) "
    r"reads=0 writes=0"
)


def checksum_update(value: int, word: int) -> int:
    value &= 0xFFFFFFFF
    for shift in (0, 8, 16, 24):
        value ^= (word >> shift) & 0xFF
        value = (value * 0x01000193) & 0xFFFFFFFF
    return value


def _is_ap(word: int) -> bool:
    return word in (AP_TX, AP_RX)


def _is_tz(word: int) -> bool:
    return word in (TZ_TX, TZ_RX)


def _overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def analyze_rows(magic: int, count: int, rows: list[dict[str, int]]) -> dict[str, Any]:
    """Mirror CheeseburgerRpmTocDiag.h for a captured/parsed row list."""
    result: dict[str, Any] = {
        "magic": magic,
        "count": count,
        "rows": 0,
        "table_status": 1,
        "table_status_name": STATUS_NAMES[1],
        "decision": 0,
        "decision_name": DECISION_NAMES[0],
        "checksum": SEED,
        "structural_ok": False,
        "ap_pair_present": False,
        "tz_pair_present": False,
        "tz_ap_overlap": False,
        "tz_other_overlap": False,
    }
    if magic != MAGIC:
        return result
    if count == 0 or count > MAX_ENTRIES:
        result["table_status"] = 2
        result["table_status_name"] = STATUS_NAMES[2]
        return result
    if len(rows) != count:
        result["log_incomplete"] = True
        return result

    result["rows"] = count
    checksum = SEED
    range_ok: list[bool] = []
    range_end: list[int] = []
    bad_entry = False
    misaligned = False
    overflow = False
    out_of_bounds = False
    duplicate = False
    overlap = False

    for row in rows:
        entry_id = row["id"] & 0xFFFFFFFF
        offset = row["offset"] & 0xFFFFFFFF
        size = row["size"] & 0xFFFFFFFF
        checksum = checksum_update(checksum, entry_id)
        checksum = checksum_update(checksum, offset)
        checksum = checksum_update(checksum, size)
        if entry_id == 0 or size == 0:
            bad_entry = True
            range_ok.append(False)
            range_end.append(0)
            continue
        if ((offset | size) & 3) != 0:
            misaligned = True
        end = offset + 8 + size
        if end > 0xFFFFFFFF:
            overflow = True
            range_ok.append(False)
            range_end.append(0)
        elif end > TOC_OFFSET:
            out_of_bounds = True
            range_ok.append(False)
            range_end.append(0)
        else:
            range_ok.append(True)
            range_end.append(end)
        for previous in rows[:len(range_ok) - 1]:
            if (previous["id"] & 0xFFFFFFFF) == entry_id:
                duplicate = True

    for i in range(len(rows)):
        if not range_ok[i]:
            continue
        for j in range(i):
            if not range_ok[j]:
                continue
            if not _overlap(rows[i]["offset"], range_end[i], rows[j]["offset"], range_end[j]):
                continue
            overlap = True
            i_tz = _is_tz(rows[i]["id"])
            j_tz = _is_tz(rows[j]["id"])
            i_ap = _is_ap(rows[i]["id"])
            j_ap = _is_ap(rows[j]["id"])
            if (i_tz and j_ap) or (j_tz and i_ap):
                result["tz_ap_overlap"] = True
            if (i_tz and not j_ap) or (j_tz and not i_ap):
                result["tz_other_overlap"] = True

    ids = [row["id"] & 0xFFFFFFFF for row in rows]
    result["ap_pair_present"] = AP_TX in ids and AP_RX in ids
    result["tz_pair_present"] = TZ_TX in ids and TZ_RX in ids
    result["checksum"] = checksum

    if bad_entry:
        status = 3
    elif misaligned:
        status = 4
    elif overflow:
        status = 5
    elif out_of_bounds:
        status = 6
    elif duplicate:
        status = 7
    elif overlap:
        status = 8
    else:
        status = 0
    result["table_status"] = status
    result["table_status_name"] = STATUS_NAMES[status]
    result["structural_ok"] = status == 0

    if status == 0:
        if not result["ap_pair_present"]:
            decision = 1
        elif result["tz_pair_present"]:
            decision = 5
        elif TZ_TX not in ids and TZ_RX not in ids:
            decision = 6
        else:
            decision = 2
    elif result["tz_ap_overlap"]:
        decision = 3
    elif result["tz_other_overlap"]:
        decision = 4
    else:
        decision = 0
    result["decision"] = decision
    result["decision_name"] = DECISION_NAMES[decision]
    return result


def parse_log_text(text: str) -> dict[str, Any]:
    errors: list[str] = []
    blocks: list[dict[str, Any]] = []
    skips: list[dict[str, Any]] = []
    cb_rebs_nonces: list[str] = []
    active: dict[str, Any] | None = None

    logical_lines = capture_interpreter.normalize_capture_lines(
        text.encode("utf-8")
    )
    for logical in logical_lines:
        line_number = logical["line_start"]
        line = logical["text"]
        rebs = re.search(r"CB-REBS status .*nonce=([0-9a-fA-F]{16})\b", line)
        if rebs:
            nonce = rebs.group(1).lower()
            if nonce not in cb_rebs_nonces:
                cb_rebs_nonces.append(nonce)
        position = line.find("CB-RTC ")
        if position < 0:
            continue
        fragment = line[position:].strip()
        begin = BEGIN_RE.search(fragment)
        if begin:
            if active is not None:
                errors.append(f"line {line_number}: nested CB-RTC begin")
                blocks.append(active)
            active = {
                "line_start": line_number,
                "line_end": None,
                "nonce": begin.group(1).lower(),
                "magic": int(begin.group(2), 16),
                "count": int(begin.group(3)),
                "declared_rows": int(begin.group(4)),
                "ap_rc": int(begin.group(5)),
                "declared_status": int(begin.group(6)),
                "declared_decision": int(begin.group(7)),
                "declared_sum": int(begin.group(8), 16),
                "rows": [],
                "end": None,
                "parse_errors": [],
            }
            continue
        row = ROW_RE.search(fragment)
        if row:
            if active is None:
                errors.append(f"line {line_number}: CB-RTC row without begin")
            else:
                active["rows"].append({
                    "index": int(row.group(1)),
                    "id": int(row.group(2), 16),
                    "offset": int(row.group(3), 16),
                    "size": int(row.group(4), 16),
                    "line": line_number,
                })
            continue
        end = END_RE.search(fragment)
        if end:
            if active is None:
                errors.append(f"line {line_number}: CB-RTC end without begin")
                continue
            active["end"] = {
                "line": line_number,
                "nonce": end.group(1).lower(),
                "rows": int(end.group(2)),
                "status": int(end.group(3)),
                "decision": int(end.group(4)),
                "sum": int(end.group(5), 16),
            }
            active["line_end"] = line_number
            blocks.append(active)
            active = None
            continue
        skip = SKIP_RE.search(fragment)
        if skip:
            if active is not None:
                errors.append(f"line {line_number}: CB-RTC skip inside block")
            skips.append({
                "line": line_number,
                "nonce": skip.group(1).lower(),
                "gate": skip.group(2),
            })
            continue
        errors.append(f"line {line_number}: malformed CB-RTC line: {fragment[:120]}")

    if active is not None:
        errors.append(f"line {active['line_start']}: unterminated CB-RTC begin")
        blocks.append(active)

    for block in blocks:
        block_errors = block.setdefault("parse_errors", [])
        rows = block["rows"]
        expected_indices = list(range(len(rows)))
        actual_indices = [row["index"] for row in rows]
        if actual_indices != expected_indices:
            block_errors.append("row indices are not contiguous from zero")
        if len(rows) != block["declared_rows"]:
            block_errors.append("row line count differs from begin rows")
        end = block.get("end")
        if end is None:
            block_errors.append("missing end line")
        else:
            if end["nonce"] != block["nonce"]:
                block_errors.append("begin/end nonce mismatch")
            if end["rows"] != block["declared_rows"]:
                block_errors.append("end rows differs from begin rows")
            if end["status"] != block["declared_status"]:
                block_errors.append("end status differs from begin status")
            if end["decision"] != block["declared_decision"]:
                block_errors.append("end decision differs from begin decision")
            if end["sum"] != block["declared_sum"]:
                block_errors.append("end checksum differs from begin checksum")

        if block["declared_rows"] > MAX_ENTRIES:
            block_errors.append("declared rows exceed maximum")

        analysis = analyze_rows(block["magic"], block["count"], rows)
        if block["declared_rows"] != analysis["rows"]:
            block_errors.append("declared rows differs from parsed row count")
            if not (analysis["table_status"] in (1, 2) and block["declared_rows"] == 0):
                block_errors.append("invalid table must declare zero rows")
        if block["declared_status"] != analysis["table_status"]:
            block_errors.append("declared status differs from recomputed status")
        if block["declared_decision"] != analysis["decision"]:
            block_errors.append("declared decision differs from recomputed decision")
        if block["declared_sum"] != analysis["checksum"]:
            block_errors.append("declared checksum differs from recomputed checksum")

        block["analysis"] = analysis
        block["nonce_nonzero"] = int(block["nonce"], 16) != 0
        block["cb_rebs_nonce_match"] = bool(
            len(cb_rebs_nonces) == 1 and cb_rebs_nonces[0] == block["nonce"]
        )
        if not block["cb_rebs_nonce_match"]:
            block_errors.append("CB-RTC nonce is not uniquely matched to CB-REBS status nonce")
        block["log_complete"] = bool(
            end is not None and not block_errors and not errors and block["cb_rebs_nonce_match"]
        )
        block["layout_clean"] = bool(
            block["log_complete"]
            and block["nonce_nonzero"]
            and block["ap_rc"] == 0
            and analysis["structural_ok"]
            and analysis["decision"] in (5, 6)
        )
        block["outcome"] = analysis["decision_name"]
        block["acceptance_ready"] = block["layout_clean"]
        block["runtime_exclusivity_proven"] = False
        block["r3_authorized"] = False

    overall_errors = list(errors)
    for block in blocks:
        for error in block.get("parse_errors", []):
            overall_errors.append(f"block {block['line_start']}: {error}")

    valid_blocks = [block for block in blocks if block.get("layout_clean")]
    diagnosis_complete = bool(
        not overall_errors
        and len(blocks) == 1
        and len(skips) == 0
        and blocks[0].get("log_complete")
    )
    return {
        "blocks": blocks,
        "skips": skips,
        "cb_rebs_nonces": cb_rebs_nonces,
        "errors": overall_errors,
        "network_access": False,
        "device_access": False,
        "diagnosis_complete": diagnosis_complete,
        "layout_clean": bool(len(valid_blocks) == 1 and diagnosis_complete),
        "outcome": (blocks[0]["outcome"] if len(blocks) == 1 and not skips
                    else ("none" if not blocks else "ambiguous")),
        "runtime_exclusivity_proven": False,
        "r3_authorized": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="captured COM/text or JSONL-derived text")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-layout", action="store_true")
    args = parser.parse_args(argv)
    try:
        text = args.input.read_text(encoding="utf-8", errors="replace") if args.input else sys.stdin.read()
    except OSError as exc:
        print(f"R2.60 input error: {exc}", file=sys.stderr)
        return 2
    report = parse_log_text(text)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    if args.require_layout and not report["layout_clean"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())