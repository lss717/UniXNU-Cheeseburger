#!/usr/bin/env python3
"""Host-side parser for R2.61/R2.62 bounded AP descriptor observations.

Only two 8-byte AP descriptors are in scope: TX descriptor at 0x778200 and RX
descriptor at 0x778900 (relative offsets 0x200 and 0x900 in RPM RAM).  The
parser binds every sample to the same CB-REBS status nonce and never turns a
stationary observation into firmware-exclusion proof.  R2.62 adds the optional
earlier `postebs` sample and compares adjacent samples; two-sample R2.61 logs
remain accepted unchanged.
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

TAG = 261
EXPECTED_TX_OFFSET = 0x200
EXPECTED_RX_OFFSET = 0x900
EXPECTED_IO_BYTES = 0x6F8
CHANGE_TX_WRITE = 1 << 0
CHANGE_RX_READ = 1 << 1
CHANGE_TX_READ = 1 << 2
CHANGE_RX_WRITE = 1 << 3
CHANGE_LOCAL_OPS = 1 << 4
CLASS_NAMES = {
    0: "invalid",
    1: "stable",
    2: "peer-only",
    3: "ap-owned-with-local-ops",
    4: "ap-owned-without-local-ops",
    5: "mixed-with-local-ops",
    6: "mixed-without-local-ops",
    7: "local-ops-only",
}

SAMPLE_RE = re.compile(
    r"CB-RAD s=(postebs|first|prelocal) tag=261 "
    r"n=([0-9a-f]{16}) ok=([01]) t=([0-9a-fA-F]+) "
    r"o=([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+) "
    r"a=([01]) m=([01]) txv=([01]) rxv=([01]) txs=([01]) rxs=([01]) "
    r"local=(\d+) reads=(\d+) "
    r"tx=([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+) "
    r"rx=([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)/([0-9a-fA-F]+)$"
)
DIFF_RE = re.compile(
    r"CB-RAD d=(first|prelocal) tag=261 n=([0-9a-f]{16}) ok=([01]) "
    r"cls=(\d+) mask=([0-9a-fA-F]+) ap=([01]) peer=([01]) "
    r"local=(\d+)/(\d+)$"
)
SKIP_RE = re.compile(
    r"CB-RAD skip=1 tag=261 s=(postebs|first|prelocal) n=([0-9a-f]{16}) "
    r"gate=([a-z-]+) reads=0 writes=0$"
)
REBS_STATUS_RE = re.compile(r"CB-REBS status .*nonce=([0-9a-fA-F]{16})\b")


def _aligned_index(value: int, limit: int) -> bool:
    return 0 <= value < limit and (value & 7) == 0


def _sample_record(match: re.Match[str]) -> dict[str, Any]:
    txoff, txb, rxoff, rxb = [int(match.group(i), 16) for i in range(5, 9)]
    tx0, txw0, tx1, txw1, rx0, rxw0, rx1, rxw1 = [
        int(match.group(i), 16) for i in range(17, 25)
    ]
    tx_stable = tx0 == tx1 and txw0 == txw1
    rx_stable = rx0 == rx1 and rxw0 == rxw1
    tx_valid = (tx_stable and _aligned_index(tx0, txb)
                and _aligned_index(txw0, txb))
    rx_valid = (rx_stable and _aligned_index(rx0, rxb)
                and _aligned_index(rxw0, rxb))
    return {
        "phase": match.group(1),
        "nonce": match.group(2).lower(),
        "device_ok": int(match.group(3)),
        "toc_rc": int(match.group(4), 16),
        "tx_offset": txoff,
        "tx_bytes": txb,
        "rx_offset": rxoff,
        "rx_bytes": rxb,
        "access": int(match.group(9)),
        "map_ok": int(match.group(10)),
        "device_tx_valid": int(match.group(11)),
        "device_rx_valid": int(match.group(12)),
        "device_tx_stable": int(match.group(13)),
        "device_rx_stable": int(match.group(14)),
        "local_ops": int(match.group(15)),
        "reads": int(match.group(16)),
        "tx_read": tx0,
        "tx_write": txw0,
        "tx_read2": tx1,
        "tx_write2": txw1,
        "rx_read": rx0,
        "rx_write": rxw0,
        "rx_read2": rx1,
        "rx_write2": rxw1,
        "tx_stable": tx_stable,
        "rx_stable": rx_stable,
        "tx_valid": tx_valid,
        "rx_valid": rx_valid,
        "valid": tx_valid and rx_valid,
    }


def _change_mask(first: dict[str, Any], second: dict[str, Any]) -> int:
    mask = 0
    if second["tx_write"] != first["tx_write"]:
        mask |= CHANGE_TX_WRITE
    if second["rx_read"] != first["rx_read"]:
        mask |= CHANGE_RX_READ
    if second["tx_read"] != first["tx_read"]:
        mask |= CHANGE_TX_READ
    if second["rx_write"] != first["rx_write"]:
        mask |= CHANGE_RX_WRITE
    if second["local_ops"] != first["local_ops"]:
        mask |= CHANGE_LOCAL_OPS
    return mask


def _classify(mask: int) -> int:
    ap = bool(mask & (CHANGE_TX_WRITE | CHANGE_RX_READ))
    peer = bool(mask & (CHANGE_TX_READ | CHANGE_RX_WRITE))
    ops = bool(mask & CHANGE_LOCAL_OPS)
    if not ap and not peer and not ops:
        return 1
    if not ap and not peer:
        return 7
    if not ap:
        return 2
    if ops:
        return 5 if peer else 3
    return 6 if peer else 4


def parse_log_text(text: str) -> dict[str, Any]:
    errors: list[str] = []
    samples: dict[str, dict[str, Any]] = {}
    skips: list[dict[str, Any]] = []
    diffs: list[dict[str, Any]] = []
    cb_rebs_nonces: list[str] = []

    for logical in capture_interpreter.normalize_capture_lines(
            text.encode("utf-8")):
        line = logical["text"].strip()
        rebs = REBS_STATUS_RE.search(line)
        if rebs:
            nonce = rebs.group(1).lower()
            if nonce not in cb_rebs_nonces:
                cb_rebs_nonces.append(nonce)
        idx = line.find("CB-RAD ")
        if idx < 0:
            continue
        fragment = line[idx:]
        sample_match = SAMPLE_RE.fullmatch(fragment)
        if sample_match:
            record = _sample_record(sample_match)
            if record["phase"] in samples:
                errors.append(
                    f"duplicate CB-RAD sample phase {record['phase']}")
            else:
                samples[record["phase"]] = record
            continue
        diff_match = DIFF_RE.fullmatch(fragment)
        if diff_match:
            diffs.append({
                "phase": diff_match.group(1),
                "nonce": diff_match.group(2).lower(),
                "device_ok": int(diff_match.group(3)),
                "device_class": int(diff_match.group(4)),
                "device_mask": int(diff_match.group(5), 16),
                "device_ap": int(diff_match.group(6)),
                "device_peer": int(diff_match.group(7)),
                "local_before": int(diff_match.group(8)),
                "local_after": int(diff_match.group(9)),
            })
            continue
        skip_match = SKIP_RE.fullmatch(fragment)
        if skip_match:
            skips.append({
                "phase": skip_match.group(1),
                "nonce": skip_match.group(2).lower(),
                "gate": skip_match.group(3),
            })
            continue
        errors.append(f"malformed CB-RAD line: {fragment[:160]}")

    if len(cb_rebs_nonces) != 1:
        errors.append("expected exactly one CB-REBS status nonce")
    status_nonce = cb_rebs_nonces[0] if len(cb_rebs_nonces) == 1 else None

    for name, sample in samples.items():
        if sample["toc_rc"] != 0:
            errors.append(f"{name}: toc_rc={sample['toc_rc']:#x}")
        if sample["access"] != 1 or sample["map_ok"] != 1:
            errors.append(f"{name}: descriptor access/map not complete")
        if sample["reads"] != 8:
            errors.append(f"{name}: reads={sample['reads']} expected 8")
        if sample["device_ok"] != int(sample["valid"]):
            errors.append(f"{name}: device ok differs from reconstructed validity")
        if (sample["device_tx_valid"] != int(sample["tx_valid"]) or
                sample["device_rx_valid"] != int(sample["rx_valid"])):
            errors.append(f"{name}: device validity differs from reconstructed validity")
        if (sample["device_tx_stable"] != int(sample["tx_stable"]) or
                sample["device_rx_stable"] != int(sample["rx_stable"])):
            errors.append(f"{name}: device stability differs from reconstructed stability")
        if status_nonce is None or sample["nonce"] != status_nonce:
            errors.append(f"{name}: nonce not matched to CB-REBS status")
        if (sample["tx_offset"], sample["tx_bytes"],
                sample["rx_offset"], sample["rx_bytes"]) != (
                EXPECTED_TX_OFFSET, EXPECTED_IO_BYTES,
                EXPECTED_RX_OFFSET, EXPECTED_IO_BYTES):
            errors.append(f"{name}: AP descriptor layout is not the reviewed PVT1 pair")
        if not sample["valid"]:
            errors.append(f"{name}: sample invalid or unstable")

    phase_order = ["postebs", "first", "prelocal"]
    present = [phase for phase in phase_order if phase in samples]
    required = {"postebs", "first", "prelocal"} if "postebs" in samples else {"first", "prelocal"}
    if set(samples) != required:
        errors.append("expected " + "/".join(sorted(required)) + " samples")

    diff_by_phase: dict[str, dict[str, Any]] = {}
    for record in diffs:
        phase = record["phase"]
        if phase in diff_by_phase:
            errors.append(f"duplicate CB-RAD diff line for {phase}")
        else:
            diff_by_phase[phase] = record

    comparisons: dict[str, Any] = {}
    for previous, current in zip(present, present[1:]):
        first_sample = samples[previous]
        second_sample = samples[current]
        record = diff_by_phase.get(current)
        mask = _change_mask(first_sample, second_sample)
        cls = _classify(mask)
        comparisons[f"{previous}_to_{current}"] = {
            "mask": mask,
            "class": cls,
            "class_name": CLASS_NAMES[cls],
            "valid": bool(first_sample["valid"] and second_sample["valid"]),
        }
        if record is None:
            errors.append(f"missing CB-RAD diff line for {current}")
            continue
        if status_nonce is None or record["nonce"] != status_nonce:
            errors.append(f"{current}: diff nonce not matched to CB-REBS status")
        if record["device_mask"] != mask:
            errors.append(f"{current}: device diff mask differs from reconstructed mask")
        if record["device_class"] != cls:
            errors.append(f"{current}: device diff class differs from reconstructed class")
        if record["device_ok"] != int(first_sample["valid"] and second_sample["valid"]):
            errors.append(f"{current}: device diff validity differs")
        if record["device_ap"] != int(bool(mask & (CHANGE_TX_WRITE | CHANGE_RX_READ))):
            errors.append(f"{current}: device ap flag differs")
        if record["device_peer"] != int(bool(mask & (CHANGE_TX_READ | CHANGE_RX_WRITE))):
            errors.append(f"{current}: device peer flag differs")
        if (record["local_before"] != first_sample["local_ops"] or
                record["local_after"] != second_sample["local_ops"]):
            errors.append(f"{current}: device local operation counts differ")

    if "postebs" in samples and "prelocal" in samples:
        mask = _change_mask(samples["postebs"], samples["prelocal"])
        cls = _classify(mask)
        comparisons["postebs_to_prelocal"] = {
            "mask": mask,
            "class": cls,
            "class_name": CLASS_NAMES[cls],
            "valid": bool(samples["postebs"]["valid"] and samples["prelocal"]["valid"]),
        }

    extra_diffs = set(diff_by_phase) - {current for _, current in zip(present, present[1:])}
    if extra_diffs:
        errors.append("unexpected CB-RAD diff line(s): " + ",".join(sorted(extra_diffs)))

    diff = diff_by_phase.get("prelocal")
    if skips:
        outcome = "skipped" if not samples else "ambiguous"
    elif errors:
        outcome = "invalid"
    elif not present or len(present) < 2:
        outcome = "incomplete"
    elif len(present) == 2:
        outcome = comparisons["first_to_prelocal"]["class_name"]
    elif all(comp["mask"] == 0 for comp in comparisons.values()):
        outcome = "stable"
    else:
        outcome = "changed"

    diagnosis_complete = bool(
        not errors and not skips and set(samples) == required
        and all(sample["valid"] for sample in samples.values())
        and all(comparisons.get(f"{previous}_to_{current}", {}).get("valid")
                for previous, current in zip(present, present[1:]))
    )
    return {
        "schema": 1,
        "round": "R2.61/R2.62",
        "network_access": False,
        "device_access": False,
        "samples": samples,
        "skips": skips,
        "diff": diff,
        "comparisons": comparisons,
        "cb_rebs_nonces": cb_rebs_nonces,
        "errors": errors,
        "diagnosis_complete": diagnosis_complete,
        "outcome": outcome,
        "stationary_proves_exclusivity": False,
        "change_attributable_to_tz": False,
        "xnu_ring_write_attribution_proven": False,
        "predecessor_exit_proven": False,
        "ap_fifo_global_exclusion_proven": False,
        "r3_authorized": False,
        "production_enabled": False,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path)
    ap.add_argument("--output", type=Path)
    ap.add_argument("--require-complete", action="store_true")
    args = ap.parse_args(argv)
    try:
        text = (args.input.read_text(encoding="utf-8", errors="replace")
                if args.input else sys.stdin.read())
    except OSError as exc:
        print(f"R2.61 input error: {exc}", file=sys.stderr)
        return 2
    report = parse_log_text(text)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(rendered)
    if args.require_complete and not report["diagnosis_complete"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
