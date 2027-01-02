#!/usr/bin/env python3
"""Offline R2.50 audit for UXNL1 JSONL frame-level CB-REBS provenance."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TEST_MODULE_PATH = ROOT / "tests/build/test_cheeseburger_cb_rebs_capture.py"


def load_helpers():
    spec = importlib.util.spec_from_file_location("r250_capture_tests", TEST_MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def compact_report(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "input_mode": report["input_mode"],
        "source_sha256": report["sha256"],
        "bytes": report["bytes"],
        "block_count": report["block_count"],
        "capture_valid_block_count": report["capture_valid_block_count"],
        "acceptance_ready_block_count": report["acceptance_ready_block_count"],
        "source_consistent_block_count": report["source_consistent_block_count"],
        "single_capture_ready_block_count": report["single_capture_ready_block_count"],
        "capture_integrity": {
            key: report["capture_integrity"].get(key) for key in (
                "schema_ok", "single_boot", "boot_ids", "first_sequence", "last_sequence",
                "capture_started_midstream", "capture_sequence_ok",
                "capture_lossless_during_capture", "capture_session_ok",
                "frame_type_counts")
        },
        "blocks": [{
            "callback_order": block.get("callback_order"),
            "acceptance_ready": block.get("acceptance_ready"),
            "single_capture_ready": block.get("single_capture_ready"),
            "source_consistency": block.get("source_consistency"),
        } for block in report["blocks"]],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-real", action="store_true")
    args = parser.parse_args(argv)
    t = load_helpers()
    pipeline_path = t.r249_pipeline()
    if pipeline_path is None:
        print(json.dumps({"ok": False, "error": "R2.49 pipeline artifact unavailable"}, indent=2))
        return 2
    text = pipeline_path.read_text(encoding="utf-8")
    npa_body = t.scenario_body(text, "npa_first")
    glink_body = t.scenario_body(text, "glink_first")

    npa_frames = t.build_frames(npa_body, boot_id=0x1010, start_sequence=100,
                                chunk_size=200, interleave_nonlog=True)
    glink_frames = t.build_frames(glink_body, boot_id=0x2020, start_sequence=200,
                                  chunk_size=200, interleave_nonlog=True)
    npa_report = t.run_frames(npa_frames, with_raw=True)
    glink_report = t.run_frames(glink_frames, with_raw=True)

    # Nonzero cross-boot slot/status mix: semantic parser can still see a valid
    # block, while frame provenance must prevent single-capture acceptance.
    npa_lines = npa_body.splitlines()
    glink_lines = glink_body.splitlines()
    mixed_frames = t.build_frames("\n".join(npa_lines[:1]) + "\n", boot_id=0xA1,
                                  start_sequence=10, chunk_size=200, interleave_nonlog=False)
    mixed_frames += t.build_frames("\n".join(glink_lines[1:]) + "\n", boot_id=0xB2,
                                   start_sequence=20, chunk_size=200, interleave_nonlog=False)
    mixed_report = t.run_frames(mixed_frames)

    # Sequence gap in a non-log frame: text stays intact, provenance fails.
    gap_frames = t.build_frames(npa_body, boot_id=0x3030, start_sequence=300,
                                chunk_size=200, interleave_nonlog=True)
    first_log = next(i for i, frame in enumerate(gap_frames) if frame["type"] == 1)
    del gap_frames[first_log + 1]
    gap_report = t.run_frames(gap_frames)

    # Dropped-bytes change inside the block span.
    drop_frames = t.build_frames(npa_body, boot_id=0x4040, start_sequence=400,
                                 chunk_size=200, interleave_nonlog=True)
    first_log = next(i for i, frame in enumerate(drop_frames) if frame["type"] == 1)
    for frame in drop_frames[first_log + 1:]:
        frame["dropped_bytes"] = 64
    drop_report = t.run_frames(drop_frames)

    # Conflicting duplicate sequence.
    dup_frames = t.build_frames(npa_body, boot_id=0x5050, start_sequence=500,
                                chunk_size=200, interleave_nonlog=True)
    first_log = next(i for i, frame in enumerate(dup_frames) if frame["type"] == 1)
    duplicate = copy.deepcopy(dup_frames[first_log + 1])
    duplicate["payload"] = b"t=999 CONFLICT\n"
    dup_frames.insert(first_log + 2, duplicate)
    dup_report = t.run_frames(dup_frames)

    # Reconnect event sidecar must not allow single-capture acceptance.
    reconnect_report = t.run_frames(
        t.build_frames(npa_body, boot_id=0x6060, start_sequence=600,
                       chunk_size=200, interleave_nonlog=True),
        events=[{"event": "capture-start", "port": "COM1"},
                {"event": "open", "port": "COM1"},
                {"event": "disconnect", "port": "COM1"},
                {"event": "open", "port": "COM1"}])

    # Plain text remains semantic-only.
    text_report = t.cb.interpret_bytes(npa_body.encode("utf-8"), source_name="r249-npa-first.txt")

    real_report = None
    if not args.skip_real and t.REAL_JSONL.is_file():
        real_report = t.capture.interpret_capture_file(t.REAL_JSONL)

    cases = {
        "real_77f_fail20": compact_report(real_report) if real_report else None,
        "npa_first": compact_report(npa_report),
        "glink_first": compact_report(glink_report),
        "cross_boot_slot_status_mix": compact_report(mixed_report),
        "missing_nonlog_frame_gap": compact_report(gap_report),
        "dropped_bytes_change_inside_block": compact_report(drop_report),
        "duplicate_sequence_conflict": compact_report(dup_report),
        "reconnect_event_sidecar": compact_report(reconnect_report),
    }
    summary = {
        "two_orders_frame_ready":
            npa_report["single_capture_ready_block_count"] == 1 and
            glink_report["single_capture_ready_block_count"] == 1,
        "real_77f_restores_fail20":
            real_report is not None and
            real_report["blocks"][0]["status"]["first_failure"] == 20 and
            real_report["acceptance_ready_block_count"] == 0 and
            real_report["blocks"][0]["source_consistency"]["source_consistent"] is True,
        "cross_boot_mix_rejected_by_source":
            mixed_report["acceptance_ready_block_count"] == 1 and
            mixed_report["single_capture_ready_block_count"] == 0 and
            mixed_report["capture_integrity"]["single_boot"] is False,
        "gap_drop_duplicate_reconnect_rejected":
            all(r["single_capture_ready_block_count"] == 0 for r in
                (gap_report, drop_report, dup_report, reconnect_report)),
        "plain_text_semantic_only":
            text_report["source_consistency_checked"] is False and
            text_report["single_capture_ready_block_count"] == 0,
        "hardware_or_rpm_authorization": False,
    }
    summary["ok"] = all(value for key, value in summary.items()
                        if key != "hardware_or_rpm_authorization" and key != "real_77f_restores_fail20") and \
                    (args.skip_real or real_report is None or summary["real_77f_restores_fail20"])
    report = {
        "schema": 1,
        "scope": "offline R2.50 UXNL1 JSONL frame-level CB-REBS provenance audit; no device operation",
        "r249_pipeline": str(pipeline_path),
        "r249_pipeline_sha256": t.capture.sha256_bytes(pipeline_path.read_bytes()),
        "cases": cases,
        "plain_text_mode": {
            "input_mode": text_report["input_mode"],
            "source_consistency_checked": text_report["source_consistency_checked"],
            "semantic_acceptance_ready_block_count": text_report["acceptance_ready_block_count"],
            "single_capture_ready_block_count": text_report["single_capture_ready_block_count"],
        },
        "summary": summary,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if summary["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
