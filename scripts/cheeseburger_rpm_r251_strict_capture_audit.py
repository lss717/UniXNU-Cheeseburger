#!/usr/bin/env python3
"""Offline R2.51 strict single-capture acceptance audit (host only)."""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TEST_MODULE_PATH = ROOT / "tests/build/test_cheeseburger_cb_rebs_capture.py"


def load_helpers():
    spec = importlib.util.spec_from_file_location("r251_capture_tests", TEST_MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def compact(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "block_count": report["block_count"],
        "acceptance_ready_block_count": report["acceptance_ready_block_count"],
        "source_consistent_block_count": report["source_consistent_block_count"],
        "single_capture_ready_block_count": report["single_capture_ready_block_count"],
        "strict_acceptance_ready_block_count": report["strict_acceptance_ready_block_count"],
        "strict_acceptance": report["strict_acceptance"],
        "capture_session_ok": report["capture_integrity"]["capture_session_ok"],
        "capture_lossless": report["capture_integrity"]["capture_lossless_during_capture"],
        "raw_frames": report["capture_integrity"]["raw_frames"],
        "events_sidecar": report["capture_integrity"]["events_sidecar"],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--skip-real", action="store_true")
    args = ap.parse_args(argv)
    t = load_helpers()
    pipeline_path = t.r249_pipeline()
    if pipeline_path is None:
        print(json.dumps({"ok": False, "error": "R2.49 pipeline artifact unavailable"}, indent=2))
        return 2
    pipeline_text = pipeline_path.read_text(encoding="utf-8")
    bodies = {
        "npa_first": t.scenario_body(pipeline_text, "npa_first"),
        "glink_first": t.scenario_body(pipeline_text, "glink_first"),
    }
    positives: dict[str, Any] = {}
    for index, (name, body) in enumerate(bodies.items()):
        frames = t.build_frames(body, boot_id=0x7100 + index, start_sequence=700,
                                chunk_size=200, interleave_nonlog=True)
        positives[name] = t.run_frames(frames, with_raw=True, events=t.STRICT_EVENTS)

    frames = t.build_frames(bodies["npa_first"], boot_id=0x7200, start_sequence=800,
                            chunk_size=200, interleave_nonlog=True)
    jsonl_only = t.run_frames(frames, with_raw=False, events=None)
    missing_raw = t.run_frames(frames, with_raw=False, events=t.STRICT_EVENTS)
    missing_events = t.run_frames(frames, with_raw=True, events=None)
    empty_events = t.run_frames(frames, with_raw=True, events=[])
    bad_events = t.run_frames(frames, with_raw=True, events=[
        {"event": "capture-start", "time": 900.0, "port": "COM1"},
        {"event": "open", "time": 950.0, "port": "COM1"},
        {"event": "disconnect", "time": 960.0, "port": "COM1"},
        {"event": "open", "time": 970.0, "port": "COM1"},
    ])
    combined = bodies["npa_first"] + "R251-EXTRA-BLOCK\n" + bodies["glink_first"]
    multiple = t.run_frames(t.build_frames(
        combined, boot_id=0x7300, start_sequence=900, chunk_size=200, interleave_nonlog=True),
        with_raw=True, events=t.STRICT_EVENTS)
    real = None if args.skip_real or not t.REAL_JSONL.is_file() else t.capture.interpret_capture_file(t.REAL_JSONL)

    # Drive the CLI once for positive strict success and once for a missing events file.
    cli_results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="r251-cli-") as temporary:
        root = Path(temporary)
        jsonl = root / "capture.log.jsonl"
        raw = root / "capture.raw"
        events = root / "capture.log.events.jsonl"
        positive_frames = t.build_frames(bodies["npa_first"], boot_id=0x7400, start_sequence=1000,
                                         chunk_size=200, interleave_nonlog=True)
        t.write_jsonl(jsonl, positive_frames)
        t.write_raw(raw, positive_frames)
        events.write_text("\n".join(json.dumps(event) for event in t.STRICT_EVENTS) + "\n",
                          encoding="utf-8")
        out = io.StringIO(); err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = t.capture.main([str(jsonl), "--raw-frames", str(raw), "--events-jsonl", str(events),
                                 "--json", "--require-strict-acceptance"])
        cli_results["positive_exit"] = rc
        cli_results["positive_stderr"] = err.getvalue()
        out = io.StringIO(); err = io.StringIO()
        missing_events_path = root / "missing.events.jsonl"
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = t.capture.main([str(jsonl), "--raw-frames", str(raw),
                                 "--events-jsonl", str(missing_events_path),
                                 "--json", "--require-strict-acceptance"])
        cli_results["missing_events_exit"] = rc
        cli_results["missing_events_stderr"] = err.getvalue()

    strict_positive = [p for p in positives.values() if p["strict_acceptance"]["ready"]]
    checks = {
        "two_orders_strict_acceptance": len(strict_positive) == 2,
        "jsonl_only_diagnostic_compatible": jsonl_only["single_capture_ready_block_count"] == 1
                                            and jsonl_only["strict_acceptance"]["ready"] is False,
        "missing_raw_rejected_strict": missing_raw["strict_acceptance"]["ready"] is False
                                       and "raw_frames_required" in missing_raw["strict_acceptance"]["reasons"],
        "missing_events_rejected_strict": missing_events["strict_acceptance"]["ready"] is False
                                          and "events_sidecar_missing" in missing_events["strict_acceptance"]["reasons"],
        "empty_events_rejected_strict": empty_events["strict_acceptance"]["ready"] is False
                                        and "events_sidecar_empty_or_invalid" in empty_events["strict_acceptance"]["reasons"],
        "reconnect_events_rejected_strict": bad_events["strict_acceptance"]["ready"] is False
                                             and "capture_reconnect_observed" in bad_events["strict_acceptance"]["reasons"],
        "multiple_reports_rejected_strict": multiple["strict_acceptance"]["ready"] is False
                                            and "multiple_cb_rebs_reports" in multiple["strict_acceptance"]["reasons"],
        "real_77f_strict_rejected": real is None or (real["strict_acceptance"]["ready"] is False
                                                    and real["acceptance_ready_block_count"] == 0
                                                    and real["capture_integrity"]["strict_events"]["ok"] is True),
        "cli_strict_exit_codes": cli_results.get("positive_exit") == 0
                                 and cli_results.get("missing_events_exit") == 2
                                 and "events_sidecar_missing" in cli_results.get("missing_events_stderr", ""),
        "hardware_or_rpm_authorization": False,
    }
    summary = {"ok": all(value for key, value in checks.items() if key != "hardware_or_rpm_authorization")}
    summary.update(checks)
    report = {
        "schema": 1,
        "scope": "offline R2.51 strict single-capture acceptance audit; no device operation",
        "r249_pipeline": str(pipeline_path),
        "r249_pipeline_sha256": t.capture.sha256_bytes(pipeline_path.read_bytes()),
        "cases": {
            "npa_first": compact(positives["npa_first"]),
            "glink_first": compact(positives["glink_first"]),
            "jsonl_only_diagnostic": compact(jsonl_only),
            "missing_raw": compact(missing_raw),
            "missing_events": compact(missing_events),
            "empty_events": compact(empty_events),
            "reconnect_events": compact(bad_events),
            "multiple_reports": compact(multiple),
            "real_77f": compact(real) if real else None,
        },
        "cli": cli_results,
        "summary": summary,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if summary["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
