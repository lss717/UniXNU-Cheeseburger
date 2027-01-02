#!/usr/bin/env python3
"""R2.49 offline reader-pipeline audit.

Compiles the actual R2.48 DxeCore glue plus the current XNU CB-REBS reader in
a host-only harness, feeds the real record/status through DarwinBoot handoff
and the reader's actual captureSummary()/emitSummary(), then validates the
emitted CB-REBS text with the existing Python interpreter.  No device, RPM,
SCM, firmware or kernel image is touched.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_cb_rebs_interpret as cb  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r248_npa_token_audit as r248  # noqa: E402

DEFAULT_RUN_DIRS = [
    WORKSPACE / "img/ab-runs/r248-npa-token-20261231",
    Path("/Users/lss/ios16/r248-npa-token-20261231"),
]
LEGACY_LOG_CANDIDATES = [
    WORKSPACE / "img/com-reboot-77f0645f-delayed.log",
    Path("/Users/lss/ios16/img/com-reboot-77f0645f-delayed.log"),
]
READER_SOURCE = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h"
XNU_PIPELINE_SOURCE = ROOT / "tests/macos/cheeseburger_rpm_r249_reader_pipeline.cpp"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_run_dir(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_dir() else None
    return next((p for p in DEFAULT_RUN_DIRS if p.is_dir()), None)


def extract_payload_kernel(payload_path: Path, tmpdir: Path) -> bytes:
    """Extract EFI/UniXNU/Payloads/kernel.macho without touching the device."""
    try:
        from pyfatfs.PyFatFS import PyFatFS  # type: ignore

        with PyFatFS(str(payload_path), read_only=True) as fs:
            return bytes(fs.readbytes("/EFI/UniXNU/Payloads/kernel.macho"))
    except Exception:
        pass
    mcopy = shutil.which("mcopy")
    if mcopy is None:
        raise RuntimeError("cannot extract payload kernel: pyfatfs and mcopy unavailable")
    out = tmpdir / "payload-kernel.macho"
    cp = subprocess.run(
        [mcopy, "-o", "-i", str(payload_path), "::/EFI/UniXNU/Payloads/kernel.macho", str(out)],
        capture_output=True, text=True)
    if cp.returncode != 0 or not out.is_file():
        raise RuntimeError(f"mcopy failed: {cp.stderr or cp.stdout}")
    return out.read_bytes()


def source_reader_format_strings(*, include_extensions: bool = False) -> list[str]:
    source = READER_SOURCE.read_text(encoding="utf-8")
    values: list[str] = []
    for match in re.finditer(r'IOLog\("((?:[^"\\]|\\.)*)"', source):
        literal = match.group(1)
        if literal.startswith("CB-REBS "):
            literal = literal.replace("\\n", "")
            if (not include_extensions and
                    (literal.startswith("CB-REBS evx ") or
                     literal.startswith("CB-REBS glink ") or
                     literal.startswith("CB-REBS glink-w0 "))):
                continue
            values.append(literal)
    # Preserve source order, remove duplicates (none expected).
    seen: set[str] = set()
    result = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def historical_r248_format_strings() -> list[str]:
    """R2.48 reader formats, excluding optional R2.52 diagnostic extensions.

    The R2.49 audit intentionally checks frozen historical R2.48 payloads; the
    current reader may later emit additional optional lines, so old-payload
    identity must compare only the formats that existed in that payload.
    """
    return [item for item in source_reader_format_strings()
            if not item.startswith("CB-REBS diag-")]


def audit_payload_reader(payload_path: Path, payload_json: Path | None, tmpdir: Path,
                         formats_override: list[str] | None = None) -> dict[str, Any]:
    kernel = extract_payload_kernel(payload_path, tmpdir)
    formats = list(formats_override) if formats_override is not None else historical_r248_format_strings()
    encoded = [item.encode("utf-8") for item in formats]
    present = [kernel.count(item) for item in encoded]
    payload_meta = json.loads(payload_json.read_text(encoding="utf-8")) if payload_json and payload_json.is_file() else {}
    source_text = READER_SOURCE.read_text(encoding="utf-8")
    result = {
        "reader_source": str(READER_SOURCE),
        "reader_source_sha256": sha256_bytes(READER_SOURCE.read_bytes()),
        "source_has_current_efail_format": "efail=%u" in source_text,
        "payload_path": str(payload_path),
        "payload_sha256": sha256_bytes(payload_path.read_bytes()),
        "payload_kernel_sha256": sha256_bytes(kernel),
        "payload_json_kernel_sha256": payload_meta.get("payload_kernel_sha256"),
        "payload_kernel_matches_json": payload_meta.get("payload_kernel_sha256") == sha256_bytes(kernel),
        "checked_format_strings": formats,
        "format_string_occurrences": dict(zip(formats, present)),
        "all_current_format_strings_present": bool(formats) and all(count > 0 for count in present),
        "format_scope": "r248_historical_baseline" if formats_override is None else "caller_supplied",
        "all_source_format_strings_count": len(source_reader_format_strings()),
        "scope": "format-string identity only; proves the payload contains this reader's emitted formats, not device runtime behavior",
    }
    result["ok"] = bool(
        result["source_has_current_efail_format"]
        and result["payload_kernel_matches_json"]
        and result["all_current_format_strings_present"]
    )
    return result


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    if shutil.which("clang++"):
        return ["clang++"]
    return None


def run_host_pipeline(module_dir: Path, output_path: Path, sanitize: bool, *,
                      pipeline_source: Path | None = None,
                      glue_variant: str = "uefi-r248",
                      stem: str = "r249-reader-pipeline") -> dict[str, Any]:
    comp = compiler()
    if comp is None:
        return {"attempted": False, "skipped": True, "reason": "clang++/xcrun unavailable"}
    out_dir = output_path.parent
    source = pipeline_source or XNU_PIPELINE_SOURCE
    exe = out_dir / (f"{stem}-asan" if sanitize else stem)
    cmd = [
        *comp, "-std=c++17", "-Wall", "-Wextra", "-Werror",
        "-Wno-null-arithmetic", "-Wno-unused-function",
    ]
    if sanitize:
        cmd += ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    cmd += [
        "-I", str(ROOT / "tests/macos/r249_stubs"),
        "-I", str(ROOT / "tests/macos/r244_stubs"),
        "-I", str(ROOT / "tools/rpm-trace-probe" / glue_variant),
        "-I", str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
        str(source), "-o", str(exe),
    ]
    cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if cp.returncode != 0:
        return {"attempted": True, "compiled": False, "exit": cp.returncode,
                "cmd": cmd, "stdout": cp.stdout, "stderr": cp.stderr}
    rp = subprocess.run([str(exe), str(module_dir), str(output_path)],
                        cwd=ROOT, capture_output=True, text=True)
    return {"attempted": True, "compiled": True, "exit": rp.returncode,
            "ok": rp.returncode == 0 and output_path.is_file(),
            "cmd": cmd, "stdout": rp.stdout, "stderr": rp.stderr,
            "output": str(output_path), "sanitize": sanitize}


def split_scenarios(raw_text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    pattern = re.compile(r"^R249-SCENARIO name=(?P<name>\w+)\n(?P<body>.*?)^R249-END name=(?P=name)$", re.M | re.S)
    for match in pattern.finditer(raw_text):
        result[match.group("name")] = match.group("body")
    return result


def block_summary(raw: bytes, name: str) -> dict[str, Any]:
    report = cb.interpret_bytes(raw, source_name=name)
    block = report["blocks"][0] if report["blocks"] else None
    if block is None:
        return {"block_count": report["block_count"], "acceptance_ready": False}
    status = block.get("status") or {}
    return {
        "block_count": report["block_count"],
        "capture_valid": block.get("capture_valid"),
        "acceptance_ready": block.get("acceptance_ready"),
        "reasons": block.get("reasons", []),
        "contradictions": block.get("contradictions", []),
        "warnings": block.get("warnings", []),
        "callback_order": block.get("callback_order"),
        "allocation_verified": block.get("allocation_verified"),
        "blockers_hex": block.get("blockers", {}).get("hex"),
        "status_stage": status.get("stage"),
        "first_failure": status.get("first_failure"),
        "final_failure": status.get("final_failure"),
        "final_failure_known": status.get("final_failure_known"),
        "darwin_result": status.get("darwin_result"),
        "nonce": status.get("nonce_hex"),
        "events": [
            {"stage": e.get("stage"), "flags": e.get("flags"), "failure": e.get("failure")}
            for e in block.get("events", [])
        ],
    }


def add_timestamps_and_tx_split(lines: list[str], *, crlf: bool = False, standalone: bool = False) -> bytes:
    sep = "\r\n" if crlf else "\n"
    out: list[str] = []
    for index, line in enumerate(lines):
        timestamp = f"t={100000 + index * 10} "
        if standalone:
            out.append(f"tx={131000000 + index}")
            out.append(timestamp + line)
        else:
            logical = timestamp + line
            midpoint = len(logical) // 2
            out.append(logical[:midpoint] + f"tx={131000000 + index}")
            out.append(logical[midpoint:])
    return (sep.join(out) + sep).encode("utf-8")


def add_timestamps_raw_newline(lines: list[str]) -> bytes:
    out: list[str] = []
    for index, line in enumerate(lines):
        logical = f"t={100000 + index * 10} " + line
        midpoint = len(logical) // 2
        out.append(logical[:midpoint])
        out.append(logical[midpoint:])
    return ("\n".join(out) + "\n").encode("utf-8")


def analyze_host_output(raw_text: str, legacy_log: bytes | None) -> dict[str, Any]:
    scenarios = split_scenarios(raw_text)
    order = ("npa_first", "glink_first", "before_failure", "realloc_same_address", "stack_range")
    missing = [name for name in order if name not in scenarios]
    if missing:
        return {"ok": False, "missing_scenarios": missing}

    parsed = {name: block_summary(scenarios[name].encode("utf-8"), f"host:{name}") for name in order}
    checks: dict[str, bool] = {}
    checks["npa_first_ready"] = bool(
        parsed["npa_first"].get("acceptance_ready")
        and parsed["npa_first"].get("callback_order") == "npa_before_glink"
        and parsed["npa_first"].get("allocation_verified") is True
        and not parsed["npa_first"].get("reasons")
        and not parsed["npa_first"].get("contradictions")
        and not parsed["npa_first"].get("warnings"))
    checks["glink_first_ready"] = bool(
        parsed["glink_first"].get("acceptance_ready")
        and parsed["glink_first"].get("callback_order") == "glink_before_npa"
        and parsed["glink_first"].get("allocation_verified") is True
        and not parsed["glink_first"].get("reasons")
        and not parsed["glink_first"].get("contradictions")
        and not parsed["glink_first"].get("warnings"))
    checks["before_failure_not_ready"] = not bool(parsed["before_failure"].get("acceptance_ready"))
    checks["realloc_not_ready"] = not bool(parsed["realloc_same_address"].get("acceptance_ready"))
    checks["stack_range_not_ready"] = bool(
        not parsed["stack_range"].get("acceptance_ready")
        and parsed["stack_range"].get("first_failure") == 23)

    npa_lines = scenarios["npa_first"].splitlines()
    glink_lines = scenarios["glink_first"].splitlines()

    # Truncation: remove final event and also truncate that same physical line.
    # Optional summary lines (for example glink-w0) can follow the event stream,
    # so do not assume the last line in the scenario is an event.
    event_indexes = [i for i, line in enumerate(npa_lines)
                     if line.startswith("CB-REBS ev ")]
    if not event_indexes:
        return {"ok": False, "reason": "host_pipeline_has_no_event_lines"}
    final_event_index = event_indexes[-1]
    missing_lines = [line for i, line in enumerate(npa_lines)
                     if i != final_event_index]
    mid_lines = list(npa_lines)
    mid_lines[final_event_index] = mid_lines[final_event_index][:-17]
    trunc_missing = ("\n".join(missing_lines) + "\n").encode("utf-8")
    trunc_mid = ("\n".join(mid_lines) + "\n").encode("utf-8")
    trunc_missing_summary = block_summary(trunc_missing, "truncated_missing_event")
    trunc_mid_summary = block_summary(trunc_mid, "truncated_midline")
    checks["truncation_not_ready"] = bool(
        not trunc_missing_summary.get("acceptance_ready")
        and not trunc_mid_summary.get("acceptance_ready"))

    # Detectable wrong-boot form: assessed record plus zero sidecar nonce.
    zero_nonce = re.sub(r"nonce=[0-9a-fA-F]{16}", "nonce=0000000000000000", scenarios["npa_first"])
    zero_nonce_summary = block_summary(zero_nonce.encode("utf-8"), "wrong_boot_zero_nonce")
    checks["wrong_boot_zero_nonce_not_ready"] = bool(
        not zero_nonce_summary.get("acceptance_ready")
        and "sidecar_nonce_zero_with_assess" in zero_nonce_summary.get("contradictions", []))

    # Nonzero cross-boot splice: slot line from boot A, all remaining lines from
    # boot B.  The current XNU reader prints the sidecar nonce but not the record
    # header nonce, so the host parser has no observable field to compare.
    mixed_lines = [npa_lines[0]] + glink_lines[1:]
    mixed_summary = block_summary(("\n".join(mixed_lines) + "\n").encode("utf-8"), "wrong_boot_mixed_nonzero")
    nonzero_mix_unobservable = bool(
        mixed_summary.get("acceptance_ready")
        and parsed["npa_first"].get("nonce") != parsed["glink_first"].get("nonce"))

    # Real serial-layer splitting: tx markers must rejoin fragments and preserve
    # semantics; a raw newline without tx marker must not produce a ready block.
    tx_cases = {
        "tx_midline_lf": add_timestamps_and_tx_split(npa_lines),
        "tx_midline_crlf": add_timestamps_and_tx_split(npa_lines, crlf=True),
        "tx_standalone_lines": add_timestamps_and_tx_split(npa_lines, standalone=True),
    }
    tx_summaries = {name: block_summary(raw, name) for name, raw in tx_cases.items()}
    raw_newline_summary = block_summary(add_timestamps_raw_newline(npa_lines), "raw_newline_without_tx")
    checks["tx_marker_splits_preserve_ready"] = all(
        bool(item.get("acceptance_ready")) and item.get("contradictions") == []
        for item in tx_summaries.values())
    checks["raw_newline_without_tx_not_ready"] = not bool(raw_newline_summary.get("acceptance_ready"))

    legacy_result: dict[str, Any] | None = None
    if legacy_log is not None:
        legacy_report = cb.interpret_bytes(legacy_log, source_name="legacy-r240-fail20")
        legacy_block = legacy_report["blocks"][0] if legacy_report["blocks"] else {}
        legacy_result = {
            "block_count": legacy_report["block_count"],
            "acceptance_ready_block_count": legacy_report["acceptance_ready_block_count"],
            "capture_valid": legacy_block.get("capture_valid"),
            "first_failure": (legacy_block.get("status") or {}).get("first_failure"),
            "final_failure": (legacy_block.get("status") or {}).get("final_failure"),
            "final_failure_known": (legacy_block.get("status") or {}).get("final_failure_known"),
            "reasons": legacy_block.get("reasons", []),
            "warnings": legacy_block.get("warnings", []),
        }
        checks["legacy_fail20_not_ready"] = bool(
            legacy_report["acceptance_ready_block_count"] == 0
            and legacy_result["first_failure"] == 20)

    host_checks_ok = all(checks.values())
    return {
        "ok": host_checks_ok,
        "scenarios": parsed,
        "truncation": {
            "missing_final_event": trunc_missing_summary,
            "truncated_midline": trunc_mid_summary,
        },
        "wrong_boot": {
            "zero_nonce": zero_nonce_summary,
            "nonzero_mix": mixed_summary,
            "nonzero_mix_is_unobservable_with_current_reader_format": nonzero_mix_unobservable,
            "missing_record_header_nonce_in_cb_rebs": True,
            "device_side_recommendation":
                "Print gSummary.header.BootNonce on the CB-REBS slot line (or a separate boot-binding line) so the "
                "Python validator can compare record-header and sidecar nonces; current R2.48 payload cannot detect "
                "a nonzero cross-boot splice.",
        },
        "tx_transport": {
            "cases": tx_summaries,
            "raw_newline_without_tx": raw_newline_summary,
        },
        "legacy_fail20": legacy_result,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run-dir", type=Path, default=None)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--payload", type=Path, default=None)
    ap.add_argument("--legacy-log", type=Path, default=None)
    ap.add_argument("--skip-host", action="store_true")
    ap.add_argument("--sanitize", action="store_true")
    args = ap.parse_args(argv)

    run = find_run_dir(args.run_dir)
    if run is None:
        print("error: R2.48 run directory not found; pass --run-dir", file=sys.stderr)
        return 2
    fd = args.fd or (run / "firmware/MSM8998PKG_UEFI.fd")
    payload = args.payload or (run / "payload.img")
    payload_json = run / "payload.json"
    if not fd.is_file() or not payload.is_file():
        print(f"error: missing FD/payload under {run}", file=sys.stderr)
        return 2

    legacy_path = args.legacy_log
    if legacy_path is None:
        legacy_path = next((p for p in LEGACY_LOG_CANDIDATES if p.is_file()), None)

    with tempfile.TemporaryDirectory(prefix="r249-reader-") as td:
        tmpdir = Path(td)
        module_dir = tmpdir / "modules"
        module_dir.mkdir()
        extracted = r244.extract_fixture_modules(fd, module_dir)
        payload_audit = audit_payload_reader(payload, payload_json, tmpdir)
        host = {"attempted": False, "skipped": True}
        host_asan = {"attempted": False, "skipped": True}
        plain_output = tmpdir / "r249-pipeline.txt"
        asan_output = tmpdir / "r249-pipeline-asan.txt"
        if not args.skip_host:
            host = run_host_pipeline(module_dir, plain_output, False)
            if args.sanitize:
                host_asan = run_host_pipeline(module_dir, asan_output, True)
        if plain_output.is_file():
            raw_text = plain_output.read_text(encoding="utf-8")
            analysis = analyze_host_output(raw_text, legacy_path.read_bytes() if legacy_path and legacy_path.is_file() else None)
        else:
            analysis = {"ok": False, "skipped": True, "reason": "host pipeline not run"}
        asan_analysis = None
        if asan_output.is_file():
            asan_analysis = analyze_host_output(
                asan_output.read_text(encoding="utf-8"),
                legacy_path.read_bytes() if legacy_path and legacy_path.is_file() else None)
            # CRCs differ under sanitizer instrumentation; compare only semantics.
            def semantic(analysis_obj: dict[str, Any]) -> dict[str, Any]:
                out = {}
                for name, item in analysis_obj.get("scenarios", {}).items():
                    out[name] = {
                        k: item.get(k) for k in (
                            "acceptance_ready", "capture_valid", "callback_order",
                            "allocation_verified", "blockers_hex", "first_failure",
                            "final_failure", "events")
                    }
                return out
            asan_analysis["semantic_matches_plain"] = semantic(asan_analysis) == semantic(analysis)

    summary = {
        "payload_reader_ok": payload_audit["ok"],
        "host_pipeline_ok": analysis.get("ok") if not args.skip_host else None,
        "host_asan_ubsan_ok": (
            bool(host_asan.get("ok") and asan_analysis and asan_analysis.get("ok")
                 and asan_analysis.get("semantic_matches_plain"))
            if args.sanitize and not args.skip_host else None),
        "host_checks": analysis.get("checks", {}),
        "legacy_fail20_not_ready": analysis.get("checks", {}).get("legacy_fail20_not_ready")
        if legacy_path and legacy_path.is_file() else None,
        "device_side_nonzero_cross_boot_splice_is_unobservable":
            bool(analysis.get("wrong_boot", {}).get("nonzero_mix_is_unobservable_with_current_reader_format")),
        "hardware_or_rpm_authorization": False,
    }
    summary["offline_pipeline_ok"] = bool(
        summary["payload_reader_ok"]
        and (args.skip_host or summary["host_pipeline_ok"] is True)
        and (not args.sanitize or args.skip_host or summary["host_asan_ubsan_ok"] is True))
    report = {
        "schema": 1,
        "scope": "offline R2.49 production-glue -> DarwinBoot handoff -> current XNU reader -> Python validator; no device operation",
        "fd": {"path": str(fd), "sha256": sha256_bytes(fd.read_bytes())},
        "extracted": extracted,
        "payload_reader": payload_audit,
        "host_pipeline": host,
        "host_pipeline_asan_ubsan": host_asan,
        "analysis": analysis,
        "asan_analysis": asan_analysis,
        "legacy_log": ({"path": str(legacy_path), "sha256": sha256_bytes(legacy_path.read_bytes())}
                       if legacy_path and legacy_path.is_file() else None),
        "summary": summary,
    }
    print(json.dumps(report, indent=2))
    return 0 if summary["offline_pipeline_ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
