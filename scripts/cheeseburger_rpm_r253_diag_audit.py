#!/usr/bin/env python3
"""Offline R2.53 audit: exact NPA allocation/sample diagnostics.

Builds the actual R2.53 isolated DxeCore glue with real DALSys/NpaDxe/GlinkDxe
PE bytes and verifies the added in-header diagnostic counters, gate-rejection
path, token/sample failure detail, and R2.48 behavior compatibility. No device,
firmware, MMIO, RPM, SCM or SSR operation is performed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r249_reader_pipeline_audit as r249  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_fd(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    candidates = [
        WORKSPACE / "img/ab-runs/r253-npa-tracker-20261231/firmware/MSM8998PKG_UEFI.fd",
        WORKSPACE / "img/ab-runs/r248-npa-token-20261231/firmware/MSM8998PKG_UEFI.fd",
        Path("/Users/lss/ios16/r253-npa-tracker-20261231/firmware/MSM8998PKG_UEFI.fd"),
        Path("/Users/lss/ios16/r248-npa-token-20261231/firmware/MSM8998PKG_UEFI.fd"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def audit_source(repo: Path) -> dict[str, Any]:
    glue = repo / "tools/rpm-trace-probe/uefi-r253/rpm_ebs_dxe_glue.h"
    patcher = repo / "tools/rpm-trace-probe/uefi-r253/patch_dxecore.py"
    r247 = repo / "tools/rpm-trace-probe/uefi-r247/rpm_ebs_dxe_glue.h"
    tracker = repo / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmAllocTracker.h"
    capture = repo / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
    required = (glue, patcher, r247, tracker, capture)
    if any(not p.is_file() for p in required):
        return {"ok": False, "missing": [str(p) for p in required if not p.is_file()]}
    text = glue.read_text(encoding="utf-8")
    patch_text = patcher.read_text(encoding="utf-8")
    tracker_text = tracker.read_text(encoding="utf-8")
    capture_text = capture.read_text(encoding="utf-8")

    def body(name: str, next_marker: str) -> str:
        start = text.index(name)
        end = text.index(next_marker, start + len(name))
        return text[start:end]

    sample = body("RpmEbsNpaSample (", "RpmEbsNpaBoundary (")
    boundary = body("RpmEbsNpaBoundary (", "RpmEbsR239InvokeNotify (")
    invoke = body("RpmEbsR239InvokeNotify (", "\n  if (Callback == (mRpmEbsImages[2].ImageBase")
    after = text[text.index("RpmEbsNpaSample ("):text.index("RpmEbsNpaBoundary (")]
    npa_branch = invoke[invoke.index("if (Callback == (mRpmEbsImages[1]"):]
    checks = {
        "r253_glue_present": "R2.53" in text,
        "boundary_accepts_token": "RPM_EBS_ALLOC_TOKEN   *Token" in boundary,
        "boundary_has_no_local_token": "RPM_EBS_ALLOC_TOKEN   Token;" not in boundary,
        "boundary_does_not_clear_token": "RpmAllocZeroMemory (&Token" not in boundary,
        "one_capture_call_only": text.count("RpmEbsAllocCaptureToken (") == 1,
        "capture_only_before_stage": "if (Stage == RPM_EBS_STAGE_NPA_BEFORE)" in sample,
        "after_context_check_before_sample": sample.index("RpmEbsNpaCurrentContextMatches (Token)") < sample.index("RpmEbsAllocSample ("),
        "after_context_check_after_sample": sample.rindex("RpmEbsNpaCurrentContextMatches (Token)") > sample.index("RpmEbsAllocSample ("),
        "context_invalid_failure_used": sample.count("RPM_EBS_FAILURE_CONTEXT_INVALID") >= 2,
        "invoke_has_one_local_token": invoke.count("RPM_EBS_ALLOC_TOKEN  NpaToken;") == 1,
        "invoke_initializes_token_once": invoke.count("RpmAllocZeroMemory (&NpaToken, sizeof (NpaToken));") == 1,
        "before_uses_shared_token": "RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_BEFORE, Callback, &NpaToken);" in invoke,
        "after_uses_shared_token": "RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_AFTER, Callback, &NpaToken);" in invoke,
        "exact_callback_once": npa_branch.count("NotifyFunction (Event, NotifyContext);") == 1,
        "token_initialized_before_callback": npa_branch.index("RpmAllocZeroMemory (&NpaToken") < npa_branch.index("NotifyFunction (Event, NotifyContext);"),
        "after_runs_after_callback": npa_branch.index("RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_AFTER") > npa_branch.index("NotifyFunction (Event, NotifyContext);"),
        "patcher_copies_glue": "rpm_ebs_dxe_glue.h" in patch_text and "rpm_ebs_dxe_api.h" in patch_text,
        "patcher_preserves_stack_fix": "PcdCPUCorePrimaryStackSize" in patch_text and "GetHobList" not in patch_text,
        "patcher_r253_marker": "R253_DXE_PATCH_OK" in patch_text,
        "default_tracker_capacity_stays_128": "#define RPM_ALLOC_TRACKER_CAPACITY            128u" in tracker_text,
        "tracker_version_2": "#define RPM_ALLOC_TRACKER_VERSION             2u" in tracker_text,
        "tracker_close_reasons_distinct": all(x in tracker_text for x in (
            "RPM_ALLOC_TRACKER_CLOSE_CAPACITY", "RPM_ALLOC_TRACKER_CLOSE_DUPLICATE",
            "RPM_ALLOC_TRACKER_CLOSE_COUNTER")),
        "tracker_reject_before_capacity": "Tracker->RecordReject++" in tracker_text,
        "tracker_live_and_peak": "Tracker->LiveCount++" in tracker_text and "Tracker->PeakLive" in tracker_text,
        "isolated_capacity_is_512": "#define RPM_ALLOC_TRACKER_CAPACITY 512u" in text,
        "tracker_diag_tail_not_overlapping_crc": "RPM_EBS_TRACKER_DIAG_REGION_SIZE" in capture_text and
            "RPM_EBS_CAPTURE_CRC_OFFSET - RPM_EBS_TRACKER_DIAG_OFFSET" in capture_text,
        "tracker_diag_88_bytes_fit_252": "RPM_EBS_TRACKER_DIAG_DATA_SIZE            88u" in capture_text and
            "RPM_EBS_CAPTURE_CRC_OFFSET - RPM_EBS_TRACKER_DIAG_OFFSET" in capture_text,
        "tracker_diag_writer_zeroes_own_data": "RpmEbsZero (Raw, RPM_EBS_TRACKER_DIAG_DATA_SIZE)" in capture_text,
        "tracker_diag_magic_checked": "RPM_EBS_TRACKER_DIAG_MAGIC" in capture_text and
            "RPM_EBS_TRACKER_DIAG_VERSION" in capture_text,
        "tracker_diag_mirrors_all_lifecycle_fields": all(x in text for x in (
            "mRpmEbsTracker->RecordReject", "mRpmEbsTracker->FreeSuccess",
            "mRpmEbsTracker->FreeUnknown", "mRpmEbsTracker->FreeDouble",
            "mRpmEbsTracker->ReuseDetected", "mRpmEbsTracker->EvictedTombstones",
            "mRpmEbsTracker->DuplicateLive", "mRpmEbsTracker->LiveCount",
            "mRpmEbsTracker->PeakLive")),
    }
    # The R2.47 stack/closed fix lives in the copied glue, not in the patcher.
    checks.update({
        "stack_fix_preserved": all(t in text for t in (
            "GetHobList ()", "mRpmEbsStackRangeValid", "RPM_EBS_FAIL_STACK_RANGE")),
        "closed_fix_preserved": "mRpmEbsClosed = 1u;" in text and "mRpmEbsClosed != 0u" in text,
        "r247_control_unchanged": "RpmEbsNpaBoundary (\n  UINT32                 Stage,\n  UINT64                 Callback\n  )" in r247.read_text(encoding="utf-8"),
        "header_diag_written_before_seal": text.index("RpmEbsR253WriteHeaderDiagnostics ();") < text.index("if (RpmEbsCaptureSeal (mRpmEbsRecord) == 0u)"),
        "tracker_diag_written_before_seal": text.index("RpmEbsR253WriteTrackerDiagnostics ();") < text.index("if (RpmEbsCaptureSeal (mRpmEbsRecord) == 0u)"),
        "capacity_512_defined_before_includes": text.index("#define RPM_ALLOC_TRACKER_CAPACITY 512u") < text.index("#include \"Hand/Handle.h\""),
        "diag_magic_written": "Diagnostics.Magic                   = RPM_EBS_DIAG_MAGIC" in text,
        "tracker_diag_magic_written": "Diagnostics.Magic              = RPM_EBS_TRACKER_DIAG_MAGIC" in text,
        "tracker_diag_close_reason": "Diagnostics.TrackerCloseReason    = mRpmEbsTracker->CloseReason" in text,
        "tracker_diag_live_count": "Diagnostics.LiveCount             = mRpmEbsTracker->LiveCount" in text,
        "tracker_diag_peak_live": "Diagnostics.PeakLive              = mRpmEbsTracker->PeakLive" in text,
        "tracker_diag_record_reject": "Diagnostics.RecordReject          = mRpmEbsTracker->RecordReject" in text,
        "tracker_diag_free_reuse": "Diagnostics.FreeSuccess           = mRpmEbsTracker->FreeSuccess" in text and "Diagnostics.ReuseDetected         = mRpmEbsTracker->ReuseDetected" in text,
        "diag_tracks_gate": "Diagnostics.GateRejects             = mRpmEbsGateRejects" in text,
        "diag_tracks_alloc_reject": "Diagnostics.AllocFirstReject        = mRpmEbsAllocFirstReject" in text,
        "diag_tracks_tracker": "Diagnostics.TrackerFailClosed     = mRpmEbsTracker->FailClosed" in text,
        "diag_tracks_npa_before": "mRpmEbsNpaBeforeTokenReason" in text and "mRpmEbsNpaBeforeSampleReason" in text,
        "diag_tracks_npa_after": "mRpmEbsNpaAfterTokenReason" in text and "mRpmEbsNpaAfterSampleReason" in text,
        "diag_alloc_candidate_counter": "mRpmEbsAllocHookCandidates++" in text and "RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_GATE)" in text,
    })
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "glue_sha256": sha256_bytes(glue.read_bytes()),
        "patcher_sha256": sha256_bytes(patcher.read_bytes()),
        "r247_glue_sha256": sha256_bytes(r247.read_bytes()),
    }


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    if shutil.which("clang++"):
        return ["clang++"]
    return None


def compile_and_run(source: Path, glue_variant: str, module_dir: Path, *, sanitize: bool,
                    args: list[str], expected: str, extra_flags: list[str] | None = None) -> dict[str, Any]:
    comp = compiler()
    if comp is None:
        return {"attempted": False, "skipped": True, "reason": "clang++/xcrun not found"}
    stubs = ROOT / "tests/macos/r244_stubs"
    glue = ROOT / "tools/rpm-trace-probe" / glue_variant
    drivers = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    label = f"{source.stem}-{glue_variant}-{'asan' if sanitize else 'plain'}"
    exe = module_dir / label
    cmd = [*comp, "-std=c++17", "-Wall", "-Wextra", "-Werror",
           "-Wno-null-arithmetic", "-Wno-unused-function",
           "-I", str(stubs), "-I", str(glue), "-I", str(drivers)]
    if sanitize:
        cmd += ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    if extra_flags:
        cmd += extra_flags
    cmd += [str(source), "-o", str(exe)]
    cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if cp.returncode != 0:
        return {"attempted": True, "compiled": False, "exit": cp.returncode,
                "cmd": cmd, "stdout": cp.stdout, "stderr": cp.stderr}
    rp = subprocess.run([str(exe), str(module_dir), *args], cwd=ROOT, capture_output=True, text=True)
    return {"attempted": True, "compiled": True, "exit": rp.returncode,
            "ok": rp.returncode == 0 and expected in rp.stdout,
            "expected": expected, "cmd": cmd, "stdout": rp.stdout, "stderr": rp.stderr,
            "sanitize": sanitize, "glue_variant": glue_variant}


def run_host_suite(module_dir: Path, sanitize: bool = False) -> dict[str, Any]:
    core253 = ROOT / "tests/macos/cheeseburger_rpm_r253_diag_core.cpp"
    tracker253 = ROOT / "tests/macos/cheeseburger_rpm_r253_tracker_core.cpp"
    tracker_repro = ROOT / "tests/macos/cheeseburger_rpm_r253_tracker_repro.cpp"
    tracker_default = ROOT / "tests/macos/cheeseburger_rpm_alloc_tracker_core.cpp"
    core252 = ROOT / "tests/macos/cheeseburger_rpm_r252_diag_core.cpp"
    core248 = ROOT / "tests/macos/cheeseburger_rpm_r248_npa_token_core.cpp"
    results = {
        "r253_diag_core": compile_and_run(
            core253, "uefi-r253", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.53 512-entry tracker"),
        "r253_tracker_512": compile_and_run(
            tracker253, "uefi-r253", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.53 isolated 512-entry tracker"),
        "default_tracker_128": compile_and_run(
            tracker_default, "uefi-r253", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.38 passive allocation tracker"),
        "legacy_128_boundary_models": compile_and_run(
            tracker_repro, "uefi-r253", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.53 legacy-128 aggregate models"),
        "r252_diag_core_compat": compile_and_run(
            core252, "uefi-r252", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.52 diagnostics"),
        "r248_core_compat": compile_and_run(
            core248, "uefi-r253", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.48 shared NPA token"),
    }
    return {
        "attempted": any(v.get("attempted") for v in results.values()),
        "ok": all(v.get("ok") is True for v in results.values()),
        "sanitize": sanitize,
        "results": results,
    }

def split_scenarios(raw_text: str) -> dict[str, str]:
    import re
    pattern = re.compile(r"^R253-SCENARIO name=(?P<name>\w+)\n(?P<body>.*?)^R253-END name=(?P=name)$", re.M | re.S)
    return {m.group("name"): m.group("body") for m in pattern.finditer(raw_text)}


def reader_diagnostics_checks(raw_text: str) -> dict[str, Any]:
    scenarios = split_scenarios(raw_text)
    required = ("npa_first", "glink_first", "before_failure",
                "realloc_same_address", "stack_range", "stress_267",
                "capacity_512", "duplicate_live")
    parsed: dict[str, Any] = {}
    for name in required:
        if name not in scenarios:
            parsed[name] = {"present": False}
            continue
        report = r249.cb.interpret_bytes(scenarios[name].encode("utf-8"),
                                         source_name=f"r253:{name}")
        block = report["blocks"][0] if report.get("blocks") else {}
        diag = block.get("diagnostics") or {}
        parsed[name] = {
            "present": bool(diag.get("present")),
            "tracker_present": bool(diag.get("tracker_present")),
            "gate": diag.get("gate"),
            "npa": diag.get("npa"),
            "tracker": diag.get("tracker"),
            "life": diag.get("life"),
            "acceptance_ready": block.get("acceptance_ready"),
            "callback_order": block.get("callback_order"),
            "allocation_verified": block.get("allocation_verified"),
            "blockers_hex": (block.get("blockers") or {}).get("hex"),
            "capture_valid": block.get("capture_valid"),
            "reasons": block.get("reasons", []),
            "contradictions": block.get("contradictions", []),
        }

    def t(name: str, key: str) -> Any:
        return (parsed.get(name, {}).get("tracker") or {}).get(key)

    def l(name: str, key: str) -> Any:
        return (parsed.get(name, {}).get("life") or {}).get(key)

    checks = {
        "all_scenarios_have_header_diag": all(parsed[name].get("present") for name in required),
        "all_scenarios_have_tracker_diag": all(parsed[name].get("tracker_present") for name in required),
        "npa_first_ready": (
            parsed["npa_first"].get("acceptance_ready") is True and
            parsed["npa_first"].get("callback_order") == "npa_before_glink" and
            parsed["npa_first"].get("allocation_verified") is True and
            t("npa_first", "tracker_capacity") == 512 and
            t("npa_first", "tracker_fail_closed") == 0 and
            t("npa_first", "tracker_live_count") == 5),
        "glink_first_ready": (
            parsed["glink_first"].get("acceptance_ready") is True and
            parsed["glink_first"].get("callback_order") == "glink_before_npa" and
            parsed["glink_first"].get("allocation_verified") is True and
            t("glink_first", "tracker_fail_closed") == 0 and
            t("glink_first", "tracker_live_count") == 5),
        "stress_267_ready": (
            parsed["stress_267"].get("acceptance_ready") is True and
            parsed["stress_267"].get("allocation_verified") is True and
            parsed["stress_267"].get("blockers_hex") == "00700000" and
            (parsed["stress_267"].get("gate") or {}).get("alloc_hook_candidates") == 267 and
            (parsed["stress_267"].get("gate") or {}).get("gate_hits") == 267 and
            t("stress_267", "tracker_fail_closed") == 0 and
            t("stress_267", "tracker_live_count") == 267 and
            t("stress_267", "tracker_peak_live") == 267 and
            l("stress_267", "tracker_alloc_success") == 267 and
            l("stress_267", "tracker_record_reject") == 0),
        "capacity_close_distinct": (
            parsed["capacity_512"].get("acceptance_ready") is False and
            t("capacity_512", "tracker_fail_closed") == 1 and
            t("capacity_512", "tracker_close_reason") == 1 and
            t("capacity_512", "tracker_live_count") == 512 and
            t("capacity_512", "tracker_peak_live") == 512 and
            l("capacity_512", "tracker_alloc_success") == 512 and
            l("capacity_512", "tracker_record_reject") == 1 and
            l("capacity_512", "tracker_duplicate_live") == 0),
        "duplicate_close_distinct": (
            parsed["duplicate_live"].get("acceptance_ready") is False and
            t("duplicate_live", "tracker_fail_closed") == 1 and
            t("duplicate_live", "tracker_close_reason") == 2 and
            t("duplicate_live", "tracker_live_count") == 5 and
            l("duplicate_live", "tracker_duplicate_live") == 1 and
            l("duplicate_live", "tracker_record_reject") == 1),
        "before_failure_exact_reasons": (
            parsed["before_failure"].get("acceptance_ready") is False and
            (parsed["before_failure"].get("npa") or {}).get("npa_before_token_reason") == 6 and
            (parsed["before_failure"].get("npa") or {}).get("npa_after_token_reason") == 6 and
            (parsed["before_failure"].get("npa") or {}).get("npa_after_sample_reason") == 16),
        "realloc_reuse_diag": (
            parsed["realloc_same_address"].get("acceptance_ready") is False and
            t("realloc_same_address", "tracker_fail_closed") == 0 and
            l("realloc_same_address", "tracker_free_success") == 1 and
            l("realloc_same_address", "tracker_reuse_detected") == 1 and
            (parsed["realloc_same_address"].get("npa") or {}).get("npa_after_sample_reason") == 17),
        "stack_range_still_diag": (
            parsed["stack_range"].get("acceptance_ready") is False and
            t("stack_range", "tracker_fail_closed") == 0 and
            t("stack_range", "tracker_live_count") == 5 and
            l("stack_range", "tracker_record_reject") == 0),
    }
    return {"checks": checks, "scenarios": parsed,
            "ok": all(checks.values())}


def run_reader_pipeline_suite(module_dir: Path, output_path: Path,
                              sanitize: bool = False) -> dict[str, Any]:
    source = ROOT / "tests/macos/cheeseburger_rpm_r253_reader_pipeline.cpp"
    host = r249.run_host_pipeline(
        module_dir, output_path, sanitize,
        pipeline_source=source, glue_variant="uefi-r253",
        stem="r253-reader-pipeline")
    if not host.get("ok"):
        return {"host": host, "ok": False}
    raw_text = output_path.read_text(encoding="utf-8")
    diag = reader_diagnostics_checks(raw_text)
    return {"host": host, "diagnostics": diag, "ok": bool(host.get("ok") and diag.get("ok"))}

def audit_compiled_dxecore(dxecore_efi: Path | None, dxecore_debug: Path | None,
                           fd_dxecore: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "fd_dxecore_bytes": len(fd_dxecore),
        "fd_dxecore_sha256": sha256_bytes(fd_dxecore),
        "dxecore_efi_provided": bool(dxecore_efi and dxecore_efi.is_file()),
        "dxecore_debug_provided": bool(dxecore_debug and dxecore_debug.is_file()),
    }
    if dxecore_efi and dxecore_efi.is_file():
        built = dxecore_efi.read_bytes()
        result["dxecore_efi_bytes"] = len(built)
        result["dxecore_efi_sha256"] = sha256_bytes(built)
        result["dxecore_efi_matches_fd"] = built == fd_dxecore
    if not (dxecore_debug and dxecore_debug.is_file() and shutil.which("xcrun")):
        return result
    nm = subprocess.run(["xcrun", "llvm-nm", "-n", str(dxecore_debug)],
                        capture_output=True, text=True)
    symbols: dict[str, int] = {}
    if nm.returncode == 0:
        for line in nm.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                try:
                    symbols[parts[2]] = int(parts[0], 16)
                except ValueError:
                    pass
    result["symbols"] = {k: hex(symbols[k]) for k in (
        "RpmEbsR239InvokeNotify", "RpmEbsNpaBoundary",
        "RpmEbsR253WriteDiagnostics", "RpmEbsR239FinishEbs") if k in symbols}
    obj = subprocess.run([
        "xcrun", "llvm-objdump", "-d", "--no-show-raw-insn",
        "--disassemble-symbols=RpmEbsR239InvokeNotify", str(dxecore_debug)
    ], capture_output=True, text=True)
    text = obj.stdout
    lines = text.splitlines()
    boundary_calls = [i for i, line in enumerate(lines)
                      if "bl" in line and "<RpmEbsNpaBoundary>" in line]
    blr = [i for i, line in enumerate(lines) if "blr" in line]
    stack_token = [i for i, line in enumerate(lines) if "add	x2, sp, #0x18" in line]
    zero_size = [i for i, line in enumerate(lines) if "cmp	x8, #0x68" in line]
    def preceded_by_token(call_line: int) -> bool:
        return any(0 <= call_line - stack_line <= 12 for stack_line in stack_token)
    checks = {
        "invoke_symbol": "RpmEbsR239InvokeNotify" in symbols,
        "boundary_symbol": "RpmEbsNpaBoundary" in symbols,
        "two_boundary_calls": len(boundary_calls) == 2,
        "callback_between_boundaries": (
            len(boundary_calls) == 2 and
            any(boundary_calls[0] < index < boundary_calls[1] for index in blr)),
        "same_stack_token_passed_twice": (
            len(boundary_calls) == 2 and len(stack_token) == 2 and
            preceded_by_token(boundary_calls[0]) and preceded_by_token(boundary_calls[1])),
        "single_0x68_token_zero_loop_before_calls": (
            len(zero_size) == 1 and len(boundary_calls) == 2 and zero_size[0] < boundary_calls[0]),
    }
    result["instruction_checks"] = checks
    result["all_instruction_checks_ok"] = all(checks.values())
    result["invoke_disassembly_excerpt"] = "\n".join(lines[:80])
    finish = subprocess.run([
        "xcrun", "llvm-objdump", "-d", "--no-show-raw-insn",
        "--disassemble-symbols=RpmEbsR239FinishEbs", str(dxecore_debug)
    ], capture_output=True, text=True)
    finish_text = finish.stdout
    # RpmEbsR253WriteDiagnostics and RpmEbsCaptureSeal are inlined in the
    # release DxeCore, so verify the compiled immediate/store sequence instead
    # of requiring named calls that LTO legitimately removes.
    diag_magic = ("#0x4944" in finish_text and
                  "#0x4741, lsl #16" in finish_text and
                  "#0x1, lsl #32" in finish_text and
                  "#0x94]" in finish_text and "#0xa0]" in finish_text)
    crc_seal = ("#0x11fc" in finish_text and "#0x2" in finish_text)
    checks["finish_inline_diag_writer"] = diag_magic
    checks["finish_inline_crc_sealer"] = crc_seal
    checks["finish_diag_before_crc"] = bool(
        diag_magic and crc_seal and
        finish_text.find("#0x4944") < finish_text.find("#0x11fc"))
    result["instruction_checks"] = checks
    result["all_instruction_checks_ok"] = all(checks.values())
    result["finish_disassembly_excerpt"] = "\n".join(finish_text.splitlines()[:80])
    return result

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--skip-host", action="store_true")
    ap.add_argument("--sanitize", action="store_true")
    ap.add_argument("--dxecore-efi", type=Path, default=None)
    ap.add_argument("--dxecore-debug", type=Path, default=None)
    args = ap.parse_args(argv)
    source = audit_source(ROOT)
    fd = find_fd(args.fd)
    if fd is None or not fd.is_file():
        print(json.dumps({"source": source, "fd": None, "error": "FD not found"}, indent=2))
        return 2
    fd_bytes = fd.read_bytes()
    inner, modules = r244.base.extract_inner(fd_bytes)
    targets = {}
    for name, spec in r244.TARGETS.items():
        item = r244._module_pe_section(inner, modules, spec["guid_hex"])
        targets[name] = {
            "bytes": len(item["pe"]) if item and item.get("pe") else 0,
            "sha256": sha256_bytes(item["pe"]) if item and item.get("pe") else None,
        }
    with tempfile.TemporaryDirectory(prefix="rpm-ebs-r253-") as td:
        module_dir = Path(td)
        extracted = r244.extract_fixture_modules(fd, module_dir)
        host = {"attempted": False, "skipped": True} if args.skip_host else run_host_suite(module_dir, False)
        asan = ({"attempted": False, "skipped": True} if (args.skip_host or not args.sanitize)
                else run_host_suite(module_dir, True))
        pipeline = ({"attempted": False, "skipped": True} if args.skip_host else
                    run_reader_pipeline_suite(module_dir, module_dir / "r253-pipeline.txt", False))
        pipeline_asan = ({"attempted": False, "skipped": True}
                         if (args.skip_host or not args.sanitize) else
                         run_reader_pipeline_suite(module_dir, module_dir / "r253-pipeline-asan.txt", True))
    dxc = r244._module_pe_section(inner, modules, "7fcba2d6186a2f4eb43b9920a733700a")
    dxc_pe = dxc["pe"] if dxc and dxc.get("pe") else b""
    compiled = audit_compiled_dxecore(args.dxecore_efi, args.dxecore_debug, dxc_pe)
    summary = {
        "source_ok": source["ok"],
        "fd_ok": len(modules) == 81 and all(v["bytes"] > 0 for v in targets.values()),
        "host_ok": host.get("ok") if host.get("attempted") else None,
        "host_asan_ubsan_ok": asan.get("ok") if asan.get("attempted") else None,
        "reader_pipeline_ok": pipeline.get("ok") if not args.skip_host else None,
        "reader_pipeline_asan_ubsan_ok": pipeline_asan.get("ok") if (args.sanitize and not args.skip_host) else None,
        "compiled_dxecore_ok": (
            (compiled.get("dxecore_efi_matches_fd") is True and
             compiled.get("all_instruction_checks_ok") is True)
            if compiled.get("dxecore_debug_provided") else None),
        "hardware_or_rpm_authorization": False,
    }
    report = {
        "schema": 1,
        "scope": "offline R2.53 NPA diagnostics; no device, firmware write, MMIO or RPM/SCM/SSR operation",
        "fd": {"path": str(fd), "sha256": sha256_bytes(fd_bytes), "modules": len(modules), "targets": targets},
        "extracted": extracted,
        "source": source,
        "host": host,
        "host_asan_ubsan": asan,
        "reader_pipeline": pipeline,
        "reader_pipeline_asan_ubsan": pipeline_asan,
        "compiled_dxecore": compiled,
        "summary": summary,
    }
    print(json.dumps(report, indent=2))
    return 0 if all(summary[k] is not False for k in (
        "source_ok", "fd_ok", "host_ok", "host_asan_ubsan_ok",
        "reader_pipeline_ok", "reader_pipeline_asan_ubsan_ok", "compiled_dxecore_ok")) else 2


if __name__ == "__main__":
    raise SystemExit(main())
