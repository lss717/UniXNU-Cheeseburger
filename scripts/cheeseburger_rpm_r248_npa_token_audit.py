#!/usr/bin/env python3
"""Offline R2.48 audit: shared NPA BEFORE/AFTER token and host regressions.

Builds the actual R2.48 isolated DxeCore glue with real DALSys/NpaDxe/GlinkDxe
PE bytes, reproduces the R2.47 failure with the R2.48 probe pointed at the old
glue, and verifies the fixed normal/reverse/failure paths.  No device, firmware,
MMIO, RPM, SCM or SSR operation is performed.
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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_fd(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    candidates = [
        WORKSPACE / "img/ab-runs/r248-npa-token-20261231/firmware/MSM8998PKG_UEFI.fd",
        WORKSPACE / "img/ab-runs/r247-stack-guard-20261231/firmware/MSM8998PKG_UEFI.fd",
        Path("/Users/lss/ios16/r248-npa-token-20261231/firmware/MSM8998PKG_UEFI.fd"),
        Path("/Users/lss/ios16/r247-stack-guard-20261231/firmware/MSM8998PKG_UEFI.fd"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def audit_source(repo: Path) -> dict[str, Any]:
    glue = repo / "tools/rpm-trace-probe/uefi-r248/rpm_ebs_dxe_glue.h"
    patcher = repo / "tools/rpm-trace-probe/uefi-r248/patch_dxecore.py"
    r247 = repo / "tools/rpm-trace-probe/uefi-r247/rpm_ebs_dxe_glue.h"
    if not glue.is_file() or not patcher.is_file() or not r247.is_file():
        return {"ok": False, "missing": [str(p) for p in (glue, patcher, r247) if not p.is_file()]}
    text = glue.read_text(encoding="utf-8")
    patch_text = patcher.read_text(encoding="utf-8")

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
        "r248_glue_present": "R2.48" in text,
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
        "patcher_r248_marker": "R248_DXE_PATCH_OK" in patch_text,
    }
    # The R2.47 stack/closed fix lives in the copied glue, not in the patcher.
    checks.update({
        "stack_fix_preserved": all(t in text for t in (
            "GetHobList ()", "mRpmEbsStackRangeValid", "RPM_EBS_FAIL_STACK_RANGE")),
        "closed_fix_preserved": "mRpmEbsClosed = 1u;" in text and "mRpmEbsClosed != 0u" in text,
        "r247_control_unchanged": "RpmEbsNpaBoundary (\n  UINT32                 Stage,\n  UINT64                 Callback\n  )" in r247.read_text(encoding="utf-8"),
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
    probe = ROOT / "tests/macos/cheeseburger_rpm_r248_npa_token_probe.cpp"
    core = ROOT / "tests/macos/cheeseburger_rpm_r248_npa_token_core.cpp"
    stack = ROOT / "tests/macos/cheeseburger_rpm_r247_stack_guard_core.cpp"
    results = {
        "r247_probe_reproduces": compile_and_run(
            probe, "uefi-r247", module_dir, sanitize=sanitize,
            args=["--expect-r247-bug"], expected="ok=1 failed=1"),
        "r248_probe_fixed": compile_and_run(
            probe, "uefi-r248", module_dir, sanitize=sanitize,
            args=[], expected="ok=2 failed=0"),
        "r248_core": compile_and_run(
            core, "uefi-r248", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.48 shared NPA token"),
        # The old R2.47 fixture derives its synthetic HOB range from one
        # stack marker.  The extra R2.48 local token shifts the unoptimized
        # frame outside that synthetic range, so pin this legacy fixture at
        # -O1; the R2.48 core test exercises the production flow separately.
        "r247_stack_against_r248": compile_and_run(
            stack, "uefi-r248", module_dir, sanitize=sanitize,
            args=[], expected="PASS: R2.47 production glue HOB range/guard",
            extra_flags=[] if sanitize else ["-O1"]),
    }
    return {
        "attempted": any(v.get("attempted") for v in results.values()),
        "ok": all(v.get("ok") is True for v in results.values()),
        "sanitize": sanitize,
        "results": results,
    }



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
        "RpmEbsR239InvokeNotify", "RpmEbsNpaBoundary") if k in symbols}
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
    with tempfile.TemporaryDirectory(prefix="rpm-ebs-r248-") as td:
        module_dir = Path(td)
        extracted = r244.extract_fixture_modules(fd, module_dir)
        host = {"attempted": False, "skipped": True} if args.skip_host else run_host_suite(module_dir, False)
        asan = ({"attempted": False, "skipped": True} if (args.skip_host or not args.sanitize)
                else run_host_suite(module_dir, True))
    dxc = r244._module_pe_section(inner, modules, "7fcba2d6186a2f4eb43b9920a733700a")
    dxc_pe = dxc["pe"] if dxc and dxc.get("pe") else b""
    compiled = audit_compiled_dxecore(args.dxecore_efi, args.dxecore_debug, dxc_pe)
    summary = {
        "source_ok": source["ok"],
        "fd_ok": len(modules) == 81 and all(v["bytes"] > 0 for v in targets.values()),
        "host_ok": host.get("ok") if host.get("attempted") else None,
        "host_asan_ubsan_ok": asan.get("ok") if asan.get("attempted") else None,
        "compiled_dxecore_ok": (
            (compiled.get("dxecore_efi_matches_fd") is True and
             compiled.get("all_instruction_checks_ok") is True)
            if compiled.get("dxecore_debug_provided") else None),
        "hardware_or_rpm_authorization": False,
    }
    report = {
        "schema": 1,
        "scope": "offline R2.48 NPA shared-token fix; no device, firmware write, MMIO or RPM/SCM/SSR operation",
        "fd": {"path": str(fd), "sha256": sha256_bytes(fd_bytes), "modules": len(modules), "targets": targets},
        "extracted": extracted,
        "source": source,
        "host": host,
        "host_asan_ubsan": asan,
        "compiled_dxecore": compiled,
        "summary": summary,
    }
    print(json.dumps(report, indent=2))
    return 0 if all(summary[k] is not False for k in (
        "source_ok", "fd_ok", "host_ok", "host_asan_ubsan_ok", "compiled_dxecore_ok")) else 2


if __name__ == "__main__":
    raise SystemExit(main())
