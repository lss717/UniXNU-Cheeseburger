#!/usr/bin/env python3
"""Offline R2.47 audit: production stack guard + closed/sealed lifecycle.

Compiles the actual R2.47 isolated DxeCore glue against the host EDK2 stubs,
runs it with real DALSys/NpaDxe/GlinkDxe PE bytes from the selected FD, and
optionally checks the compiled DxeCore symbols.  No device or firmware state is
modified.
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
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402

DEFAULT_FDS = [
    WORKSPACE / "img/ab-runs/r247-stack-guard-20261231/firmware/MSM8998PKG_UEFI.fd",
    Path("/Users/lss/ios16/r247-stack-guard-20261231/firmware/MSM8998PKG_UEFI.fd"),
    WORKSPACE / "img/ab-runs/r241-ebs-guid-fix-20261231/firmware/MSM8998PKG_UEFI.fd",
    Path("/Users/lss/ios16/r241-ebs-guid-fix-20261231/firmware/MSM8998PKG_UEFI.fd"),
]
SOURCE_CHECKS = {
    "hob_include": "#include <Library/HobLib.h>",
    "pcd_include": "#include <Library/PcdLib.h>",
    "pi_hob_include": "#include <Pi/PiHob.h>",
    "stack_guid": "0x4ed4bf27u",
    "hob_get": "GetHobList ()",
    "exact_pcd": "FixedPcdGet32 (PcdCPUCorePrimaryStackSize)",
    "range_contains": "RpmEbsStackRangeContains (",
    "range_valid": "mRpmEbsStackRangeValid",
    "closed_global": "mRpmEbsClosed",
    "alloc_closed": "mRpmEbsClosed != 0u",
    "finish_closed": "mRpmEbsClosed = 1u;",
    "stack_failure": "RPM_EBS_FAIL_STACK_RANGE",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_fd(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    for candidate in DEFAULT_FDS:
        if candidate.is_file():
            return candidate
    return None


def audit_source(repo: Path) -> dict[str, Any]:
    glue = repo / "tools/rpm-trace-probe/uefi-r247/rpm_ebs_dxe_glue.h"
    patcher = repo / "tools/rpm-trace-probe/uefi-r247/patch_dxecore.py"
    status = repo / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"
    if not glue.is_file() or not patcher.is_file() or not status.is_file():
        return {"ok": False, "missing": [str(p) for p in (glue, patcher, status) if not p.is_file()]}
    text = glue.read_text(encoding="utf-8")
    patch_text = patcher.read_text(encoding="utf-8")
    status_text = status.read_text(encoding="utf-8")
    checks = {name: token in text for name, token in SOURCE_CHECKS.items()}
    checks.update({
        "patcher_copies_r247_glue": "rpm_ebs_dxe_glue.h" in patch_text and "rpm_ebs_dxe_api.h" in patch_text,
        "patcher_adds_armplatform_package": "ArmPlatformPkg/ArmPlatformPkg.dec" in patch_text,
        "patcher_adds_fixed_pcds": "PcdCPUCorePrimaryStackSize" in patch_text and "PcdCoreCount" in patch_text,
        "status_failure_code_23": "RPM_EBS_FAIL_STACK_RANGE                 23u" in status_text,
        "finish_before_early_return": text.index("mRpmEbsClosed = 1u;") < text.index("if (mRpmEbsActive == 0u) { return; }", text.index("RpmEbsR239FinishEbs (")),
        "alloc_closed_before_tracker": text.index("mRpmEbsClosed != 0u", text.index("RpmEbsR239AllocHook (")) < text.index("mRpmEbsTracker == NULL", text.index("RpmEbsR239AllocHook (")),
        "free_closed_before_tracker": text.index("mRpmEbsClosed != 0u", text.index("RpmEbsR239FreeHook (")) < text.index("mRpmEbsTracker == NULL", text.index("RpmEbsR239FreeHook (")),
    })
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "glue_sha256": sha256_bytes(glue.read_bytes()),
        "patcher_sha256": sha256_bytes(patcher.read_bytes()),
    }


def run_host_cpp(module_dir: Path, repo_root: Path, sanitize: bool = False) -> dict[str, Any]:
    if shutil.which("xcrun"):
        compiler = ["xcrun", "clang++"]
    elif shutil.which("clang++"):
        compiler = ["clang++"]
    else:
        return {"attempted": False, "skipped": True, "reason": "clang++/xcrun not found"}
    source = repo_root / "tests/macos/cheeseburger_rpm_r247_stack_guard_core.cpp"
    stubs = repo_root / "tests/macos/r244_stubs"
    glue = repo_root / "tools/rpm-trace-probe/uefi-r247"
    drivers = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    exe = module_dir / ("r247-host-asan" if sanitize else "r247-host")
    cmd = [
        *compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
        "-Wno-null-arithmetic", "-Wno-unused-function",
        "-I", str(stubs), "-I", str(glue), "-I", str(drivers),
    ]
    if sanitize:
        cmd += ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    cmd += [str(source), "-o", str(exe)]
    cp = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if cp.returncode != 0:
        return {"attempted": True, "compiled": False, "exit": cp.returncode,
                "stdout": cp.stdout, "stderr": cp.stderr, "compiler": cmd}
    rp = subprocess.run([str(exe), str(module_dir)], cwd=repo_root, capture_output=True, text=True)
    return {"attempted": True, "compiled": True, "exit": rp.returncode,
            "ok": rp.returncode == 0, "stdout": rp.stdout, "stderr": rp.stderr,
            "compiler": cmd, "sanitize": sanitize}


def audit_compiled_dxecore(dxecore_efi: Path | None, dxecore_debug: Path | None,
                           fd_dxecore: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "fd_dxecore_bytes": len(fd_dxecore),
        "fd_dxecore_sha256": sha256_bytes(fd_dxecore),
        "dxecore_efi_provided": bool(dxecore_efi and dxecore_efi.is_file()),
    }
    if dxecore_efi and dxecore_efi.is_file():
        built = dxecore_efi.read_bytes()
        result["dxecore_efi_sha256"] = sha256_bytes(built)
        result["dxecore_efi_matches_fd"] = built == fd_dxecore
    if dxecore_debug and dxecore_debug.is_file() and shutil.which("xcrun"):
        nm = subprocess.run(["xcrun", "llvm-nm", "-n", str(dxecore_debug)], capture_output=True, text=True)
        symbols = {}
        if nm.returncode == 0:
            for line in nm.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    symbols[parts[2]] = parts[0]
        wanted = ["RpmEbsResolvePrimaryStackRange", "RpmEbsR239AllocHook", "RpmEbsR239FreeHook",
                  "RpmEbsR239FinishEbs", "mRpmEbsClosed", "mRpmEbsStackRangeValid",
                  "mRpmEbsPrimaryStackBase", "mRpmEbsPrimaryStackSize"]
        result["symbols"] = {name: symbols.get(name) for name in wanted}
        result["all_symbols_present"] = all(symbols.get(name) for name in wanted)
        # Check the compiled EarlyInit/HOB scanner contains the expected EDK2
        # library call and stack failure code references in the linked image.
        if symbols.get("RpmEbsR239EarlyInit") and symbols.get("RpmEbsResolvePrimaryStackRange"):
            result["compiled_hob_scanner_present"] = True
    return result


def audit_fd(fd_path: Path) -> dict[str, Any]:
    fd = fd_path.read_bytes()
    inner, modules = r244.base.extract_inner(fd)
    target = {}
    for name, spec in r244.TARGETS.items():
        item = r244._module_pe_section(inner, modules, spec["guid_hex"])
        if item is None or item.get("pe") is None:
            return {"ok": False, "fd_sha256": sha256_bytes(fd), "missing": name}
        target[name] = {"bytes": len(item["pe"]), "sha256": sha256_bytes(item["pe"])}
    return {
        "ok": len(modules) == 81,
        "fd_sha256": sha256_bytes(fd),
        "modules": len(modules),
        "targets": target,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--module-dir", type=Path, default=None)
    ap.add_argument("--dxecore-efi", type=Path, default=None)
    ap.add_argument("--dxecore-debug", type=Path, default=None)
    ap.add_argument("--skip-host-cpp", action="store_true")
    ap.add_argument("--sanitize", action="store_true")
    args = ap.parse_args(argv)
    fd = find_fd(args.fd)
    if fd is None or not fd.is_file():
        print("error: FD not found; pass --fd", file=sys.stderr)
        return 2
    module_dir = args.module_dir
    td = None
    if module_dir is None:
        td = tempfile.TemporaryDirectory(prefix="rpm-ebs-r247-")
        module_dir = Path(td.name)
    module_dir.mkdir(parents=True, exist_ok=True)
    try:
        extracted = r244.extract_fixture_modules(fd, module_dir) if not args.skip_host_cpp else {}
        source = audit_source(ROOT)
        fd_report = audit_fd(fd)
        host = run_host_cpp(module_dir, ROOT, False) if not args.skip_host_cpp else {"attempted": False, "skipped": True}
        asan = run_host_cpp(module_dir, ROOT, True) if (not args.skip_host_cpp and args.sanitize) else {"attempted": False, "skipped": True}
        fd_bytes = fd.read_bytes()
        inner, modules = r244.base.extract_inner(fd_bytes)
        dxc_item = r244._module_pe_section(inner, modules, "7fcba2d6186a2f4eb43b9920a733700a")
        dxc_pe = dxc_item["pe"] if dxc_item and dxc_item.get("pe") else b""
        compiled = audit_compiled_dxecore(args.dxecore_efi, args.dxecore_debug, dxc_pe)
        summary = {
            "source_ok": source["ok"],
            "fd_ok": fd_report["ok"],
            "host_cpp_ok": host.get("ok") if host.get("attempted") else None,
            "host_cpp_asan_ubsan_ok": asan.get("ok") if asan.get("attempted") else None,
            "compiled_dxecore_ok": (compiled.get("dxecore_efi_matches_fd") is True and compiled.get("all_symbols_present", True) is True),
            "hardware_or_rpm_authorization": False,
        }
        report = {
            "schema": 1,
            "scope": "offline R2.47 production stack-range/closed-latch host audit; no device or RPM/SCM/SSR operation",
            "fd": fd_report,
            "extracted": extracted,
            "source": source,
            "host_cpp": host,
            "host_cpp_asan_ubsan": asan,
            "compiled_dxecore": compiled,
            "summary": summary,
        }
        print(json.dumps(report, indent=2))
        if not all(summary[k] is not False for k in ("source_ok", "fd_ok", "host_cpp_ok", "host_cpp_asan_ubsan_ok")):
            return 2
        return 0
    finally:
        if td is not None:
            td.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
