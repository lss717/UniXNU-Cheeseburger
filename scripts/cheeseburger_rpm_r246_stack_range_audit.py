#!/usr/bin/env python3
"""Offline R2.46 audit: can R2.41 obtain a trusted main-core stack range?

This review is host-only.  It inspects the pinned R2.41 firmware/source and an
optional fixed edk2-msm8998 build tree, checks the PrePi stack HOB and EBS
ordering, and compiles a controlled host fixture for the proposed range guard.
It never modifies firmware, the DxeCore build, or device state.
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
import cheeseburger_rpm_r245_alloc_hook_audit as r245  # noqa: E402

R241_FD_SHA = "aba7257009bf485589e93ad1c8086d72c2357dbc30b1f5742733a62573703bbf"
R241_DXECORE_SHA = "760ac8de339028e8d561c2a68805170b59c08f309ef54358be9c26b583d290d7"

PRIMARY_STACK_SIZE = 0x10000
SECONDARY_STACK_SIZE = 0x1000
CORE_COUNT = 8
SECONDARY_STACK_TOTAL = (CORE_COUNT - 1) * SECONDARY_STACK_SIZE  # 0x7000
TOTAL_STACK_HOB_SIZE = PRIMARY_STACK_SIZE + SECONDARY_STACK_TOTAL  # 0x17000
STACK_HOB_GUID = "4ed4bf27409242e9807d527b1d00c9bd"

EXPECTED_PREPI_PCDS = {
    "PcdCoreCount": 8,
    "PcdCPUCorePrimaryStackSize": 0x10000,
    "PcdCPUCoreSecondaryStackSize": 0x1000,
    "PcdSystemMemoryBase": 0x80000000,
    "PcdSystemMemorySize": 0xF0000000,
    "PcdSystemMemoryUefiRegionSize": 0x08000000,
    "PcdFdBaseAddress": 0xD0000000,
    "PcdFdSize": 0x00600000,
}
EXPECTED_DXECORE_PCDS = {
    "PcdCpuStackGuard": 0,
    "PcdDxeNxMemoryProtectionPolicy": 0,
    "PcdHeapGuardPageType": 0,
    "PcdHeapGuardPoolType": 0,
    "PcdImageProtectionPolicy": 2,
}
DEFAULT_EDK2_ROOTS = [
    Path("/Users/lss/ios16/r241-uefi-main-699bcf1f/edk2-msm8998-186b2512"),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_fd(path: Path | None = None) -> Path | None:
    if path is not None:
        return path
    return r245.find_fd(None)


def find_edk2_root(path: Path | None = None) -> Path | None:
    if path is not None:
        return path if path.is_dir() else None
    for candidate in DEFAULT_EDK2_ROOTS:
        if candidate.is_dir():
            return candidate
    return None


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


def _parse_autogen_values(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in text.splitlines():
        m = re.match(r"#define\s+_PCD_VALUE_([A-Za-z0-9_]+)\s+(0x[0-9A-Fa-f]+|[0-9]+)(?:U|ULL|UL)?\s*$", line.strip())
        if m:
            values[m.group(1)] = int(m.group(2), 0)
    return values


def _range_contains(base: int, size: int, address: int, length: int) -> bool:
    """Overflow-safe half-open [base, base+size) containment for [address,+length)."""
    if base < 0 or size < 0 or address < 0 or length < 0:
        return False
    if length > size or address < base:
        return False
    return address - base <= size - length


def _safe_add(left: int, right: int) -> int | None:
    if left < 0 or right < 0 or left > (1 << 64) - 1 - right:
        return None
    return left + right


def derive_primary_stack_range(
    hob_base: int,
    hob_length: int,
    mp_core: bool,
    primary_size: int = PRIMARY_STACK_SIZE,
    secondary_size: int = SECONDARY_STACK_SIZE,
    core_count: int = CORE_COUNT,
) -> dict[str, Any]:
    """Derive the BSP's active primary-stack range from the PrePi stack HOB.

    The EntryPoint always reserves primary + (CoreCount-1)*secondary.  PrePi's
    stack HOB has that exact size only on the ArmIsMpCore()==TRUE branch.  A
    non-MP HOB, any other size, unaligned base, or overflow is not trusted.
    """
    reasons: list[str] = []
    if not mp_core:
        reasons.append("ArmIsMpCore false: MP stack-HOB formula not applicable")
    if primary_size <= 0 or secondary_size <= 0 or core_count <= 0:
        reasons.append("invalid stack PCD geometry")
    secondary_total = (core_count - 1) * secondary_size if core_count > 0 else -1
    expected = primary_size + secondary_total if primary_size > 0 and secondary_total >= 0 else -1
    if hob_length != expected:
        reasons.append(f"hob_length {hob_length:#x} != expected {expected:#x}")
    if hob_base == 0 or (hob_base & 0xFFF) != 0:
        reasons.append("hob base is zero or not 4 KiB aligned")
    hob_end = _safe_add(hob_base, hob_length)
    if hob_end is None:
        reasons.append("hob base+length overflows u64")
    primary_base = _safe_add(hob_base, secondary_total) if secondary_total >= 0 else None
    primary_end = _safe_add(primary_base, primary_size) if primary_base is not None else None
    if primary_end is None or (hob_end is not None and primary_end != hob_end):
        reasons.append("primary range does not end at stack HOB end")
    valid = not reasons
    return {
        "valid": valid,
        "reasons": reasons,
        "hob_base": hob_base,
        "hob_length": hob_length,
        "hob_end": hob_end,
        "primary_base": primary_base if valid else None,
        "primary_size": primary_size if valid else None,
        "primary_end": primary_end if valid else None,
        "formula": "primary_base = hob_base + (CoreCount-1)*secondary; primary_size = PrimaryStackSize",
    }


def _has_all(text: str, needles: list[str]) -> dict[str, Any]:
    missing = [needle for needle in needles if needle not in text]
    return {"ok": not missing, "missing": missing, "checked": len(needles)}


def _ordered(text: str, needles: list[str]) -> bool:
    pos = -1
    for needle in needles:
        nxt = text.find(needle, pos + 1)
        if nxt < 0:
            return False
        pos = nxt
    return True


def _disassemble(binary: Path, start: int, stop: int) -> str | None:
    if not shutil.which("xcrun"):
        return None
    cp = subprocess.run(
        ["xcrun", "llvm-objdump", "-d", "--no-show-raw-insn",
         f"--start-address={start:#x}", f"--stop-address={stop:#x}", str(binary)],
        capture_output=True, text=True,
    )
    return cp.stdout if cp.returncode == 0 else None


def audit_edk2_tree(root: Path) -> dict[str, Any]:
    """Audit the fixed PrePi/DxeCore source and build outputs without mutation."""
    c = root / "Common/edk2"
    build = root / "workspace/Build/cheeseburger/DEBUG_CLANG38/AARCH64"
    paths = {
        "prepi_c": c / "ArmPlatformPkg/PrePi/PrePi.c",
        "entry_s": c / "ArmPlatformPkg/PrePi/AArch64/ModuleEntryPoint.S",
        "stacklib_s": c / "ArmPlatformPkg/Library/ArmPlatformStackLib/AArch64/ArmPlatformStackLib.S",
        "prepilib_c": c / "EmbeddedPkg/Library/PrePiLib/PrePiLib.c",
        "hob_c": c / "EmbeddedPkg/Library/PrePiHobLib/Hob.c",
        "gcd_c": c / "MdeModulePkg/Core/Dxe/Gcd/Gcd.c",
        "dxemain_c": c / "MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c",
        "page_c": c / "MdeModulePkg/Core/Dxe/Mem/Page.c",
        "pool_c": c / "MdeModulePkg/Core/Dxe/Mem/Pool.c",
        "memprot_c": c / "MdeModulePkg/Core/Dxe/Misc/MemoryProtection.c",
        "dxehoblib_c": c / "MdePkg/Library/DxeCoreHobLib/HobLib.c",
        "prepi_autogen": build / "ArmPlatformPkg/PrePi/PeiUniCore/DEBUG/AutoGen.h",
        "dxe_autogen": build / "MdeModulePkg/Core/Dxe/DxeMain/DEBUG/AutoGen.h",
        "prepi_debug": build / "ArmPlatformPkg/PrePi/PeiUniCore/DEBUG/ArmPlatformPrePiUniCore.debug",
        "prepi_efi": build / "ArmPlatformPkg/PrePi/PeiUniCore/DEBUG/ArmPlatformPrePiUniCore.efi",
        "dxecore_efi": build / "MdeModulePkg/Core/Dxe/DxeMain/DEBUG/DxeCore.efi",
        "dxecore_debug": build / "MdeModulePkg/Core/Dxe/DxeMain/DEBUG/DxeCore.debug",
    }
    missing = [name for name, path in paths.items() if not path.is_file()]
    if missing:
        return {"available": False, "root": str(root), "missing": missing}

    texts = {name: _read_text(path) for name, path in paths.items() if path.suffix in (".c", ".S", ".h")}
    prepi_pcds = _parse_autogen_values(texts["prepi_autogen"])
    dxe_pcds = _parse_autogen_values(texts["dxe_autogen"])
    pcd_checks = {
        **{name: {"actual": prepi_pcds.get(name), "expected": value,
                   "ok": prepi_pcds.get(name) == value}
           for name, value in EXPECTED_PREPI_PCDS.items()},
        **{name: {"actual": dxe_pcds.get(name), "expected": value,
                   "ok": dxe_pcds.get(name) == value}
           for name, value in EXPECTED_DXECORE_PCDS.items()},
    }

    prepi = texts["prepi_c"]
    entry = texts["entry_s"]
    stacklib = texts["stacklib_s"]
    prepilib = texts["prepilib_c"]
    hob = texts["hob_c"]
    gcd = texts["gcd_c"]
    dxemain = texts["dxemain_c"]
    page = texts["page_c"]
    pool = texts["pool_c"]
    memprot = texts["memprot_c"]
    dxehoblib = texts["dxehoblib_c"]

    source_checks = {
        "prepi_mp_formula_and_hob": _has_all(prepi, [
            "if (ArmIsMpCore ()) {",
            "PcdGet32 (PcdCPUCorePrimaryStackSize) +",
            "FixedPcdGet32 (PcdCoreCount) - 1",
            "FixedPcdGet32 (PcdCPUCoreSecondaryStackSize)",
            "BuildStackHob (StacksBase, StacksSize)",
        ]),
        "prepi_loads_dxecore_with_current_stack": _has_all(prepi, [
            "LoadDxeCoreFromFv (NULL, 0)",
        ]),
        "entry_reserves_primary_plus_secondary": _has_all(entry, [
            "FixedPcdGet32(PcdCPUCorePrimaryStackSize)",
            "FixedPcdGet32(PcdCPUCoreSecondaryStackSize)",
            "FixedPcdGet32(PcdCoreCount) - 1",
            "ArmPlatformStackSet",
        ]),
        "stacklib_primary_sp_at_top": _has_all(stacklib, [
            "ArmPlatformStackSetPrimary",
            "FixedPcdGet32(PcdCoreCount) - 1",
            "add   sp, x0, x3",
        ]),
        "prepilib_zero_stack_uses_current_stack": _has_all(prepilib, [
            "if (StackSize == 0)",
            "((DXE_CORE_ENTRY_POINT)(UINTN)EntryPoint)(Hob);",
            "UpdateStackHob",
            "SwitchStack",
        ]),
        "stack_hob_is_bsdata": _has_all(hob, [
            "gEfiHobMemoryAllocStackGuid",
            "Hob->AllocDescriptor.MemoryBaseAddress = BaseAddress;",
            "Hob->AllocDescriptor.MemoryLength      = Length;",
            "Hob->AllocDescriptor.MemoryType        = EfiBootServicesData;",
        ]),
        "gcd_consumes_and_relocates_hob_list": _has_all(gcd, [
            "MemoryHob->AllocDescriptor.MemoryType",
            "NewHobList = AllocateCopyPool",
            "gHobList  = NewHobList",
        ]),
        "dxecore_hoblib_returns_relocated_list": _has_all(dxehoblib, [
            "return gHobList;",
        ]),
        "earlyinit_after_gcd_and_event_services": {
            "ok": _ordered(dxemain, [
                "CoreInitializeGcdServices",
                "CoreInitializeEventServices",
                "RpmEbsR239EarlyInit ();",
            ]),
            "checked": 3,
        },
        "ebs_success_path_order": {
            "ok": _ordered(dxemain, [
                "Status = CoreTerminateMemoryMap (MapKey);",
                "if (EFI_ERROR (Status)) {",
                "gMemoryMapTerminated = TRUE;",
                "RpmEbsR239BeginEbs ();",
                "CoreNotifySignalList (&gEfiEventExitBootServicesGuid);",
                "RpmEbsR239FinishEbs ();",
            ]),
            "checked": 6,
        },
        "ebs_failure_returns_before_begin": {
            "ok": (
                "CoreNotifySignalList (&gEventExitBootServicesFailedGuid);" in dxemain
                and "return Status;" in dxemain
            ),
            "checked": 2,
        },
        "terminate_memory_map_key_check": _has_all(page, [
            "CoreTerminateMemoryMap (",
            "if (MapKey == mMemoryMapKey)",
            "Status = EFI_INVALID_PARAMETER;",
            "CoreReleaseMemoryLock ();",
        ]),
        "pool_has_no_memory_map_terminated_check": {
            "ok": "gMemoryMapTerminated" not in pool,
            "checked": 1,
            "detail": "CoreAllocatePool/CoreFreePool do not check gMemoryMapTerminated",
        },
        "pool_hook_after_successful_alloc_free": _has_all(pool, [
            "RpmEbsR239AllocHook ((UINT32)PoolType",
            "RpmEbsR239FreeHook (Buffer);",
        ]),
        "cpu_stack_guard_conditional": _has_all(memprot, [
            "if (PcdGetBool (PcdCpuStackGuard))",
            "gEfiHobMemoryAllocStackGuid",
            "StackBase = MemoryHob->AllocDescriptor.MemoryBaseAddress;",
        ]),
    }

    prepi_debug = paths["prepi_debug"]
    dxecore_efi = paths["dxecore_efi"]
    dxecore_debug = paths["dxecore_debug"]
    artifacts = {
        "prepi_debug_sha256": sha256_bytes(prepi_debug.read_bytes()),
        "prepi_efi_sha256": sha256_bytes(paths["prepi_efi"].read_bytes()),
        "dxecore_efi_sha256": sha256_bytes(dxecore_efi.read_bytes()),
        "dxecore_efi_matches_r241": sha256_bytes(dxecore_efi.read_bytes()) == R241_DXECORE_SHA,
    }

    entry_dis = _disassemble(prepi_debug, 0x1064, 0x1098)
    main_dis = _disassemble(prepi_debug, 0x1B18, 0x1B38)
    early_dis = _disassemble(dxecore_debug, 0x3E30, 0x3E80)
    hook_dis = _disassemble(dxecore_debug, 0x4B00, 0x4C20)
    disassembly = {
        "available": entry_dis is not None,
        "entry_primary_0x10000_secondary_0x7000": bool(entry_dis and "#0x10000" in entry_dis and "#0x7000" in entry_dis and "#0x1000" in entry_dis),
        "prepi_mp_length_csel_0x7000": bool(main_dis and "#0x7, lsl #12" in main_dis and "csel\tw1, w8, w9, eq" in main_dis),
        "earlyinit_stores_sp_plus_8_local": bool(early_dis and "add\tx8, sp, #0x8" in early_dis and "str\tx8" in early_dis),
        "allochook_uses_2mib_anchor_window": bool(hook_dis and ("#0x200000" in hook_dis or "#0x200, lsl #12" in hook_dis)),
    }

    expected_range = derive_primary_stack_range(
        0x16FFE9000, TOTAL_STACK_HOB_SIZE, True
    )
    return {
        "available": True,
        "root": str(root),
        "pcd_checks": pcd_checks,
        "source_checks": source_checks,
        "artifacts": artifacts,
        "disassembly": disassembly,
        "expected_stack_geometry_from_pcd": {
            "system_memory_end_inclusive": 0x16FFFFFFF,
            "stack_top_exclusive": 0x170000000,
            "hob_size": TOTAL_STACK_HOB_SIZE,
            "expected_hob_base": 0x16FFE9000,
            "expected_primary_range": expected_range,
            "note": "runtime guard must validate the actual HOB base/length; the absolute range is a cross-check, not the sole trust source",
        },
        "all_required_pcds_ok": all(item["ok"] for item in pcd_checks.values()),
        "all_source_checks_ok": all(item["ok"] for item in source_checks.values()),
    }


def audit_glue_source(path: Path) -> dict[str, Any]:
    text = _read_text(path)
    bounds_start = text.find("RpmEbsAllocStackBoundsOkay (")
    bounds_end = text.find("RpmEbsR239AllocHook (", bounds_start)
    bounds = text[bounds_start:bounds_end] if bounds_start >= 0 and bounds_end > bounds_start else ""
    hook_start = text.find("RpmEbsR239AllocHook (")
    free_start = text.find("RpmEbsR239FreeHook (", hook_start)
    free_end = text.find("RpmEbsValidateLiveImage (", free_start)
    alloc_body = text[hook_start:free_start] if hook_start >= 0 and free_start > hook_start else ""
    free_body = text[free_start:free_end] if free_start >= 0 and free_end > free_start else ""
    finish_start = text.find("RpmEbsR239FinishEbs (")
    finish_body = text[finish_start:finish_start + 2400] if finish_start >= 0 else ""

    uses_anchor_2m = "0x00200000u" in bounds and "mRpmEbsStackAnchor" in bounds
    has_hob_range = any(token in text for token in ("GetHobList", "gEfiHobMemoryAllocStackGuid", "mRpmEbsStackBase", "mRpmEbsStackSize"))
    alloc_checks_sealed = "mRpmEbsSealed" in alloc_body or "mRpmEbsStopped" in alloc_body or "mRpmEbsClosed" in alloc_body
    free_checks_sealed = "mRpmEbsSealed" in free_body or "mRpmEbsStopped" in free_body or "mRpmEbsClosed" in free_body
    finish_early_return = "if (mRpmEbsActive == 0u) { return; }" in finish_body
    finish_sets_sealed = "mRpmEbsSealed = 1u;" in finish_body

    return {
        "path": str(path),
        "uses_2mib_local_anchor_only": uses_anchor_2m,
        "has_hob_stack_range_source": has_hob_range,
        "alloc_hook_checks_closed_or_sealed": alloc_checks_sealed,
        "free_hook_checks_closed_or_sealed": free_checks_sealed,
        "finish_early_returns_when_inactive": finish_early_return,
        "finish_sets_sealed_only_on_active_success": finish_sets_sealed,
        "r241_requires_repack_for_stack_range_guard": not has_hob_range and uses_anchor_2m,
        "r241_requires_repack_for_closure": not alloc_checks_sealed or not free_checks_sealed or finish_early_return,
    }


def run_host_cpp(module_dir: Path, repo_root: Path, sanitize: bool = False) -> dict[str, Any]:
    if shutil.which("xcrun"):
        compiler = ["xcrun", "clang++"]
    elif shutil.which("clang++"):
        compiler = ["clang++"]
    else:
        return {"attempted": False, "skipped": True, "reason": "clang++/xcrun not found"}
    source = repo_root / "tests/macos/cheeseburger_rpm_r246_stack_range_core.cpp"
    stubs = repo_root / "tests/macos/r244_stubs"
    glue = repo_root / "tools/rpm-trace-probe/uefi-r241"
    drivers = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    exe = module_dir / ("r246-host-asan" if sanitize else "r246-host")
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


def build_report(fd_path: Path, edk2_root: Path | None, module_dir: Path,
                 run_cpp: bool = True, sanitize: bool = False) -> dict[str, Any]:
    compiled_full = r245.audit_compiled_pe(fd_path)
    compiled = {
        "ok": compiled_full.get("ok", False),
        "fd_sha256": compiled_full.get("fd_sha256"),
        "modules": compiled_full.get("modules", {}),
        "derived_sites": compiled_full.get("derived_sites", {}),
        "word_check_count": len(compiled_full.get("word_checks", [])),
        "branch_check_count": len(compiled_full.get("branch_checks", [])),
    }
    if run_cpp:
        r244.extract_fixture_modules(fd_path, module_dir)
    host = run_host_cpp(module_dir, ROOT, sanitize=False) if run_cpp else {
        "attempted": False, "skipped": True, "reason": "disabled"
    }
    host_asan = run_host_cpp(module_dir, ROOT, sanitize=True) if run_cpp and sanitize else {
        "attempted": False, "skipped": True, "reason": "not requested" if not sanitize else "cpp disabled"
    }
    glue_path = ROOT / "tools/rpm-trace-probe/uefi-r241/rpm_ebs_dxe_glue.h"
    glue = audit_glue_source(glue_path)
    source = audit_edk2_tree(edk2_root) if edk2_root else {
        "available": False, "reason": "no edk2 build tree supplied/found"
    }
    source_ok = source.get("all_source_checks_ok") if source.get("available") else None
    pcd_ok = source.get("all_required_pcds_ok") if source.get("available") else None
    return {
        "schema": 1,
        "scope": "offline host-only R2.46 audit; no device, firmware, image, or RPM state operation",
        "compiled_pe": compiled,
        "edk2_source_and_build": source,
        "production_glue": glue,
        "host_cpp": host,
        "host_cpp_asan_ubsan": host_asan,
        "stack_geometry_model": {
            "primary_stack_size": PRIMARY_STACK_SIZE,
            "secondary_stack_size": SECONDARY_STACK_SIZE,
            "core_count": CORE_COUNT,
            "secondary_total": SECONDARY_STACK_TOTAL,
            "total_hob_size": TOTAL_STACK_HOB_SIZE,
            "primary_offset_in_hob": SECONDARY_STACK_TOTAL,
            "primary_range_size": PRIMARY_STACK_SIZE,
            "trust_source": "runtime HOB with exact GUID/type/base/length validation; not mRpmEbsStackAnchor +/- 2MiB",
            "missing_or_mismatch_policy": "invalid range; hooks reject before any dereference",
        },
        "ebs_lifecycle": {
            "pre_ebs": "tracking stays open; failed CoreTerminateMemoryMap does not call Begin/Finish and retry keeps recording",
            "ebs_callbacks": "after CoreTerminateMemoryMap success and gMemoryMapTerminated=TRUE, CoreAllocatePool/CoreFreePool remain reachable during the wrapped EBS notification callbacks; tracking must remain open there",
            "stop_point": "proposed unconditional closed latch at entry/exit of FinishEbs after CoreNotifySignalList(EBS) returns; do not close at CoreTerminateMemoryMap success",
            "r241_gap": "FinishEbs returns early when Active==0 and sets Sealed only on success; AllocHook/FreeHook never test Active/Sealed/Closed",
        },
        "summary": {
            "compiled_pe_ok": bool(compiled["ok"]),
            "edk2_source_audit_available": bool(source.get("available")),
            "edk2_source_audit_ok": source_ok,
            "edk2_pcd_audit_ok": pcd_ok,
            "host_cpp_ok": (host.get("ok") is True) if host.get("attempted") else None,
            "host_cpp_asan_ubsan_ok": (host_asan.get("ok") is True) if host_asan.get("attempted") else None,
            "trusted_runtime_range_available_by_source_path": bool(source.get("available") and source_ok and pcd_ok),
            "r241_requires_repack": bool(glue["r241_requires_repack_for_stack_range_guard"] or glue["r241_requires_repack_for_closure"]),
            "production_authorization": False,
            "on_device_observation": "unknown; this round is offline only",
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--edk2-root", type=Path, default=None)
    ap.add_argument("--module-dir", type=Path, default=None)
    ap.add_argument("--skip-host-cpp", action="store_true")
    ap.add_argument("--sanitize", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    fd = find_fd(args.fd)
    if fd is None or not fd.is_file():
        print("error: pinned R2.41 FD not found; pass --fd", file=sys.stderr)
        return 2
    edk2_root = find_edk2_root(args.edk2_root)
    if args.module_dir is not None:
        module_dir = args.module_dir
        module_dir.mkdir(parents=True, exist_ok=True)
        cleanup = False
        td = None
    else:
        td = tempfile.TemporaryDirectory(prefix="rpm-ebs-r246-")
        module_dir = Path(td.name)
        cleanup = True
    try:
        report = build_report(fd, edk2_root, module_dir,
                              run_cpp=not args.skip_host_cpp, sanitize=args.sanitize)
    finally:
        if cleanup and td is not None:
            td.cleanup()
    print(json.dumps(report, indent=2))
    s = report["summary"]
    if not s["compiled_pe_ok"]:
        return 2
    if s["host_cpp_ok"] is False or s["host_cpp_asan_ubsan_ok"] is False:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())




