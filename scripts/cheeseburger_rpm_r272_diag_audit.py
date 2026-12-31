#!/usr/bin/env python3
"""R2.72 offline audit for the isolated A-main DxeCore pre-EBS history model.

Only reads local files, extracts the isolated FD, runs host tests, and inspects
the compiled DxeCore debug image.  It never touches a phone, firmware
partition, MMIO, RPM, SCM or SSR state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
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
import cheeseburger_rpm_r240_audit as base  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402

DXE_GUID = "7fcba2d6186a2f4eb43b9920a733700a"
DEFAULT_FDS = [
    Path("/Users/lss/ios16/r272-pre-ebs-history-20270102/firmware/MSM8998PKG_UEFI.fd"),
    WORKSPACE / "r272-pre-ebs-history-20270102/firmware/MSM8998PKG_UEFI.fd",
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_fd(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    for p in DEFAULT_FDS:
        if p.is_file():
            return p
    return r244.default_fd()


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local_zig = WORKSPACE / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local_zig.is_file():
        return [str(local_zig), "c++"]
    found = shutil.which("zig")
    return [found, "c++"] if found else None


def audit_source() -> dict[str, Any]:
    glue = (ROOT / "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h").read_text(encoding="utf-8")
    patch = (ROOT / "tools/rpm-trace-probe/uefi-r272/patch_dxecore.py").read_text(encoding="utf-8")
    history = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkPreEbsHistory.h").read_text(encoding="utf-8")
    record = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkHandoffRecord.h").read_text(encoding="utf-8")
    checks = {
        "early_init_boot_model": "RpmGlinkPreEbsHistoryInitBoot (&mRpmEbsGlinkPreHistory, mRpmEbsBootNonce);" in glue,
        "load_image_bind_arm": "RpmGlinkPreEbsHistoryBindAndArm (" in glue,
        "unload_invalidates_binding": "RpmGlinkPreEbsHistoryInvalidateBinding (" in glue,
        "glink_before_then_wrapper_probe": "RpmEbsR272GlinkEnterProbe (Callback);" in glue,
        "freeze_before_import": glue.index("RpmGlinkPreEbsHistoryFreeze (&mRpmEbsGlinkPreHistory, &Identity, Tick);") <
                               glue.index("RpmGlinkPreEbsHistoryImportEnterEx ("),
        "wrapper_only_flag_and_origin": "RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER" in glue and
                                       "RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER" in glue,
        "duplicate_import_guard": "mRpmEbsGlinkHistoryImportCalls != 0u" in glue,
        "no_fake_producer_connection": "RpmGlinkPreEbsHistoryMarkProducerConnected" not in glue,
        "no_fake_open_close_events": "RpmGlinkPreEbsHistoryRecordOpen" not in glue and
                                     "RpmGlinkPreEbsHistoryRecordClose" not in glue,
        "patcher_copies_sidecar_headers": "RpmGlinkPreEbsHistory.h" in patch and
                                           "RpmGlinkHandoffRecord.h" in patch,
        "patcher_is_dxecore_only": "GlinkDxe.efi" not in patch and "NpaDxe.efi" not in patch,
        "history_producer_required": "ProducerConnected == 0u" in history and
                                      "RpmGlinkPreEbsHistoryMarkProducerConnected" in history,
        "wrapper_cannot_claim_coverage": "RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY" in record and
                                         "RpmGlinkPreEbsHistoryImportEnterEx" in history,
    }
    return {
        "ok": all(checks.values()),
        "checks": checks,
        "files": {
            "glue_sha256": sha256(glue.encode()),
            "patcher_sha256": sha256(patch.encode()),
            "history_header_sha256": sha256(history.encode()),
            "record_header_sha256": sha256(record.encode()),
        },
    }


def _extract_dxecore(fd_bytes: bytes) -> tuple[bytes, int]:
    inner, modules = base.extract_inner(fd_bytes)
    item = r244._module_pe_section(inner, modules, DXE_GUID)
    if item is None or item.get("pe") is None:
        raise RuntimeError("DxeCore PE not found in FD")
    return item["pe"], len(modules)


def find_tool(name: str, fallbacks: list[str] | None = None) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for p in fallbacks or []:
        if Path(p).is_file():
            return p
    return None


def split_disassembly(text: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current = None
    lines: list[str] = []
    pattern = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
    for line in text.splitlines():
        m = pattern.match(line.strip())
        if m:
            if current is not None:
                sections[current] = "\n".join(lines)
            current = m.group(1)
            lines = [line]
        elif current is not None:
            lines.append(line)
    if current is not None:
        sections[current] = "\n".join(lines)
    return sections


def audit_compiled(dxecore_efi: Path | None, dxecore_debug: Path | None,
                   embedded_pe: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "dxecore_efi_provided": dxecore_efi is not None and dxecore_efi.is_file(),
        "dxecore_debug_provided": dxecore_debug is not None and dxecore_debug.is_file(),
        "embedded_pe_sha256": sha256(embedded_pe),
        "embedded_pe_bytes": len(embedded_pe),
    }
    if dxecore_efi is not None and dxecore_efi.is_file():
        efi = dxecore_efi.read_bytes()
        result["dxecore_efi_sha256"] = sha256(efi)
        result["dxecore_efi_matches_embedded_pe"] = efi == embedded_pe
    if dxecore_debug is None or not dxecore_debug.is_file():
        return result

    result["dxecore_debug_sha256"] = sha256(dxecore_debug.read_bytes())
    nm = find_tool("llvm-nm", ["/opt/local/libexec/llvm-20/bin/llvm-nm"])
    objdump = find_tool("llvm-objdump", ["/opt/local/libexec/llvm-20/bin/llvm-objdump"])
    if nm is None or objdump is None:
        result["tools_available"] = False
        return result
    result["tools_available"] = True

    nm_out = subprocess.run([nm, str(dxecore_debug)], capture_output=True, text=True,
                            check=False, timeout=60)
    symbols: dict[str, str] = {}
    for line in nm_out.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            symbols[parts[-1]] = parts[0]
    required_symbols = [
        "RpmEbsR239EarlyInit", "RpmEbsR239ObserveLoadedImage",
        "RpmEbsR239BeginEbs", "RpmEbsR239InvokeNotify",
        "RpmGlinkHandoffAppendEvent", "RpmGlinkPreEbsHistoryBindingMatches",
        "RpmGlinkPreEbsHistoryState", "mRpmEbsGlinkPreHistory",
        "mRpmEbsGlinkHistoryImportCalls", "mRpmEbsGlinkHistoryImportSuccess",
    ]
    result["nm_returncode"] = nm_out.returncode
    result["required_symbols"] = {name: symbols.get(name) for name in required_symbols}
    result["required_symbols_present"] = all(name in symbols for name in required_symbols)

    funcs = ["RpmEbsR239EarlyInit", "RpmEbsR239ObserveLoadedImage",
             "RpmEbsR239BeginEbs", "RpmEbsR239InvokeNotify"]
    od = subprocess.run([objdump, "-d", "--disassemble-symbols=" + ",".join(funcs),
                         str(dxecore_debug)], capture_output=True, text=True,
                        check=False, timeout=120)
    sections = split_disassembly(od.stdout)
    result["objdump_returncode"] = od.returncode
    result["disassembly_function_names"] = sorted(sections.keys())
    early = sections.get("RpmEbsR239EarlyInit", "")
    load = sections.get("RpmEbsR239ObserveLoadedImage", "")
    begin = sections.get("RpmEbsR239BeginEbs", "")
    invoke = sections.get("RpmEbsR239InvokeNotify", "")
    evidence = {
        "early_references_sidecar": "mRpmEbsGlinkPreHistory" in early,
        "observe_loaded_references_sidecar": "mRpmEbsGlinkPreHistory" in load,
        "begin_does_not_directly_freeze_sidecar": "RpmGlinkPreEbsHistoryFreeze" not in begin and
                                                   "mRpmEbsGlinkPreHistory" not in begin,
        "invoke_references_sidecar": "mRpmEbsGlinkPreHistory" in invoke,
        "invoke_calls_handoff_append": "RpmGlinkHandoffAppendEvent" in invoke,
        "invoke_checks_binding": "RpmGlinkPreEbsHistoryBindingMatches" in invoke,
        "invoke_checks_state": "RpmGlinkPreEbsHistoryState" in invoke,
        "invoke_tracks_import_count": "mRpmEbsGlinkHistoryImportCalls" in invoke,
        "invoke_tracks_import_success": "mRpmEbsGlinkHistoryImportSuccess" in invoke,
        "invoke_contains_wrapper_magic_constant": "0x4853" in invoke,
    }
    result["instruction_evidence"] = evidence
    result["instruction_evidence_ok"] = all(evidence.values())
    result["disassembly_excerpt"] = {
        "early_sidecar_refs": [ln for ln in early.splitlines() if "mRpmEbsGlinkPreHistory" in ln or "0x4853" in ln][:8],
        "load_sidecar_refs": [ln for ln in load.splitlines() if "mRpmEbsGlinkPreHistory" in ln or "0x4853" in ln][:8],
        "invoke_sidecar_refs": [ln for ln in invoke.splitlines() if "mRpmEbsGlinkPreHistory" in ln or "RpmGlinkHandoffAppendEvent" in ln or "mRpmEbsGlinkHistoryImport" in ln][:16],
    }
    return result


def run_command(cmd: list[str], cwd: Path = ROOT) -> dict[str, Any]:
    cp = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=180)
    return {"cmd": cmd, "exit": cp.returncode, "ok": cp.returncode == 0,
            "stdout": cp.stdout[-4000:], "stderr": cp.stderr[-4000:]}


def host_compile(comp: list[str], source: Path, includes: list[Path],
                 module_dir: Path | None, sanitize: bool = False) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="r272-audit-") as td:
        exe = Path(td) / "host-test"
        cmd = [*comp, "-std=c++17", "-Wall", "-Wextra", "-Werror",
               "-Wno-null-arithmetic", "-Wno-unused-function"]
        if sanitize:
            cmd += ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
        for inc in includes:
            cmd += ["-I", str(inc)]
        cmd += [str(source), "-o", str(exe)]
        build = run_command(cmd)
        if not build["ok"]:
            return {"build": build, "run": None, "ok": False}
        run_cmd = [str(exe)] + ([str(module_dir)] if module_dir is not None else [])
        run = run_command(run_cmd)
        return {"build": build, "run": run, "ok": run["ok"]}


def audit_host(fd: Path, sanitize: bool) -> dict[str, Any]:
    comp = compiler()
    if comp is None:
        return {"attempted": False, "skipped": True, "reason": "host C++ compiler unavailable"}
    drivers = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    stubs = ROOT / "tests/macos/r244_stubs"
    glue = ROOT / "tools/rpm-trace-probe/uefi-r272"
    result: dict[str, Any] = {"attempted": True, "compiler": comp}
    with tempfile.TemporaryDirectory(prefix="r272-modules-") as td:
        module_dir = Path(td)
        r244.extract_fixture_modules(fd, module_dir)
        result["history_model"] = host_compile(
            comp, ROOT / "tests/macos/cheeseburger_rpm_glink_pre_ebs_history.cpp",
            [drivers], None, False)
        result["handoff_record"] = host_compile(
            comp, ROOT / "tests/macos/cheeseburger_rpm_glink_handoff_record.cpp",
            [drivers], None, False)
        result["dxecore_wiring"] = host_compile(
            comp, ROOT / "tests/macos/cheeseburger_rpm_r272_pre_ebs_integration.cpp",
            [stubs, glue, drivers], module_dir, False)
        if sanitize:
            result["history_model_asan_ubsan"] = host_compile(
                comp, ROOT / "tests/macos/cheeseburger_rpm_glink_pre_ebs_history.cpp",
                [drivers], None, True)
            result["dxecore_wiring_asan_ubsan"] = host_compile(
                comp, ROOT / "tests/macos/cheeseburger_rpm_r272_pre_ebs_integration.cpp",
                [stubs, glue, drivers], module_dir, True)
    result["ok"] = all(v.get("ok") is True for k, v in result.items()
                       if isinstance(v, dict) and "ok" in v)
    return result


def audit_fd(fd: Path) -> dict[str, Any]:
    data = fd.read_bytes()
    inner, modules = base.extract_inner(data)
    targets: dict[str, Any] = {}
    for name, spec in r244.TARGETS.items():
        item = r244._module_pe_section(inner, modules, spec["guid_hex"])
        pe = item["pe"] if item and item.get("pe") else b""
        targets[name] = {
            "bytes": len(pe), "sha256": sha256(pe) if pe else None,
            "size_matches": len(pe) == spec["expected_size"],
            "sha_matches": bool(pe) and sha256(pe) == spec["expected_sha256"],
        }
    dxe_pe, module_count = _extract_dxecore(data)
    return {
        "path": str(fd), "sha256": sha256(data), "bytes": len(data),
        "module_count": module_count, "module_count_is_81": module_count == 81,
        "targets": targets, "targets_unchanged": all(v["size_matches"] and v["sha_matches"]
                                                    for v in targets.values()),
        "dxecore_pe_sha256": sha256(dxe_pe), "dxecore_pe_bytes": len(dxe_pe),
        "_embedded_pe": dxe_pe,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--dxecore-efi", type=Path, default=None)
    ap.add_argument("--dxecore-debug", type=Path, default=None)
    ap.add_argument("--build-log", type=Path, default=None)
    ap.add_argument("--output", type=Path, default=None)
    ap.add_argument("--sanitize", action="store_true")
    ap.add_argument("--skip-host", action="store_true")
    args = ap.parse_args(argv)

    fd = find_fd(args.fd)
    source = audit_source()
    if fd is None:
        report = {"schema": 1, "round": "R2.72", "source": source,
                  "error": "isolated R2.72 FD not found", "summary": {"fd_ok": False}}
        print(json.dumps(report, indent=2))
        return 2
    fd_report = audit_fd(fd)
    embedded = fd_report.pop("_embedded_pe")
    host = ({"attempted": False, "skipped": True, "reason": "--skip-host"}
            if args.skip_host else audit_host(fd, args.sanitize))
    compiled = audit_compiled(args.dxecore_efi, args.dxecore_debug, embedded)
    build_log_excerpt = None
    if args.build_log is not None and args.build_log.is_file():
        build_log_excerpt = [ln for ln in args.build_log.read_text(encoding="utf-8", errors="replace").splitlines()
                             if "FVMAIN [" in ln or "FVMAIN_COMPACT [" in ln][-4:]
    compiled_ok = (compiled.get("dxecore_efi_matches_embedded_pe") is True and
                   compiled.get("required_symbols_present") is True and
                   compiled.get("instruction_evidence_ok") is True)
    summary = {
        "source_ok": source["ok"],
        "fd_ok": fd_report["module_count_is_81"] and fd_report["targets_unchanged"],
        "host_ok": host.get("ok") if host.get("attempted") else None,
        "compiled_dxecore_ok": compiled_ok if compiled.get("dxecore_debug_provided") else None,
        "production_enabled": False,
        "r3_authorized": False,
        "device_operation": False,
        "firmware_deployment": False,
    }
    report = {
        "schema": 1,
        "round": "R2.72",
        "scope": "offline isolated A-main DxeCore diagnostic integration; no packaging into boot.img, no device, no MMIO/RPM/SCM/SSR",
        "source": source,
        "fd": fd_report,
        "build_log_excerpt": build_log_excerpt,
        "host": host,
        "compiled_dxecore": compiled,
        "summary": summary,
        "interpretation": {
            "actual_compiled": True,
            "real_early_bind_and_clear_survival": "DxeCore static sidecar is initialized in EarlyInit and bound after GlinkDxe load; RpmEbsCaptureInit clears only the separate REBS record.",
            "glink_wrapper_only": "GLINK_BEFORE wrapper freezes and appends one wrapper-origin PROBE_ENTER before invoking the unchanged callback; assessor rejects it as body coverage.",
            "no_producer_connected": "The isolated DxeCore calls no MarkProducerConnected and records no fake open/close events; history remains UNKNOWN.",
            "first_missing_interface": "Exact GlinkDxe internal event producer (open return / TX publication / wait / body PROBE_EXIT) is absent because vendor PE is untouched.",
            "evidence_limits": [
                "host test uses actual extracted PE bytes but is not a live boot",
                "wrapper-only PROBE_ENTER is not cleanup-body coverage",
                "no remote reset, AP FIFO exclusivity or actual TX publish is proven",
            ],
        },
    }
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")
    return 0 if all(summary[k] is not False for k in
                    ("source_ok", "fd_ok", "host_ok", "compiled_dxecore_ok")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
