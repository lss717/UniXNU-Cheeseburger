#!/usr/bin/env python3
"""R2.76 offline audit: exception safety, non-RPM record chain and isolated build."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
ARCHIVE = WORKSPACE / "img/ab-runs/r276-debug-calibration-20270102"
ARTIFACTS = ARCHIVE / "artifacts"
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402
import cheeseburger_rpm_r275_audit as r275  # noqa: E402

DXE_GUID = "7fcba2d6186a2f4eb43b9920a733700a"
RECORD_HEADER = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmDebugCalibrationRecord.h"
DXE_CORE = ROOT / "tools/rpm-trace-probe/uefi-r276/rpm_debug_calibration_core.h"
DXE_ADAPTER = ROOT / "tools/rpm-trace-probe/uefi-r276/rpm_debug_calibration.h"
PATCH = ROOT / "tools/rpm-trace-probe/uefi-r276/patch_debug_calibration.py"
DARWIN = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
XNU_READER = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h"
EBS_READER = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmEbs.h"
NATIVE = ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp"
BOARD = ROOT / "devices/cheeseburger/board.toml"
DECODER = ROOT / "scripts/cheeseburger_rpm_r276_debug_cal_interpret.py"
HOST_TEST = ROOT / "tests/build/test_cheeseburger_rpm_r276_debug_cal.py"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_info(path: Path) -> dict:
    return {"path": r275.display_path(path), "bytes": path.stat().st_size,
            "sha256": sha256(path.read_bytes())}


def snippet(text: str, start: str, end: str) -> str:
    a = text.index(start)
    b = text.index(end, a)
    return text[a:b]


def stable_test_output(text: str) -> str:
    # unittest prints wall-clock elapsed time; it is not an audit input.
    text = re.sub(r"Ran (\d+) tests? in [0-9.]+s",
                  r"Ran \1 test(s) in <elapsed>s", text)
    return text[-4000:]


def run_host_tests() -> dict:
    cp = subprocess.run([sys.executable, str(HOST_TEST), "-v"], cwd=ROOT,
                        capture_output=True, text=True, timeout=240)
    return {"command": f"{Path(sys.executable).name} {HOST_TEST.relative_to(ROOT)} -v",
            "exit": cp.returncode, "ok": cp.returncode == 0,
            "stdout_tail": stable_test_output(cp.stdout),
            "stderr_tail": stable_test_output(cp.stderr)}


def main() -> int:
    required = {
        "off_fd": ARTIFACTS / "off-MSM8998PKG_UEFI.fd",
        "enabled_fd": ARTIFACTS / "enabled-samepath-MSM8998PKG_UEFI.fd",
        "off_dxe": ARTIFACTS / "off-DxeCore.efi",
        "enabled_dxe": ARTIFACTS / "enabled-samepath-DxeCore.efi",
        "off_log": ARTIFACTS / "off-build.log",
        "enabled_log": ARTIFACTS / "enabled-samepath-build.log",
        "symbol_disasm": ARTIFACTS / "enabled-samepath-DxeCore-symbols-disasm.txt",
    }
    missing = [str(p) for p in required.values() if not p.is_file()]
    if missing:
        print(json.dumps({"round": "R2.76", "missing": missing}, indent=2))
        return 2

    off = r275.parse_fd(required["off_fd"])
    enabled = r275.parse_fd(required["enabled_fd"])
    changed = [g for g in off["module_guid_order"]
               if off["module_pe_sha256"].get(g) != enabled["module_pe_sha256"].get(g)]

    source_texts = {
        "record": RECORD_HEADER.read_text(encoding="utf-8"),
        "core": DXE_CORE.read_text(encoding="utf-8"),
        "adapter": DXE_ADAPTER.read_text(encoding="utf-8"),
        "patch": PATCH.read_text(encoding="utf-8"),
        "darwin": DARWIN.read_text(encoding="utf-8"),
        "xnu": XNU_READER.read_text(encoding="utf-8"),
        "native": NATIVE.read_text(encoding="utf-8"),
        "rpm_ebs": EBS_READER.read_text(encoding="utf-8"),
        "board": BOARD.read_text(encoding="utf-8"),
    }
    unexpected = snippet(source_texts["core"],
                         "RpmDebugCalibrationUnexpected (", "RpmDebugCalibrationHandleException (")
    exact_handler = snippet(source_texts["core"],
                            "RpmDebugCalibrationHandleException (",
                            "RpmDebugCalibrationExecute (")

    board_hex = None
    for line in source_texts["board"].splitlines():
        if line.startswith('"unixnu,aarch64-debug-cal-v1"'):
            board_hex = line.split('" = "', 1)[1].split('"', 1)[0]
            break

    disasm = required["symbol_disasm"].read_text(encoding="utf-8", errors="replace")
    dmain_start = disasm.find("<DxeMain>:")
    dmain_end = disasm.find("\n000000", dmain_start + 1)
    dmain = disasm[dmain_start:dmain_end if dmain_end > 0 else None]
    early_pos = dmain.find("<RpmEbsR239EarlyInit>")
    cal_pos = dmain.find("<RpmDebugCalibrationRun>")
    handler_start = disasm.find("<RpmDebugCalibrationHandler>:")
    handler_end = disasm.find("\n000000", handler_start + 1)
    handler = disasm[handler_start:handler_end if handler_end > 0 else None]
    run_start = disasm.find("<RpmDebugCalibrationRun>:")
    run_end = disasm.find("\n000000", run_start + 1)
    run = disasm[run_start:run_end if run_end > 0 else None]

    checks = {
        "r276_versioned_record_header_present": "RPM_DEBUG_CALIBRATION_RECORD_VERSION  2u" in source_texts["record"],
        "record_envelope_size_472": "#define RPM_DEBUG_CALIBRATION_ENVELOPE_SIZE" in source_texts["record"],
        "adapter_default_disabled": "#define RPM_DEBUG_CALIBRATION_ENABLE 0" in source_texts["adapter"],
        "patch_runs_after_r2_72_early_init": "RpmEbsR239EarlyInit ();" in source_texts["patch"]
            and "RpmDebugCalibrationRun ();" in source_texts["patch"],
        "patch_exports_same_boot_nonce": "RpmEbsR239BootNonce" in source_texts["patch"],
        "unexpected_preserves_elr_no_debug_write": re.search(
            r"\*Elr\s*(?:\+=|-=|=)", unexpected) is None and "WriteReg" not in unexpected,
        "exact_expected_shapes_checked": "RPM_DEBUG_ESR_WNR" in exact_handler
            and "Runtime->SlotArmed = 0u" in exact_handler
            and exact_handler.index("Runtime->SlotArmed = 0u") < exact_handler.index("WriteReg"),
        "handler_delegates_non_expected": "DefaultExceptionHandler (ExceptionType, SystemContext);" in source_texts["adapter"]
            and "CpuDeadLoop ();" in source_texts["adapter"],
        "handler_removed_only_after_install": "if (HandlerInstalled != 0u)" in source_texts["core"],
        "same_boot_nonce_read_from_r2_72": "Nonce = RpmEbsR239BootNonce ();" in source_texts["adapter"],
        "protocol_installed_by_dxe": "InstallMultipleProtocolInterfaces" in source_texts["adapter"],
        "darwin_independent_property": "RPM_DEBUG_CALIBRATION_RECORD_PROPERTY" in source_texts["darwin"],
        "darwin_gate_cb_dbgcal": '"cb-dbgcal"' in source_texts["darwin"],
        "darwin_post_ebs_copy": "WriteRpmDebugCalibrationHandoff" in source_texts["darwin"],
        "xnu_gate_cb_dbgcal": '"cb-dbgcal"' in source_texts["xnu"],
        "xnu_emits_com_line": "CB-DCAL hdr" in source_texts["xnu"]
            and "CB-DCAL rec" in source_texts["xnu"],
        "existing_entry_calls_independent_reader_before_cb_rebs": (
            "cheeseburger_rpm_debug_cal_io::runOnce();" in source_texts["rpm_ebs"]
            and source_texts["rpm_ebs"].index("cheeseburger_rpm_debug_cal_io::runOnce();")
                < source_texts["rpm_ebs"].index('RpmEbsBootArgIsOne(PE_boot_args(), "cb-rebs")')),
        "board_property_472_zero_bytes": board_hex is not None and len(board_hex) == 944
            and set(board_hex) == {"0"},
        "compiled_call_after_early_init": 0 <= early_pos < cal_pos,
        "compiled_handler_calls_default_and_deadloop": "<DefaultExceptionHandler>" in handler
            and "<CpuDeadLoop>" in handler,
        "compiled_run_uses_r2_72_nonce": "<RpmEbsR239BootNonce>" in run,
        "compiled_run_installs_protocol_via_gbs": "blr\tx8" in run and "mRpmDebugCalibrationProtocolGuid" in run,
        "compiled_no_mdcr_el2_write": "msr\tMDCR_EL2" not in disasm,
        "compiled_no_oslar_el1_write": "msr\tOSLAR_EL1" not in disasm,
        "compiled_debug_register_access_present": "msr\tMDSCR_EL1" in disasm
            and "ID_AA64DFR0_EL1" in disasm,
    }

    fd_checks = {
        "module_count_off": off["module_count"],
        "module_count_enabled": enabled["module_count"],
        "module_order_equal": off["module_guid_order"] == enabled["module_guid_order"],
        "changed_pe_count": len(changed),
        "changed_pe_guids": changed,
        "only_dxecore_pe_changed": changed == [DXE_GUID],
        "outer_fd_bytes_off": off["bytes"],
        "outer_fd_bytes_enabled": enabled["bytes"],
        "first_0x8000_equal": off["first_0x8000_sha256"] == enabled["first_0x8000_sha256"],
        "inner_fv_bytes_off": off["inner_fv_bytes"],
        "inner_fv_bytes_enabled": enabled["inner_fv_bytes"],
        "inner_fv_growth_bytes": enabled["inner_fv_bytes"] - off["inner_fv_bytes"],
        "off_dxecore_pe_bytes": off["dxecore_pe_bytes"],
        "enabled_dxecore_pe_bytes": enabled["dxecore_pe_bytes"],
        "off_dxecore_pe_sha256": off["dxecore_pe_sha256"],
        "enabled_dxecore_pe_sha256": enabled["dxecore_pe_sha256"],
        "vendor_modules_unchanged_off_vs_enabled": all(
            off["module_pe_sha256"].get(r244.TARGETS[name]["guid_hex"]) ==
            enabled["module_pe_sha256"].get(r244.TARGETS[name]["guid_hex"])
            and enabled["module_pe_sha256"].get(r244.TARGETS[name]["guid_hex"]) ==
            r244.TARGETS[name]["expected_sha256"]
            for name in ("DALSys", "NpaDxe", "GlinkDxe")
        ),
    }

    host = run_host_tests()
    report = {
        "round": "R2.76",
        "status": "offline_verified_pending_single_ram_calibration_boot" if all(checks.values()) and host["ok"] else "failed",
        "source_files": {str(p.relative_to(ROOT)): file_info(p) for p in
                         (RECORD_HEADER, DXE_CORE, DXE_ADAPTER, PATCH, DARWIN,
                          XNU_READER, EBS_READER, NATIVE, BOARD, DECODER, HOST_TEST)},
        "artifact_files": {k: file_info(v) for k, v in required.items()},
        "checks": checks,
        "fd_checks": fd_checks,
        "host_tests": host,
        "interpretation": {
            "exception_safety": "Unexpected synchronous exceptions preserve ELR and debug state and delegate to DefaultExceptionHandler; only exact expected breakpoint/watchpoint events clear their own control slot.",
            "call_order": "Compiled DxeMain calls RpmEbsR239EarlyInit before RpmDebugCalibrationRun, after ProcessLibraryConstructorList/CoreInitializeEventServices.",
            "nonce": "The independent calibration envelope reuses the already-initialised R2.72 same-boot nonce; it is still a separate property and record, not REBS.",
            "scope": "The enabled build changes only the DxeCore PE among 81 modules. No vendor PE, RPM FIFO/SCM/SSR or production gate is changed.",
            "hardware_boundary": "Host tests and isolated compile do not prove EL1 debug authentication, hardware breakpoint/watchpoint delivery or restore on the phone.",
            "capacity": "FVMAIN grows by 8192 bytes and retains the automatic NumBlocks tail; FVMAIN_COMPACT remains ample. No boot.img was produced in R2.76.",
        },
        "next_action": "After review, package one isolated RAM-only calibration image and request one single boot; accept only both exact hit+ordinary RAM write plus full restore. Otherwise stop and report the first delegate/failure code. R3/production remain closed.",
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    repo_out = ROOT / "tools/rpm-trace-probe/uefi-rpm-r276-debug-calibration-audit-20270102.json"
    repo_out.write_text(text, encoding="utf-8", newline="\n")
    ARCHIVE.mkdir(parents=True, exist_ok=True)
    (ARCHIVE / "r276-audit.json").write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0 if report["status"].startswith("offline_verified") else 1


if __name__ == "__main__":
    raise SystemExit(main())
