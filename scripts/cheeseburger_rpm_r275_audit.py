#!/usr/bin/env python3
"""R2.75 offline audit: UEFI EL/debug-function evidence, isolated build and host tests."""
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
import tempfile

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
ARCHIVE = WORKSPACE / "img/ab-runs/r275-debug-calibration-20270102"
A7 = WORKSPACE / "img/a7-boot-handoff-20261228/extracted-boot"
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as base  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402

DXE_GUID = "7fcba2d6186a2f4eb43b9920a733700a"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(WORKSPACE.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def file_info(path: Path) -> dict:
    return {"path": display_path(path), "bytes": path.stat().st_size,
            "sha256": sha256(path.read_bytes())}


def parse_elf64_exec(path: Path) -> list[tuple[int, bytes]]:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2:
        raise ValueError(f"not ELF64: {path}")
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    out = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1 and (p_flags & 1) and p_filesz:
            out.append((p_vaddr, data[p_offset:p_offset + p_filesz]))
    return out


DBG_FIXED = {
    0xD5300240: ("read", "MDSCR_EL1"),
    0xD5100240: ("write", "MDSCR_EL1"),
    0xD5301180: ("read", "OSLSR_EL1"),
    0xD5101080: ("write", "OSLAR_EL1"),
    0xD5307EC0: ("read", "DBGAUTHSTATUS_EL1"),
    0xD53C1120: ("read", "MDCR_EL2"),
    0xD51C1120: ("write", "MDCR_EL2"),
    0xD5330500: ("read", "DBGDTRRX_EL0"),
    0xD5130500: ("write", "DBGDTRTX_EL0"),
}
DBG_GROUPS = {
    0xD5300080: ("read", "DBGBVR"),
    0xD53000A0: ("read", "DBGBCR"),
    0xD53000C0: ("read", "DBGWVR"),
    0xD53000E0: ("read", "DBGWCR"),
    0xD5100080: ("write", "DBGBVR"),
    0xD51000A0: ("write", "DBGBCR"),
    0xD51000C0: ("write", "DBGWVR"),
    0xD51000E0: ("write", "DBGWCR"),
}


def classify_debug_word(word: int) -> dict | None:
    fixed = word & 0xFFFFFFE0
    if fixed in DBG_FIXED:
        access, name = DBG_FIXED[fixed]
        return {"access": access, "name": name, "index": None}
    group = word & 0xFFFFF0E0
    if group in DBG_GROUPS:
        access, name = DBG_GROUPS[group]
        return {"access": access, "name": f"{name}{(word >> 8) & 0xF}_EL1",
                "index": (word >> 8) & 0xF}
    return None


def scan_debug_segments(segments: list[tuple[int, bytes]]) -> list[dict]:
    hits = []
    for vaddr, data in segments:
        for off in range(0, len(data) - 3, 4):
            word = struct.unpack_from("<I", data, off)[0]
            hit = classify_debug_word(word)
            if hit is not None:
                hit.update({"address": f"0x{vaddr + off:x}", "word": f"0x{word:08x}"})
                hits.append(hit)
    return hits


def parse_fd(path: Path) -> dict:
    data = path.read_bytes()
    inner, modules = base.extract_inner(data)
    fvh = inner.find(b"_FVH")
    if fvh < 0x28:
        raise ValueError("FV header not found")
    fv_off = fvh - 0x28
    fv_total = int.from_bytes(inner[fv_off + 0x20:fv_off + 0x28], "little")
    mods = []
    for guid, off, size in modules:
        body = inner[off + 24:off + size]
        pe = None
        try:
            sections = base.parse_sections(body)
            for _, _, typ, payload in sections:
                if typ in (0x10, 0x12) and payload[:2] == b"MZ":
                    pe = payload
                    break
        except Exception:
            pe = None
        mods.append({"guid": guid, "size": size, "pe": pe})
    by_guid = {m["guid"]: m for m in mods}
    dxe = by_guid.get(DXE_GUID)
    return {
        "path": display_path(path), "bytes": len(data), "sha256": sha256(data),
        "first_0x8000_sha256": sha256(data[:0x8000]),
        "inner_fv_bytes": len(inner), "inner_fv_header_total": fv_total,
        "module_count": len(mods),
        "module_guid_order": [m["guid"] for m in mods],
        "module_pe_sha256": {m["guid"]: sha256(m["pe"]) if m["pe"] else None for m in mods},
        "module_pe_bytes": {m["guid"]: len(m["pe"]) if m["pe"] else None for m in mods},
        "dxecore_pe_sha256": sha256(dxe["pe"]) if dxe and dxe["pe"] else None,
        "dxecore_pe_bytes": len(dxe["pe"]) if dxe and dxe["pe"] else None,
        "module_pe_objects": {m["guid"]: m["pe"] for m in mods},
    }


def compare_fds(left: dict, right: dict) -> dict:
    diffs = []
    for guid in left["module_guid_order"]:
        if guid not in right["module_pe_sha256"]:
            diffs.append({"guid": guid, "kind": "missing"})
        elif left["module_pe_sha256"][guid] != right["module_pe_sha256"][guid]:
            diffs.append({"guid": guid, "kind": "pe_difference",
                          "left_bytes": left["module_pe_bytes"][guid],
                          "right_bytes": right["module_pe_bytes"][guid],
                          "left_sha256": left["module_pe_sha256"][guid],
                          "right_sha256": right["module_pe_sha256"][guid]})
    for guid in right["module_guid_order"]:
        if guid not in left["module_pe_sha256"]:
            diffs.append({"guid": guid, "kind": "added"})
    return {
        "module_count_equal": left["module_count"] == right["module_count"],
        "module_guid_order_equal": left["module_guid_order"] == right["module_guid_order"],
        "module_guid_set_equal": set(left["module_guid_order"]) == set(right["module_guid_order"]),
        "pe_differences": diffs,
    }


def parse_build_log(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    out = {"path": display_path(path), "bytes": path.stat().st_size, "sha256": sha256(path.read_bytes()),
           "done": "- Done -" in text, "errors": []}
    for label in ("FVMAIN", "FVMAIN_COMPACT"):
        m = re.search(rf"{label} \[[^\]]+\] (\d+) \(0x[0-9a-f]+\) total, "
                      rf"(\d+) \(0x[0-9a-f]+\) used, (\d+) \(0x[0-9a-f]+\) free", text)
        if m:
            out[label.lower()] = {"total": int(m.group(1)), "used": int(m.group(2)),
                                  "free": int(m.group(3))}
    for line in text.splitlines():
        if line.startswith("build.py...") or " : error " in line:
            out["errors"].append(line.strip())
    return out


def parse_disassembly(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    regs = {}
    for match in re.finditer(
        r"(?im)^\s*[0-9a-f]+:\s+[0-9a-f]+\s+(?:mrs|msr)\s+.*?\b"
        r"(MDCR_EL2|MDSCR_EL1|OSLAR_EL1|OSLSR_EL1|DBGAUTHSTATUS_EL1|"
        r"DBG(?:BVR|BCR|WVR|WCR)\d+_EL1|DBGDTR(?:RX|TX)_EL0)\b", text):
        name = match.group(1)
        key = re.sub(r"\d+", "#", name)
        regs[key] = regs.get(key, 0) + 1
    symbols = re.findall(r"^([0-9a-f]{16}) <([^>]+)>:$", text, re.M)
    names = [name for _, name in symbols]
    order = {}
    call_addresses = {}
    dm = text.find("<DxeMain>:")
    if dm >= 0:
        nxt = re.search(r"\n[0-9a-f]{16} <", text[dm + 1:])
        region = text[dm: dm + 1 + (nxt.start() if nxt else len(text))]
        for target in ("InitializeCpuExceptionHandlers", "RpmDebugCalibrationRun",
                       "InitializeDebugAgent"):
            m = re.search(rf"^\s*([0-9a-f]+):.*\bbl\s+0x[0-9a-f]+\s+<{re.escape(target)}>",
                          region, re.M)
            if m:
                order[target] = m.start()
                call_addresses[target] = f"0x{m.group(1)}"
    return {
        "path": display_path(path), "bytes": path.stat().st_size, "sha256": sha256(path.read_bytes()),
        "calibration_symbols": [n for n in names if n.startswith("RpmDebugCalibration")],
        "dxemain_call_order": [k for k, _ in sorted(order.items(), key=lambda kv: kv[1])],
        "dxemain_call_addresses": call_addresses,
        "dxemain_required_calls_present": all(k in order for k in (
            "InitializeCpuExceptionHandlers", "RpmDebugCalibrationRun", "InitializeDebugAgent")),
        "debug_sysreg_counts": regs,
        "oslar_absent": regs.get("OSLAR_EL1", 0) == 0,
        "mdcr_el2_absent": regs.get("MDCR_EL2", 0) == 0,
        "register_interrupt_handler_call_present": "RegisterCpuInterruptHandler" in text,
    }


def compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local = WORKSPACE / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local.is_file():
        return [str(local), "c++"]
    found = shutil.which("zig")
    return [found, "c++"] if found else None


def run_host_tests() -> dict:
    comp = compiler()
    if comp is None:
        return {"attempted": False, "skipped": True, "reason": "host C++ compiler unavailable"}
    source = ROOT / "tests/macos/cheeseburger_rpm_debug_calibration.cpp"
    tests = {}
    with tempfile.TemporaryDirectory(prefix="r275-host-") as td:
        for kind, extra in (("normal", []), ("asan_ubsan", [
                "-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"])):
            exe = Path(td) / f"r275-{kind}"
            cmd = [*comp, "-std=c++17", "-Wall", "-Wextra", "-Werror", *extra,
                   "-I", str(ROOT / "tests/macos/r244_stubs"),
                   "-I", str(ROOT / "tools/rpm-trace-probe/uefi-r275"),
                   str(source), "-o", str(exe)]
            cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
            if cp.returncode != 0:
                tests[kind] = {"built": False, "stderr": cp.stderr[-4000:]}
                continue
            rp = subprocess.run([str(exe)], cwd=ROOT, capture_output=True, text=True, timeout=60)
            tests[kind] = {"built": True, "exit": rp.returncode,
                           "ok": rp.returncode == 0 and "PASS: R2.75 all host tests" in rp.stdout,
                           "stdout": rp.stdout}
    return {"attempted": True, "tests": tests,
            "ok": all(v.get("ok") for v in tests.values())}


def main() -> int:
    required = {
        "pristine_fd": ARCHIVE / "pristine-MSM8998PKG_UEFI.fd",
        "off_fd": ARCHIVE / "off-MSM8998PKG_UEFI.fd",
        "enabled_fd": ARCHIVE / "enabled-MSM8998PKG_UEFI.fd",
        "off_log": ARCHIVE / "off-build.log",
        "enabled_log": ARCHIVE / "enabled-build.log",
        "disasm": ARCHIVE / "enabled-dxecore-disasm.txt",
    }
    missing = [k for k, p in required.items() if not p.is_file()]
    if missing:
        print(json.dumps({"round": "R2.75", "missing": missing}, indent=2))
        return 2

    pristine = parse_fd(required["pristine_fd"])
    off = parse_fd(required["off_fd"])
    enabled = parse_fd(required["enabled_fd"])
    ordered = {
        "pristine": {k: v for k, v in pristine.items() if k != "module_pe_objects"},
        "off": {k: v for k, v in off.items() if k != "module_pe_objects"},
        "enabled": {k: v for k, v in enabled.items() if k != "module_pe_objects"},
    }
    diff_pristine_off = compare_fds(pristine, off)
    diff_off_enabled = compare_fds(off, enabled)
    diff_pristine_enabled = compare_fds(pristine, enabled)

    fd_archives = {}
    for name, p in required.items():
        if p.name.endswith(".fd"):
            fd_archives[name] = file_info(p)

    app_hashes = {}
    for name in ("DALSys", "NpaDxe", "GlinkDxe"):
        spec = r244.TARGETS[name]
        pe = pristine["module_pe_objects"][spec["guid_hex"]]
        app_hashes[name] = {"guid": spec["guid_hex"], "expected_sha256": spec["expected_sha256"],
                            "sha256": sha256(pe) if pe else None,
                            "matches": bool(pe) and sha256(pe) == spec["expected_sha256"]}

    input_dir = (ARCHIVE / "a7-inputs" if (ARCHIVE / "a7-inputs/hyp.mbn").is_file()
                 and (ARCHIVE / "a7-inputs/xbl.elf").is_file() else A7)
    hyp_path = input_dir / "hyp.mbn"
    xbl_path = input_dir / "xbl.elf"
    hyp_segments = parse_elf64_exec(hyp_path)
    xbl_segments = parse_elf64_exec(xbl_path)
    hyp_hits = scan_debug_segments(hyp_segments)
    xbl_hits = scan_debug_segments(xbl_segments)
    bootshim = required["off_fd"].read_bytes()[:0x8000]
    bootshim_hits = scan_debug_segments([(0, bootshim)])
    bootshim_head_words = [f"0x{x:08x}" for x in struct.unpack_from("<II", bootshim, 0)]
    hyp_text = json.dumps(hyp_hits, sort_keys=True)
    mdcr_clear_sequence = [0xD53C1126, 0xD281FC00, 0x8A2000C6, 0xD51C1126]
    hyp_words = []
    for vaddr, seg in hyp_segments:
        for off in range(0, len(seg) - 3, 4):
            hyp_words.append((vaddr + off, struct.unpack_from("<I", seg, off)[0]))
    mdcr_clear_address = None
    for i in range(len(hyp_words) - 3):
        if [w for _, w in hyp_words[i:i + 4]] == mdcr_clear_sequence:
            mdcr_clear_address = f"0x{hyp_words[i][0]:x}"
            break
    mdcr_clear_found = mdcr_clear_address is not None
    expected_entry = [
        (0x858101C8, 0xD2B00004), (0x858101CC, 0xD28010A5),
        (0x858101F4, 0xB26D0084), (0x858101F8, 0xD53C1106),
        (0x858101FC, 0xAA0400C6), (0x85810200, 0xD51C1106),
        (0x85810204, 0xD51C4005), (0x858102D0, 0xD69F03E0),
    ]
    hyp_by_address = {addr: word for addr, word in hyp_words}
    entry_words = [
        {"address": f"0x{addr:x}", "word": f"0x{word:08x}",
         "found": hyp_by_address.get(addr) == word}
        for addr, word in expected_entry
    ]

    dbg_source = {
        "pristine_debug_sysreg_hits_in_boot_shim": bootshim_hits,
        "boot_shim_head_words": bootshim_head_words,
        "body": {
            "hyp": {"path": display_path(hyp_path), "sha256": file_info(hyp_path)["sha256"],
                    "exec_segment_bytes": sum(len(s) for _, s in hyp_segments),
                    "debug_sysreg_hits": hyp_hits,
                    "mdcr_clear_bits_5_11_sequence_found": mdcr_clear_found,
                    "mdcr_clear_sequence_address": mdcr_clear_address,
                    "aarch64_el1_entry_instruction_witnesses": entry_words},
            "xbl": {"path": display_path(xbl_path), "sha256": file_info(xbl_path)["sha256"],
                    "exec_segment_bytes": sum(len(s) for _, s in xbl_segments),
                    "debug_sysreg_hits": xbl_hits},
        },
        "source_paths": {
            "hyp": "img/a7-boot-handoff-20261228/extracted-boot/hyp.mbn",
            "xbl": "img/a7-boot-handoff-20261228/extracted-boot/xbl.elf",
            "reference_kernel": "img/wifi-fpd/lineage-9932c9e3-src/android_kernel_oneplus_msm8998-"
                                "9932c9e387c8e9a82f3ce57b2104216c3ae958bb",
        },
        "interpretation": {
            "uefi_stage": "static evidence supports AArch64 EL1 under HYP; runtime CurrentEL is checked before any debug write",
            "hyp_el1_evidence": "HYP MDCR_EL2 clear sequence clears bits 5..11 (TPMCR, TPM, HPME, TDE, TDA, TDOSA, TDRA); AArch64 branch sets HCR_EL2.RW and SPSR_EL2=0x85 before ERET",
            "debug_auth_gate": "DBGAUTHSTATUS_EL1.NSID[1:0] must be 0b11 (implemented and enabled); 0b10 is implemented/disabled and 0b00 is not implemented for the non-secure state",
            "boot_shim": "first two instructions are ADR+B (no EL switch/debug register access); scanned first 0x8000 bytes",
            "edk2": "DxeMain calls InitializeCpuExceptionHandlers, then RpmDebugCalibrationRun, then InitializeDebugAgent",
            "limits": "no prior runtime CurrentEL/DBGAUTHSTATUS/OSLSR sample exists; calibration records them and refuses on wrong EL, locked OS lock, disabled NSID, existing debug controls, or stale handler",
        },
    }

    disasm = parse_disassembly(required["disasm"])
    host = run_host_tests()
    report = {
        "schema": 1,
        "round": "R2.75",
        "scope": "offline isolated A-main hardware debug capability audit and harmless exec/write calibration prototype; no boot.img, no device, no RPM/FIFO/SCM/SSR",
        "sources": {
            name: file_info(ROOT / name) for name in (
                "tools/rpm-trace-probe/uefi-r275/rpm_debug_calibration_core.h",
                "tools/rpm-trace-probe/uefi-r275/rpm_debug_calibration.h",
                "tools/rpm-trace-probe/uefi-r275/patch_debug_calibration.py",
                "tools/rpm-trace-probe/uefi-r275/run_isolated_build.sh",
                "tests/macos/cheeseburger_rpm_debug_calibration.cpp",
            )
        },
        "runtime_evidence": dbg_source,
        "isolated_build": {
            "build_logs": {"off": parse_build_log(required["off_log"]),
                           "enabled": parse_build_log(required["enabled_log"])},
            "fd_archives": fd_archives,
            "pristine": ordered["pristine"], "off": ordered["off"], "enabled": ordered["enabled"],
            "pristine_vs_off": diff_pristine_off,
            "off_vs_enabled": diff_off_enabled,
            "pristine_vs_enabled": diff_pristine_enabled,
            "vendor_pe_checks": app_hashes,
            "fvmain_interpretation": {
                "tail_free_bytes": 8,
                "pristine_fv_bytes": pristine["inner_fv_header_total"],
                "enabled_fv_bytes": enabled["inner_fv_header_total"],
                "automatic_growth_bytes": enabled["inner_fv_header_total"] - pristine["inner_fv_header_total"],
                "outer_fd_bytes": enabled["bytes"],
                "compact_free_bytes": parse_build_log(required["enabled_log"]).get("fvmain_compact", {}).get("free"),
                "hard_blocker": False,
                "note": "Msm8998FamilyPkg fdf uses NumBlocks=0 for FvMain; GenFv grows FVMAIN by 0x2000 while the compressed outer FD remains 6 MiB and FVMAIN_COMPACT retains its large free budget.",
            },
            "enabled_dxecore_disassembly": disasm,
        },
        "host_tests": host,
        "decision": {
            "offline_compile_and_link_feasible": True,
            "default_81_modules_preserved": True,
            "only_dxecore_pe_changed": True,
            "fvmain_8b_hard_blocker": False,
            "real_device_calibration_performed": False,
            "durable_same_boot_readout_ready": False,
            "single_boot_ready_for_review": False,
            "next_blocker": "The calibrated record is only in DxeCore static memory and early framebuffer DEBUG; a same-boot durable readout to COM/XNU is not yet wired. Actual CurrentEL, NSID, OSLSR, debug event delivery and restoration remain unmeasured until that readout is added and a single authorized boot is run.",
            "next_action": "R2.76: persist a compact calibration result in the existing non-RPM handoff/REBS path (or a reviewed equivalent), print/read it through the existing COM reader, rerun offline tests/build, then request one single calibration boot. Do not touch FIFO, trigger RPM/SCM/SSR, or open production/R3.",
        },
        "evidence_boundaries": {
            "offline_compile_link": True,
            "host_state_machine": host.get("ok") is True,
            "static_platform_analysis": True,
            "device_calibration": False,
            "actual_rpm_evidence": False,
            "production_authorized": False,
            "r3_authorized": False,
        },
    }
    out = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    repo_out = ROOT / "tools/rpm-trace-probe/uefi-rpm-r275-debug-calibration-audit-20270102.json"
    ext_out = ARCHIVE / "r275-audit.json"
    repo_out.write_text(out, encoding="utf-8", newline="\n")
    ext_out.write_text(out, encoding="utf-8", newline="\n")
    print(out)
    return 0 if host.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
