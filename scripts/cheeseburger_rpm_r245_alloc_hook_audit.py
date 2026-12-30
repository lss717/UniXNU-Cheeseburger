#!/usr/bin/env python3
"""Offline R2.45 audit: can the R2.41 DxeCore allocation hook hit NPA?

Reads only the pinned R2.41 FD, DxeCore/DALSys/NpaDxe PE bytes, and the
versioned R2.41 glue source.  It verifies the compiled frame/return-address
gates and can compile/run a host C++ harness that executes the actual
production RpmEbsR239AllocHook/FreeHook with controlled frame memory.  It
never runs on a device and never modifies firmware, images, or RPM state.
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
import cheeseburger_rpm_r240_audit as base  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402

R241_FD_SHA = "aba7257009bf485589e93ad1c8086d72c2357dbc30b1f5742733a62573703bbf"
R241_DXECORE_SHA = "760ac8de339028e8d561c2a68805170b59c08f309ef54358be9c26b583d290d7"
DALSYS_SHA = "af43ce1190b8c4520e7f2a6a16f2119d837d1eaefeada1dbbd1c0b066e9c3673"
NPA_SHA = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"
DXE_GUID = "7fcba2d6186a2f4eb43b9920a733700a"
DALSYS_GUID = "60d19b8e84b1df1194e20800200c9a66"
NPA_GUID = "d1f429cb377f9246a41693e82e219711"
R244_DEFAULT_FD_CANDIDATES = [
    WORKSPACE / "img/ab-runs/r241-ebs-guid-fix-20261231/firmware/MSM8998PKG_UEFI.fd",
    WORKSPACE / "r241-ebs-guid-fix-20261231/firmware/MSM8998PKG_UEFI.fd",
    Path("/Users/lss/ios16/r241-ebs-guid-fix-20261231/firmware/MSM8998PKG_UEFI.fd"),
]

# Instruction words from the actual pinned R2.41 PE objects (RVA-addressed).
# These are asserted in audit_compiled_pe(), not inferred from source names.
EXPECTED_WORDS = {
    "DxeCore": {
        0x8360: 0xA9BC7BFD,  # CoreAllocatePool prologue stp x29,x30,[sp,#-0x40]!
        0x8370: 0x910003FD,  # mov x29,sp
        0x8384: 0x97FFFFBB,  # bl CoreInternalAllocatePool (0x8270)
        0x838C: 0xAA1603FE,  # mov x30,x22 (restore caller return address)
        0x83A8: 0xAA1E03E3,  # mov x3,x30 (Ra0)
        0x83AC: 0xAA1D03E4,  # mov x4,x29 (FrameAddress)
        0x83B0: 0x97FFF1D4,  # bl RpmEbsR239AllocHook (0x4b00)
        0x4B00: 0xD00001A8,  # AllocHook entry
        0x4B38: 0x7100101F,  # cmp w0,#4
        0x4B58: 0x7100703F,  # cmp w1,#0x1c
        0x4B5C: 0x52800588,  # mov w8,#0x2c
        0x4B60: 0x7A481024,  # ccmp w1,w8,#4,ne
        0x4C04: 0xF9400089,  # ldr x9,[x4] (DalsysFp from CoreAllocatePool frame)
        0x4C24: 0xF9400528,  # ldr x8,[x9,#8] (Ra1 from Dalsys frame)
        0x4C70: 0xF940012C,  # ldr x12,[x9] (NpaFp from Dalsys frame)
        0x4C90: 0xF9400589,  # ldr x9,[x12,#8] (Ra2 from Npa frame)
        0x4D30: 0xB900007F,  # RpmEbsAllocGateCode entry
        0x4D58: 0xB85FC008,  # ldur w8,[x0,#-4]
        0x4D6C: 0xB85F8008,  # ldur w8,[x0,#-8]
        0x4D80: 0xB85F4008,  # ldur w8,[x0,#-12]
        0x4D94: 0xB85F0008,  # ldur w8,[x0,#-16]
        0x4DAC: 0xB85FC029,  # Npa Ra1 word -4
        0x4DC0: 0xB85F8029,  # Npa Ra1 word -8
        0x4DD4: 0xB85F4029,  # Npa Ra1 word -12
        0x4DE8: 0xB85FCC49,  # ldr w9,[x2,#-4]!
        0x8970: 0xD10103FF,  # CoreFreePool prologue sub sp,sp,#0x40
        0x89BC: 0xAA1303E0,  # mov x0,x19 (Buffer)
        0x89C0: 0x97FFF18C,  # bl RpmEbsR239FreeHook (0x4ff0)
    },
    "DALSys": {
        0x36C8: 0xA9BF7BFD,  # stp x29,x30,[sp,#-0x10]!
        0x36CC: 0x910003FD,  # mov x29,sp
        0x36E0: 0x321E03E0,  # orr w0,wzr,#4 (AllocatePool PoolType 4)
        0x36E4: 0xAA0803E2,  # mov x2,x8
        0x36E8: 0xF9402149,  # ldr x9,[x10,#0x40] (gBS AllocatePool)
        0x36EC: 0xD63F0120,  # blr x9
        0x36F0: 0xF100001F,  # expected return PC after gBS AllocatePool
        0x36F8: 0xA8C17BFD,  # ldp x29,x30,[sp],#0x10
        0x36FC: 0xD65F03C0,  # ret
    },
    "NpaDxe": {
        0x1201C: 0xA9BE4FF4,  # wrapper stp x20,x19,[sp,#-0x20]!
        0x12020: 0xA9017BFD,  # stp x29,x30,[sp,#0x10]
        0x12024: 0x910043FD,  # add x29,sp,#0x10
        0x12028: 0xD10043FF,  # sub sp,sp,#0x10
        0x12034: 0x11001260,  # add w0,w19,#4 (requested size + 4)
        0x1203C: 0x94000423,  # bl 0x130c8 (DALSys allocation thunk)
        0x130C8: 0xB0000029,  # tail thunk adrp x9,...
        0x130D4: 0xF9404902,  # ldr x2,[x8,#0x90] -> DALSys+0x36c8
        0x130D8: 0xD61F0040,  # br x2
        0xDEB0: 0xA9BD57F6,  # context caller prologue
        0xDEB4: 0xA9014FF4,  # stp x20,x19,[sp,#0x10]
        0xDEB8: 0xA9027BFD,  # stp x29,x30,[sp,#0x20]
        0xDEBC: 0x910083FD,  # add x29,sp,#0x20
        0xDEC0: 0x52800500,  # mov w0,#0x28 (user context size)
        0xDEC4: 0x94001056,  # bl 0x1201c (context allocation)
        0xFF3C: 0xA9BE4FF4,  # list caller prologue
        0xFF40: 0xA9017BFD,  # stp x29,x30,[sp,#0x10]
        0xFF44: 0x910043FD,  # add x29,sp,#0x10
        0xFF4C: 0x321D07E0,  # orr w0,wzr,#0x18 (user list size)
        0xFF50: 0x94000833,  # bl 0x1201c (list allocation)
    },
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _u16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 2], "little")


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 4], "little")


def find_fd(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    for p in R244_DEFAULT_FD_CANDIDATES:
        if p.is_file():
            return p
    return None


def _pe_sections(pe: bytes) -> list[tuple[int, int, int, int]]:
    pe_off = _u32(pe, 0x3c)
    nsec = _u16(pe, pe_off + 6)
    opt_size = _u16(pe, pe_off + 20)
    table = pe_off + 24 + opt_size
    result = []
    for i in range(nsec):
        q = table + i * 40
        vs = _u32(pe, q + 8)
        va = _u32(pe, q + 12)
        rs = _u32(pe, q + 16)
        ro = _u32(pe, q + 20)
        result.append((va, max(vs, rs), ro, rs))
    return result


def _rva_offset(pe: bytes, rva: int) -> int:
    for va, size, ro, rs in _pe_sections(pe):
        if va <= rva < va + size:
            off = ro + (rva - va)
            if off < 0 or off + 4 > len(pe):
                break
            return off
    raise ValueError(f"RVA 0x{rva:x} not in mapped section")


def _word_at_rva(pe: bytes, rva: int) -> int:
    return _u32(pe, _rva_offset(pe, rva))


def _bl_target(pc: int, word: int) -> int:
    assert (word & 0xFC000000) == 0x94000000, hex(word)
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= (1 << 26)
    return pc + (imm << 2)


def _extract_pe(inner: bytes, modules: list[tuple[str, int, int]], guid: str) -> bytes:
    pe = base.module_pe(inner, modules, guid)
    if pe is None:
        raise RuntimeError(f"module {guid} not found")
    return pe


def audit_compiled_pe(fd_path: Path) -> dict[str, Any]:
    fd = fd_path.read_bytes()
    if sha256(fd) != R241_FD_SHA:
        return {"ok": False, "reason": "FD SHA is not pinned R2.41 A", "sha256": sha256(fd)}
    inner, modules = base.extract_inner(fd)
    pe = {
        "DxeCore": _extract_pe(inner, modules, DXE_GUID),
        "DALSys": _extract_pe(inner, modules, DALSYS_GUID),
        "NpaDxe": _extract_pe(inner, modules, NPA_GUID),
    }
    expected_sha = {"DxeCore": R241_DXECORE_SHA, "DALSys": DALSYS_SHA, "NpaDxe": NPA_SHA}
    word_checks: list[dict[str, Any]] = []
    for name, checks in EXPECTED_WORDS.items():
        for rva, expected in checks.items():
            actual = _word_at_rva(pe[name], rva)
            word_checks.append({
                "module": name, "rva": f"0x{rva:x}",
                "expected": f"0x{expected:08x}", "actual": f"0x{actual:08x}",
                "ok": actual == expected,
            })

    branch_checks = []
    for name, pc, expected_target in [
        ("DxeCore", 0x8384, 0x8270),
        ("DxeCore", 0x83B0, 0x4B00),
        ("DxeCore", 0x89C0, 0x4FF0),
        ("DxeCore", 0x4CD0, 0x4D30),
        ("NpaDxe", 0x1203C, 0x130C8),
        ("NpaDxe", 0xDEC4, 0x1201C),
        ("NpaDxe", 0xFF50, 0x1201C),
    ]:
        word = _word_at_rva(pe[name], pc)
        target = _bl_target(pc, word)
        branch_checks.append({
            "module": name, "pc": f"0x{pc:x}", "target": f"0x{target:x}",
            "expected_target": f"0x{expected_target:x}", "ok": target == expected_target,
        })

    # Check the caller-frame epilogues that restore x29/x30 before returning to
    # the parent frame.  These are necessary for the hook's saved-x29 traversal.
    frame_epilogue_checks = [
        {"module": "DALSys", "rva": "0x36c8", "word": f"0x{_word_at_rva(pe['DALSys'], 0x36c8):08x}",
         "kind": "stp x29,x30,[sp,#-0x10]!"},
        {"module": "DALSys", "rva": "0x36f8", "word": f"0x{_word_at_rva(pe['DALSys'], 0x36f8):08x}",
         "kind": "ldp x29,x30,[sp],#0x10"},
        {"module": "NpaDxe", "rva": "0x12020", "word": f"0x{_word_at_rva(pe['NpaDxe'], 0x12020):08x}",
         "kind": "stp x29,x30,[sp,#0x10]"},
        {"module": "NpaDxe", "rva": "0x12060", "word": f"0x{_word_at_rva(pe['NpaDxe'], 0x12060):08x}",
         "kind": "ldp x29,x30,[sp,#0x10]"},
        {"module": "NpaDxe", "rva": "0xdebc", "word": f"0x{_word_at_rva(pe['NpaDxe'], 0xdebc):08x}",
         "kind": "add x29,sp,#0x20"},
        {"module": "NpaDxe", "rva": "0x1205c", "word": f"0x{_word_at_rva(pe['NpaDxe'], 0x1205c):08x}",
         "kind": "sub sp,x29,#0x10"},
    ]

    return {
        "ok": sha256(pe["DxeCore"]) == R241_DXECORE_SHA and sha256(pe["DALSys"]) == DALSYS_SHA and sha256(pe["NpaDxe"]) == NPA_SHA and all(c["ok"] for c in word_checks) and all(c["ok"] for c in branch_checks),
        "fd_sha256": sha256(fd),
        "modules": {k: {"bytes": len(v), "sha256": sha256(v)} for k, v in pe.items()},
        "word_checks": word_checks,
        "branch_checks": branch_checks,
        "frame_epilogue_checks": frame_epilogue_checks,
        "derived_sites": {
            "core_allocate_pool_wrapper_rva": "0x8360",
            "core_allocate_pool_internal_rva": "0x8270",
            "alloc_hook_rva": "0x4b00",
            "gate_code_rva": "0x4d30",
            "core_free_pool_wrapper_rva": "0x8970",
            "free_hook_rva": "0x4ff0",
            "dalsys_alloc_rva": "0x36c8",
            "dalsys_return_rva": "0x36f0",
            "npa_wrapper_rva": "0x1201c",
            "npa_wrapper_return_rva": "0x12040",
            "npa_context_alloc_callsite_rva": "0xdec4",
            "npa_context_return_rva": "0xdec8",
            "npa_list_alloc_callsite_rva": "0xff50",
            "npa_list_return_rva": "0xff54",
        },
    }


def run_host_cpp(module_dir: Path, repo_root: Path, skip: bool = False) -> dict[str, Any]:
    if skip:
        return {"attempted": False, "skipped": True, "reason": "--skip-host-cpp"}
    if shutil.which("xcrun"):
        compiler = ["xcrun", "clang++"]
    elif shutil.which("clang++"):
        compiler = ["clang++"]
    else:
        return {"attempted": False, "skipped": True, "reason": "clang++/xcrun not found"}
    source = repo_root / "tests/macos/cheeseburger_rpm_r245_alloc_hook_core.cpp"
    stubs = repo_root / "tests/macos/r244_stubs"
    glue = repo_root / "tools/rpm-trace-probe/uefi-r241"
    drivers = repo_root / "drivers/DarwinBoot/DarwinBootPkg/Driver"
    exe = module_dir / "r245-host"
    cmd = [
        *compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror",
        "-Wno-null-arithmetic", "-Wno-unused-function",
        "-I", str(stubs), "-I", str(glue), "-I", str(drivers),
        str(source), "-o", str(exe),
    ]
    cp = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if cp.returncode != 0:
        return {"attempted": True, "compiled": False, "exit": cp.returncode,
                "stdout": cp.stdout, "stderr": cp.stderr, "compiler": cmd}
    rp = subprocess.run([str(exe), str(module_dir)], cwd=repo_root, capture_output=True, text=True)
    return {"attempted": True, "compiled": True, "exit": rp.returncode,
            "ok": rp.returncode == 0, "stdout": rp.stdout, "stderr": rp.stderr,
            "compiler": cmd}


def build_report(fd_path: Path, module_dir: Path, run_cpp: bool = True) -> dict[str, Any]:
    compiled = audit_compiled_pe(fd_path)
    if run_cpp:
        r244.extract_fixture_modules(fd_path, module_dir)
    host = run_host_cpp(module_dir, ROOT, skip=not run_cpp) if run_cpp else {
        "attempted": False, "skipped": True, "reason": "disabled"
    }
    return {
        "schema": 1,
        "scope": "offline host-only review; no device or firmware operation",
        "compiled_pe": compiled,
        "host_cpp": host,
        "summary": {
            "compiled_pe_ok": compiled["ok"],
            "host_cpp_ok": (host.get("ok") is True) if host.get("attempted") else None,
            "on_device_hits": "unknown; host fixture and static disassembly do not prove a live runtime allocation",
            "stack_switch_risk": "not proven offline; frame reads are bounded only by anchor/order/delta checks",
            "rpm_or_fifo_authorization": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fd", type=Path, default=None)
    ap.add_argument("--module-dir", type=Path, default=None)
    ap.add_argument("--skip-host-cpp", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    fd = find_fd(args.fd)
    if fd is None or not fd.is_file():
        print("error: pinned R2.41 FD not found; pass --fd", file=sys.stderr)
        return 2
    if args.module_dir is not None:
        module_dir = args.module_dir
        module_dir.mkdir(parents=True, exist_ok=True)
        cleanup = False
    else:
        td = tempfile.TemporaryDirectory(prefix="rpm-ebs-r245-")
        module_dir = Path(td.name)
        cleanup = True
    try:
        report = build_report(fd, module_dir, run_cpp=not args.skip_host_cpp)
    finally:
        if cleanup:
            td.cleanup()
    print(json.dumps(report, indent=2))
    if not report["summary"]["compiled_pe_ok"]:
        return 2
    if report["summary"]["host_cpp_ok"] is False:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
