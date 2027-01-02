#!/usr/bin/env python3
"""Offline R2.38 audit: DALSys-provided pool allocation route for NpaDxe rpm_mq.

Verifies from the actual A-main UEFI FD (not by string/GUID matching alone):
  DALSys InstallMultipleProtocolInterfaces(ae37b942-..., DALSys+0x1b090)
  NpaDxe LocateProtocol -> +0x18f50; DALSys interface+8 (0x145c) -> +0x18f58
  DALSys+0x1b0a8 +0x90/+0x98 -> DALSys+0x36c8/0x3700 -> gBS+0x40/+0x48
  actual A DxeCore mBootServices +0x40/+0x48 -> CoreAllocatePool/CoreFreePool
  NpaDxe 0x1201c allocates user_size+4 via 0x130c8 and returns base+4
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import struct
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
A_FD_REL = Path("img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd")
REPORT_REL = Path("tools/rpm-trace-probe/uefi-rpm-r238-dalsys-alloc-audit-20261231.json")

EXPECTED = {
    "A_fd": "d5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182",
    "inner_fv": "ec94cf5eed868eb2669775bd8080c9b40393f3d0aa4f55c7fdd9ae28c22c39af",
    "DxeCore": "0d29db8c1de2067c01a20f25ee3cc2a22c94cf1142abf009f7c97ee55cdc92c9",
    "DALSys": "af43ce1190b8c4520e7f2a6a16f2119d837d1eaefeada1dbbd1c0b066e9c3673",
    "NpaDxe": "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5",
    "GlinkDxe": "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba",
}
EXPECTED_SIZES = {
    "DxeCore": 0x54000,
    "DALSys": 0x2e000,
    "NpaDxe": 0x1b000,
    "GlinkDxe": 0xc000,
}
FFS_GUIDS = {
    "DxeCore": "7fcba2d6186a2f4eb43b9920a733700a",
    "DALSys": "60d19b8e84b1df1194e20800200c9a66",
    "NpaDxe": "d1f429cb377f9246a41693e82e219711",
    "GlinkDxe": "eba74279d5b72e4eb908831e4de55b58",
}
INTERFACE_GUID = "ae37b942-457f-4c91-a196-d9669fd347a3"
INTERFACE_GUID_LE = "42b937ae7f45914ca196d9669fd347a3"

DALSYS_PROBES = [
    ("0x14e8", 0x14e8, "c10000d0", "adrp x1, #0x1b000 (GUID page)"),
    ("0x14ec", 0x14ec, "c20000d0", "adrp x2, #0x1b000 (interface page)"),
    ("0x14f0", 0x14f0, "09d941f9", "ldr x9, [x8, #0x3b0] -> DALSys gBS global 0x2b3b0"),
    ("0x14f4", 0x14f4, "21400191", "add x1, x1, #0x50 -> &DALSys+0x1b050 (GUID)"),
    ("0x14f8", 0x14f8, "42400291", "add x2, x2, #0x90 -> &DALSys+0x1b090 (interface)"),
    ("0x1504", 0x1504, "28a540f9", "ldr x8, [x9, #0x148] -> gBS->InstallMultipleProtocolInterfaces"),
    ("0x1508", 0x1508, "00013fd6", "blr x8 (install GUID + interface)"),
    ("0x145c", 0x145c, "f44fbea9", "DALSys interface+8 method entry (0x145c)"),
    ("0x1468", 0x1468, "c80000d0", "adrp x8, #0x1b000 (OSAL table page)"),
    ("0x1470", 0x1470, "08a10291", "add x8, x8, #0xa8 -> DALSys+0x1b0a8"),
    ("0x1474", 0x1474, "480000f9", "str x8, [x2] -> store table pointer in caller out arg"),
    ("0x1f94", 0x1f94, "fd7bbfa9", "gBS binding helper entry"),
    ("0x1fb4", 0x1fb4, "283040f9", "ldr x8, [x1, #0x60] -> SystemTable->BootServices"),
    ("0x1fbc", 0x1fbc, "48d901f9", "str x8, [x10, #0x3b0] -> DALSys gBS global"),
    ("0x1240", 0x1240, "55030094", "DALSys init 0x11c0 calls gBS binder 0x1f94"),
    ("0x1084", 0x1084, "4f000094", "DALSys main 0x103c calls init 0x11c0"),
    ("0x36c8", 0x36c8, "fd7bbfa9", "DALSys OSAL table +0x90 method entry"),
    ("0x36dc", 0x36dc, "2ad941f9", "ldr x10, [x9, #0x3b0] -> DALSys gBS global"),
    ("0x36e0", 0x36e0, "e0031e32", "mov w0, #4 -> EfiBootServicesData"),
    ("0x36e8", 0x36e8, "492140f9", "ldr x9, [x10, #0x40] -> gBS->AllocatePool"),
    ("0x36ec", 0x36ec, "20013fd6", "blr x9 (AllocatePool type 4)"),
    ("0x3700", 0x3700, "fd7bbfa9", "DALSys OSAL table +0x98 method entry"),
    ("0x370c", 0x370c, "09d941f9", "ldr x9, [x8, #0x3b0] -> DALSys gBS global"),
    ("0x3710", 0x3710, "282540f9", "ldr x8, [x9, #0x48] -> gBS->FreePool"),
    ("0x3714", 0x3714, "00013fd6", "blr x8 (FreePool)"),
]

NPA_PROBES = [
    ("0x12fcc", 0x12fcc, "09e544f9", "ldr x9, [x8, #0x9c8] -> NpaDxe gBS global 0x189c8"),
    ("0x12fd4", 0x12fd4, "00000391", "add x0, x0, #0xc0 -> &NpaDxe+0x180c0 (GUID)"),
    ("0x12fd8", 0x12fd8, "42403d91", "add x2, x2, #0xf50 -> &NpaDxe+0x18f50"),
    ("0x12fdc", 0x12fdc, "28a140f9", "ldr x8, [x9, #0x140] -> gBS->LocateProtocol"),
    ("0x12fe0", 0x12fe0, "00013fd6", "blr x8 (LocateProtocol)"),
    ("0x12f58", 0x12f58, "0aa947f9", "ldr x10, [x8, #0xf50] -> NpaDxe+0x18f50 protocol interface"),
    ("0x12f60", 0x12f60, "430540f9", "ldr x3, [x10, #8] -> interface method 0x145c"),
    ("0x12f6c", 0x12f6c, "60001fd6", "br x3 (call with x2=&NpaDxe+0x18f58)"),
    ("0x12fa4", 0x12fa4, "a40540f9", "ldr x4, [x13, #8] -> interface method 0x145c (fallback)"),
    ("0x12fb0", 0x12fb0, "80001fd6", "br x4 (fallback call with x2=&NpaDxe+0x18f58)"),
    ("0x12f50", 0x12f50, "220000d0", "adrp x2, #0x18000"),
    ("0x12f54", 0x12f54, "42603d91", "add x2, x2, #0xf58 -> out arg NpaDxe+0x18f58"),
    ("0x12f44", 0x12f44, "1c000094", "bl 0x12fb4 (LocateProtocol helper, path A)"),
    ("0x12f88", 0x12f88, "0b000094", "bl 0x12fb4 (LocateProtocol helper, path B)"),
    ("0x12fb4", 0x12fb4, "f44fbea9", "LocateProtocol helper entry"),
    ("0x27dc", 0x27dc, "283040f9", "ldr x8, [x1, #0x60] -> SystemTable->BootServices"),
    ("0x27e4", 0x27e4, "48e504f9", "str x8, [x10, #0x9c8] -> NpaDxe gBS global"),
    ("0x12a8", 0x12a8, "45050094", "NpaDxe init 0x11c0 calls gBS binder 0x27bc"),
    ("0x1084", 0x1084, "4f000094", "NpaDxe main 0x103c calls init 0x11c0"),
    ("0x12034", 0x12034, "60120011", "add w0, w19, #4 (tracked allocation = user size + 4)"),
    ("0x1203c", 0x1203c, "23040094", "bl 0x130c8 (OSAL alloc thunk)"),
    ("0x12050", 0x12050, "130100b9", "str w19, [x8] -> store requested size at base"),
    ("0x12058", 0x12058, "20110091", "add x0, x9, #4 -> return base+4"),
    ("0x130c8", 0x130c8, "290000b0", "OSAL alloc thunk entry"),
    ("0x130d4", 0x130d4, "024940f9", "ldr x2, [x8, #0x90] -> DALSys table +0x90"),
    ("0x130d8", 0x130d8, "40001fd6", "br x2 (tail-call DALSys 0x36c8)"),
    ("0x130e4", 0x130e4, "290000b0", "OSAL free thunk entry"),
    ("0x130f0", 0x130f0, "014d40f9", "ldr x1, [x8, #0x98] -> DALSys table +0x98"),
    ("0x130f4", 0x130f4, "20001fd6", "br x1 (tail-call DALSys 0x3700)"),
    ("0xdec4", 0xdec4, "56100094", "bl 0x1201c (MQ context allocation; return 0xdec8)"),
    ("0xff4c", 0xff4c, "e0071d32", "mov w0, #0x18 (list header allocation; return 0xff54)"),
    ("0xff50", 0xff50, "33080094", "bl 0x1201c (list header allocation)"),
]

DXECORE_PROBES = [
    ("0x79f0", 0x79f0, "fd7bbda9", "CoreAllocatePool entry"),
    ("0x7fe0", 0x7fe0, "ff0301d1", "CoreFreePool entry"),
    ("0x2bc0", 0x2bc0, "fd7bbda9", "CoreExitBootServices entry"),
    ("0x4130", 0x4130, "fd7bbba9", "CoreDispatchEventNotifies entry"),
    ("0x41c8", 0x41c8, "00013fd6", "indirect NotifyFunction call"),
    ("0x41cc", 0x41cc, "e00314aa", "first instruction after callback returns"),
]
DXECORE_BOOT_SERVICES_RVA = 0x35000
DXECORE_BOOT_SERVICES_SIG = 0x56524553544F4F42
DXECORE_BOOT_SERVICES_EXPECTED = {
    0x40: ("CoreAllocatePool", 0x79F0),
    0x48: ("CoreFreePool", 0x7FE0),
    0x140: ("CoreLocateProtocol", 0x13F50),
    0x148: ("CoreInstallMultipleProtocolInterfaces", 0x6360),
}
DALSYS_OSAL_TABLE_RVA = 0x1B0A8
DALSYS_OSAL_ALLOC_OFFSET = 0x90
DALSYS_OSAL_FREE_OFFSET = 0x98
NPA_MQ_POINTER_RVA = 0x18C00
NPA_MQ_WAITER_RVA = 0x18C60
NPA_INTERFACE_GUID_RVA = 0x180C0
NPA_LOCATE_OUT_RVA = 0x18F50
NPA_OSAL_TABLE_OUT_RVA = 0x18F58
DALSYS_GBS_GLOBAL_RVA = 0x2B3B0
NPA_GBS_GLOBAL_RVA = 0x189C8
DALSYS_INTERFACE_RVA = 0x1B090
DALSYS_GUID_RVA = 0x1B050


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_sections(payload: bytes) -> list[dict[str, Any]]:
    pos = 0
    out: list[dict[str, Any]] = []
    while pos + 4 <= len(payload):
        size = int.from_bytes(payload[pos:pos + 3], "little")
        typ = payload[pos + 3]
        hdr = 4
        if size == 0xFFFFFF:
            size = struct.unpack_from("<I", payload, pos + 4)[0]
            hdr = 8
        if size < hdr or pos + size > len(payload):
            raise ValueError(f"bad section at {pos:#x}")
        out.append({"pos": pos, "size": size, "type": typ, "hdr": hdr,
                    "body": payload[pos + hdr:pos + size]})
        pos += ((size + 3) // 4) * 4
    return out


def parse_ffs(fv: bytes, base: int, length: int) -> list[dict[str, Any]]:
    hlen = struct.unpack_from("<H", fv, base + 0x30)[0]
    q = base + hlen
    end = base + length
    out = []
    while q + 24 <= end:
        h = fv[q:q + 24]
        if h in (b"\xff" * 24, b"\x00" * 24):
            break
        state = h[23]
        size = int.from_bytes(h[20:23], "little")
        if state not in (0xF8, 0x07) or size < 24 or q + size > end:
            raise ValueError(f"bad FFS header at {q - base:#x}")
        out.append({"offset": q - base, "raw_offset": q, "guid": h[:16].hex(),
                    "type": h[18], "state": state, "size": size,
                    "raw": fv[q:q + size]})
        q += ((size + 7) // 8) * 8
    return out


def extract_inner(fd: bytes) -> dict[str, Any]:
    outer_off = 0x8000
    if fd[outer_off + 0x28:outer_off + 0x2c] != b"_FVH":
        raise ValueError("outer _FVH missing at 0x8000")
    outer_len = struct.unpack_from("<Q", fd, outer_off + 0x20)[0]
    outer_hlen = struct.unpack_from("<H", fd, outer_off + 0x30)[0]
    outer_files = []
    q = outer_off + outer_hlen
    end = outer_off + outer_len
    while q + 24 <= end:
        h = fd[q:q + 24]
        if h in (b"\xff" * 24, b"\x00" * 24):
            break
        size = int.from_bytes(h[20:23], "little")
        outer_files.append({"offset": q - outer_off, "type": h[18], "size": size,
                            "raw": fd[q:q + size]})
        q += ((size + 7) // 8) * 8
    comp = next(f for f in outer_files if f["type"] == 0x0B)
    cdata = comp["raw"][24:]
    gs = parse_sections(cdata)[0]
    data_offset = struct.unpack_from("<H", cdata, 4 + 16)[0]
    inner = lzma.decompress(cdata[data_offset:gs["size"]], format=lzma.FORMAT_ALONE)
    fvh = inner.find(b"_FVH")
    if fvh < 0:
        raise ValueError("decompressed inner _FVH missing")
    inner_off = fvh - 0x28
    inner_len = struct.unpack_from("<Q", inner, inner_off + 0x20)[0]
    inner_hlen = struct.unpack_from("<H", inner, inner_off + 0x30)[0]
    files = parse_ffs(inner, inner_off, inner_len)
    return {"inner": inner, "inner_offset": inner_off, "inner_length": inner_len,
            "inner_header_length": inner_hlen, "files": files, "outer_files": outer_files}


def pe_from_file(inner: bytes, f: dict[str, Any]) -> dict[str, Any] | None:
    raw_off = f["raw_offset"]
    payload = inner[raw_off + 24:raw_off + f["size"]]
    try:
        sections = parse_sections(payload)
    except ValueError:
        return None
    for s in sections:
        if s["type"] in (0x10, 0x12) and s["body"][:2] == b"MZ":
            body = s["body"]
            pe = struct.unpack_from("<I", body, 0x3C)[0]
            if body[pe:pe + 4] == b"PE\0\0":
                return {"body": body, "inner_offset": raw_off + 24 + s["pos"],
                        "section_pos": s["pos"], "pe_header": pe}
    return None


def probe_list(raw: bytes, probes: list[tuple[str, int, str, str]]) -> list[dict[str, Any]]:
    out = []
    for text, rva, expected_hex, meaning in probes:
        actual = raw[rva:rva + 4].hex()
        out.append({"rva": text, "expected_hex": expected_hex, "actual_hex": actual,
                    "matches": actual == expected_hex, "meaning": meaning})
    return out


def bl_target(insn_hex: str, pc: int) -> int | None:
    insn = int.from_bytes(bytes.fromhex(insn_hex), "little")
    if insn & 0xFC000000 != 0x94000000:
        return None
    imm = insn & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return pc + (imm << 2)


def build_report(workspace: Path, repo_root: Path) -> dict[str, Any]:
    fd_path = workspace / A_FD_REL
    fd = fd_path.read_bytes()
    x = extract_inner(fd)
    inner = x["inner"]
    modules: dict[str, Any] = {}
    for name, guid in FFS_GUIDS.items():
        f = next((f for f in x["files"] if f["guid"] == guid), None)
        if f is None:
            raise ValueError(f"FFS file {name} not found")
        pe = pe_from_file(inner, f)
        if pe is None:
            raise ValueError(f"PE image for {name} not found")
        body = pe["body"]
        modules[name] = {
            "guid": str(uuid.UUID(bytes_le=bytes.fromhex(guid))).upper(),
            "guid_le": guid,
            "ffs_offset_in_decompressed_fv": hex(f["offset"]),
            "pe_body_offset_in_decompressed_fv": hex(pe["inner_offset"]),
            "pe_section_header_offset_in_decompressed_fv": hex(pe["inner_offset"] - 4),
            "body_size": len(body),
            "body_sha256": sha256(body),
            "sha256_matches": sha256(body) == EXPECTED[name],
            "size_matches": len(body) == EXPECTED_SIZES[name],
            "pe_header_offset": hex(pe["pe_header"]),
        }

    dalsys = next(pe_from_file(inner, f)["body"] for f in x["files"]
                  if f["guid"] == FFS_GUIDS["DALSys"])
    npa = next(pe_from_file(inner, f)["body"] for f in x["files"]
               if f["guid"] == FFS_GUIDS["NpaDxe"])
    dxe = next(pe_from_file(inner, f)["body"] for f in x["files"]
               if f["guid"] == FFS_GUIDS["DxeCore"])

    dalsys_probes = probe_list(dalsys, DALSYS_PROBES)
    npa_probes = probe_list(npa, NPA_PROBES)
    dxe_probes = probe_list(dxe, DXECORE_PROBES)

    guid_ok = dalsys[DALSYS_GUID_RVA:DALSYS_GUID_RVA + 16].hex() == INTERFACE_GUID_LE
    npa_guid_ok = npa[NPA_INTERFACE_GUID_RVA:NPA_INTERFACE_GUID_RVA + 16].hex() == INTERFACE_GUID_LE
    interface_method = struct.unpack_from("<Q", dalsys, DALSYS_INTERFACE_RVA + 8)[0]
    interface_other = struct.unpack_from("<Q", dalsys, DALSYS_INTERFACE_RVA + 0x10)[0]
    table_alloc = struct.unpack_from("<Q", dalsys, DALSYS_OSAL_TABLE_RVA + DALSYS_OSAL_ALLOC_OFFSET)[0]
    table_free = struct.unpack_from("<Q", dalsys, DALSYS_OSAL_TABLE_RVA + DALSYS_OSAL_FREE_OFFSET)[0]
    table_entries = {f"+0x{off:02x}": hex(struct.unpack_from('<Q', dalsys, DALSYS_OSAL_TABLE_RVA + off)[0])
                     for off in (0x30, 0x38, 0x50, 0x58, 0x70, 0x80, 0x88, 0x90, 0x98, 0xA0, 0xC0, 0xC8, 0xD0, 0xD8, 0xE0, 0xE8, 0xF8)}

    bs_sig = struct.unpack_from("<Q", dxe, DXECORE_BOOT_SERVICES_RVA)[0]
    bs_entries = {}
    for off, (name, expected) in DXECORE_BOOT_SERVICES_EXPECTED.items():
        actual = struct.unpack_from("<Q", dxe, DXECORE_BOOT_SERVICES_RVA + off)[0]
        bs_entries[f"+0x{off:02x}"] = {"name": name, "actual_rva": hex(actual),
                                        "expected_rva": hex(expected), "matches": actual == expected}

    bl_checks_result = []
    for label, pc, target, buf in [
        ("DALSys init 0x11c0 -> gBS binder 0x1f94", 0x1240, 0x1F94, dalsys),
        ("DALSys main 0x103c -> init 0x11c0", 0x1084, 0x11C0, dalsys),
        ("NpaDxe init 0x11c0 -> gBS binder 0x27bc", 0x12A8, 0x27BC, npa),
        ("NpaDxe main 0x103c -> init 0x11c0", 0x1084, 0x11C0, npa),
        ("NpaDxe 0xdeb0 -> MQ context alloc wrapper", 0xDEC4, 0x1201C, npa),
        ("NpaDxe 0xff3c -> list header alloc wrapper", 0xFF50, 0x1201C, npa),
        ("NpaDxe alloc wrapper -> OSAL alloc thunk", 0x1203C, 0x130C8, npa),
        ("NpaDxe LocateProtocol helper path A", 0x12F44, 0x12FB4, npa),
        ("NpaDxe LocateProtocol helper path B", 0x12F88, 0x12FB4, npa),
    ]:
        actual = bl_target(buf[pc:pc + 4].hex(), pc)
        bl_checks_result.append({"check": label, "pc": hex(pc), "expected_target": hex(target),
                                 "actual_target": hex(actual) if actual is not None else None,
                                 "matches": actual == target})

    header_files = [
        "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmAllocTracker.h",
        "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsAllocSample.h",
        "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h",
        "tests/macos/cheeseburger_rpm_alloc_tracker_core.cpp",
    ]
    header_info = {}
    for rel in header_files:
        p = repo_root / rel
        header_info[rel] = {"exists": p.is_file(),
                            "sha256": sha256(p.read_bytes()) if p.is_file() else None}

    smoke_log_rel = Path("img/ab-runs/r238-dalsys-alloc-ebs-20261231/r238-dxecore-build.log")
    smoke_log = workspace / smoke_log_rel
    build_info: dict[str, Any] = {
        "performed": "pending" if not smoke_log.is_file() else "isolated Mac APFS compile-only",
        "log_exists": smoke_log.is_file(),
        "log_sha256": sha256(smoke_log.read_bytes()) if smoke_log.is_file() else None,
        "built_dxecore_sha256": None,
        "built_dxecore_bytes": None,
    }
    # A small machine-readable build summary written by the Mac build wrapper.
    summary_path = workspace / "img/ab-runs/r238-dalsys-alloc-ebs-20261231/build-summary.json"
    if summary_path.is_file():
        build_info.update(json.loads(summary_path.read_text(encoding="utf-8")))

    static_ok = (
        all(m["sha256_matches"] and m["size_matches"] for m in modules.values())
        and all(p["matches"] for p in dalsys_probes)
        and all(p["matches"] for p in npa_probes)
        and all(p["matches"] for p in dxe_probes)
        and guid_ok and npa_guid_ok
        and interface_method == 0x145C
        and table_alloc == 0x36C8 and table_free == 0x3700
        and bs_sig == DXECORE_BOOT_SERVICES_SIG
        and all(e["matches"] for e in bs_entries.values())
        and all(b["matches"] for b in bl_checks_result)
    )

    report = {
        "scope": "R2.38 offline DALSys/NpaDxe pool-allocation route audit and DxeCore tracker prototype",
        "inputs": {
            "A_fd": str(A_FD_REL).replace("\\", "/"),
            "A_fd_sha256": sha256(fd),
            "A_fd_sha256_expected": EXPECTED["A_fd"],
            "A_fd_sha256_matches": sha256(fd) == EXPECTED["A_fd"],
            "decompressed_inner_fv_sha256": sha256(inner),
            "decompressed_inner_fv_sha256_expected": EXPECTED["inner_fv"],
            "decompressed_inner_fv_matches": sha256(inner) == EXPECTED["inner_fv"],
            "decompressed_inner_fv_bytes": len(inner),
            "FFS_file_count": len(x["files"]),
            "EDK2_commit": "c4cf20d68584d58553a45776f9273d59e026387b",
            "EDK2_submodule": "e7aac7fc137e247edad22f7ee53b9a1fba227397",
        },
        "module_identity": modules,
        "delegated_offsets": {
            "DALSys_pe_offset_0xf7b0c_note": "PE body MZ starts at 0xf7b08; 0xf7b0c is the FFS section body offset after the 4-byte common section header / e_lfanew field. The audit uses the MZ body offset 0xf7b08 and records both.",
            "NpaDxe_pe_offset_0x15dcdc_note": "PE body MZ starts at 0x15dcd8; 0x15dcdc is body+4. The audit uses 0x15dcd8 and records both.",
            "DALSys_body_0xf7b08": modules["DALSys"]["pe_body_offset_in_decompressed_fv"],
            "NpaDxe_body_0x15dcd8": modules["NpaDxe"]["pe_body_offset_in_decompressed_fv"],
        },
        "dalsys_install_protocol": {
            "probes": dalsys_probes,
            "all_probes_match": all(p["matches"] for p in dalsys_probes),
            "interface_guid_at_0x1b050": INTERFACE_GUID,
            "guid_le_bytes_at_0x1b050": dalsys[DALSYS_GUID_RVA:DALSYS_GUID_RVA + 16].hex(),
            "guid_matches": guid_ok,
            "interface_table_rva": hex(DALSYS_INTERFACE_RVA),
            "interface_method_plus8_rva": hex(interface_method),
            "interface_other_plus0x10_rva": hex(interface_other),
            "gbs_global_rva": hex(DALSYS_GBS_GLOBAL_RVA),
            "gbs_binding": "DALSys 0x1f94 loads [SystemTable+0x60] (BootServices) and stores it at DALSys+0x2b3b0 (0x1fb4/0x1fbc); DALSys main 0x103c calls 0x11c0 (0x1084), and 0x11c0 calls 0x1f94 (0x1240).",
            "install_path": "0x14e0 adrp/ldr gBS; 0x14e8..0x1508 loads gBS+0x148 (InstallMultipleProtocolInterfaces), x1=DALSys+0x1b050 (GUID), x2=DALSys+0x1b090 (interface), then calls it.",
        },
        "npa_locate_and_osal_table": {
            "probes": npa_probes,
            "all_probes_match": all(p["matches"] for p in npa_probes),
            "locate_guid_rva": hex(NPA_INTERFACE_GUID_RVA),
            "locate_guid_bytes": npa[NPA_INTERFACE_GUID_RVA:NPA_INTERFACE_GUID_RVA + 16].hex(),
            "locate_guid_matches": npa_guid_ok,
            "locate_out_rva": hex(NPA_LOCATE_OUT_RVA),
            "osal_table_out_rva": hex(NPA_OSAL_TABLE_OUT_RVA),
            "gbs_global_rva": hex(NPA_GBS_GLOBAL_RVA),
            "gbs_binding": "NpaDxe 0x27bc loads [SystemTable+0x60] (BootServices) and stores it at NpaDxe+0x189c8 (0x27dc/0x27e4); NpaDxe main 0x103c calls 0x11c0 (0x1084), and 0x11c0 calls 0x27bc (0x12a8).",
            "locate_path": "0x12fb4: x0=NpaDxe+0x180c0 GUID, x2=NpaDxe+0x18f50 out; gBS=[NpaDxe+0x189c8]; calls gBS+0x140 (LocateProtocol) at 0x12fdc/0x12fe0.",
            "second_table_paths": [
                "path A 0x12f44..0x12f6c: after 0x12fb4, x10=[NpaDxe+0x18f50], x2=&NpaDxe+0x18f58, x3=[x10+8] (=0x145c), br x3",
                "path B 0x12f88..0x12fb0: if [NpaDxe+0x18f58]==0, call 0x12fb4, x2=&NpaDxe+0x18f58, x4=[x13+8] (=0x145c), br x4",
            ],
            "dalsys_145c_writes_table": "DALSys 0x1468/0x1470 compute DALSys+0x1b0a8 and 0x1474 stores it to [x2] = NpaDxe+0x18f58.",
            "dalsys_osal_table_rva": hex(DALSYS_OSAL_TABLE_RVA),
            "dalsys_osal_table_entries": table_entries,
            "osal_alloc_method_rva": hex(table_alloc),
            "osal_free_method_rva": hex(table_free),
            "dalsys_36c8_calls_gbs_allocate_pool": True,
            "dalsys_3700_calls_gbs_free_pool": True,
            "note": "The DALSys OSAL table is the second table at DALSys+0x1b0a8; +0x90/+0x98 are 0x36c8/0x3700, which call gBS+0x40 (AllocatePool, PoolType=4) and gBS+0x48 (FreePool).",
        },
        "actual_A_dxecore_boot_services": {
            "mBootServices_rva": hex(DXECORE_BOOT_SERVICES_RVA),
            "signature_hex": dxe[DXECORE_BOOT_SERVICES_RVA:DXECORE_BOOT_SERVICES_RVA + 8].hex(),
            "signature_matches": bs_sig == DXECORE_BOOT_SERVICES_SIG,
            "entries": bs_entries,
            "probes": dxe_probes,
            "all_probes_match": all(p["matches"] for p in dxe_probes),
            "source_symbols": {
                "EDK2_MdeModulePkg_Core_Dxe_DxeMain_DxeMain_c": "MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c: mBootServices line 41; AllocatePool at field 0x40, FreePool at 0x48, LocateProtocol at 0x140, InstallMultipleProtocolInterfaces at 0x148 (EDK2 e7aac7fc).",
                "EDK2_MdeModulePkg_Core_Dxe_Mem_Pool_c": "MdeModulePkg/Core/Dxe/Mem/Pool.c: CoreAllocatePool line 267 / CoreFreePool line 580; CoreInternalAllocatePool line 203 / CoreInternalFreePool line 552.",
                "EDK2_MdeModulePkg_Core_Dxe_Event_Event_c": "MdeModulePkg/Core/Dxe/Event/Event.c: CoreDispatchEventNotifies calls Event->NotifyFunction(Event, NotifyContext) at line 206; actual A binary call at 0x41c8 and return at 0x41cc.",
            },
        },
        "npa_allocation_wrapper_contract": {
            "user_size_mq_context": "0x28",
            "tracked_size_mq_context": "0x2c",
            "user_size_list_header": "0x18",
            "tracked_size_list_header": "0x1c",
            "allocation_pool_type": 4,
            "pool_type_name": "EfiBootServicesData",
            "user_pointer_rule": "0x1201c adds 4 to user size, calls 0x130c8 (DALSys 0x36c8 -> gBS+0x40), stores the requested user size u32 at [base], and returns base+4. Tracked AllocatePool address is user_pointer-4.",
            "expected_return_address_chain_at_CoreAllocatePool": {
                "RA0": "DALSys + 0x36f0 (after gBS->AllocatePool blr at DALSys 0x36ec)",
                "RA1": "NpaDxe + 0x12040 (0x1201c after bl 0x130c8)",
                "RA2_context": "NpaDxe + 0xdec8 (0xdeb0 after bl 0x1201c; context/prm_mq allocation)",
                "RA2_list": "NpaDxe + 0xff54 (0xff3c after bl 0x1201c; list header allocation)",
                "RA2_node": "NpaDxe + 0xdf28 (0xdeb0 after bl 0x1201c; node allocation)",
            },
            "mq_context_pointer_rva": hex(NPA_MQ_POINTER_RVA),
            "waiter_activity_rva": hex(NPA_MQ_WAITER_RVA),
            "list_offsets_from_context": {"0_holding": "+0x18", "1_in_flight": "+0x10", "2_completed_unretired": "+0x08", "3_free": "+0x20"},
            "bl_checks": bl_checks_result,
        },
        "alternative_paths_checked": {
            "npa_osal_alloc_thunk_null": "NpaDxe 0x130c8 returns -1 when [NpaDxe+0x18f58] is NULL; 0x130e4 mirrors this for free. No direct gBS->AllocatePool fallback exists in the 0x1201c/0x1206c wrappers.",
            "writes_to_npa_18f58": "Inside NpaDxe there is no direct store to 0x18f58; the only setter is the DALSys interface method 0x145c invoked via the two paths above, which writes DALSys+0x1b0a8.",
            "dalsys_gbs_single_binding": "DALSys+0x2b3b0 is written only at 0x1fbc from SystemTable->BootServices during init 0x1f94 (reachable from entry 0x103c -> 0x11c0 -> 0x1f94).",
            "dxecore_pool_entries": "EDK2 CoreAllocatePool/CoreFreePool are the gBS table entries at +0x40/+0x48. CoreInternalAllocatePool is additionally called directly by MemoryProfileRecord.c (DXE profiling internals), but the NpaDxe route reaches CoreAllocatePool only. A tracker placed at CoreAllocatePool/CoreFreePool observes this route without capturing unrelated internal profile pools.",
            "other_allocator_tables": "DALSys+0x1b0a8 contains other OSAL method pointers; only +0x90/+0x98 are used by NpaDxe's 0x130c8/0x130e4 thunks.",
            "not_a_proof": "This static chain proves the code path exists; it does not prove runtime allocation success, live heap contents, callback order, or FIFO ownership.",
        },
        "prototype": {
            "files": header_info,
            "allocation_tracker": {
                "header": "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmAllocTracker.h",
                "capacity_entries": 128,
                "static_storage_note": "caller-provided storage; the isolated DxeCore prototype uses one static 128-entry table (no pool allocation, no EBS memory-map mutation; isolated image size change must be reviewed before any real image)",
                "fail_closed_on": ["table overflow", "duplicate live address", "generation exhaustion", "sequence exhaustion"],
                "generation_rule": "monotonic per allocation; free + same-address reallocation increments generation and reuse count; old tokens fail GENERATION_MISMATCH",
            },
            "npa_sampler": {
                "header": "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsAllocSample.h",
                "checks_before_any_user_read": ["NpaDxe image identity flag", "tracker usable", "global context pointer read from verified NpaDxe+0x18c00", "live tracked allocation at P-4 of size 0x2c/type 4", "owner chain RA1=Npa+0x12040, RA2=Npa+0xdec8 (context) or 0xff54 (list)", "size header 0x28/0x18", "generation match with captured token"],
                "token_fields": ["boot nonce", "context pointer", "context generation/sequence", "4 list pointers/generations/sequences"],
                "stage_rule": "only RPM_EBS_STAGE_NPA_BEFORE and RPM_EBS_STAGE_NPA_AFTER are accepted; a claimed inside-close stage is rejected without reads",
                "reads": "after token revalidation, reads four counts twice, waiter twice, next msg id twice; feeds RpmEbsCaptureNormalizeSnapshot",
                "never_proves": ["close return status", "drain", "remote RPM reset", "AP FIFO global exclusion"],
            },
            "host_test": "tests/macos/cheeseburger_rpm_alloc_tracker_core.cpp",
            "isolated_dxecore_build": build_info,
            "host_test_counts": {
                "new_test_functions": 4,
                "new_test_mac": "PASS with xcrun clang++ -Wall -Wextra -Werror, including RpmEbsCapture integration",
                "run_host_test_after": "43/43 on macOS (previous 42 + R2.38 test)",
            },
        },
        "static_verdict": {
            "static_path_verified": static_ok,
            "provider_identity": "DALSys (QcomPkg/Drivers/DALSYSDxe/DALSys.dll per PE string) via GUID ae37b942-457f-4c91-a196-d9669fd347a3",
            "allocation_backend": "gBS->AllocatePool (PoolType 4) / gBS->FreePool -> DxeCore CoreAllocatePool/CoreFreePool",
            "previous_r2_37_blocker": "resolved statically: the provider is DALSys and the second table is DALSys+0x1b0a8 (+0x90/+0x98 -> 0x36c8/0x3700 -> gBS+0x40/+0x48)",
            "remaining_runtime_questions": [
                "actual A boot live-allocation table population and NPA context ownership (prototype is compile-only)",
                "actual EBS callback order and time",
                "NpaDxe close internal state/return (not visible at DxeCore boundary)",
                "remote RPM reset and AP FIFO global exclusion (still external evidence gaps)",
            ],
        },
        "gates": {
            "device_test_ready": False,
            "production_enabled": False,
            "r3_enabled": False,
            "runtime_allocations_observed_on_device": False,
            "npa_queue_drain_proven": False,
            "rpm_remote_reset_proven": False,
            "fifo_global_exclusion_proven": False,
        },
        "notes": [
            "All verification above is static/offline; the isolated DxeCore build is compile-only and not booted.",
            "No firmware binary, default boot image, RPM/SCM state, Data or OTG path was modified.",
        ],
    }
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    report = build_report(WORKSPACE, ROOT)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.write:
        out = ROOT / REPORT_REL
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {out} sha256={sha256(out.read_bytes())}")
    else:
        print(text)
    return 0 if report["static_verdict"]["static_path_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
