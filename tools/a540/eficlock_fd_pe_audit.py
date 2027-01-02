#!/usr/bin/env python3
"""Offline audit of the OnePlus 5 ClockDxe EFI protocol image.

This tool is intentionally read-only.  It parses an already-built UEFI FD,
locates ClockDxe through the FFS directory, validates its PE layout and
relocations, and checks the 0x10005 Clock protocol table plus the DAL dispatch
chain.  It never loads a PE, calls firmware code, maps MMIO, or talks to a
device.

The two ABI references used for comparison are deliberately not copied into
this repository.  Their fixed source revisions are recorded in the report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

CLOCK_FFS_GUID = "4DB5DEA6-5302-4D1A-8A82-677A683B0D29"
CLOCK_FFS_GUID_LE = uuid.UUID(CLOCK_FFS_GUID).bytes_le
CLOCK_PROTOCOL_GUID = "241AFAE6-885F-4F6C-A7EA-C28EAB79C3E5"
CLOCK_PROTOCOL_GUID_LE = uuid.UUID(CLOCK_PROTOCOL_GUID).bytes_le

REFERENCE_R294_FD_SHA256 = "a7babda73e62509c4a5f22b5f364bdd9a7fe14951a741c2c14bf511ba37c9a3d"
REFERENCE_CLOCKDxe_PE_SHA256 = "b4020fc78a80d9335bfaf74ad7831a096c4e2a2a978a0f2b2178e132f73a0ac6"
REFERENCE_CLOCKDxe_PE_BYTES = 131072
EXPECTED_PROTOCOL_VERSION = 0x0000000000010005

ABI_10005_SOURCE = {
    "repository": "David112x/android-firmware-qti-sdm660",
    "commit": "b5e5bb9ed6c92442fd502b3e726d7c8024dc0763",
    "path": "boot_images/QcomPkg/Include/Protocol/EFIClock.h",
    "sha256": "72d54545a53c9a039ff944ef77e0a0627157170d4038e8f806cf211c6cfc7fd9",
    "version": "0x0000000000010005",
    "method_count": 18,
}
ABI_10009_REFERENCE = {
    "repository": "DinnerABC/UniXNU-cheeseburger",
    "commit": "f971fa1df92985d0244b84d34cde0af4328d24cf",
    "path": "rebuild/ipados-up1/gpu-clock/EFIClock.h",
    "sha256": "4a215bb2111a0ffca8cca53651ee08178b2ea7333b16bd3325bec9a898cb8cee",
    "version": "0x0000000000010009",
    "method_count": 31,
    "compatible_with_local": False,
    "first_divergence_offset": "0x88",
    "local_method_at_first_divergence": "GetCpuFreqHz",
    "reference_method_at_first_divergence": "GetMaxPerfLevel",
}

EFI_SLOTS: tuple[dict[str, Any], ...] = (
    {"offset": 0x08, "name": "GetClockID", "wrapper_rva": 0x145C,
     "dal_vtable_index": 9, "bridge_rva": 0x1B1C, "engine_rva": 0x2780,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, CONST CHAR8 *ClockName, UINTN *ClockId)",
     "output_args": ["ClockId"], "wrapper_pointer_guard": ("x2", "ClockId"),
     "status_policy": "mapped", "side_effect_contract": "proven_in_memory_name_lookup"},
    {"offset": 0x10, "name": "EnableClock", "wrapper_rva": 0x14EC,
     "dal_vtable_index": 10, "bridge_rva": 0x1B30, "engine_rva": 0x2AC8,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x18, "name": "DisableClock", "wrapper_rva": 0x1520,
     "dal_vtable_index": 11, "bridge_rva": 0x1B44, "engine_rva": 0x2C6C,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x20, "name": "IsClockEnabled", "wrapper_rva": 0x1554,
     "dal_vtable_index": 16, "bridge_rva": 0x1BA8, "engine_rva": 0x36CC,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, BOOLEAN *IsEnabled)",
     "output_args": ["IsEnabled"], "wrapper_pointer_guard": ("x2", "IsEnabled"),
     "status_policy": "ignored_after_nonnull", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x28, "name": "IsClockOn", "wrapper_rva": 0x15B0,
     "dal_vtable_index": 17, "bridge_rva": 0x1BBC, "engine_rva": 0x3734,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, BOOLEAN *IsOn)",
     "output_args": ["IsOn"], "wrapper_pointer_guard": ("x2", "IsOn"),
     "status_policy": "ignored_after_nonnull", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x30, "name": "SetClockFreqHz", "wrapper_rva": 0x160C,
     "dal_vtable_index": 12, "bridge_rva": 0x1B58, "engine_rva": 0x2FDC,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, UINT32 Freq, EFI_CLOCK_FREQUENCY_TYPE Match, UINT32 *ResultFreq)",
     "output_args": ["ResultFreq"], "wrapper_pointer_guard": ("x4", "ResultFreq"),
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x38, "name": "GetClockFreqHz", "wrapper_rva": 0x1654,
     "dal_vtable_index": 18, "bridge_rva": 0x1BD0, "engine_rva": 0x379C,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, UINT32 *FreqHz)",
     "output_args": ["FreqHz"], "wrapper_pointer_guard": ("x2", "FreqHz"),
     "status_policy": "mapped", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x40, "name": "CalcClockFreqHz", "wrapper_rva": 0x169C,
     "dal_vtable_index": 30, "bridge_rva": 0x1C90, "engine_rva": 0x3A84,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, UINT32 *FreqHz)",
     "output_args": ["FreqHz"], "wrapper_pointer_guard": ("x2", "FreqHz"),
     "status_policy": "mapped", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x48, "name": "SelectExternalSource", "wrapper_rva": 0x16E4,
     "dal_vtable_index": 19, "bridge_rva": 0x1BE4, "engine_rva": 0x38A0,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, UINT32 FreqHz, UINT32 Source, UINT32 Divider, UINT32 VAL_M, UINT32 VAL_N, UINT32 VAL_2D)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x50, "name": "GetClockPowerDomainID", "wrapper_rva": 0x1718,
     "dal_vtable_index": 20, "bridge_rva": 0x1BF8, "engine_rva": 0x3AB4,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, CONST CHAR8 *ClockPowerDomainName, UINTN *ClockPowerDomainId)",
     "output_args": ["ClockPowerDomainId"], "wrapper_pointer_guard": ("x2", "ClockPowerDomainId"),
     "status_policy": "mapped", "side_effect_contract": "proven_in_memory_name_lookup"},
    {"offset": 0x58, "name": "EnableClockPowerDomain", "wrapper_rva": 0x1760,
     "dal_vtable_index": 21, "bridge_rva": 0x1C0C, "engine_rva": 0x3B50,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockPowerDomainId)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x60, "name": "DisableClockPowerDomain", "wrapper_rva": 0x1794,
     "dal_vtable_index": 22, "bridge_rva": 0x1C20, "engine_rva": 0x3BEC,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockPowerDomainId)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x68, "name": "EnterLowPowerMode", "wrapper_rva": 0x17C8,
     "dal_vtable_index": 28, "bridge_rva": 0x1C68, "engine_rva": 0x7DB4,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x70, "name": "ExitLowPowerMode", "wrapper_rva": 0x17FC,
     "dal_vtable_index": 29, "bridge_rva": 0x1C7C, "engine_rva": 0x7F18,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x78, "name": "SetClockDivider", "wrapper_rva": 0x1830,
     "dal_vtable_index": 13, "bridge_rva": 0x1B6C, "engine_rva": 0x3558,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, UINT32 Divider)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x80, "name": "ResetClock", "wrapper_rva": 0x1864,
     "dal_vtable_index": 15, "bridge_rva": 0x1B94, "engine_rva": 0x35F0,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINTN ClockId, EFI_CLOCK_RESET_TYPE Reset)",
     "output_args": [], "wrapper_pointer_guard": None,
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
    {"offset": 0x88, "name": "GetCpuFreqHz", "wrapper_rva": 0x1898,
     "dal_vtable_index": 33, "bridge_rva": 0x1CCC, "engine_rva": 0x8088,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, UINT32 *FreqHz)",
     "output_args": ["FreqHz"], "wrapper_pointer_guard": ("x1", "FreqHz"),
     "status_policy": "mapped", "side_effect_contract": "not_audited_state_dependent"},
    {"offset": 0x90, "name": "SetExternalSourceDiv", "wrapper_rva": 0x14A4,
     "dal_vtable_index": 34, "bridge_rva": 0x1CE0, "engine_rva": 0x280C,
     "prototype": "EFI_STATUS (EFIAPI *)(EFI_CLOCK_PROTOCOL *This, CONST CHAR8 *ClockName, UINT32 Divider)",
     "output_args": [], "wrapper_pointer_guard": ("x1", "ClockName"),
     "status_policy": "mapped", "side_effect_contract": "not_audited_mutating_name"},
)

DAL_VTABLE_RVA = 0x107F0
DAL_DRIVER_INFO_RVA = 0x107D8
CLOCK_DEVICE_ID_RVA = 0x161A8
CLOCK_DEVICE_ID_VALUE = 0x02000145
GLOBAL_DAL_HANDLE_RVA = 0x1D780
BOOT_SERVICES_GLOBAL_RVA = 0x1D7E8

DAL_CLOCK_VTABLE_EXPECTED = (
    0x1960, 0x1AD4, 0x1ADC, 0x1AE4, 0x1AEC, 0x1AF4, 0x1AFC, 0x1B0C,
    0x1B14, 0x1B1C, 0x1B30, 0x1B44, 0x1B58, 0x1B6C, 0x1B80, 0x1B94,
    0x1BA8, 0x1BBC, 0x1BD0, 0x1BE4, 0x1BF8, 0x1C0C, 0x1C20, 0x1C34,
    0x1C3C, 0x1C50, 0x1C58, 0x1C60, 0x1C68, 0x1C7C, 0x1C90, 0x1CA4,
    0x1CB8, 0x1CCC, 0x1CE0,
)
DAL_CLOCK_VTABLE_EXTENSION_OBSERVED = (0x2608, 0x2634, 0x2668, 0x269C)

PUBLISH_PROBES: tuple[tuple[int, int, str], ...] = (
    (0x18F0, 0xB00000B3, "adrp x19, #0x16000"),
    (0x18F8, 0x9103C273, "add x19, x19, #0xf0 -> 0x160f0"),
    (0x1904, 0x52A04000, "mov w0, #0x02000000"),
    (0x1908, 0x900000E1, "adrp x1, #0x1d000"),
    (0x190C, 0x728028A0, "movk w0, #0x145 -> DALDEVICEID_CLOCK 0x02000145"),
    (0x1910, 0x911E0021, "add x1, x1, #0x780 -> &global DAL handle"),
    (0x1914, 0x9400182B, "bl 0x79c0 (DAL attach helper)"),
    (0x1918, 0x340000A0, "cbz w0, #0x192c (attach success path)"),
    (0x192C, 0x900000E8, "adrp x8, #0x1d000"),
    (0x1930, 0xB00000A1, "adrp x1, #0x16000"),
    (0x1934, 0x91008262, "add x2, x19, #0x20 -> interface 0x16110"),
    (0x1938, 0xF943F509, "ldr x9, [x8, #0x7e8] -> gBS"),
    (0x193C, 0x91018021, "add x1, x1, #0x60 -> Clock protocol GUID 0x16060"),
    (0x1940, 0x910023E0, "add x0, sp, #8"),
    (0x1944, 0xAA1F03E3, "mov x3, xzr"),
    (0x1948, 0xF940A528, "ldr x8, [x9, #0x148] -> InstallMultipleProtocolInterfaces"),
    (0x194C, 0xD63F0100, "blr x8 -> publish explicit protocol interface"),
)
DAL_ATTACH_PROBES: tuple[tuple[int, int, str], ...] = (
    (0x19A4, 0xF0000069, "adrp x9, #0x10000"),
    (0x19B0, 0x911FC129, "add x9, x9, #0x7f0 -> static DalClock vtable"),
    (0x19BC, 0xA9025289, "stp x9, x20, [x20, #0x20]"),
)
GET_CLOCK_ID_PROBES: tuple[tuple[int, int, str], ...] = (
    (0x27A4, 0xB4000295, "cbz x21 (ClockName) -> invalid"),
    (0x27A8, 0xB4000273, "cbz x19 (ClockId out) -> invalid"),
    (0x27B0, 0xF900027F, "str xzr, [x19] -> initializes output to zero"),
    (0x27B8, 0xB9410288, "ldr w8, [x20, #0x100] -> clock count"),
    (0x27C4, 0xF9408688, "ldr x8, [x20, #0x108] -> clock node table"),
    (0x27D4, 0xF8696901, "ldr x1, [x8, x9] -> candidate name"),
    (0x27D8, 0x94001482, "bl 0x79e0 (strcmp wrapper)"),
    (0x27F0, 0xF900026A, "str x10, [x19] -> matching node pointer"),
)
POWER_DOMAIN_ID_PROBES: tuple[tuple[int, int, str], ...] = (
    (0x3ADC, 0xB40002D5, "cbz x21 (name) -> invalid"),
    (0x3AE0, 0xB40002B3, "cbz x19 (out) -> invalid"),
    (0x3AE8, 0xF900027F, "str xzr, [x19] -> initializes output to zero"),
    (0x3AF4, 0xB9411288, "ldr w8, [x20, #0x110] -> domain count"),
    (0x3B04, 0xF9408E88, "ldr x8, [x20, #0x118] -> domain table"),
    (0x3B10, 0xF8696901, "ldr x1, [x8, x9] -> candidate name"),
    (0x3B14, 0x94000FB3, "bl 0x79e0 (strcmp wrapper)"),
    (0x3B30, 0xF900026B, "str x11, [x19] -> matching domain pointer"),
)

MAX_INNER_BYTES = 32 * 1024 * 1024


class AuditError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0:
        raise AuditError("alignment must be positive")
    return (value + alignment - 1) // alignment * alignment


def _u16(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 2 > len(data):
        raise AuditError(f"truncated {what}")
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 4 > len(data):
        raise AuditError(f"truncated {what}")
    return struct.unpack_from("<I", data, off)[0]


def _u64(data: bytes, off: int, what: str) -> int:
    if off < 0 or off + 8 > len(data):
        raise AuditError(f"truncated {what}")
    return struct.unpack_from("<Q", data, off)[0]


def parse_sections(payload: bytes) -> list[dict[str, Any]]:
    pos = 0
    out: list[dict[str, Any]] = []
    while pos + 4 <= len(payload):
        size = int.from_bytes(payload[pos:pos + 3], "little")
        typ = payload[pos + 3]
        hdr = 4
        if size == 0xFFFFFF:
            if pos + 8 > len(payload):
                raise AuditError("truncated extended section size")
            size = struct.unpack_from("<I", payload, pos + 4)[0]
            hdr = 8
        if size < hdr or pos + size > len(payload):
            raise AuditError(f"bad section length at {pos:#x}: {size:#x}")
        out.append({
            "pos": pos, "size": size, "type": typ, "header_size": hdr,
            "body": payload[pos + hdr:pos + size],
        })
        next_pos = align_up(pos + size, 4)
        if next_pos <= pos:
            raise AuditError("section parser did not advance")
        pos = next_pos
    return out


def parse_fv_volume(data: bytes, base: int = 0) -> dict[str, Any]:
    if base < 0 or base + 0x38 > len(data):
        raise AuditError("FV header is truncated")
    if data[base + 0x28:base + 0x2C] != b"_FVH":
        raise AuditError(f"_FVH signature missing at {base:#x}")
    length = _u64(data, base + 0x20, "FV length")
    header_len = _u16(data, base + 0x30, "FV header length")
    if length < 0x38 or header_len < 0x38 or header_len > length:
        raise AuditError("invalid FV length/header length")
    if header_len > 0x1000 or header_len & 7:
        raise AuditError("unsupported FV header length")
    if base + length > len(data):
        raise AuditError("FV length crosses supplied buffer")
    end = base + length
    q = base + header_len
    files: list[dict[str, Any]] = []
    while q + 24 <= end:
        h = data[q:q + 24]
        if h == b"\xff" * 24 or h == b"\x00" * 24:
            tail = data[q:end]
            if any(b not in (0x00, 0xFF) for b in tail):
                raise AuditError("non-erased bytes after FFS terminator")
            q = end
            break
        state = h[23]
        size = int.from_bytes(h[20:23], "little")
        if state == 0xFF and size == 0xFFFFFF:
            if all(b == 0xFF for b in data[q:end]):
                q = end
                break
        if size == 0xFFFFFF:
            raise AuditError("extended FFS header is not supported by this audit")
        if state not in (0xF8, 0x07):
            raise AuditError(f"invalid FFS state {state:#x} at {q - base:#x}")
        if size < 24 or q + size > end:
            raise AuditError(f"FFS file length out of bounds at {q - base:#x}")
        raw = data[q:q + size]
        files.append({
            "offset": q - base, "raw_offset": q,
            "guid_le": raw[:16],
            "guid": str(uuid.UUID(bytes_le=raw[:16])).upper(),
            "type": raw[18], "attributes": raw[19], "state": state,
            "size": size, "raw": raw,
        })
        after = q + size
        if after == end:
            q = end
            break
        next_q = align_up(after, 8)
        if next_q > end:
            raise AuditError("FFS alignment padding crosses FV end")
        q = next_q
    if not files:
        raise AuditError("FV contains no FFS files")
    return {"base": base, "length": length, "header_length": header_len,
            "files": files, "end": end}


def _decompress_inner(compressed: bytes) -> bytes:
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    try:
        inner = dec.decompress(compressed, max_length=MAX_INNER_BYTES + 1)
    except lzma.LZMAError as exc:
        raise AuditError(f"LZMA inner FV decompression failed: {exc}") from exc
    if len(inner) > MAX_INNER_BYTES:
        raise AuditError("decompressed inner FV exceeds bounded audit limit")
    if not dec.eof:
        raise AuditError("LZMA inner FV is incomplete or exceeds bounded audit limit")
    if dec.unused_data:
        raise AuditError("trailing bytes after LZMA inner FV stream")
    return inner


def extract_inner_fv(fd: bytes) -> dict[str, Any]:
    if len(fd) < 0x8000 + 0x38:
        raise AuditError("outer FD is too short")
    outer = parse_fv_volume(fd, 0x8000)
    if outer["end"] != len(fd):
        raise AuditError("outer FV does not consume the supplied FD exactly")
    comp_files = [f for f in outer["files"] if f["type"] == 0x0B]
    if len(comp_files) != 1:
        raise AuditError("expected exactly one FVMAIN_COMPACT file")
    comp = comp_files[0]
    if len(comp["raw"]) <= 24:
        raise AuditError("compressed FFS payload is empty")
    comp_payload = comp["raw"][24:]
    sections = parse_sections(comp_payload)
    if len(sections) != 1 or sections[0]["type"] != 0x02:
        raise AuditError("expected one GUID-defined LZMA compression section")
    sec = sections[0]
    body_start = sec["pos"] + sec["header_size"]
    if body_start + 20 > sec["pos"] + sec["size"]:
        raise AuditError("GUID-defined compression header is truncated")
    data_offset = _u16(comp_payload, body_start + 16, "compression data offset")
    if data_offset < sec["header_size"] + 20 or data_offset >= sec["size"]:
        raise AuditError("invalid compression section data offset")
    compressed = comp_payload[sec["pos"] + data_offset:sec["pos"] + sec["size"]]
    inner = _decompress_inner(compressed)
    candidates: list[int] = []
    pos = 0
    while True:
        hit = inner.find(b"_FVH", pos)
        if hit < 0:
            break
        if hit >= 0x28:
            base = hit - 0x28
            try:
                length = _u64(inner, base + 0x20, "inner FV length")
                header_len = _u16(inner, base + 0x30, "inner FV header length")
            except AuditError:
                pass
            else:
                if (length >= 0x38 and header_len >= 0x38 and
                        header_len <= length and base + length <= len(inner)):
                    candidates.append(base)
        pos = hit + 4
    if len(candidates) != 1:
        raise AuditError(f"expected one plausible inner FV, got {len(candidates)}")
    inner_base = candidates[0]
    inner_fv = parse_fv_volume(inner, inner_base)
    return {"fd_bytes": len(fd), "outer": outer, "compression": comp,
            "inner": inner, "inner_fv_base": inner_base, "inner_fv": inner_fv}


def find_clock_ffs(extracted: dict[str, Any]) -> dict[str, Any]:
    matches = [f for f in extracted["inner_fv"]["files"]
               if f["guid_le"] == CLOCK_FFS_GUID_LE]
    if len(matches) != 1:
        raise AuditError(f"expected one ClockDxe FFS file, got {len(matches)}")
    f = matches[0]
    if f["type"] != 0x07:
        raise AuditError(f"ClockDxe FFS type is {f['type']:#x}, expected driver 0x07")
    if f["state"] != 0xF8:
        raise AuditError("ClockDxe FFS file is not in a data-valid state")
    return f


def _extract_clock_pe(extracted: dict[str, Any], clock_ffs: dict[str, Any]) -> dict[str, Any]:
    inner = extracted["inner"]
    raw_off = clock_ffs["raw_offset"]
    payload = inner[raw_off + 24:raw_off + clock_ffs["size"]]
    sections = parse_sections(payload)
    pe_sections = [s for s in sections if s["type"] == 0x10]
    if len(pe_sections) != 1:
        raise AuditError(f"expected one PE32 section in ClockDxe, got {len(pe_sections)}")
    sec = pe_sections[0]
    body = sec["body"]
    if len(body) < 0x40 or body[:2] != b"MZ":
        raise AuditError("ClockDxe EFI_SECTION_PE32 does not start with MZ")
    body_off_in_payload = sec["pos"] + sec["header_size"]
    mz_off_inner = raw_off + 24 + body_off_in_payload
    if inner[mz_off_inner:mz_off_inner + len(body)] != body:
        raise AuditError("ClockDxe PE body mapping mismatch")
    return {"payload": payload, "sections": sections, "pe_section": sec,
            "pe_body": body, "mz_offset_in_inner": mz_off_inner,
            "mz_offset_rel_inner_fv": mz_off_inner - extracted["inner_fv_base"]}


class PeImage:
    def __init__(self, data: bytes):
        self.data = data
        self.length = len(data)
        if self.length < 0x40 or data[:2] != b"MZ":
            raise AuditError("PE DOS header is missing or truncated")
        self.pe_offset = _u32(data, 0x3C, "e_lfanew")
        if self.pe_offset < 0x40 or self.pe_offset + 24 > self.length:
            raise AuditError("e_lfanew is outside the PE buffer")
        if data[self.pe_offset:self.pe_offset + 4] != b"PE\0\0":
            raise AuditError("PE signature missing")
        coff = self.pe_offset + 4
        self.machine = _u16(data, coff, "COFF machine")
        self.number_of_sections = _u16(data, coff + 2, "section count")
        self.optional_size = _u16(data, coff + 16, "optional header size")
        self.characteristics = _u16(data, coff + 18, "PE characteristics")
        if self.machine != 0xAA64:
            raise AuditError(f"unexpected PE machine {self.machine:#x}")
        if not 1 <= self.number_of_sections <= 96:
            raise AuditError("implausible PE section count")
        self.optional_offset = coff + 20
        if self.optional_offset + self.optional_size > self.length:
            raise AuditError("PE optional header is truncated")
        if self.optional_size < 0xF0:
            raise AuditError("PE32+ optional header is too small")
        if _u16(data, self.optional_offset, "optional magic") != 0x20B:
            raise AuditError("ClockDxe is not PE32+")
        self.entry_rva = _u32(data, self.optional_offset + 16, "entry RVA")
        self.image_base = _u64(data, self.optional_offset + 24, "image base")
        self.section_alignment = _u32(data, self.optional_offset + 32, "section alignment")
        self.file_alignment = _u32(data, self.optional_offset + 36, "file alignment")
        self.size_of_image = _u32(data, self.optional_offset + 56, "size of image")
        self.size_of_headers = _u32(data, self.optional_offset + 60, "size of headers")
        self.number_of_rva_and_sizes = _u32(data, self.optional_offset + 108, "RVA directory count")
        if self.section_alignment <= 0 or self.file_alignment <= 0:
            raise AuditError("invalid PE alignment")
        if self.section_alignment & (self.section_alignment - 1):
            raise AuditError("PE section alignment is not a power of two")
        if self.file_alignment & (self.file_alignment - 1):
            raise AuditError("PE file alignment is not a power of two")
        if self.size_of_headers > self.length or self.size_of_headers < 0x40:
            raise AuditError("invalid PE SizeOfHeaders")
        if not 6 <= self.number_of_rva_and_sizes <= 16:
            raise AuditError("PE data directory count is invalid")
        directory_end = self.optional_offset + 112 + self.number_of_rva_and_sizes * 8
        if directory_end > self.optional_offset + self.optional_size:
            raise AuditError("PE data directories exceed optional header")
        section_table = self.optional_offset + self.optional_size
        if section_table + self.number_of_sections * 40 > self.length:
            raise AuditError("PE section table is truncated")
        sections: list[dict[str, Any]] = []
        for i in range(self.number_of_sections):
            off = section_table + i * 40
            name = data[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
            vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            characteristics = _u32(data, off + 36, "section characteristics")
            if raw_size and raw_ptr + raw_size > self.length:
                raise AuditError(f"section {name!r} raw data crosses PE end")
            if raw_size and raw_ptr % self.file_alignment:
                raise AuditError(f"section {name!r} raw pointer is misaligned")
            if va % self.section_alignment:
                raise AuditError(f"section {name!r} virtual address is misaligned")
            if va + max(vsize, raw_size) > self.size_of_image:
                raise AuditError(f"section {name!r} is outside SizeOfImage")
            sections.append({
                "name": name, "virtual_size": vsize, "virtual_address": va,
                "raw_size": raw_size, "raw_pointer": raw_ptr,
                "characteristics": characteristics,
                "executable": bool(characteristics & 0x20000000),
                "readable": bool(characteristics & 0x40000000),
                "writable": bool(characteristics & 0x80000000),
            })
        self.sections = sections
        virtual_ranges = sorted((s["virtual_address"],
                                 s["virtual_address"] + max(s["virtual_size"], s["raw_size"]))
                                for s in sections)
        for a, b in zip(virtual_ranges, virtual_ranges[1:]):
            if a[1] > b[0]:
                raise AuditError("PE sections overlap in virtual address space")
        max_end = max((s["virtual_address"] + max(s["virtual_size"], s["raw_size"])
                       for s in sections), default=0)
        if self.size_of_image != align_up(max_end, self.section_alignment):
            raise AuditError("PE SizeOfImage does not match section extents")

    def section_for_rva(self, rva: int, size: int) -> dict[str, Any]:
        if size < 0:
            raise AuditError("negative RVA read size")
        for s in self.sections:
            start = s["virtual_address"]
            if start <= rva and rva + size <= start + s["raw_size"]:
                return s
        raise AuditError(f"RVA {rva:#x}+{size:#x} is not backed by section raw data")

    def read_rva(self, rva: int, size: int) -> bytes:
        s = self.section_for_rva(rva, size)
        off = s["raw_pointer"] + (rva - s["virtual_address"])
        return self.data[off:off + size]

    def u32_rva(self, rva: int) -> int:
        return struct.unpack("<I", self.read_rva(rva, 4))[0]

    def u64_rva(self, rva: int) -> int:
        return struct.unpack("<Q", self.read_rva(rva, 8))[0]


def parse_relocations(pe: PeImage) -> dict[str, Any]:
    dir_off = pe.optional_offset + 112 + 5 * 8
    reloc_rva, reloc_size = struct.unpack_from("<II", pe.data, dir_off)
    if reloc_rva == 0 or reloc_size == 0:
        raise AuditError("PE has no base-relocation directory")
    raw = pe.read_rva(reloc_rva, reloc_size)
    pos = 0
    targets: list[int] = []
    types: dict[int, int] = {}
    blocks = 0
    while pos + 8 <= len(raw):
        page = struct.unpack_from("<I", raw, pos)[0]
        size = struct.unpack_from("<I", raw, pos + 4)[0]
        if page == 0 and size == 0:
            break
        if size < 8 or size & 3 or pos + size > len(raw):
            raise AuditError("malformed base-relocation block")
        entries = (size - 8) // 2
        if entries == 0:
            raise AuditError("empty base-relocation block")
        for idx in range(entries):
            entry = struct.unpack_from("<H", raw, pos + 8 + idx * 2)[0]
            typ = entry >> 12
            off = entry & 0x0FFF
            types[typ] = types.get(typ, 0) + 1
            if typ == 10:
                target = page + off
                if target + 8 > pe.size_of_image:
                    raise AuditError("DIR64 relocation target is outside image")
                targets.append(target)
            elif typ != 0:
                raise AuditError(f"unsupported relocation type {typ}")
        blocks += 1
        pos += size
    if pos != len(raw) and any(raw[pos:]):
        raise AuditError("trailing non-zero bytes in relocation directory")
    if len(targets) != len(set(targets)):
        raise AuditError("duplicate DIR64 relocation target")
    if not targets:
        raise AuditError("no DIR64 relocations found")
    return {"rva": reloc_rva, "size": reloc_size, "blocks": blocks,
            "entry_type_counts": {str(k): v for k, v in sorted(types.items())},
            "dir64_count": len(targets), "dir64_targets": sorted(targets)}


def _decode_b_target(word: int, pc: int) -> int | None:
    if word & 0xFC000000 != 0x14000000:
        return None
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return pc + (imm << 2)


def _decode_bl_target(word: int, pc: int) -> int | None:
    if word & 0xFC000000 != 0x94000000:
        return None
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return pc + (imm << 2)


def _is_blr(word: int) -> bool:
    return (word & 0xFFFFFC1F) == 0xD63F0000


def _is_br(word: int) -> bool:
    return (word & 0xFFFFFC1F) == 0xD61F0000


def _is_cbz_x(word: int) -> bool:
    return (word & 0xFF000000) == 0xB4000000


def _ldr_x_imm(word: int) -> tuple[int, int, int] | None:
    if word & 0xFFC00000 != 0xF9400000:
        return None
    rt = word & 0x1F
    rn = (word >> 5) & 0x1F
    imm = ((word >> 10) & 0xFFF) * 8
    return rt, rn, imm


def _scan_words(pe: PeImage, start: int, end: int) -> list[tuple[int, int]]:
    if end <= start or (end - start) & 3:
        raise AuditError(f"invalid code range {start:#x}..{end:#x}")
    raw = pe.read_rva(start, end - start)
    return [(start + i, struct.unpack_from("<I", raw, i)[0])
            for i in range(0, len(raw), 4)]


def _check_word_probes(pe: PeImage, probes: tuple[tuple[int, int, str], ...]) -> list[dict[str, Any]]:
    out = []
    for rva, expected, meaning in probes:
        actual = pe.u32_rva(rva)
        if actual != expected:
            raise AuditError(f"instruction probe mismatch at {rva:#x}: "
                             f"{actual:#010x} != {expected:#010x} ({meaning})")
        out.append({"rva": f"0x{rva:x}", "word": f"0x{actual:08x}",
                    "meaning": meaning, "matches": True})
    return out


def _wrapper_ranges() -> dict[int, tuple[int, int]]:
    starts = sorted([s["wrapper_rva"] for s in EFI_SLOTS] + [0x18E0])
    return {starts[i]: (starts[i], starts[i + 1]) for i in range(len(starts) - 1)}


def _analyze_wrapper(pe: PeImage, slot: dict[str, Any]) -> dict[str, Any]:
    start, end = _wrapper_ranges()[slot["wrapper_rva"]]
    words = _scan_words(pe, start, end)
    cbz = [(pc, w & 0x1F) for pc, w in words if _is_cbz_x(w)]
    blr = [pc for pc, w in words if _is_blr(w)]
    for pc, word in words:
        if _decode_bl_target(word, pc) is not None:
            raise AuditError(f"{slot['name']} wrapper contains an unexpected direct call")
        btarget = _decode_b_target(word, pc)
        if btarget is not None and not (start <= btarget < end):
            raise AuditError(f"{slot['name']} wrapper branch leaves its range")
    if len(blr) != 1 or not any(w == 0xD63F0100 for _, w in words):
        raise AuditError(f"{slot['name']} wrapper expected one blr x8")
    expected_off = slot["dal_vtable_index"] * 8
    dispatch = []
    for pc, word in words:
        if _ldr_x_imm(word) == (8, 9, expected_off):
            dispatch.append(f"0x{pc:x}")
    if len(dispatch) != 1:
        raise AuditError(f"{slot['name']} wrapper lacks unique DalClock vtable dispatch "
                         f"+0x{expected_off:x}")
    # Every wrapper in this image replaces caller-supplied This with the
    # global DAL handle before loading the vtable: adrp #0x1d000; ldr
    # x0,[x8,#0x780]; ldr x9,[x0,#8].
    global_sequence = (0x900000E8, 0xF943C100, 0xF9400409)
    if not all(any(w == x for _, w in words) for x in global_sequence):
        raise AuditError(f"{slot['name']} wrapper does not prove global DAL-handle use")
    expected_guard = slot["wrapper_pointer_guard"]
    if expected_guard is not None:
        if len(cbz) != 1:
            raise AuditError(f"{slot['name']} expected one null/pointer guard, got {len(cbz)}")
    elif cbz:
        raise AuditError(f"{slot['name']} has unexpected pointer guard")
    if slot["status_policy"] == "mapped":
        if not any(w == 0x7100001F for _, w in words):
            raise AuditError(f"{slot['name']} lacks cmp w0,#0 status mapping")
        if expected_guard is None:
            required = (0xD2F00009, 0xF2800309, 0x9A8903E0)
            if not all(any(w == x for _, w in words) for x in required):
                raise AuditError(f"{slot['name']} lacks direct EFI_PROTOCOL_ERROR mapping")
        else:
            required = (0xD2F00013, 0xF2800053, 0x91005A6A, 0x9A8A03F3, 0xAA1303E0)
            if not all(any(w == x for _, w in words) for x in required):
                raise AuditError(f"{slot['name']} lacks guarded EFI status mapping")
    elif slot["status_policy"] == "ignored_after_nonnull":
        if any(w == 0x7100001F for _, w in words):
            raise AuditError(f"{slot['name']} unexpectedly tests downstream status")
        for expected in (0x39403FE8, 0xAA1F03E0, 0x39000268):
            if not any(w == expected for _, w in words):
                raise AuditError(f"{slot['name']} lacks ignored-status copy behavior")
    else:
        raise AuditError(f"unknown status policy for {slot['name']}")
    raw = pe.read_rva(start, end - start)
    return {"name": slot["name"], "wrapper_rva": f"0x{start:x}",
            "wrapper_bytes_examined": end - start,
            "wrapper_sha256": sha256_bytes(raw),
            "dal_vtable_offset": f"0x{expected_off:x}",
            "dispatch_ldr_pc": dispatch[0], "blr_x8_pc": f"0x{blr[0]:x}",
            "pointer_guard_registers": [f"x{rt}" for _, rt in cbz],
            "status_policy": slot["status_policy"]}


def _summarize_lookup(pe: PeImage, start: int, end: int,
                      probes: tuple[tuple[int, int, str], ...],
                      expected_call_pc: int) -> dict[str, Any]:
    words = _scan_words(pe, start, end)
    direct_calls = []
    indirect = []
    for pc, word in words:
        bl = _decode_bl_target(word, pc)
        if bl is not None:
            direct_calls.append({"pc": f"0x{pc:x}", "target": f"0x{bl:x}"})
        if _is_blr(word) or _is_br(word):
            indirect.append(f"0x{pc:x}")
    expected = [{"pc": f"0x{expected_call_pc:x}", "target": "0x79e0"}]
    if direct_calls != expected:
        raise AuditError(f"lookup at {start:#x} changed call graph: {direct_calls}")
    if indirect:
        raise AuditError(f"lookup at {start:#x} contains indirect control transfer")
    probes_out = _check_word_probes(pe, probes)
    return {"function_rva": f"0x{start:x}", "function_end_rva": f"0x{end:x}",
            "function_sha256": sha256_bytes(pe.read_rva(start, end - start)),
            "instruction_count": len(words), "direct_calls": direct_calls,
            "indirect_calls": indirect, "npa_or_rpm_calls": 0,
            "hwio_or_mmio_calls": 0, "probes": probes_out,
            "conclusion": ("static engine path calls only the in-image byte-string "
                           "compare helper and otherwise reads the runtime clock context "
                           "tables; no NPA, RPM, HWIO or MMIO call is present")}


def _analyze_abi(pe: PeImage, reloc_targets: set[int]) -> dict[str, Any]:
    if pe.read_rva(0x16060, 16) != CLOCK_PROTOCOL_GUID_LE:
        raise AuditError("Clock protocol GUID missing at RVA 0x16060")
    version = pe.u64_rva(0x16110)
    if version != EXPECTED_PROTOCOL_VERSION:
        raise AuditError(f"unknown Clock protocol version {version:#x}")
    table_start = 0x16110
    if table_start in reloc_targets:
        raise AuditError("Version field must not be a DIR64 pointer")
    table_end = table_start + 8 + len(EFI_SLOTS) * 8
    if table_end in reloc_targets:
        raise AuditError("first qword after 0x10005 table must not be part of interface")
    actual_ptrs = [pe.u64_rva(table_start + 8 + i * 8) for i in range(len(EFI_SLOTS))]
    expected_ptrs = [s["wrapper_rva"] for s in EFI_SLOTS]
    if actual_ptrs != expected_ptrs:
        raise AuditError("Clock protocol table slots do not match the audited 0x10005 layout")
    for i in range(len(EFI_SLOTS)):
        rva = table_start + 8 + i * 8
        if rva not in reloc_targets:
            raise AuditError(f"clock protocol pointer slot at {rva:#x} lacks DIR64 relocation")

    if pe.u64_rva(DAL_DRIVER_INFO_RVA) != 0x1960:
        raise AuditError("DALClock driver-info attach pointer changed")
    if pe.u64_rva(DAL_DRIVER_INFO_RVA + 8) != 1:
        raise AuditError("DALClock device-id count changed")
    if pe.u64_rva(DAL_DRIVER_INFO_RVA + 16) != CLOCK_DEVICE_ID_RVA:
        raise AuditError("DALClock device-id pointer changed")
    if pe.u32_rva(CLOCK_DEVICE_ID_RVA) != CLOCK_DEVICE_ID_VALUE:
        raise AuditError("DALDEVICEID_CLOCK value changed")
    for rva in (DAL_DRIVER_INFO_RVA, DAL_DRIVER_INFO_RVA + 16):
        if rva not in reloc_targets:
            raise AuditError(f"DAL driver-info pointer at {rva:#x} lacks DIR64 relocation")

    vtable = [pe.u64_rva(DAL_VTABLE_RVA + i * 8) for i in range(len(DAL_CLOCK_VTABLE_EXPECTED))]
    if tuple(vtable) != DAL_CLOCK_VTABLE_EXPECTED:
        raise AuditError("DalClock bridge table does not match the audited image")
    for i in range(len(DAL_CLOCK_VTABLE_EXPECTED) + len(DAL_CLOCK_VTABLE_EXTENSION_OBSERVED)):
        rva = DAL_VTABLE_RVA + i * 8
        if rva not in reloc_targets:
            raise AuditError(f"DalClock vtable entry at {rva:#x} lacks DIR64 relocation")
    extension = [pe.u64_rva(DAL_VTABLE_RVA + (len(DAL_CLOCK_VTABLE_EXPECTED) + i) * 8)
                 for i in range(len(DAL_CLOCK_VTABLE_EXTENSION_OBSERVED))]
    if tuple(extension) != DAL_CLOCK_VTABLE_EXTENSION_OBSERVED:
        raise AuditError("unexpected DalClock extension entries")

    slots_out = []
    for slot in EFI_SLOTS:
        idx = slot["dal_vtable_index"]
        if pe.u64_rva(DAL_VTABLE_RVA + idx * 8) != slot["bridge_rva"]:
            raise AuditError(f"DalClock vtable index {idx} changed for {slot['name']}")
        bridge_pc = slot["bridge_rva"] + 0x10
        target = _decode_b_target(pe.u32_rva(bridge_pc), bridge_pc)
        if target != slot["engine_rva"]:
            raise AuditError(f"{slot['name']} bridge target changed: {target}")
        if not pe.section_for_rva(slot["wrapper_rva"], 4)["executable"]:
            raise AuditError(f"{slot['name']} wrapper is not executable")
        wrapper = _analyze_wrapper(pe, slot)
        if slot["status_policy"] == "ignored_after_nonnull":
            observed = ("NULL pointer -> 0x8000000000000002 (EFI_INVALID_PARAMETER); "
                        "non-NULL -> copies one zero-initialized stack byte and returns "
                        "EFI_SUCCESS even when the internal DAL call returns non-zero")
        else:
            observed = ("NULL guarded pointer -> 0x8000000000000002 (EFI_INVALID_PARAMETER); "
                        "internal result zero -> EFI_SUCCESS; internal non-zero -> "
                        "0x8000000000000018 (EFI_PROTOCOL_ERROR)")
        slots_out.append({
            "protocol_offset": f"0x{slot['offset']:x}", "name": slot["name"],
            "prototype": slot["prototype"], "output_args": slot["output_args"],
            "documented_statuses": ["EFI_SUCCESS", "EFI_PROTOCOL_ERROR"],
            "wrapper_observed_status_contract": observed, "wrapper": wrapper,
            "dal_vtable_index": idx, "dal_bridge_rva": f"0x{slot['bridge_rva']:x}",
            "engine_rva": f"0x{slot['engine_rva']:x}",
            "this_argument": ("wrapper ignores caller This and uses the global DAL handle "
                              "at RVA 0x1d780"),
            "side_effect_status": slot["side_effect_contract"],
            "evidence_level": ("binary_dispatch_and_engine_static" if slot["name"] in
                               ("GetClockID", "GetClockPowerDomainID") else
                               "binary_wrapper_and_dispatch_static"),
        })
    return {
        "version": {"rva": "0x16110", "value": f"0x{version:x}",
                    "expected": f"0x{EXPECTED_PROTOCOL_VERSION:x}"},
        "protocol_guid": {"rva": "0x16060", "value": CLOCK_PROTOCOL_GUID},
        "table_bytes": 8 + len(EFI_SLOTS) * 8,
        "table_end_rva": f"0x{table_end:x}",
        "adjacent_qword_after_table": {
            "rva": "0x161a8", "value": f"0x{pe.u64_rva(0x161a8):x}",
            "relocated": 0x161A8 in reloc_targets,
            "classification": "not part of EFI_CLOCK_PROTOCOL 0x10005"},
        "dal_driver_info": {
            "rva": "0x107d8", "attach_rva": "0x1960", "device_id_count": 1,
            "device_id_pointer_rva": "0x161a8", "device_id": "0x02000145"},
        "dal_vtable": {
            "rva": "0x107f0",
            "documented_prefix_count": len(DAL_CLOCK_VTABLE_EXPECTED),
            "documented_prefix_rvas": [f"0x{x:x}" for x in DAL_CLOCK_VTABLE_EXPECTED],
            "extension_entries_not_in_ddiclock": [f"0x{x:x}" for x in extension]},
        "slots": slots_out,
        "name_lookup_analysis": {
            "GetClockID": {
                "wrapper_rva": "0x145c", "dal_bridge_rva": "0x1b1c",
                "engine": _summarize_lookup(pe, 0x2780, 0x280C, GET_CLOCK_ID_PROBES, 0x27D8),
                "input_validation": ("wrapper checks only ClockId (x2); engine checks both "
                                     "ClockName (x21) and ClockId (x19), returning -0x18 for "
                                     "either null, which the wrapper maps to EFI_PROTOCOL_ERROR"),
                "id_rule": ("on strcmp match over context+0x108 entries (stride 0x20), stores "
                            "the matched entry pointer into *ClockId; not a numeric index and "
                            "not proven stable across another driver instance"),
                "output_on_not_found": "initialized to zero before the search; returns -0x29 to wrapper",
            },
            "GetClockPowerDomainID": {
                "wrapper_rva": "0x1718", "dal_bridge_rva": "0x1bf8",
                "engine": _summarize_lookup(pe, 0x3AB4, 0x3B50,
                                            POWER_DOMAIN_ID_PROBES, 0x3B14),
                "input_validation": ("wrapper checks only ClockPowerDomainId (x2); engine checks "
                                     "both name and output and can return -0x18"),
                "id_rule": ("on strcmp match over context+0x118 entries (stride 0x28), stores "
                            "the matched entry pointer into *ClockPowerDomainId; no numeric "
                            "ID derivation is claimed"),
                "output_on_not_found": "initialized to zero before the search; returns -0x29 to wrapper",
            },
            "other_methods": ("not claimed read-only: wrapper dispatch was verified, but their "
                              "engine side effects were not audited by M1"),
        },
    }


def _inspect_payload_budget(payload_json: dict[str, Any], image: bytes | None = None) -> dict[str, Any]:
    args = payload_json.get("kernel_args")
    if not isinstance(args, str):
        raise AuditError("payload metadata lacks kernel_args")
    encoded = args.encode("ascii")
    limit = int(payload_json.get("kernel_args_limit_bytes", 1024))
    report = {
        "kernel_args_utf8_bytes_without_nul": len(encoded),
        "kernel_args_utf8_bytes_with_nul": len(encoded) + 1,
        "kernel_args_limit_bytes": limit,
        "kernel_args_free_bytes": limit - (len(encoded) + 1),
        "kernel_args_field_matches": (
            payload_json.get("kernel_args_bytes_without_nul") in (None, len(encoded)) and
            payload_json.get("kernel_args_bytes_with_nul") in (None, len(encoded) + 1)
        ),
    }
    if report["kernel_args_free_bytes"] < 0 or not report["kernel_args_field_matches"]:
        raise AuditError("payload kernel argument budget or metadata is inconsistent")
    if image is not None:
        sys.path.insert(0, str(ROOT / "scripts"))
        from cheeseburger_modem_ufs_audit import FatVolume
        vol = FatVolume(image)
        tree = vol.verify_tree()
        content_bytes = sum(item["size"] for item in tree["files"])
        allocated_bytes = sum(item["allocated_bytes"] for item in tree["files"])
        used_clusters = tree["used_cluster_count"]
        free_clusters = vol.declared_clusters - used_clusters
        report["esp_volume"] = {
            "volume_bytes": len(image), "fat_type": f"FAT{vol.fat_type}",
            "cluster_bytes": vol.cluster_bytes, "declared_clusters": vol.declared_clusters,
            "used_clusters_referenced_by_tree": used_clusters,
            "free_clusters": free_clusters, "file_content_bytes": content_bytes,
            "allocated_file_bytes": allocated_bytes,
            "free_cluster_bytes": free_clusters * vol.cluster_bytes,
            "image_sha256": sha256_bytes(image),
            "metadata_payload_sha256": payload_json.get("payload_sha256"),
        }
        if payload_json.get("payload_sha256") not in (None, sha256_bytes(image)):
            raise AuditError("payload image hash does not match payload.json")
    return report


def inspect_fvmain_text(text: str) -> dict[str, Any]:
    patterns = {
        "total": r"EFI_FV_TOTAL_SIZE\s*=\s*0x([0-9a-fA-F]+)",
        "used": r"EFI_FV_TAKEN_SIZE\s*=\s*0x([0-9a-fA-F]+)",
    }
    values: dict[str, Any] = {}
    for key, pat in patterns.items():
        m = re.search(pat, text)
        if not m:
            raise AuditError(f"FVMAIN text lacks {key} size")
        values[key] = int(m.group(1), 16)
    if values["used"] > values["total"]:
        raise AuditError("FVMAIN used bytes exceed total")
    values["free"] = values["total"] - values["used"]
    values["audit_text_sha256"] = sha256_bytes(text.encode("utf-8"))
    return values


def inspect_rebs_capacity(header_text: str) -> dict[str, Any]:
    def macro(name: str) -> int:
        m = re.search(rf"#define\s+{re.escape(name)}\s+([0-9]+)u", header_text)
        if not m:
            raise AuditError(f"RpmEbsCapture.h lacks {name}")
        return int(m.group(1))
    size = macro("RPM_EBS_CAPTURE_SIZE")
    header = macro("RPM_EBS_CAPTURE_HEADER_SIZE")
    event = macro("RPM_EBS_CAPTURE_EVENT_SIZE")
    events = macro("RPM_EBS_CAPTURE_MAX_EVENTS")
    attempts = macro("RPM_EBS_CAPTURE_MAX_ATTEMPTS")
    tracker = macro("RPM_EBS_TRACKER_DIAG_DATA_SIZE")
    order = macro("RPM_EBS_ORDER_DIAG_SIZE")
    tail = macro("RPM_EBS_TAIL_DIAG_RAW_SIZE")
    crc = 4
    event_end = header + event * events
    tail_region = size - crc - event_end
    if tail_region != tracker + order + tail:
        raise AuditError("REBS tail accounting is inconsistent")
    return {
        "record_bytes": size, "header_bytes": header, "event_bytes": event,
        "event_capacity": events, "attempt_capacity": attempts,
        "event_array_end_offset": event_end, "crc_offset": size - crc,
        "crc_bytes": crc, "reserved_tail_bytes": tail_region,
        "reserved_tail_breakdown": {"tracker_diag_bytes": tracker,
                                    "order_diag_bytes": order,
                                    "tail_diag_bytes": tail},
        "reserved_tail_free_bytes": tail_region - (tracker + order + tail),
        "all_tail_bytes_allocated": tail_region == tracker + order + tail,
    }


def audit_fd(fd: bytes, *, expected_fd_sha256: str | None = None,
             expected_pe_sha256: str | None = None) -> dict[str, Any]:
    fd_hash = sha256_bytes(fd)
    if expected_fd_sha256 is not None and fd_hash != expected_fd_sha256.lower():
        raise AuditError("FD SHA-256 does not match the bound reference")
    extracted = extract_inner_fv(fd)
    clock = find_clock_ffs(extracted)
    pe_info = _extract_clock_pe(extracted, clock)
    pe = PeImage(pe_info["pe_body"])
    pe_hash = sha256_bytes(pe_info["pe_body"])
    if expected_pe_sha256 is not None and pe_hash != expected_pe_sha256.lower():
        raise AuditError("ClockDxe PE SHA-256 does not match the bound reference")
    if len(pe_info["pe_body"]) != REFERENCE_CLOCKDxe_PE_BYTES:
        raise AuditError("unexpected ClockDxe PE size")
    if pe.image_base != 0:
        raise AuditError("unexpected non-zero ClockDxe ImageBase")
    reloc = parse_relocations(pe)
    reloc_set = set(reloc["dir64_targets"])
    publish_probes = _check_word_probes(pe, PUBLISH_PROBES)
    attach_probes = _check_word_probes(pe, DAL_ATTACH_PROBES)
    abi = _analyze_abi(pe, reloc_set)

    inner = extracted["inner"]
    sections = pe_info["sections"]
    dep_sections = [s for s in sections if s["type"] in (0x13, 0x1B)]
    return {
        "scope": "offline static ClockDxe FD/PE audit; no runtime calls or writes",
        "inputs": {
            "fd_sha256": fd_hash, "fd_bytes": len(fd),
            "expected_fd_sha256": expected_fd_sha256,
            "fd_matches_expected": (expected_fd_sha256 is None or fd_hash == expected_fd_sha256.lower()),
            "decompressed_inner_fv_sha256": sha256_bytes(inner),
            "decompressed_inner_fv_bytes": len(inner),
            "inner_fv_base": extracted["inner_fv_base"],
            "inner_fv_length": extracted["inner_fv"]["length"],
            "inner_fv_header_length": extracted["inner_fv"]["header_length"],
            "inner_ffs_file_count": len(extracted["inner_fv"]["files"]),
            "outer_fv_length": extracted["outer"]["length"],
            "outer_fv_files": [{"guid": f["guid"], "type": f["type"], "size": f["size"],
                                "offset": f["offset"]} for f in extracted["outer"]["files"]],
        },
        "clockd": {
            "ffs_guid": CLOCK_FFS_GUID,
            "ffs_offset_rel_inner_fv": clock["offset"], "ffs_size": clock["size"],
            "ffs_type": f"0x{clock['type']:x}", "ffs_state": f"0x{clock['state']:x}",
            "ffs_raw_sha256": sha256_bytes(clock["raw"]),
            "pe_mz_offset_rel_inner_fv": pe_info["mz_offset_rel_inner_fv"],
            "pe_mz_offset_in_decompressed_blob": pe_info["mz_offset_in_inner"],
            "pe_bytes": len(pe_info["pe_body"]), "pe_sha256": pe_hash,
            "expected_pe_sha256": expected_pe_sha256,
            "pe_matches_expected": (expected_pe_sha256 is None or pe_hash == expected_pe_sha256.lower()),
            "pe_machine": f"0x{pe.machine:x}", "pe_image_base": f"0x{pe.image_base:x}",
            "pe_entry_rva": f"0x{pe.entry_rva:x}", "pe_size_of_image": f"0x{pe.size_of_image:x}",
            "pe_number_of_sections": pe.number_of_sections,
            "ffs_sections": [{"offset": f"0x{s['pos']:x}", "size": f"0x{s['size']:x}",
                              "type": f"0x{s['type']:x}", "sha256": sha256_bytes(s["body"])}
                             for s in sections],
            "deps": [sha256_bytes(s["body"]) for s in dep_sections],
            "pe_sections": pe.sections,
        },
        "relocations": {
            "rva": f"0x{reloc['rva']:x}", "size": f"0x{reloc['size']:x}",
            "blocks": reloc["blocks"], "entry_type_counts": reloc["entry_type_counts"],
            "dir64_count": reloc["dir64_count"],
            "protocol_table_dir64_targets": [f"0x{0x16118 + i * 8:x}" for i in range(len(EFI_SLOTS))
                                             if (0x16118 + i * 8) in reloc_set],
            "protocol_version_relocated": 0x16110 in reloc_set,
            "protocol_table_end_relocated": 0x161A8 in reloc_set,
        },
        "publication": {
            "main_entry_rva": "0x18e0", "publish_probes": publish_probes,
            "dal_attach_probes": attach_probes, "published_guid_rva": "0x16060",
            "published_interface_rva": "0x16110",
            "boot_services_pointer_global_rva": f"0x{BOOT_SERVICES_GLOBAL_RVA:x}",
            "boot_services_install_multiple_offset": "0x148",
            "status": ("static_install_path_present; runtime dispatch, successful "
                       "InstallMultipleProtocolInterfaces, and lifecycle remain unproven"),
        },
        "abi": abi,
        "external_references": {"efi_clock_0x10005": ABI_10005_SOURCE,
                                "dinnerabc_0x10009": ABI_10009_REFERENCE},
    }


def build_report(fd_path: Path, *, expected_fd_sha256: str | None = None,
                 expected_pe_sha256: str | None = None,
                 fvmain_text_path: Path | None = None,
                 payload_json_path: Path | None = None,
                 payload_image_path: Path | None = None) -> dict[str, Any]:
    report = {
        "schema": 1, "kind": "cheeseburger-eficlock-fd-pe-audit",
        "audit": audit_fd(fd_path.read_bytes(), expected_fd_sha256=expected_fd_sha256,
                          expected_pe_sha256=expected_pe_sha256),
        "budget": {},
        "qualification": {
            "offline_only": True, "hardware": False,
            "runtime_protocol_available_proven": False,
            "module_dispatch_side_effects_proven_safe": False,
            "name_lookup_engine_npa_or_mmio_calls": 0,
            "clock_or_power_request_sent": False,
            "m2_runtime_probe_implemented": False,
            "m3_power_requests_implemented": False, "source_mutated": False,
        },
    }
    if fvmain_text_path is not None:
        text = fvmain_text_path.read_text(encoding="utf-8")
        fv = inspect_fvmain_text(text)
        fv["source_file_sha256"] = sha256_file(fvmain_text_path)
        report["budget"]["fvmain"] = fv
    if payload_json_path is not None:
        payload_meta = json.loads(payload_json_path.read_text(encoding="utf-8"))
        image = payload_image_path.read_bytes() if payload_image_path is not None else None
        report["budget"]["payload"] = _inspect_payload_budget(payload_meta, image)
        report["budget"]["payload"]["metadata_file_sha256"] = sha256_file(payload_json_path)
    rebs_path = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
    if rebs_path.is_file():
        report["budget"]["rebs"] = inspect_rebs_capacity(rebs_path.read_text(encoding="utf-8"))
        report["budget"]["rebs"]["source_header_sha256"] = sha256_file(rebs_path)
    if not report["budget"]:
        del report["budget"]
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fd", type=Path, required=True, help="outer MSM8998 UEFI FD")
    parser.add_argument("--expect-fd-sha256", help="bind the FD to a known build hash")
    parser.add_argument("--expect-pe-sha256", help="bind the ClockDxe PE to a known build hash")
    parser.add_argument("--fvmain-text", type=Path, help="FVMAIN.Fv.txt from the current build")
    parser.add_argument("--payload-json", type=Path, help="payload.json budget metadata")
    parser.add_argument("--payload-image", type=Path, help="payload.img FAT volume to inspect")
    parser.add_argument("--output", type=Path, help="write JSON report here as well as stdout")
    args = parser.parse_args(argv)
    try:
        report = build_report(
            args.fd, expected_fd_sha256=args.expect_fd_sha256,
            expected_pe_sha256=args.expect_pe_sha256,
            fvmain_text_path=args.fvmain_text,
            payload_json_path=args.payload_json,
            payload_image_path=args.payload_image,
        )
    except (OSError, AuditError, json.JSONDecodeError) as exc:
        parser.exit(2, f"eficlock audit failed: {exc}\n")
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
