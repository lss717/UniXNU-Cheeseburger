# SPDX-License-Identifier: MIT
"""GPU-A2b.31 offline UEFI map and RPM handoff audit.

No device, image build, MMIO, RPM write, or GPU submission is performed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import a2b29_adt_handoff as a29  # noqa: E402

EDK2_REL_FILES = {
    "platform_map": "Silicon/QC/Msm8998/QcomPkg/Library/PlatformMemoryMapLib/PlatformMemoryMapLib.c",
    "platform_header": "Platforms/Msm8998FamilyPkg/Include/Library/PlatformMemoryMapLib.h",
    "memory_init": "Platforms/Msm8998FamilyPkg/MemoryInitPei/MemoryInitPeiLib.c",
    "msm8998_dsc": "Platforms/Msm8998Pkg/Msm8998.dsc",
    "cheeseburger_dsc": "Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.dsc",
    "gcd": "Common/edk2/MdeModulePkg/Core/Dxe/Gcd/Gcd.c",
    "page": "Common/edk2/MdeModulePkg/Core/Dxe/Mem/Page.c",
    "uefi_spec_h": "Common/edk2/MdePkg/Include/Uefi/UefiSpec.h",
    "pi_hob_h": "Common/edk2/MdePkg/Include/Pi/PiHob.h",
}
LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
DESCRIPTOR_STRUCT_SIZE = 40
RPM_BASE = 0x778000
RPM_ACTIVE_SIZE = 0x7000
RPM_XBL_FD_SIZE = 0x8000


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def line_of(text: str, needle: str) -> int:
    pos = text.find(needle)
    require(pos >= 0, f"missing source anchor: {needle}")
    return text.count("\n", 0, pos) + 1


def git_show(repo: Path, commit: str, rel: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{rel}"],
                          capture_output=True, check=True, timeout=30)
    return proc.stdout


def parse_header_macros(header: str) -> dict:
    result = {}
    for name in ("MMAP_IO", "UNCACHEABLE", "MmIO", "NS_DEVICE"):
        m = re.search(r"^#define\s+" + re.escape(name) + r"\s+(\S+)", header, re.M)
        require(m is not None, f"missing macro {name} in PlatformMemoryMapLib.h")
        result[name] = m.group(1)
    enum = re.search(r"typedef\s+enum\s*\{([^}]+)\}\s*DeviceMemoryAddHob", header, re.S)
    require(enum is not None, "missing DeviceMemoryAddHob enum")
    items = [x.strip() for x in enum.group(1).split(",") if x.strip()]
    require("AddDev" in items, "AddDev missing from DeviceMemoryAddHob")
    result["AddDev"] = {"ordinal": items.index("AddDev"), "enum": items}
    return result


def parse_platform_rpm_entry(source: str) -> dict:
    matches = re.findall(
        r'\{\s*"RPM MSG RAM"\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*'
        r'([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*,\s*'
        r'([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\}', source)
    require(len(matches) == 1, "platform table must contain one RPM MSG RAM entry")
    base, length, hob_option, resource_type, resource_attr, memory_type, arm_attr = matches[0]
    return {
        "line": line_of(source, '"RPM MSG RAM"'),
        "base": int(base, 16),
        "length": int(length, 16),
        "hob_option": hob_option,
        "resource_type": resource_type,
        "resource_attribute": resource_attr,
        "memory_type": memory_type,
        "arm_attribute": arm_attr,
    }


def analyze_edk2_source(edk2_root: Path) -> dict:
    paths = {key: edk2_root / rel for key, rel in EDK2_REL_FILES.items()}
    for path in paths.values():
        require(path.is_file(), f"missing edk2 source: {path}")
    text = {key: read_text(path) for key, path in paths.items()}
    macros = parse_header_macros(text["platform_header"])
    rpm = parse_platform_rpm_entry(text["platform_map"])
    require(rpm["base"] == RPM_BASE and rpm["length"] == RPM_XBL_FD_SIZE,
            "unexpected platform RPM entry")
    require(macros["MMAP_IO"] == "EFI_RESOURCE_MEMORY_MAPPED_IO", "MMAP_IO macro drifted")
    require(macros["UNCACHEABLE"] == "EFI_RESOURCE_ATTRIBUTE_UNCACHEABLE", "UNCACHEABLE drifted")
    require(macros["MmIO"] == "EfiMemoryMappedIO", "MmIO macro drifted")
    require(macros["NS_DEVICE"] == "ARM_MEMORY_REGION_ATTRIBUTE_NONSECURE_DEVICE", "NS_DEVICE drifted")
    require(rpm["hob_option"] == "AddDev", "RPM entry is no longer AddDev")
    require(rpm["resource_type"] == "MMAP_IO" and rpm["resource_attribute"] == "UNCACHEABLE",
            "RPM resource type/attribute changed")
    require(rpm["memory_type"] == "MmIO", "RPM memory type changed")

    dsc = text["msm8998_dsc"]
    require("PlatformMemoryMapLib|Silicon/QC/Msm8998/QcomPkg/Library/PlatformMemoryMapLib/PlatformMemoryMapLib.inf" in dsc,
            "Msm8998.dsc does not pin PlatformMemoryMapLib")
    require("!include Platforms/Msm8998Pkg/Msm8998.dsc" in text["cheeseburger_dsc"],
            "cheeseburger.dsc does not include Msm8998.dsc")

    mem = text["memory_init"]
    require("GetPlatformMemoryMap()" in mem, "MemoryInitPei does not read platform table")
    require("case AddDev:" in mem, "MemoryInitPei does not handle AddDev")
    require("BuildResourceDescriptorHob(" in mem and
            "Desc->ResourceType, Desc->ResourceAttribute, Desc->Address, Desc->Length" in mem,
            "MemoryInitPei resource HOB path changed")
    require("BuildMemoryAllocationHob(" in mem and
            "Desc->Address, Desc->Length, Desc->MemoryType" in mem,
            "MemoryInitPei allocation HOB path changed")

    gcd = text["gcd"]
    page = text["page"]
    require("case EFI_RESOURCE_MEMORY_MAPPED_IO:" in gcd and
            "GcdMemoryType = EfiGcdMemoryTypeMemoryMappedIo;" in gcd,
            "GCD MMIO HOB mapping missing")
    require("CoreInternalAddMemorySpace (" in gcd, "GCD add path missing")
    runtime_cap = "Entry->Capabilities = Capabilities | EFI_MEMORY_RUNTIME | EFI_MEMORY_PORT_IO;"
    require(runtime_cap in gcd, "GCD MMIO capability/runtime split missing")
    add_start = gcd.index("case GCD_ADD_MEMORY_OPERATION:", gcd.index("CoreConvertSpace ("))
    add_end = gcd.index("case GCD_ADD_IO_OPERATION:", add_start)
    add_block = gcd[add_start:add_end]
    require("Entry->Attributes" not in add_block,
            "GCD add path unexpectedly sets Attributes runtime")
    alloc_start = gcd.index("CoreAllocateSpace (")
    alloc_end = gcd.index("return Status;", alloc_start)
    alloc_block = gcd[alloc_start:alloc_end]
    require("Entry->Attributes" not in alloc_block,
            "GCD allocate path unexpectedly sets Attributes runtime")
    gcd_norm = re.sub(r"\s+", " ", gcd)
    require("if (!EFI_ERROR (Status) && ((Descriptor.GcdMemoryType == EfiGcdMemoryTypeSystemMemory) || (Descriptor.GcdMemoryType == EfiGcdMemoryTypeMoreReliable))) { CoreAddMemoryDescriptor (" in gcd_norm,
            "GCD allocation HOB no longer limits legacy memory-map insertion to system memory")
    require("((GcdMapEntry->GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo) &&" in page and
            "((GcdMapEntry->Attributes & EFI_MEMORY_RUNTIME) == EFI_MEMORY_RUNTIME)" in page,
            "CoreGetMemoryMap entry count filter missing")
    require("((MergeGcdMapEntry.GcdMemoryType == EfiGcdMemoryTypeMemoryMappedIo) &&" in page and
            "((MergeGcdMapEntry.Attributes & EFI_MEMORY_RUNTIME) == EFI_MEMORY_RUNTIME)" in page,
            "CoreGetMemoryMap emit filter missing")
    stride_anchor = "Size += sizeof (UINT64) - (Size % sizeof (UINT64));"
    require("Size = sizeof (EFI_MEMORY_DESCRIPTOR);" in page and stride_anchor in page,
            "CoreGetMemoryMap stride formula missing")
    stride = DESCRIPTOR_STRUCT_SIZE + 8 - (DESCRIPTOR_STRUCT_SIZE % 8)
    require(stride == 48, "unexpected computed descriptor stride")

    hits = []
    scanned = 0
    for rel_dir in ("Platforms/Msm8998Pkg", "Platforms/Msm8998FamilyPkg", "Silicon/QC/Msm8998"):
        directory = edk2_root / rel_dir
        if not directory.is_dir():
            continue
        for path in directory.rglob("*"):
            if path.suffix.lower() not in (".c", ".h"):
                continue
            scanned += 1
            body = path.read_text(encoding="utf-8", errors="ignore")
            if "SetMemorySpaceAttributes" in body or "EFI_MEMORY_RUNTIME" in body:
                hits.append(str(path.relative_to(edk2_root)))
    require(not hits, "platform source now contains runtime override: " + ", ".join(hits[:5]))

    files = {key: {"path": rel, "bytes": paths[key].stat().st_size,
                   "sha256": sha256(paths[key].read_bytes())}
             for key, rel in EDK2_REL_FILES.items()}
    return {
        "files": files,
        "platform_table": rpm,
        "macros": {
            "MMAP_IO": macros["MMAP_IO"],
            "UNCACHEABLE": macros["UNCACHEABLE"],
            "MmIO": macros["MmIO"],
            "NS_DEVICE": macros["NS_DEVICE"],
            "AddDev_ordinal": macros["AddDev"]["ordinal"],
        },
        "flow": {
            "dsc_selects_platform_memory_map_lib": True,
            "cheeseburger_includes_msm8998_dsc": True,
            "memory_peim_reads_platform_table": True,
            "memory_peim_emits_resource_hob": True,
            "memory_peim_emits_memory_allocation_hob": True,
            "gcd_maps_mmap_io_resource_to_memory_mapped_io": True,
            "gcd_add_sets_runtime_in_capabilities_only": True,
            "gcd_allocate_does_not_set_attributes": True,
            "gcd_allocation_hob_adds_legacy_map_only_for_system_memory": True,
            "core_get_memory_map_filters_on_attributes_runtime": True,
            "core_get_memory_map_emits_non_runtime_mmio": False,
            "descriptor_struct_bytes": DESCRIPTOR_STRUCT_SIZE,
            "returned_descriptor_stride": stride,
            "runtime_override_hits": hits,
            "scanned_platform_source_files": scanned,
        },
        "anchors": {
            "platform_table_line": rpm["line"],
            "memory_peim_get_table_line": line_of(mem, "GetPlatformMemoryMap()"),
            "memory_peim_resource_hob_line": line_of(mem, "BuildResourceDescriptorHob("),
            "memory_peim_allocation_hob_line": line_of(mem, "BuildMemoryAllocationHob("),
            "gcd_mmio_hob_line": line_of(gcd, "case EFI_RESOURCE_MEMORY_MAPPED_IO:"),
            "gcd_runtime_capability_line": line_of(gcd, runtime_cap),
            "core_count_filter_line": line_of(page, "((GcdMapEntry->Attributes & EFI_MEMORY_RUNTIME) == EFI_MEMORY_RUNTIME)"),
            "core_emit_filter_line": line_of(page, "((MergeGcdMapEntry.Attributes & EFI_MEMORY_RUNTIME) == EFI_MEMORY_RUNTIME)"),
            "core_stride_formula_line": line_of(page, stride_anchor),
        },
    }


def decode_fd_rpm_entry(fd: bytes) -> dict:
    needle = b"RPM MSG RAM\x00"
    positions = []
    start = 0
    while True:
        pos = fd.find(needle, start)
        if pos < 0:
            break
        positions.append(pos)
        start = pos + 1
    valid = []
    for pos in positions:
        if pos + 72 > len(fd):
            continue
        address, length, hob, rtype, rattr, mtype, arm = struct.unpack_from("<QQIIIII", fd, pos + 32)
        if address == RPM_BASE and length == RPM_XBL_FD_SIZE:
            valid.append((pos, address, length, hob, rtype, rattr, mtype, arm))
    require(len(valid) == 1, f"unexpected FD RPM table occurrences: {positions}")
    pos, address, length, hob, rtype, rattr, mtype, arm = valid[0]
    require((hob, rtype, rattr, mtype, arm) == (2, 1, 0x400, 0xB, 9),
            f"unexpected FD RPM table fields: {(hob, rtype, rattr, mtype, arm)!r}")
    return {
        "name_offset": pos,
        "total_occurrences_of_name_string": len(positions),
        "raw_hex_72": fd[pos:pos + 72].hex(),
        "sha256_72": sha256(fd[pos:pos + 72]),
        "address": address,
        "length": length,
        "hob_option_ordinal": hob,
        "resource_type": rtype,
        "resource_attribute": rattr,
        "memory_type": mtype,
        "arm_attribute": arm,
        "symbolic": {
            "address": "0x00778000", "length": "0x00008000", "hob_option": "AddDev",
            "resource_type": "EFI_RESOURCE_MEMORY_MAPPED_IO",
            "resource_attribute": "EFI_RESOURCE_ATTRIBUTE_UNCACHEABLE",
            "memory_type": "EfiMemoryMappedIO",
            "arm_attribute": "ARM_MEMORY_REGION_ATTRIBUTE_NONSECURE_DEVICE",
        },
    }


def lzma_section_contains(fd: bytes, needle: bytes) -> dict:
    occurrences = []
    for pos in range(len(fd)):
        if fd.startswith(LZMA_GUID, pos):
            occurrences.append(pos)
    for pos in occurrences:
        start = pos - 4
        if start < 0 or pos + 22 > len(fd):
            continue
        size = int.from_bytes(fd[start:start + 3], "little")
        if size < 24 or start + size > len(fd):
            continue
        data_at = struct.unpack_from("<H", fd, pos + 16)[0]
        if data_at != 24:
            continue
        try:
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 << 20)
            expanded = decoder.decompress(fd[start + data_at:start + size], max_length=64 << 20)
        except lzma.LZMAError:
            continue
        if expanded and decoder.eof and needle in expanded:
            return {
                "found": True,
                "lzma_guid_offset": pos,
                "section_offset": start,
                "section_size": size,
                "expanded_size": len(expanded),
            }
    return {"found": False, "lzma_guid_offsets": occurrences}


def unpack_boot_firmware(boot_image: Path) -> bytes:
    data = boot_image.read_bytes()
    require(len(data) >= 2048 and data[:8] == b"ANDROID!", "not an Android boot image")
    fields = struct.unpack_from("<8s10I", data, 0)
    kernel_size = fields[1]
    require(2048 + kernel_size <= len(data), "boot image kernel section truncated")
    kernel = data[2048:2048 + kernel_size]
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    firmware = dec.decompress(kernel)
    require(dec.eof and dec.unused_data, "boot image kernel is not gzip firmware + DTB")
    return firmware


def build_root_default(edk2_root: Path) -> Path:
    return edk2_root / "workspace/Build/cheeseburger/DEBUG_CLANG38"


def analyze_firmware(fd_bytes: bytes, firmware_source: Path, boot_image: Path | None,
                     edk2_root: Path) -> dict:
    build = build_root_default(edk2_root)
    dxe = build / "AARCH64/DxeCore.efi"
    platform_obj = build / ("AARCH64/Silicon/QC/Msm8998/QcomPkg/Library/"
                            "PlatformMemoryMapLib/PlatformMemoryMapLib/OUTPUT/PlatformMemoryMapLib.obj")
    mem_obj = build / ("AARCH64/Platforms/Msm8998FamilyPkg/MemoryInitPei/"
                       "MemoryInitPeiLib/OUTPUT/MemoryInitPeiLib.obj")
    static_libs = build / "AARCH64/ArmPlatformPkg/PrePi/PeiUniCore/OUTPUT/static_library_files.lst"
    for path in (dxe, platform_obj, mem_obj, static_libs):
        require(path.is_file(), f"missing build artifact: {path}")
    libs = read_text(static_libs)
    require("PlatformMemoryMapLib.lib" in libs and "MemoryInitPeiLib.lib" in libs,
            "build static library list does not include platform map/memory-init libs")
    dxe_bytes = dxe.read_bytes()
    embedded_dxe = lzma_section_contains(fd_bytes, dxe_bytes)
    require(embedded_dxe["found"], "actual built DxeCore.efi is not embedded in firmware FD")
    fd_entry = decode_fd_rpm_entry(fd_bytes)
    result = {
        "firmware_fd_sha256": sha256(fd_bytes),
        "firmware_fd_bytes": len(fd_bytes),
        "fd_rpm_entry": fd_entry,
        "build_artifacts": {
            "dxe_core_efi_sha256": sha256(dxe_bytes),
            "dxe_core_efi_exact_bytes_embedded_in_fd": True,
            "dxe_core_efi_embedding": embedded_dxe,
            "platform_memory_map_obj_sha256": sha256(platform_obj.read_bytes()),
            "memory_init_pei_obj_sha256": sha256(mem_obj.read_bytes()),
            "static_library_list_has_platform_memory_map": True,
            "static_library_list_has_memory_init_pei": True,
        },
    }
    if boot_image is not None:
        boot_fw = unpack_boot_firmware(boot_image)
        require(boot_fw == fd_bytes, "boot image embedded firmware differs from firmware FD")
        result["boot_image"] = {
            "file": boot_image.name,
            "sha256": sha256(boot_image.read_bytes()),
            "embedded_firmware_matches_fd": True,
        }
    return result


def _write_c_driver() -> str:
    return r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

int a2b31_write_corr(unsigned char *out, const void *map, size_t map_size,
                     size_t stride, unsigned long long tag, unsigned int flags);

int main(int argc, char **argv)
{
  FILE *f;
  long size;
  unsigned char *map;
  unsigned char out[184];
  unsigned long long tag;
  if (argc != 4) return 2;
  f = fopen(argv[1], "rb");
  if (!f) return 3;
  fseek(f, 0, SEEK_END); size = ftell(f); fseek(f, 0, SEEK_SET);
  if (size <= 0 || size > (1L << 20)) return 4;
  map = (unsigned char *)malloc((size_t)size);
  if (!map) return 5;
  if (fread(map, 1, (size_t)size, f) != (size_t)size) return 6;
  fclose(f);
  tag = strtoull(argv[3], NULL, 0);
  memset(out, 0, sizeof(out));
  if (!a2b31_write_corr(out, map, (size_t)size, 48u, tag, 0u)) return 7;
  f = fopen(argv[2], "wb");
  if (!f) return 8;
  if (fwrite(out, 1, sizeof(out), f) != sizeof(out)) return 9;
  fclose(f);
  free(map);
  return 0;
}
'''


def _parser_driver_cpp() -> str:
    return r'''
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>
#include "CheeseburgerGpuA2B30Core.h"
int main(int argc, char **argv)
{
  if (argc != 4) return 2;
  const long offset = std::strtol(argv[2], nullptr, 0);
  std::ifstream file(argv[1], std::ios::binary);
  std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(file)),
                                   std::istreambuf_iterator<char>());
  if (offset < 0 || (size_t)offset + 184u > bytes.size()) return 3;
  using namespace cheeseburger_gpu_a2b30;
  CorrelatedObservation obs{};
  const CorrelatedParseResult result = parseCorrelatedObservation(
      bytes.data() + offset, 184u, obs);
  const CaptureAssessment capture = assessCapture(result, &obs);
  std::printf("result=%s taglo=%08x taghi=%08x crc=%08x desc=%u matches=%u overflow=%u exact=%u cover=%u flags=%u capture=%u blocker=%s\n",
              correlatedParseResultName(result),
              (unsigned)obs.boot_tag, (unsigned)(obs.boot_tag >> 32),
              obs.stored_crc32, obs.observation.descriptor_count,
              obs.observation.match_count, obs.observation.overflow,
              (unsigned)capture.exact_descriptor_observed,
              (unsigned)capture.covers_descriptor_observed,
              obs.tag_flags, (unsigned)(capture.record_ok && capture.captured),
              correlationBlockerName(capture.blockers));
  return 0;
}
'''


def parse_parser_line(text: str) -> dict:
    m = re.search(
        r"result=([a-z-]+) taglo=([0-9a-f]{8}) taghi=([0-9a-f]{8}) "
        r"crc=([0-9a-f]{8}) desc=(\d+) matches=(\d+) overflow=(\d+) "
        r"exact=(\d+) cover=(\d+) flags=(\d+) capture=(\d+) blocker=(\S+)", text)
    require(m is not None, "parser output missing fields")
    return {
        "result": m.group(1),
        "tag": int(m.group(3), 16) << 32 | int(m.group(2), 16),
        "crc": int(m.group(4), 16),
        "descriptor_count": int(m.group(5)),
        "match_count": int(m.group(6)),
        "overflow": int(m.group(7)),
        "exact": int(m.group(8)),
        "cover": int(m.group(9)),
        "tag_flags": int(m.group(10)),
        "capture": int(m.group(11)),
        "blocker": m.group(12),
    }


def make_stride48_descriptor(base: int, size: int, poison: int = 0xA5) -> bytes:
    require(size > 0 and size % 4096 == 0, "synthetic descriptor size must be page aligned")
    body = struct.pack("<IIQQQQ", 7, 0, base, 0, size // 4096, 0x800000000000000C)
    require(len(body) == DESCRIPTOR_STRUCT_SIZE, "unexpected descriptor struct size")
    return body + bytes([poison]) * 8


def scenario_defs() -> dict:
    return {
        "absent_nonmatching": {
            "descriptors": [(0x00100000, 0x1000), (0x00900000, 0x1000), (0x100000000, 0x1000)],
            "expect": {"matches": 0, "exact": 0, "cover": 0, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "wide_cover_0x770000_0x10000": {
            "descriptors": [(0x00770000, 0x10000), (0x00100000, 0x1000)],
            "expect": {"matches": 1, "exact": 0, "cover": 1, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "xbl_0x778000_0x8000": {
            "descriptors": [(0x00778000, 0x8000), (0x00100000, 0x1000)],
            "expect": {"matches": 1, "exact": 0, "cover": 1, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "exact_0x778000_0x7000": {
            "descriptors": [(0x00778000, 0x7000), (0x00100000, 0x1000)],
            "expect": {"matches": 1, "exact": 1, "cover": 1, "capture": 1, "blocker": "none"},
        },
        "boundary_end_at_base": {
            "descriptors": [(0x00777000, 0x1000), (0x00100000, 0x1000)],
            "expect": {"matches": 0, "exact": 0, "cover": 0, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "boundary_start_at_end": {
            "descriptors": [(0x0077f000, 0x1000), (0x00100000, 0x1000)],
            "expect": {"matches": 0, "exact": 0, "cover": 0, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "boundary_partial_low": {
            "descriptors": [(0x00777000, 0x2000), (0x00100000, 0x1000)],
            "expect": {"matches": 1, "exact": 0, "cover": 0, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "boundary_partial_high": {
            "descriptors": [(0x0077e000, 0x2000), (0x00100000, 0x1000)],
            "expect": {"matches": 1, "exact": 0, "cover": 0, "capture": 1, "blocker": "exact-descriptor-absent"},
        },
        "stride48_poison_exact": {
            "descriptors": [(0x00100000, 0x1000), (0x00778000, 0x7000), (0x00900000, 0x1000), (0x00A00000, 0x1000)],
            "expect": {"matches": 1, "exact": 1, "cover": 1, "capture": 1, "blocker": "none"},
        },
    }


def run_writer_scenarios(work: Path) -> dict:
    clang_cmd, clangxx_cmd = a29.compiler_commands()
    bridge_src = a29.bridge_source(include_correlated=True) + r'''
int a2b31_write_corr(UINT8 *out, const void *map, UINTN map_size,
                     UINTN stride, UINT64 tag, UINT32 flags)
{
  if (out == NULL || map == NULL || stride < sizeof(EFI_MEMORY_DESCRIPTOR))
    return 0;
  return WriteRpmObservationCorrelated(
      out, (EFI_MEMORY_DESCRIPTOR *)(UINTN)map, map_size, stride, 1u, tag, flags)
      ? 1 : 0;
}
'''
    bridge = work / "a2b31_bridge.c"
    bridge.write_text(bridge_src, encoding="utf-8", newline="\n")
    bridge_obj = work / "a2b31_bridge.o"
    common = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
              "-fno-omit-frame-pointer"]
    subprocess.run([*clang_cmd, "-std=c11", *common, "-I",
                    str(ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"),
                    "-c", str(bridge), "-o", str(bridge_obj)], check=True, timeout=120)
    driver = work / "a2b31_writer_driver.c"
    driver.write_text(_write_c_driver(), encoding="utf-8", newline="\n")
    driver_obj = work / "a2b31_writer_driver.o"
    subprocess.run([*clang_cmd, "-std=c11", *common, "-c", str(driver), "-o", str(driver_obj)],
                   check=True, timeout=120)
    writer_exe = work / "a2b31_writer"
    subprocess.run([*clang_cmd, "-fsanitize=address,undefined", str(bridge_obj), str(driver_obj),
                    "-o", str(writer_exe)], check=True, timeout=120)
    parser_src = work / "a2b31_parser.cpp"
    parser_src.write_text(_parser_driver_cpp(), encoding="utf-8", newline="\n")
    parser_exe = work / "a2b31_parser"
    subprocess.run([*clangxx_cmd, "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    "-I", str(ROOT / "drivers/CheeseburgerInput"), str(parser_src),
                    "-o", str(parser_exe)], check=True, timeout=120)

    results = {}
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=0"}
    for name, spec in scenario_defs().items():
        map_bytes = b"".join(make_stride48_descriptor(*d) for d in spec["descriptors"])
        require(len(map_bytes) % 48 == 0, "synthetic map is not 48-byte strided")
        map_path = work / (name + ".map")
        rec_path = work / (name + ".record")
        map_path.write_bytes(map_bytes)
        subprocess.run([str(writer_exe), str(map_path), str(rec_path), "0x1122334455667788"],
                       check=True, capture_output=True, text=True, timeout=30, env=env)
        record = rec_path.read_bytes()
        require(len(record) == 184, "writer did not emit 184-byte record")
        encoded_stride = struct.unpack_from("<I", record, 20)[0]
        encoded_count = struct.unpack_from("<I", record, 24)[0]
        encoded_match_count = struct.unpack_from("<I", record, 28)[0]
        require(encoded_stride == 48, f"{name}: encoded stride is not 48")
        require(encoded_count == len(spec["descriptors"]), f"{name}: descriptor count mismatch")
        require(encoded_match_count == spec["expect"]["matches"], f"{name}: writer match count mismatch")
        raw_matches = []
        for i in range(encoded_match_count):
            off = 52 + i * 32
            base, size, attr, typ, flags = struct.unpack_from("<QQQII", record, off)
            raw_matches.append({"base": base, "size": size, "flags": flags})
        parser_proc = subprocess.run([str(parser_exe), str(rec_path), "0", ""],
                                     check=True, capture_output=True, text=True, timeout=30, env=env)
        parsed = parse_parser_line(parser_proc.stdout)
        expect = spec["expect"]
        require(parsed["result"] == "ok", f"{name}: XNU parser returned {parsed['result']}")
        require(parsed["match_count"] == expect["matches"] and
                parsed["exact"] == expect["exact"] and
                parsed["cover"] == expect["cover"] and
                parsed["capture"] == expect["capture"] and
                parsed["blocker"] == expect["blocker"],
                f"{name}: unexpected XNU result {parsed}")
        results[name] = {
            "descriptors": [{"base": hex(base), "size": hex(size),
                             "pages": size // 4096} for base, size in spec["descriptors"]],
            "descriptor_stride": 48,
            "encoded_descriptor_size": encoded_stride,
            "descriptor_count": encoded_count,
            "writer_match_count": encoded_match_count,
            "raw_matches": raw_matches,
            "xnu_parse": parsed,
            "expected": expect,
            "passed": True,
        }
    return {
        "descriptor_struct_size_used_by_driver": DESCRIPTOR_STRUCT_SIZE,
        "actual_uefi_returned_stride_tested": 48,
        "padding_poison": "0xa5 in all 8 padding bytes of every synthetic 48-byte descriptor",
        "scenarios": results,
        "interpretation": (
            "With the real 48-byte UEFI descriptor stride, a valid v2 record with "
            "status=Captured can have match_count=0 and capture=1; exact requires "
            "a descriptor with base=0x778000 and size=0x7000. The 0x8000 XBL/table "
            "entry would give match=1 cover=1 exact=0 if it ever appeared as a map "
            "descriptor, so it cannot satisfy the exact gate either."
        ),
    }


def parse_rpm_handoff_log(com_text: str, capture_stderr: str = "") -> dict:
    lines = com_text.splitlines()
    def matches(pattern):
        rx = re.compile(pattern)
        return [(i, line, rx.search(line)) for i, line in enumerate(lines) if rx.search(line)]
    done = matches(r"CB-RP n=(\d+) op=done ready=(\d+) .*rxTail=([0-9a-fA-F]+)/([0-9a-fA-F]+) "
                   r"bound=(\d+) gen=(\d+) ep=(\d+)")
    require(done, "A2b23 capture has no CB-RP done line")
    last_done_i, last_done_line, dm = done[-1]
    require(dm.group(1) == "4" and dm.group(2) == "1" and dm.group(5) == "0",
            "unexpected final A2b23 done line")
    scope_lines = matches(r"CB-RG op=(\w+) bind=(\d+) unbind=(\d+) gen=(\d+) ep=(\d+)")
    require(scope_lines, "A2b23 capture has no CB-RG lines")
    last_scope_i, last_scope_line, sm = scope_lines[-1]
    post_scope = lines[last_scope_i + 1:last_done_i]
    wv_after = [line for line in post_scope if "CB-WV" in line]
    transport_after_done = [line for line in lines[last_done_i + 1:]
                            if re.search(r"CB-(?:RP|RG|WV)\b", line)]
    w1_after_done = [line for line in lines[last_done_i + 1:] if "CB-W1 sample=" in line]
    require(transport_after_done == [], "RPM transport marker occurred after final done")
    require(w1_after_done == [], "W1 sample marker occurred after final done")
    boot_id = None
    m = re.search(r"USB COM boot=([0-9a-fA-F]+)", capture_stderr)
    if m:
        boot_id = m.group(1).lower()
    return {
        "line_count": len(lines),
        "capture_boot_id_hex": boot_id,
        "last_diagnostic_scope_close_marker": {
            "line": last_scope_i + 1,
            "text": last_scope_line,
            "op": sm.group(1), "bind": int(sm.group(2)), "unbind": int(sm.group(3)),
            "generation": int(sm.group(4)), "epoch": int(sm.group(5)),
        },
        "post_unbind_lines_before_done": {
            "range_start_line": last_scope_i + 2,
            "range_end_line": last_done_i,
            "CB_WV_lines": wv_after,
        },
        "last_logged_rpm_marker": {
            "line": last_done_i + 1,
            "text": last_done_line,
            "sample": int(dm.group(1)), "ready": int(dm.group(2)),
            "rx_tail": [int(dm.group(3), 16), int(dm.group(4), 16)],
            "bound": int(dm.group(5)), "generation": int(dm.group(6)), "epoch": int(dm.group(7)),
        },
        "transport_markers_after_last_done": transport_after_done,
        "w1_sample_lines_after_last_done": w1_after_done,
    }


def analyze_rpm_handoff_source(source: str, session: str) -> dict:
    append_line = "if (probe == 18 && sample >= 2) w1RpmOpen(sample);"
    require(append_line in source, "missing probe-18 w1RpmOpen call")
    require("const bool rpmHandshakeOnly = probe == 18;" in source,
            "probe 18 is not handshake-only")
    require("for (unsigned sample = 0; sample < 5; ++sample)" in source,
            "unexpected sample loop")
    require(source.count("!rpmHandshakeOnly") >= 3,
            "rpmHandshakeOnly does not suppress other W1 paths")
    open_start = source.index("static void w1RpmOpen(unsigned sample)")
    open_end = source.index("static unsigned w1RpmRequestSent", open_start)
    open_body = source[open_start:open_end]
    poll_call = "w1RpmOpenPoll(sample, io.reg, irq, r, messages, bad);"
    tx_read = "const cb_smem::RpmPair afterTx = rpmring::readPair(ops, r.tx);"
    rx_read = "const cb_smem::RpmPair afterRx = rpmring::readPair(ops, r.rx);"
    done_log = 'IOLog("CB-RP n=%u op=done ready=%u'
    require(all(x in open_body for x in (poll_call, tx_read, rx_read, done_log)),
            "w1RpmOpen source order anchors missing")
    p = open_body.index(poll_call)
    tx = open_body.index(tx_read, p)
    rx = open_body.index(rx_read, tx)
    done = open_body.index(done_log, rx)
    require(p < tx < rx < done, "w1RpmOpen source order changed")
    release_irq = open_body.index("irqMap->release();", done)
    release_map = open_body.index("map->release();", release_irq)
    require(done < release_irq < release_map, "w1RpmOpen map release order changed")
    require(all(x not in open_body for x in ("enableProduction", "resetForNewOwner", "bindProduction")),
            "W1 open path unexpectedly invokes production/new-owner transition")
    poll_start = source.index("static void w1RpmOpenPoll")
    poll_end = source.index("static void w1RpmOpen(unsigned sample)", poll_start)
    poll_body = source[poll_start:poll_end]
    poll_scope_local = 'W1RpmSessionScope sessionScope("poll"' in poll_body
    require(poll_scope_local, "poll session scope missing from w1RpmOpenPoll")
    scope_class_start = source.index("class W1RpmSessionScope")
    scope_class_end = source.index("static void w1RpmIndices", scope_class_start)
    scope_class = source[scope_class_start:scope_class_end]
    close_pos = scope_class.index("scope_.close();")
    scope_log_pos = scope_class.index("IOLog(\"CB-RG op=", close_pos)
    require(close_pos < scope_log_pos, "CB-RG is not logged after scope close")
    require("RpmDiagnosticSessionScope" in session and "session_->unbind();" in session,
            "diagnostic scope does not call unbind")
    unbind_start = session.index("void unbind()")
    unbind_end = session.index("bool resetForNewOwner()", unbind_start)
    unbind_body = session[unbind_start:unbind_end]
    unbind_snapshots_queue = "readQueues(ops_, layout_)" in unbind_body
    local_claim_in_source = ("claimExclusiveAccess" in source or
                             "claimExclusiveAccess" in session)
    return {
        "probe18_handshake_only": True,
        "probe18_other_w1_paths_suppressed": True,
        "sample_loop_is_0_to_4": True,
        "w1RpmOpen_is_last_native_entry_for_probe18": True,
        "source_order": {
            "poll_call_line_in_function": open_body.count("\n", 0, p) + 1,
            "post_poll_read_tx_line_in_function": open_body.count("\n", 0, tx) + 1,
            "post_poll_read_rx_line_in_function": open_body.count("\n", 0, rx) + 1,
            "done_log_line_in_function": open_body.count("\n", 0, done) + 1,
            "irq_release_line_in_function": open_body.count("\n", 0, release_irq) + 1,
            "map_release_line_in_function": open_body.count("\n", 0, release_map) + 1,
        },
        "poll_scope_is_local_in_w1RpmOpenPoll": poll_scope_local,
        "session_scope_close_logged_after_unbind": close_pos < scope_log_pos,
        "post_poll_reads_occur_after_poll_scope_unbind": bool(
            poll_scope_local and close_pos < scope_log_pos and p < tx < rx < done),
        "full_file_lines": {
            "poll_call": source.count("\n", 0, open_start + p) + 1,
            "post_poll_read_tx": source.count("\n", 0, open_start + tx) + 1,
            "post_poll_read_rx": source.count("\n", 0, open_start + rx) + 1,
            "done_log": source.count("\n", 0, open_start + done) + 1,
            "irq_release": source.count("\n", 0, open_start + release_irq) + 1,
            "map_release": source.count("\n", 0, open_start + release_map) + 1,
        },
        "historical_511901b2_unbind_snapshots_queue_before_clear": unbind_snapshots_queue,
        "historical_511901b2_has_local_claim_api": local_claim_in_source,
        "binding_scope_is_not_global_handoff": True,
        "no_production_or_new_owner_transition_in_w1_open": True,
        "source_evidence_can_prove_firmware_predecessor_stopped": False,
    }


def build_report(work: Path, edk2_root: Path, firmware_fd: Path, boot_image: Path | None,
                 a2b23_com: Path, a2b23_stderr: Path | None, repo: Path, commit: str,
                 a2b27_evidence: Path) -> dict:
    edk2 = analyze_edk2_source(edk2_root)
    fd_bytes = firmware_fd.read_bytes()
    firmware = analyze_firmware(fd_bytes, firmware_fd, boot_image, edk2_root)
    writer = run_writer_scenarios(work)

    com_raw = a2b23_com.read_bytes()
    com_text = com_raw.decode("utf-8", errors="replace")
    stderr_raw = (a2b23_stderr.read_bytes()
                  if a2b23_stderr and a2b23_stderr.is_file() else b"")
    stderr_text = stderr_raw.decode("utf-8", errors="replace")
    log = parse_rpm_handoff_log(com_text, stderr_text)
    native = git_show(repo, commit, "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp")
    session = git_show(repo, commit, "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h")
    handoff_source = analyze_rpm_handoff_source(native.decode("utf-8"), session.decode("utf-8"))

    prior = json.loads(a2b27_evidence.read_text(encoding="utf-8"))
    active = prior["ring"]["active_window"]
    require(active["active_size"] == RPM_ACTIVE_SIZE and
            active["xbl_uefi_reservation_size"] == RPM_XBL_FD_SIZE and
            prior["ring"]["pvt1_dtb"]["reg_ranges"][0][0] == RPM_BASE and
            prior["ring"]["pvt1_dtb"]["reg_ranges"][0][1] == RPM_ACTIVE_SIZE,
            "prior PVT1 active window evidence changed")

    return {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b31-uefi-map-and-rpm-handoff-audit",
        "status": "offline-audit-pass-no-ownership-proof",
        "hardware": False,
        "boot_image_packed": False,
        "device_accessed": False,
        "sources": {
            "a2b30_on_device_evidence_commit": "18e635f3bee77c63b1126c52a844a2c3d7e564f5",
            "a2b23_commit": commit,
            "a2b23_com_sha256": sha256(com_raw),
            "a2b23_capture_stderr_sha256": sha256(stderr_raw) if stderr_raw else None,
            "native_sha256": sha256(native),
            "rpm_owner_session_sha256": sha256(session),
            "a2b27_evidence_sha256": sha256(a2b27_evidence.read_bytes()),
        },
        "a2b30_separated_dimensions": {
            "v2_delivery_and_crc": "pass: corr result=ok ver=2 taglo=018f3bee taghi=be7a58d4 crc=55ee8764 desc=63",
            "final_uefi_memory_map_coverage": "miss: matches=0 exact=0 cover=0",
            "ownership": "unknown: pair=unavailable owner=0 pred=0 global=0; neither firmware nor GPU ownership proven",
        },
        "uefi_path": edk2,
        "firmware": firmware,
        "target_geometry": {
            "pvt1_active_window": {"base": RPM_BASE, "size": RPM_ACTIVE_SIZE,
                                   "source": "20g81-a2b27-rpm-boot-chain-audit.json: ring.active_window"},
            "xbl_uefi_static_reservation": {"base": RPM_BASE, "size": RPM_XBL_FD_SIZE,
                                            "source": "prior A2b27 evidence / XBL static map"},
            "current_fd_platform_table": {"base": RPM_BASE, "size": RPM_XBL_FD_SIZE,
                                           "source": "Actual FD raw entry and PlatformMemoryMapLib.c"},
            "get_memory_map_result": {
                "matches": 0, "exact": 0, "cover": 0,
                "reason": "Non-runtime EfiGcdMemoryTypeMemoryMappedIo entries are omitted by CoreGetMemoryMap.",
            },
        },
        "writer_scenarios": writer,
        "a2b23_handoff": {
            "capture": log,
            "source": handoff_source,
            "last_xnu_rpm_transport_entry": "probe 18, sample 4, w1RpmOpen(4)",
            "last_logged_transport_marker": "CB-RP n=4 op=done ... bound=0 gen=1 ep=8",
            "last_ring_access_by_source": "raw readPair calls after w1RpmOpenPoll returns and before CB-RP done; these occur after the poll scope unbind log",
            "what_is_proven": [
                "The XNU W1 diagnostic's own probe-18 path reached sample 4 and logged its final done marker with bound=0.",
                "The captured log has no CB-RP/CB-RG/CB-WV marker after that final done line.",
                "In the historical 511901b2 source, probe 18 is rpmHandshakeOnly, the sample loop ends after sample 4, and the final w1RpmOpen call releases its maps before return.",
                "Within this XNU diagnostic layer, no later W1/RPM path is enabled by the probe-18 source path.",
            ],
            "what_is_not_proven": [
                "No predecessor release: XBL/ABL/TZ/firmware quiescence or handoff is not observed.",
                "No global single-writer proof: the XNU session and owner object are local software state, not hardware ownership.",
                "No GPU ring ownership: the GPU ring is a separate hardware resource.",
                "No hardware-level proof that another agent did not write the RPM ring during or after this boot.",
            ],
            "unbind_nuance": "CB-RG unbind=1 is followed by the direct readPair-derived CB-WV after line and the CB-RP done line; unbind alone is not a claim that no MMIO occurred after it. The source shows final map releases after done, and no later RPM marker in the capture.",
            "minimal_upstream_evidence": [
                "An explicit same-boot predecessor release/quiescence record produced before ExitBootServices in XBL/ABL (same AP-side RPM FIFO, owner and release state).",
                "A hardware/XPU access trace or secure-world/TZ owner/release query covering the AP-side RPM index writers for the same FIFO.",
            ],
        },
        "conclusion": {
            "matches_zero_is_consistent_with_current_fd_flow": True,
            "uefi_2_10_7_2_interpretation": "EfiMemoryMappedIO in GetMemoryMap is for runtime mapping; it is not a full-board MMIO directory or an ownership record.",
            "exact_zero_would_still_hold_for_0x8000_entry": True,
            "a2b30_gate_remains_closed": True,
            "rpm_predecessor_release_proven": False,
            "firmware_global_exclusion_proven": False,
            "gpu_ring_ownership_proven": False,
            "next_device_test_worthwhile": False,
            "reason": "Current evidence localizes the A2b30 miss to the non-runtime MMIO filter in the actual FD; repeating the same probe cannot add ownership evidence. The remaining blocker is an upstream handoff/release record.",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--edk2-root", type=Path, required=True)
    parser.add_argument("--firmware-fd", type=Path, required=True)
    parser.add_argument("--boot-image", type=Path)
    parser.add_argument("--a2b23-com", type=Path, required=True)
    parser.add_argument("--a2b23-stderr", type=Path)
    parser.add_argument("--a2b27-evidence", type=Path,
                        default=ROOT / "tools/a540/evidence/20g81-a2b27-rpm-boot-chain-audit.json")
    parser.add_argument("--commit", default="511901b236cb58280018c018643ee0a7248bf41c")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="a2b31-") as temporary:
        report = build_report(Path(temporary), args.edk2_root, args.firmware_fd,
                              args.boot_image, args.a2b23_com, args.a2b23_stderr,
                              args.repo, args.commit, args.a2b27_evidence)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    print("PASS: GPU-A2b.31 UEFI map flow and RPM handoff audit; no ownership claim")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
