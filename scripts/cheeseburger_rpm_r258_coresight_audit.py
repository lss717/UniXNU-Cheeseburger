#!/usr/bin/env python3
"""R2.58 offline CoreSight / RPM ETM feasibility audit.

This audit is deliberately read-only. It inspects the already captured R2.53
UEFI FD, Android/UEFI DTBs, saved Android kernel config, and fixed source
references. It never opens a device, writes hardware, changes an image, calls
RPM/SCM/SSR, or clears an index.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = REPO_ROOT.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as r240  # noqa: E402
from unixnu.devicetree import read_fdt  # noqa: E402

R253_FD_REL = Path("img/ab-runs/r253-npa-tracker-20261231/firmware/MSM8998PKG_UEFI.fd")
ANDROID_DTB_REL = Path("img/vendor-kernel.dtb")
PVT1_DTB_REL = Path("img/wifi-fpd/pvt1-al-appended.dtb")
ANDROID_CONFIG_REL = Path("img/android-kernel-identity-20261229-165008/proc_config.gz")
Q10_CORESIGHT_REL = Path("img/OnePlusOSS-kernel-Q10-21038043/arch/arm/boot/dts/qcom/msm8998-coresight.dtsi")
Q10_DTSI_REL = Path("img/OnePlusOSS-kernel-Q10-21038043/arch/arm/boot/dts/qcom/msm8998.dtsi")
LINEAGE_CORESIGHT_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb/"
    "drivers/hwtracing/coresight"
)
NATIVE_REL = Path("drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp")

EXPECTED = {
    "fd": "6dee81f5714a869c490e2e25e481b5df93fd6f12991df7ca4f3fed3644dc03f0",
    "android_dtb": "29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1",
    "pvt1_dtb": "53ce0056760e48b9dfedcb268f0f7cd5534139153946f9d7bb310af652359ec0",
    "android_config_gz": "639ced4a667f5e0eb6c8dcf6580fe50e76422f5501025b93f64c3bbf62c9ac6a",
    "q10_coresight": "4aeead9d21487f118e30937e9fe0d29536fd07f7817bd36010f246c01c3b1d2d",
    "uefi_dtb_body": "71bbb30e490fa990b66edb3d5a83f89ad7ace4562b5fcaf27453f26abc1e9255",
    "uefi_dtb_file": "184ba35b08ed0cba6e52205856f665c12c64c66dbb81f3fa764344c3747e38f1",
    "uefi_dtb_consumer_pe": "fcd25fe067feb6180a80ebfcc11b0b241f890bdfb9823ea3bd0731754572320c",
}

GUID_RAWS = {
    "DALSys": "60d19b8e84b1df1194e20800200c9a66",
    "ClockDxe": "a6deb54d02531a4d8a82677a683b0d29",
    "embedded_dtb": "da2c46251f22df47ac1d259cfaa4e326",
    "DtPlatformDxe": "3c7b09fcbd2e754aa3da121dcab365cc",
}

CORESIGHT_MMIO_RANGES = [
    {"name": "stm", "start": 0x06002000, "end": 0x06003000},
    {"name": "qdss_funnels_replicator_tmc", "start": 0x06041000, "end": 0x06049000},
    {"name": "etr_bam", "start": 0x06064000, "end": 0x06079000},
    {"name": "apss_etm", "start": 0x07840000, "end": 0x07F50000},
    {"name": "apss_funnels", "start": 0x07B60000, "end": 0x07B80000},
]

ANDROID_CONFIG_KEYS = (
    "CONFIG_CORESIGHT",
    "CONFIG_CORESIGHT_LINKS_AND_SINKS",
    "CONFIG_CORESIGHT_LINK_AND_SINK_TMC",
    "CONFIG_CORESIGHT_QCOM_REPLICATOR",
    "CONFIG_CORESIGHT_SOURCE_ETM4X",
    "CONFIG_CORESIGHT_REMOTE_ETM",
    "CONFIG_SECURITY_PERF_EVENTS_RESTRICT",
    "CONFIG_DEBUG_FS",
    "CONFIG_TRACING",
    "CONFIG_FTRACE",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def u16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 2], "little")


def u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 4], "little")


def u64(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 8], "little")


def _find_line(text: str, needle: str) -> int | None:
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return None


def _find_qword_offsets(data: bytes, value: int) -> list[int]:
    needle = struct.pack("<Q", value)
    result = []
    start = 0
    while True:
        found = data.find(needle, start)
        if found < 0:
            return result
        result.append(found)
        start = found + 1


def _decode_adr(pc: int, instruction: int) -> int | None:
    if (instruction & 0x9F000000) != 0x10000000:
        return None
    immlo = (instruction >> 29) & 0x3
    immhi = (instruction >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc + imm) & 0xFFFFFFFFFFFFFFFF


def _decode_bl(pc: int, instruction: int) -> int | None:
    if (instruction & 0xFC000000) != 0x94000000:
        return None
    imm = instruction & 0x03FFFFFF
    if imm & (1 << 25):
        imm -= 1 << 26
    return (pc + (imm << 2)) & 0xFFFFFFFFFFFFFFFF


def _parse_pe_sections(pe: bytes) -> list[dict[str, Any]]:
    if len(pe) < 0x40 or pe[:2] != b"MZ":
        return []
    pe_off = u32(pe, 0x3C)
    if pe_off + 24 > len(pe) or pe[pe_off:pe_off + 4] != b"PE\x00\x00":
        return []
    nsec = u16(pe, pe_off + 6)
    opt_size = u16(pe, pe_off + 20)
    table = pe_off + 24 + opt_size
    result: list[dict[str, Any]] = []
    for index in range(nsec):
        q = table + index * 40
        if q + 40 > len(pe):
            break
        result.append({
            "name": pe[q:q + 8].rstrip(b"\x00").decode("ascii", "replace"),
            "virtual_size": u32(pe, q + 8),
            "virtual_address": u32(pe, q + 12),
            "raw_size": u32(pe, q + 16),
            "raw_offset": u32(pe, q + 20),
            "characteristics": u32(pe, q + 36),
        })
    return result


def _module_records(inner: bytes, mods: list[tuple[str, int, int]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for index, (guid, offset, size) in enumerate(mods):
        file_bytes = inner[offset:offset + size]
        payload = inner[offset + 24:offset + size]
        try:
            sections = r240.parse_sections(payload)
        except Exception:
            sections = []
        ui_name = None
        pe = None
        raw_section = None
        for _, _, section_type, body in sections:
            if section_type == 0x15 and ui_name is None:
                ui_name = body.decode("utf-16le", "ignore").replace("\x00", "")
            if section_type in (0x10, 0x12) and body[:2] == b"MZ" and pe is None:
                pe = body
            if section_type == 0x19 and raw_section is None and body[:4] == b"\xd0\x0d\xfe\xed":
                raw_section = body
        result.append({
            "index": index,
            "guid_raw": guid,
            "guid": str(uuid.UUID(bytes_le=bytes.fromhex(guid))),
            "offset": offset,
            "size": size,
            "file_sha256": sha256_bytes(file_bytes),
            "ui_name": ui_name,
            "pe": pe,
            "raw_fdt": raw_section,
            "section_types": [hex(section_type) for _, _, section_type, _ in sections],
        })
    return result


def _module_by_guid(records: Iterable[dict[str, Any]], guid_raw: str) -> dict[str, Any] | None:
    return next((record for record in records if record["guid_raw"] == guid_raw), None)


def _node_path(node: Any) -> str:
    parts = []
    while node is not None:
        parts.append(node.name)
        node = node.parent
    return "/" + "/".join(reversed(parts))


def _is_coresight_node(node: Any) -> bool:
    compat = node.strings("compatible") if "compatible" in node.properties else []
    names = node.strings("coresight-name") if "coresight-name" in node.properties else []
    if any("coresight" in value.lower() for value in compat + names):
        return True
    return node.name.lower().startswith(("etm@", "etf@", "etr@", "funnel@", "replicator@", "stm@", "tmc@", "cti@"))


def summarize_fdt(blob: bytes) -> dict[str, Any]:
    root = read_fdt(blob)
    nodes = []
    total = 0
    for node in root.walk():
        total += 1
        if not _is_coresight_node(node):
            continue
        compat = node.strings("compatible") if "compatible" in node.properties else []
        names = node.strings("coresight-name") if "coresight-name" in node.properties else []
        status = node.strings("status") if "status" in node.properties else []
        remote = any("remote-etm" in value.lower() for value in compat + names)
        enabled = not status or status in (["ok"], ["okay"])
        nodes.append({"path": _node_path(node), "name": node.name, "compatible": compat,
                      "coresight_name": names, "status": status, "enabled": enabled,
                      "remote_etm": remote})
    remote_nodes = [node for node in nodes if node["remote_etm"]]
    return {
        "node_count": total,
        "coresight_node_count": len(nodes),
        "coresight_enabled_count": sum(1 for node in nodes if node["enabled"]),
        "coresight_disabled_count": sum(1 for node in nodes if not node["enabled"]),
        "remote_etm_count": len(remote_nodes),
        "remote_etm_enabled_count": sum(1 for node in remote_nodes if node["enabled"]),
        "remote_etm_names": [node["name"] for node in remote_nodes],
        "nodes": nodes,
    }

def _qdss_tokens(pe: bytes) -> list[dict[str, Any]]:
    result = []
    for match in re.finditer(rb"[A-Za-z0-9_]{4,}", pe):
        value = match.group().decode("ascii", "ignore")
        if "QDSS" in value:
            result.append({"offset": match.start(), "value": value})
    return result


def analyze_dalsys_qdss(pe: bytes) -> dict[str, Any]:
    tokens = _qdss_tokens(pe)
    unique_values = list(dict.fromkeys(item["value"] for item in tokens))
    name_bytes = b"QDSS_SOC_DBG\x00"
    name_offset = pe.find(name_bytes)
    candidates = []
    if name_offset >= 0:
        for pointer_offset in _find_qword_offsets(pe, name_offset):
            if pointer_offset + 40 > len(pe):
                continue
            base = u64(pe, pointer_offset + 8)
            size = u64(pe, pointer_offset + 16)
            duplicate_base = u64(pe, pointer_offset + 24)
            detail_rva = u64(pe, pointer_offset + 32)
            if size and detail_rva < len(pe):
                candidates.append({
                    "pointer_table_rva": pointer_offset,
                    "name_string_rva": name_offset,
                    "base": base,
                    "size": size,
                    "duplicate_base": duplicate_base,
                    "detail_table_rva": detail_rva,
                })
    notable_keys = ("ETR", "ETFETB", "APSS_APSS_DBG", "RPM_M3_CTI", "TPDM0", "FUN_FUN")
    notable = [value for value in unique_values if any(key in value for key in notable_keys)][:16]
    return {
        "qdss_substring_occurrences": pe.count(b"QDSS"),
        "qdss_identifier_count": len(tokens),
        "qdss_unique_identifier_count": len(unique_values),
        "coresight_string_occurrences": len(re.findall(b"coresight", pe, re.I)),
        "remote_etm_string_occurrences": len(re.findall(b"remote[_-]?etm", pe, re.I)),
        "resource_entries": candidates,
        "notable_identifiers": notable,
    }


def _scan_arm64_direct_targets(records: list[dict[str, Any]], ranges: list[dict[str, Any]]) -> dict[str, Any]:
    try:
        from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
    except Exception as exc:
        return {"available": False, "reason": f"capstone unavailable: {exc}", "hit_count": None, "hits": []}

    def classify(address: int) -> str | None:
        for entry in ranges:
            if entry["start"] <= address < entry["end"]:
                return entry["name"]
        return None

    def page_region(page: int) -> str | None:
        for entry in ranges:
            if page < entry["end"] and page + 0x1000 > entry["start"]:
                return entry["name"]
        return None

    hits: list[dict[str, Any]] = []
    disassembled = 0
    for record in records:
        pe = record.get("pe")
        if not pe:
            continue
        for section in _parse_pe_sections(pe):
            if not (section["characteristics"] & 0x20000000):
                continue
            raw = pe[section["raw_offset"]:section["raw_offset"] + section["raw_size"]]
            md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
            md.detail = True
            page_by_reg: dict[str, int] = {}
            constant_by_reg: dict[str, int] = {}
            for instruction in md.disasm(raw, section["virtual_address"]):
                disassembled += 1
                if instruction.mnemonic == "adrp":
                    page = instruction.operands[1].imm & ~0xFFF
                    reg = instruction.reg_name(instruction.operands[0].reg)
                    page_by_reg[reg] = page
                    region = page_region(page)
                    if region:
                        hits.append({
                            "module": record.get("ui_name") or record["guid"],
                            "module_guid": record["guid"],
                            "rva": f"0x{instruction.address:x}",
                            "instruction": f"{instruction.mnemonic} {instruction.op_str}",
                            "target": f"0x{page:x}",
                            "region": region,
                            "kind": "adrp_page_intersects_range",
                        })
                    continue
                if instruction.mnemonic in ("movz", "movk") and len(instruction.operands) >= 2:
                    if instruction.operands[1].type != 2:
                        continue
                    reg = instruction.reg_name(instruction.operands[0].reg)
                    imm = instruction.operands[1].imm
                    shift = 0
                    if len(instruction.operands) >= 3 and instruction.operands[2].type == 2:
                        shift = instruction.operands[2].imm
                    if instruction.mnemonic == "movz":
                        constant_by_reg[reg] = (imm << shift) & 0xFFFFFFFFFFFFFFFF
                    else:
                        mask = (~(0xFFFF << shift)) & 0xFFFFFFFFFFFFFFFF
                        constant_by_reg[reg] = (constant_by_reg.get(reg, 0) & mask) | ((imm << shift) & 0xFFFFFFFFFFFFFFFF)
                    target = constant_by_reg[reg]
                    region = classify(target)
                    if region:
                        hits.append({
                            "module": record.get("ui_name") or record["guid"],
                            "module_guid": record["guid"],
                            "rva": f"0x{instruction.address:x}",
                            "instruction": f"{instruction.mnemonic} {instruction.op_str}",
                            "target": f"0x{target:x}",
                            "region": region,
                            "kind": "movz_movk_constant",
                        })
                    continue
                if instruction.mnemonic == "adr":
                    target = instruction.operands[1].imm
                elif instruction.mnemonic == "add" and len(instruction.operands) >= 3:
                    if instruction.operands[1].type != 2 or instruction.operands[2].type != 2:
                        continue
                    source = instruction.reg_name(instruction.operands[1].reg)
                    if source not in page_by_reg:
                        continue
                    target = page_by_reg[source] + instruction.operands[2].imm
                else:
                    continue
                region = classify(target)
                if region:
                    hits.append({
                        "module": record.get("ui_name") or record["guid"],
                        "module_guid": record["guid"],
                        "rva": f"0x{instruction.address:x}",
                        "instruction": f"{instruction.mnemonic} {instruction.op_str}",
                        "target": f"0x{target:x}",
                        "region": region,
                        "kind": "adr_or_adrp_add",
                    })
    return {
        "available": True,
        "disassembled_instructions": disassembled,
        "ranges": ranges,
        "hit_count": len(hits),
        "hits": hits,
        "method": "ARM64 executable-section scan for ADR targets, ADRP pages intersecting CoreSight ranges, ADRP+ADD immediate targets, and sequential MOVZ/MOVK constants; candidate scan, not a control-flow proof.",
    }


def _read_android_config(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    text = gzip.decompress(raw).decode("utf-8", "replace")
    lines = text.splitlines()
    values: dict[str, str] = {}
    line_numbers: dict[str, int] = {}
    for key in ANDROID_CONFIG_KEYS:
        for number, line in enumerate(lines, 1):
            if line.startswith(key + "=") or line.startswith("# " + key + " "):
                values[key] = line
                line_numbers[key] = number
                break

    def enabled(key: str) -> bool:
        return values.get(key, "").startswith(key + "=") and values.get(key, "").endswith("=y")

    return {
        "path": str(path),
        "gz_sha256": sha256_bytes(raw),
        "gz_bytes": len(raw),
        "raw_sha256": sha256_bytes(text.encode("utf-8")),
        "raw_bytes": len(text.encode("utf-8")),
        "lines": values,
        "line_numbers": line_numbers,
        "flags": {key: enabled(key) for key in ANDROID_CONFIG_KEYS},
    }


def _source_reference(path: Path, workspace: Path, needles: dict[str, str]) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = {}
    for key, needle in needles.items():
        line = _find_line(text, needle)
        lines[key] = {"needle": needle, "line": line}
    return {
        "path": str(path),
        "relative_path": str(path.relative_to(workspace)).replace("\\", "/"),
        "sha256": sha256_file(path),
        "lines": lines,
    }


def _all_checks(report: dict[str, Any]) -> dict[str, bool]:
    return {
        "fd_hash_ok": report["uefi_fd"]["sha256"] == EXPECTED["fd"],
        "uefi_embedded_dtb_parsed": report["uefi_fd"]["embedded_dtb"]["parsed"],
        "uefi_embedded_dtb_hash_ok": report["uefi_fd"]["embedded_dtb"]["body_sha256"] == EXPECTED["uefi_dtb_body"],
        "uefi_embedded_dtb_file_hash_ok": report["uefi_fd"]["embedded_dtb"]["module_file_sha256"] == EXPECTED["uefi_dtb_file"],
        "uefi_embedded_dtb_has_no_remote_etm": report["uefi_fd"]["embedded_dtb"]["fdt"]["remote_etm_count"] == 0,
        "uefi_embedded_coresight_all_disabled": (
            report["uefi_fd"]["embedded_dtb"]["fdt"]["coresight_node_count"] > 0
            and report["uefi_fd"]["embedded_dtb"]["fdt"]["coresight_enabled_count"] == 0
        ),
        "dt_platform_dxe_references_embedded_dtb": (
            report["uefi_fd"]["embedded_dtb"]["consumer"]["adr_target"] == 0x6604
            and report["uefi_fd"]["embedded_dtb"]["consumer"]["bl_target"] == 0x4780
        ),
        "uefi_dt_platform_consumer_pe_hash_ok": report["uefi_fd"]["embedded_dtb"]["consumer"]["pe_sha256"] == EXPECTED["uefi_dtb_consumer_pe"],
        "uefi_has_no_coresight_driver_pe": not report["uefi_fd"]["pe_modules_with_coresight_strings"],
        "uefi_qdss_resource_descriptor_found": report["uefi_fd"]["dalsys_qdss"]["resource_entries"] != [],
        "uefi_direct_coresight_mmio_code_refs_zero_or_scan_unavailable": (
            (not report["uefi_fd"]["direct_code_mmio_scan"]["available"])
            or report["uefi_fd"]["direct_code_mmio_scan"]["hit_count"] == 0
        ),
        "android_dtb_hash_ok": report["android_dtb"]["sha256"] == EXPECTED["android_dtb"],
        "pvt1_dtb_hash_ok": report["pvt1_dtb"]["sha256"] == EXPECTED["pvt1_dtb"],
        "android_dtb_has_enabled_remote_etm": (
            report["android_dtb"]["fdt"]["remote_etm_count"] == 3
            and report["android_dtb"]["fdt"]["remote_etm_enabled_count"] == 3
        ),
        "android_config_hash_ok": report["android_config"]["gz_sha256"] == EXPECTED["android_config_gz"],
        "android_remote_etm_driver_not_built": not report["android_config"]["flags"]["CONFIG_CORESIGHT_REMOTE_ETM"],
        "android_etm4x_source_driver_not_built": not report["android_config"]["flags"]["CONFIG_CORESIGHT_SOURCE_ETM4X"],
        "q10_coresight_source_hash_ok": report["reference_sources"]["q10"]["sha256"] == EXPECTED["q10_coresight"],
        "q10_coresight_include_present": report["reference_sources"]["q10"]["include"]["lines"]["coresight_include"]["line"] is not None,
        "q10_rpm_etm_inst_id_4_present": report["reference_sources"]["q10"]["lines"]["rpm_etm_inst_id"]["line"] is not None,
        "lineage_qmi_service_0x33_present": report["reference_sources"]["lineage"]["qmi_header"]["lines"]["qmi_service_id"]["line"] is not None,
        "lineage_qmi_set_etm_and_timeout_present": (
            report["reference_sources"]["lineage"]["qmi_header"]["lines"]["set_etm_req"]["line"] is not None
            and report["reference_sources"]["lineage"]["qmi_header"]["lines"]["timeout_ms"]["line"] is not None
        ),
        "lineage_remote_etm_requires_qmi_handle": report["reference_sources"]["lineage"]["remote_etm"]["lines"]["qmi_unavailable"]["line"] is not None,
        "lineage_kconfig_remote_etm_depends_qmi": report["reference_sources"]["lineage"]["kconfig"]["lines"]["remote_depends_qmi"]["line"] is not None,
        "lineage_etr_uses_runtime_dma_buffer": report["reference_sources"]["lineage"]["tmc"]["lines"]["etr_alloc_dma"]["line"] is not None,
        "native_qdss_is_clock_vote_only": (
            report["native_xnu_qdss"]["has_qdss_clock_vote"]
            and not report["native_xnu_qdss"]["has_coresight_or_tmc_reader"]
        ),
    }

def audit_workspace(workspace: Path = WORKSPACE) -> dict[str, Any]:
    fd_path = workspace / R253_FD_REL
    android_dtb_path = workspace / ANDROID_DTB_REL
    pvt1_dtb_path = workspace / PVT1_DTB_REL
    config_path = workspace / ANDROID_CONFIG_REL
    q10_coresight = workspace / Q10_CORESIGHT_REL
    q10_dtsi = workspace / Q10_DTSI_REL
    lineage_dir = workspace / LINEAGE_CORESIGHT_REL
    remote_c = lineage_dir / "coresight-remote-etm.c"
    remote_h = lineage_dir / "coresight-qmi.h"
    kconfig = lineage_dir / "Kconfig"
    tmc_c = lineage_dir / "coresight-tmc.c"
    coresight_c = lineage_dir / "coresight.c"

    required = [fd_path, android_dtb_path, pvt1_dtb_path, config_path, q10_coresight,
                q10_dtsi, remote_c, remote_h, kconfig, tmc_c, coresight_c, REPO_ROOT / NATIVE_REL]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError("required local assets missing: " + ", ".join(missing))

    fd = fd_path.read_bytes()
    inner, mods = r240.extract_inner(fd)
    records = _module_records(inner, mods)
    pe_records = [record for record in records if record["pe"] is not None]

    pe_signal_modules = []
    for record in pe_records:
        pe = record["pe"]
        counts = {
            "coresight": len(re.findall(b"coresight", pe, re.I)),
            "remote_etm": len(re.findall(b"remote[_-]?etm", pe, re.I)),
            "qdss": len(re.findall(b"qdss", pe, re.I)),
        }
        if any(counts.values()):
            pe_signal_modules.append({
                "index": record["index"],
                "name": record["ui_name"],
                "guid": record["guid"],
                "bytes": len(pe),
                "sha256": sha256_bytes(pe),
                "string_hits": counts,
            })

    dalsys_record = _module_by_guid(records, GUID_RAWS["DALSys"])
    clock_record = _module_by_guid(records, GUID_RAWS["ClockDxe"])
    dtb_record = _module_by_guid(records, GUID_RAWS["embedded_dtb"])
    dtplatform_record = _module_by_guid(records, GUID_RAWS["DtPlatformDxe"])
    if None in (dalsys_record, clock_record, dtb_record, dtplatform_record):
        raise ValueError("one or more expected modules were not found in the R2.53 FD")

    embedded_fdt_blob = dtb_record["raw_fdt"]
    if embedded_fdt_blob is None:
        raise ValueError("embedded DTB module did not contain an FDT section")
    embedded_fdt = summarize_fdt(embedded_fdt_blob)

    dtplatform_pe = dtplatform_record["pe"]
    if dtplatform_pe is None:
        raise ValueError("DtPlatformDxe record has no PE image")
    guid_bytes = bytes.fromhex(GUID_RAWS["embedded_dtb"])
    guids_in_consumer = [m.start() for m in re.finditer(re.escape(guid_bytes), dtplatform_pe)]
    adr_rva = 0x44D8
    bl_rva = 0x44EC
    adr_word = u32(dtplatform_pe, adr_rva)
    bl_word = u32(dtplatform_pe, bl_rva)
    dtplatform_consumer = {
        "module_guid": dtplatform_record["guid"],
        "module_name": dtplatform_record["ui_name"],
        "pe_sha256": sha256_bytes(dtplatform_pe),
        "embedded_dtb_guid_file_offsets": guids_in_consumer,
        "adr_rva": f"0x{adr_rva:x}",
        "adr_word": f"0x{adr_word:08x}",
        "adr_target": _decode_adr(adr_rva, adr_word),
        "bl_rva": f"0x{bl_rva:x}",
        "bl_word": f"0x{bl_word:08x}",
        "bl_target": _decode_bl(bl_rva, bl_word),
        "interpretation": "DtPlatformDxe statically references the embedded DTB FFS GUID through ADR and calls its loader helper; this does not show the DTB is passed unmodified to XNU.",
    }

    dalsys_qdss = analyze_dalsys_qdss(dalsys_record["pe"])
    clock_pe = clock_record["pe"]
    clock_qdss_strings = []
    for match in re.finditer(rb"[ -~]{4,}", clock_pe):
        value = match.group().decode("ascii", "ignore")
        if "qdss" in value.lower():
            clock_qdss_strings.append(value)

    code_scan = _scan_arm64_direct_targets(pe_records, CORESIGHT_MMIO_RANGES)

    android_blob = android_dtb_path.read_bytes()
    pvt1_blob = pvt1_dtb_path.read_bytes()
    android_fdt = summarize_fdt(android_blob)
    pvt1_fdt = summarize_fdt(pvt1_blob)
    android_config = _read_android_config(config_path)

    q10_source = _source_reference(q10_coresight, workspace, {
        "tmc_etr": "tmc_etr: tmc@6048000",
        "etr_buffer_size": "arm,buffer-size = <0x400000>",
        "etr_sg_enable": "arm,sg-enable",
        "etm0": "etm0: etm@7840000",
        "modem_etm": "modem_etm0",
        "audio_etm": "audio_etm0",
        "rpm_etm": "rpm_etm0",
        "rpm_etm_inst_id": "qcom,inst-id = <4>",
    })
    q10_include = _source_reference(q10_dtsi, workspace, {
        "coresight_include": '#include "msm8998-coresight.dtsi"',
    })
    remote_ref = _source_reference(remote_c, workspace, {
        "qmi_unavailable": "QMI service unavailable",
        "qmi_send_wait": "qmi_send_req_wait",
        "qmi_response_ok": "resp.resp.result != QMI_RESULT_SUCCESS_V01",
        "read_inst_id": 'of_property_read_u32(pdev->dev.of_node, "qcom,inst-id"',
        "qmi_notifier_register": "qmi_svc_event_notifier_register(CORESIGHT_QMI_SVC_ID",
        "compatible": '{.compatible = "qcom,coresight-remote-etm"}',
    })
    qmi_header_ref = _source_reference(remote_h, workspace, {
        "qmi_service_id": "#define CORESIGHT_QMI_SVC_ID",
        "set_etm_req": "#define CORESIGHT_QMI_SET_ETM_REQ_V01",
        "timeout_ms": "#define TIMEOUT_MS",
    })
    kconfig_ref = _source_reference(kconfig, workspace, {
        "source_etm4x": "config CORESIGHT_SOURCE_ETM4X",
        "remote_etm": "config CORESIGHT_REMOTE_ETM",
        "remote_depends_qmi": "depends on MSM_QMI_INTERFACE",
    })
    tmc_ref = _source_reference(tmc_c, workspace, {
        "etr_alloc_dma": "dma_zalloc_coherent(drvdata->dev",
        "enable_alloc": "ret = tmc_etr_alloc_mem(drvdata);",
        "etr_bam_init": "tmc_etr_bam_init(adev, drvdata)",
        "buffer_size_property": '"arm,buffer-size"',
        "sg_enable_property": '"arm,sg-enable"',
        "clk_set_rate": "clk_set_rate(adev->pclk, CORESIGHT_CLK_RATE_TRACE)",
    })
    coresight_core_ref = _source_reference(coresight_c, workspace, {
        "enable_store": "static ssize_t enable_store",
        "curr_sink_store": "static ssize_t curr_sink_store",
    })

    native_path = REPO_ROOT / NATIVE_REL
    native_text = native_path.read_text(encoding="utf-8", errors="replace")
    native_qdss = {
        "path": str(native_path),
        "sha256": sha256_file(native_path),
        "has_qdss_clock_vote": (
            "sendOne(8, 0u, 1u, 0x54415453u" in native_text
            and "sendOne(9, 1u, 1u, 0x54415453u" in native_text
        ),
        "qdss_active_line": _find_line(native_text, "sendOne(8, 0u, 1u, 0x54415453u"),
        "qdss_sleep_line": _find_line(native_text, "sendOne(9, 1u, 1u, 0x54415453u"),
        "has_coresight_or_tmc_reader": any(
            token in native_text.lower()
            for token in ("coresight", "tmc_etr", "tmc_etf", "remote_etm")
        ),
        "interpretation": "The existing XNU W1 QDSS support is only active/sleep clock votes and runs after XNU starts; it configures no ETM source, sink, buffer, decoder, or XNU handoff.",
    }

    report: dict[str, Any] = {
        "schema": "cheeseburger-rpm-r258-coresight-feasibility-v1",
        "scope": "offline static audit of CoreSight / remote RPM ETM feasibility; no device, image, firmware, MMIO, RPM/SCM/SSR or power action",
        "baseline": {
            "r253_fd": str(fd_path),
            "r253_fd_sha256": sha256_bytes(fd),
            "expected_r253_fd_sha256": EXPECTED["fd"],
        },
        "uefi_fd": {
            "path": str(fd_path),
            "bytes": len(fd),
            "sha256": sha256_bytes(fd),
            "module_count": len(records),
            "pe_module_count": len(pe_records),
            "pe_modules_with_coresight_strings": [
                entry for entry in pe_signal_modules
                if entry["string_hits"]["coresight"] or entry["string_hits"]["remote_etm"]
            ],
            "pe_signal_modules": pe_signal_modules,
            "dalsys_qdss": dalsys_qdss,
            "clockdxe_qdss_strings": clock_qdss_strings,
            "embedded_dtb": {
                "module_guid": dtb_record["guid"],
                "module_file_sha256": dtb_record["file_sha256"],
                "module_file_bytes": dtb_record["size"],
                "body_bytes": len(embedded_fdt_blob),
                "body_sha256": sha256_bytes(embedded_fdt_blob),
                "parsed": True,
                "fdt": embedded_fdt,
                "consumer": dtplatform_consumer,
            },
            "direct_code_mmio_scan": code_scan,
        },
        "android_dtb": {
            "path": str(android_dtb_path),
            "bytes": len(android_blob),
            "sha256": sha256_bytes(android_blob),
            "fdt": android_fdt,
            "note": "The Android/vendor DTB declares three remote ETM nodes enabled. DT declaration does not prove driver binding, QMI service availability, or trace capture.",
        },
        "pvt1_dtb": {
            "path": str(pvt1_dtb_path),
            "bytes": len(pvt1_blob),
            "sha256": sha256_bytes(pvt1_blob),
            "fdt": pvt1_fdt,
        },
        "android_config": android_config,
        "reference_sources": {
            "q10": {**q10_source, "include": q10_include},
            "lineage": {
                "remote_etm": remote_ref,
                "qmi_header": qmi_header_ref,
                "kconfig": kconfig_ref,
                "tmc": tmc_ref,
                "coresight_core": coresight_core_ref,
            },
        },
        "native_xnu_qdss": native_qdss,
    }

    report["checks"] = _all_checks(report)

    qdss_entry = dalsys_qdss["resource_entries"][0] if dalsys_qdss["resource_entries"] else None
    report["feasibility_table"] = [
        {
            "question": "Does the actual UEFI FD contain a CoreSight/remote-RPM-ETM source or capture driver that can run before ExitBootServices?",
            "verdict": "no established path",
            "evidence": (
                f"{len(pe_records)} PE modules scanned; no PE module contains a CoreSight/remote-ETM driver string. "
                f"DALSys has {dalsys_qdss['qdss_identifier_count']} QDSS identifier occurrences and a static QDSS_SOC_DBG "
                f"resource descriptor (base=0x{qdss_entry['base']:x}, size=0x{qdss_entry['size']:x})."
                if qdss_entry else
                "No CoreSight/remote-ETM driver string was found and no QDSS resource descriptor was identified."
            ),
            "limit": (
                "DALSys resource names and ClockDxe QDSS clock names are configuration metadata, not an ETM source, "
                "TMC/ETF/ETR readout path, decoder, or retained trace buffer. Static scan cannot exclude undocumented pre-XBL configuration."
            ),
            "missing_material_or_next": "A reviewed UEFI/XBL/TZ CoreSight producer and a pre-EBS capture/preservation contract.",
        },
        {
            "question": "Can the current Android kernel use RPM ETM or APSS ETM4x?",
            "verdict": "no under the captured kernel config",
            "evidence": (
                f"Captured config line {android_config['line_numbers'].get('CONFIG_CORESIGHT_REMOTE_ETM')}: "
                f"`{android_config['lines'].get('CONFIG_CORESIGHT_REMOTE_ETM')}`; line "
                f"{android_config['line_numbers'].get('CONFIG_CORESIGHT_SOURCE_ETM4X')}: "
                f"`{android_config['lines'].get('CONFIG_CORESIGHT_SOURCE_ETM4X')}`. The fixed Kconfig makes remote ETM depend on MSM_QMI_INTERFACE."
            ),
            "limit": "If enabled in a rebuilt kernel, the driver still runs only after Android/Linux starts; it is not a UEFI EBS observer.",
            "missing_material_or_next": "Only pursue if an Android post-boot RPM execution evidence question is revisited; it cannot answer XNU handoff.",
        },
        {
            "question": "Can a runtime CoreSight trace cover GlinkDxe's two ExitBootServices callbacks?",
            "verdict": "no",
            "evidence": (
                "The remote ETM driver registers a Linux platform driver and is controlled through the CoreSight sysfs enable_store path after probe; "
                "the TMC ETR allocates its 4 MiB buffer and BAM/DMA state at Linux runtime. The embedded UEFI DTB has all CoreSight nodes disabled and contains no remote-etm node."
            ),
            "limit": "Enabling a source after Android boot cannot reach back across the already-executed UEFI callbacks; the UEFI embedded DTB status is not proof that XBL never configured hardware.",
            "missing_material_or_next": "A trace source active before EBS plus a fixed pre-EBS buffer readable by DarwinBoot/XNU.",
        },
        {
            "question": "Can RPM ETM establish that the RPM executed the APSS cleanup request?",
            "verdict": "unknown / not collected",
            "evidence": (
                f"The Q10 DTS declares rpm_etm0 at line {q10_source['lines']['rpm_etm']['line']} with qcom,inst-id = <4> at line "
                f"{q10_source['lines']['rpm_etm_inst_id']['line']}. The Lineage driver sends CORESIGHT_QMI_SET_ETM_REQ_V01 through QMI service 0x33 "
                "and returns QMI service unavailable when no handle exists; no matching QMI or trace capture is present in the saved Android evidence."
            ),
            "limit": "Even if an RPM ETM trace existed, it would need time/session correlation and would not by itself prove AP-side FIFO exclusivity or GlinkDxe open branch.",
            "missing_material_or_next": "A same-boot remote trace with QMI service evidence and decoded RPM PC/event correlation.",
        },
        {
            "question": "Can a CoreSight trace prove same-boot XNU ownership of the AP FIFO?",
            "verdict": "no",
            "evidence": (
                "No XNU CoreSight/TMC reader or UEFI-to-DarwinBoot trace handoff was found. The only QDSS control found in XNU is the W1 active/sleep clock vote "
                f"(lines {native_qdss['qdss_active_line']} and {native_qdss['qdss_sleep_line']}), not an ETM source/sink or AP FIFO ownership proof."
            ),
            "limit": "Instruction trace and FIFO ownership are different questions; trace data cannot identify all software writers or prove exclusive access.",
            "missing_material_or_next": "Independent AP/TZ endpoint allocation/ownership evidence or a platform access-trace facility with VMID/PC.",
        },
        {
            "question": "Does this round produce a reason to build a diagnostic boot image now?",
            "verdict": "no",
            "evidence": "The only trace-capable system in the saved Android kernel is not compiled, and no pre-EBS source/driver/buffer/handoff exists in the available artifacts.",
            "limit": "A runtime Android build would add a new experiment after the fact, not a same-boot observation of the UEFI handoff.",
            "missing_material_or_next": "Stop this branch and address the upstream AP/TZ endpoint ownership or external trace-source gap.",
        },
    ]

    report["verdict"] = {
        "existing_supported_coresight_path_can_cover_pre_ebs_callbacks": False,
        "existing_supported_coresight_path_can_distinguish_open_early_from_apss_tx": False,
        "existing_supported_coresight_path_provides_independent_rpm_execution_evidence": False,
        "existing_supported_coresight_path_proves_ap_fifo_exclusive_writer": False,
        "same_boot_decodable_trace_preserved_to_xnu": False,
        "diagnostic_image_recommended": False,
        "r3_authorized": False,
        "production_enabled": False,
        "stop_reason": (
            "No executable CoreSight/ETM/remote-RPM-ETM source or capture path was identified in the actual UEFI FD; "
            "the saved Android kernel does not compile the remote ETM or ETM4x source drivers, and runtime sysfs tracing cannot cover prior UEFI EBS callbacks. "
            "The remaining question is AP/TZ endpoint ownership and availability of an independent pre-EBS trace source."
        ),
        "r259_priority": {
            "focus": "AP/TZ endpoint ownership and alternative upstream trace source",
            "candidate_actions": [
                "Seek a platform-owned AP/TZ endpoint mapping or XPU/SMMU/VMID ownership contract for AP2R/R2AP versus TZ2R/R2TZ and all possible writers.",
                "Check whether a pre-EBS trace sink or secure-monitor/access-trace facility can provide same-boot PC/VMID/endpoint records that survive to XNU.",
                "Keep Android CoreSight/runtime observations separate; do not use them as XNU same-boot takeover evidence or as proof of AP FIFO exclusivity.",
            ],
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=WORKSPACE)
    parser.add_argument("--output", type=Path,
                        default=REPO_ROOT / "tools/rpm-trace-probe/uefi-rpm-r258-coresight-feasibility-20261231.json")
    args = parser.parse_args(argv)
    try:
        report = audit_workspace(args.workspace)
    except Exception as exc:
        print(f"R2.58 audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    output = args.output if args.output.is_absolute() else REPO_ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    ok = all(report["checks"].values())
    print(json.dumps({"ok": ok, "output": str(output), "verdict": report["verdict"]}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())