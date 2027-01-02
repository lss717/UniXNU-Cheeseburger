#!/usr/bin/env python3
"""M1.1 offline audit for ClockDxe natural dispatch and future M2a record.

All checks are static or host-side.  This tool never calls UEFI services,
never edits DarwinBoot/XNU, never produces a boot image, and never stores a
firmware payload in the repository.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools/a540"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import eficlock_fd_pe_audit as fd_audit  # noqa: E402
import eficlock_m2a_host as m2a  # noqa: E402

APRIORI_GUID = "FC510EE7-FFDC-11D4-BD41-0080C73C8881"
SMEM_PROTOCOL = "F4E5C7D0-D239-47CB-AACD-7F66EF763238"
DALSYS_PROTOCOL = "AE37B942-457F-4C91-A196-D9669FD347A3"
HWIO_PROTOCOL = "9E61DE7C-9927-4F28-9F3D-320705D81801"
CHIPINFO_PROTOCOL = "B0760469-970C-487A-A4B5-28DB7B45CEF1"
CLOCK_PROTOCOL = "241AFAE6-885F-4F6C-A7EA-C28EAB79C3E5"
UEFI_CLOCK_PROTOCOL_VERSION = 0x0000000000010005

MODULE_GUIDS = {
    "SmemDxe": "F541D663-4A48-40AA-AABF-FF158CCAE34C",
    "DALSys": "8E9BD160-B184-11DF-94E2-0800200C9A66",
    "HWIODxeDriver": "AF9763A2-033B-4109-8E17-56A98D380C92",
    "ChipInfo": "10E193DF-9966-44E7-B17C-59DD831E20FC",
    "GlinkDxe": "7942A7EB-B7D5-4E2E-B908-831E4DE55B58",
    "NpaDxe": "CB29F4D1-7F37-4692-A416-93E82E219711",
    "ClockDxe": "4DB5DEA6-5302-4D1A-8A82-677A683B0D29",
    "SdccDxe": "F10F76DB-42C1-533F-34A8-69BE24653110",
    "PmicDxe": "C44697D5-B4AA-4030-9749-29860844183D",
    "UsbConfigDxe": "CD823A4D-7DEC-4531-AE5D-4134FA4127B8",
    "BdsDxe": "6D33944A-EC75-4855-A54D-809C75241F6C",
    "UniXNUDxe": "29B950CF-586D-49EA-9D71-F88645CCDAF6",
    "DarwinBoot": "1B64AF87-8415-4B57-9B16-680D70913B9F",
}
PROTOCOL_NAMES = {
    SMEM_PROTOCOL: "gEfiSmemProtocolGuid",
    DALSYS_PROTOCOL: "gDALSysProtocolGuid",
    HWIO_PROTOCOL: "HWIO protocol (DEPEX guid 9E61...)",
    CHIPINFO_PROTOCOL: "gEfiChipInfoProtocolGuid (installed form)",
    CLOCK_PROTOCOL: "gEfiClockProtocolGuid",
}
EXPECTED_DEPEX = {
    "SmemDxe": [("true", None), ("end", None)],
    "DALSys": [("push", SMEM_PROTOCOL), ("end", None)],
    "HWIODxeDriver": [("push", DALSYS_PROTOCOL), ("end", None)],
    "ChipInfo": [("push", DALSYS_PROTOCOL), ("push", HWIO_PROTOCOL), ("and", None), ("end", None)],
    "ClockDxe": [("push", DALSYS_PROTOCOL), ("push", CHIPINFO_PROTOCOL), ("and", None), ("end", None)],
}
R2119_COMMIT = "499a3bab340957791797299ec041a505ebeca29b"
M1_EVIDENCE = ROOT / "tools/a540/evidence/20g81-eficlock-fd-pe-audit.json"
POST_M0_EVIDENCE = ROOT / "tools/a540/evidence/20g81-eficlock-post-m0-build-audit.json"
R233_EVIDENCE = ROOT / "tools/rpm-trace-probe/uefi-rpm-r233-audit-20261230.json"


class AuditError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def guid_text(le_bytes: bytes) -> str:
    return str(uuid.UUID(bytes_le=le_bytes)).upper()


def guid_le(guid: str) -> bytes:
    return uuid.UUID(guid).bytes_le


def _compact(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def decode_depex(data: bytes) -> dict[str, Any]:
    tokens: list[dict[str, Any]] = []
    pos = 0
    ended = False
    names = {0x00: "before", 0x01: "after", 0x02: "push", 0x03: "and",
             0x04: "or", 0x05: "not", 0x06: "true", 0x07: "false",
             0x08: "end", 0x09: "sor"}
    while pos < len(data):
        opcode = data[pos]
        pos += 1
        if opcode not in names:
            raise AuditError(f"unknown DEPEX opcode {opcode:#x} at offset {pos - 1}")
        op = names[opcode]
        if op in ("before", "after", "push"):
            if pos + 16 > len(data):
                raise AuditError(f"truncated DEPEX GUID for {op}")
            g = guid_text(data[pos:pos + 16])
            pos += 16
            tokens.append({"op": op, "guid": g})
        else:
            tokens.append({"op": op})
        if op == "end":
            ended = True
            if pos != len(data):
                raise AuditError("bytes after DEPEX END")
            break
    if not ended:
        raise AuditError("DEPEX has no END opcode")
    pushed = [t["guid"] for t in tokens if t["op"] == "push"]
    return {"tokens": tokens, "pushed_guids": pushed,
            "pushed_names": [PROTOCOL_NAMES.get(g, "unknown:" + g) for g in pushed],
            "normalized": [(t["op"], t.get("guid")) for t in tokens]}


def parse_fdf_constraints(text: str) -> dict[str, Any]:
    def block(name: str) -> str:
        m = re.search(r"(?ms)^\[" + re.escape(name) + r"\]\s*$(.*?)(?=^\[|\Z)", text)
        if not m:
            raise AuditError(f"FDF block {name} missing")
        return m.group(1)

    def int_in(section: str, key: str) -> int:
        m = re.search(rf"(?m)^\s*{re.escape(key)}\s*=\s*(0x[0-9a-fA-F]+|\d+)", section)
        if not m:
            raise AuditError(f"FDF {key} missing")
        return int(m.group(1), 0)

    fd = block("FD.MSM8998Pkg_UEFI")
    fvmain = block("FV.FvMain")
    compact = block("FV.FVMAIN_COMPACT")
    fd_size_match = re.search(r"(?m)^\s*Size\s*=\s*(0x[0-9a-fA-F]+)\|", fd)
    if not fd_size_match:
        raise AuditError("FD size missing")
    fd_lines = fd.splitlines()
    region = None
    for idx, line in enumerate(fd_lines):
        match = re.fullmatch(r"\s*0x([0-9a-fA-F]+)\|0x([0-9a-fA-F]+)\s*", line)
        if not match:
            continue
        following = "\n".join(fd_lines[idx + 1:idx + 4])
        if "FV = FVMAIN_COMPACT" in following:
            region = (int(match.group(1), 16), int(match.group(2), 16))
            break
    if region is None:
        raise AuditError("FVMAIN_COMPACT region missing from FD")
    compact_section = block("FV.FVMAIN_COMPACT")
    return {
        "fd": {"size": int(fd_size_match.group(1), 16),
               "block_size": int_in(fd, "BlockSize"),
               "num_blocks": int_in(fd, "NumBlocks")},
        "fvmain": {"block_size": int_in(fvmain, "BlockSize"),
                   "num_blocks": int_in(fvmain, "NumBlocks"),
                   "fv_alignment": int_in(fvmain, "FvAlignment"),
                   "includes_apriori": "APRIORI.inc" in fvmain,
                   "includes_dxe_inc": "dxe.inc" in fvmain},
        "fvmain_compact": {"region_offset": region[0],
                           "region_size": region[1],
                           "fv_alignment": int_in(compact_section, "FvAlignment"),
                           "compression_guid": "EE4E5898-3914-4259-9D6E-DC7BD79403CF"}
    }


def inspect_genfv_growth(text: str) -> dict[str, Any]:
    c = _compact(text)
    markers = {
        "numblocks_zero_branch": "if (FvInfoPtr->Size == 0)",
        "ceil_by_block_size": "FvInfoPtr->FvBlocks[0].NumBlocks = CurrentOffset / FvInfoPtr->FvBlocks[0].Length",
        "size_from_blocks": "FvInfoPtr->Size = FvInfoPtr->FvBlocks[0].NumBlocks * FvInfoPtr->FvBlocks[0].Length",
        "nonzero_existing_size_is_hard_cap": "exceeds the set fv image size",
    }
    result = {name: token in c for name, token in markers.items()}
    result["automatic_growth_when_numblocks_zero"] = (
        result["numblocks_zero_branch"] and result["ceil_by_block_size"] and result["size_from_blocks"])
    return result


def inspect_dispatcher_source(text: str) -> dict[str, Any]:
    c = _compact(text)
    a = c.find("&gAprioriGuid")
    window = c[a:a + 6000] if a >= 0 else ""
    return {
        "reads_apriori_raw_section": ("EFI_SECTION_RAW" in window and "&gAprioriGuid" in window),
        "apriori_sets_dependent_false": "DriverEntry->Dependent = FALSE;" in window,
        "apriori_sets_scheduled_true": "DriverEntry->Scheduled = TRUE;" in window,
        "apriori_appends_scheduled_queue": "InsertTailList (&mScheduledQueue, &DriverEntry->ScheduledLink)" in window,
        "scheduled_queue_drained": "while (!IsListEmpty (&mScheduledQueue))" in c,
        "scan_loop_repeats_while_ready": "} while (ReadyToRun);" in c,
    }


def inspect_dxecore_order(text: str) -> dict[str, Any]:
    c = _compact(text)
    a = c.find("CoreDispatcher ();")
    b = c.find("gBds->Entry (gBds);")
    return {
        "core_dispatcher_call_found": a >= 0,
        "g_bds_entry_call_found": b >= 0,
        "dispatcher_precedes_bds_entry": 0 <= a < b,
    }


def inspect_dependency_source(text: str) -> dict[str, Any]:
    c = _compact(text)
    return {
        "null_depex_is_uefi_2_driver": "if (DriverEntry->Depex == NULL)" in c,
        "requires_all_efi_services": "CoreAllEfiServicesAvailable" in c,
        "returns_true_when_null_depex_ready": (
            "if (DriverEntry->Depex == NULL)" in c and "return TRUE;" in c),
    }


def inspect_bds_source(text: str) -> dict[str, Any]:
    c = _compact(text)
    return {
        "installs_bds_arch_protocol": "&gEfiBdsArchProtocolGuid" in c,
        "install_call_present": "InstallMultipleProtocolInterfaces" in c,
        "bds_entry_symbol_present": "BdsEntry (" in c,
    }


def _module_sections(inner: bytes, f: dict[str, Any]) -> list[dict[str, Any]]:
    raw = inner[f["raw_offset"] + 24:f["raw_offset"] + f["size"]]
    return fd_audit.parse_sections(raw)


def _ui_name(sections: list[dict[str, Any]]) -> str | None:
    candidates = [s["body"] for s in sections if s["type"] == 0x15]
    if len(candidates) != 1:
        return None
    body = candidates[0]
    if len(body) < 2:
        return None
    try:
        return body.decode("utf-16le").rstrip("\x00")
    except UnicodeDecodeError:
        return None


def _pe_hash(sections: list[dict[str, Any]]) -> str | None:
    bodies = [s["body"] for s in sections if s["type"] == 0x10 and s["body"][:2] == b"MZ"]
    if len(bodies) != 1:
        return None
    return sha256_bytes(bodies[0])


def build_catalog(extracted: dict[str, Any]) -> dict[str, Any]:
    inner = extracted["inner"]
    catalog: dict[str, Any] = {}
    for f in extracted["inner_fv"]["files"]:
        sections = _module_sections(inner, f)
        depex = next((s["body"] for s in sections if s["type"] == 0x13), None)
        decoded = None
        depex_error = None
        if depex is not None:
            try:
                decoded = decode_depex(depex)
            except AuditError as exc:
                depex_error = str(exc)
        pe_bodies = [s["body"] for s in sections
                     if s["type"] == 0x10 and s["body"][:2] == b"MZ"]
        catalog[f["guid"]] = {
            "file": f,
            "sections": sections,
            "name": _ui_name(sections),
            "depex_raw": depex,
            "depex": decoded,
            "depex_error": depex_error,
            "pe_sha256": _pe_hash(sections),
            "pe_body": pe_bodies[0] if len(pe_bodies) == 1 else b"",
            "payload": inner[f["raw_offset"] + 24:f["raw_offset"] + f["size"]],
        }
    return catalog


def find_apriori(extracted: dict[str, Any], catalog: dict[str, Any]) -> list[dict[str, Any]]:
    hits = [c for c in catalog.values() if c["file"]["guid"] == APRIORI_GUID]
    if len(hits) != 1:
        raise AuditError(f"expected one APRIORI file, got {len(hits)}")
    raw_sections = [s for s in hits[0]["sections"] if s["type"] == 0x19]
    if len(raw_sections) != 1:
        raise AuditError("APRIORI raw section count is not one")
    body = raw_sections[0]["body"]
    if len(body) % 16:
        raise AuditError("APRIORI raw section is not a GUID array")
    entries = []
    for i in range(0, len(body), 16):
        guid = guid_text(body[i:i + 16])
        module = catalog.get(guid)
        entries.append({"index_1_based": i // 16 + 1, "guid": guid,
                        "name": module["name"] if module else None})
    return entries


def _module_by_name(catalog: dict[str, Any], name: str) -> dict[str, Any]:
    hits = [c for c in catalog.values() if c["name"] == name]
    if len(hits) != 1:
        raise AuditError(f"expected one module named {name}, got {len(hits)}")
    return hits[0]


def _apriori_index(entries: list[dict[str, Any]], name: str, catalog: dict[str, Any]) -> int | None:
    module = _module_by_name(catalog, name)
    return next((e["index_1_based"] for e in entries if e["guid"] == module["file"]["guid"]), None)


def analyze_scheduling(fd: bytes, extracted: dict[str, Any],
                       catalog: dict[str, Any]) -> dict[str, Any]:
    apriori = find_apriori(extracted, catalog)
    chain_names = ["SmemDxe", "DALSys", "HWIODxeDriver", "ChipInfo", "ClockDxe",
                   "SdccDxe", "PmicDxe", "UsbConfigDxe", "BdsDxe"]
    chain = []
    for name in chain_names:
        module = _module_by_name(catalog, name)
        chain.append({
            "name": name,
            "guid": module["file"]["guid"],
            "apriori_index_1_based": _apriori_index(apriori, name, catalog),
            "ffs_type": f"0x{module['file']['type']:x}",
            "pe_sha256": module["pe_sha256"],
            "depex": module["depex"]["normalized"] if module["depex"] else None,
        })
    by_name = {x["name"]: x for x in chain}
    for name, expected in EXPECTED_DEPEX.items():
        module = _module_by_name(catalog, name)
        actual = module["depex"]["normalized"] if module["depex"] else None
        if actual != expected:
            raise AuditError(f"{name} DEPEX changed: {actual!r} != {expected!r}")

    dep_names = {
        SMEM_PROTOCOL: "SmemDxe", DALSYS_PROTOCOL: "DALSys",
        HWIO_PROTOCOL: "HWIODxeDriver", CHIPINFO_PROTOCOL: "ChipInfo",
    }
    edges = []
    for name, expected in EXPECTED_DEPEX.items():
        src = by_name[name]
        for op, guid in expected:
            if op == "push" and guid in dep_names:
                provider = dep_names[guid]
                dst = by_name[provider]
                edges.append({"consumer": name, "provider": provider,
                              "protocol": guid,
                              "consumer_index": src["apriori_index_1_based"],
                              "provider_index": dst["apriori_index_1_based"],
                              "ordered": (dst["apriori_index_1_based"] or 10**9) <
                                         (src["apriori_index_1_based"] or -1)})
    ordered = all(edge["ordered"] for edge in edges)

    clock_guid = guid_le(CLOCK_PROTOCOL)
    clock_pe_occurrences = sorted(c["name"] for c in catalog.values()
                                  if c["name"] is not None and clock_guid in c["pe_body"])
    clock_depex_occurrences = sorted(
        c["name"] for c in catalog.values()
        if c["name"] is not None and c["depex"] is not None
        and CLOCK_PROTOCOL in c["depex"]["pushed_guids"])
    expected_clock_pe_occurrences = ["ClockDxe", "SdccDxe", "UsbConfigDxe"]
    expected_clock_depex_occurrences = ["I2C", "SPI", "SdccDxe"]
    if clock_pe_occurrences != expected_clock_pe_occurrences:
        raise AuditError(f"Clock protocol PE occurrences changed: {clock_pe_occurrences}")
    if clock_depex_occurrences != expected_clock_depex_occurrences:
        raise AuditError(f"Clock protocol DEPEX occurrences changed: {clock_depex_occurrences}")

    r233 = json.loads(R233_EVIDENCE.read_text(encoding="utf-8"))
    r233_modules = r233["module_identity"]["A"]["modules"]
    caller_hashes = {}
    for name in ("ClockDxe", "SdccDxe", "UsbConfigDxe"):
        current = _module_by_name(catalog, name)["pe_sha256"]
        prior = r233_modules[name]["pe_sha256"]
        caller_hashes[name] = {"current": current, "r233_A": prior,
                               "matches": current == prior}
    prior_callers = r233["r233b_dependency_findings"]["ClockDxe"]["first_upper_layer_consumers"]
    consumer_positions = []
    for name in sorted(set(clock_pe_occurrences + clock_depex_occurrences) - {"ClockDxe"}):
        consumer_positions.append({"name": name,
                                   "apriori_index_1_based": _apriori_index(apriori, name, catalog)})
    consumers_after_clock = all((x["apriori_index_1_based"] or 0) >
                                (by_name["ClockDxe"]["apriori_index_1_based"] or 10**9)
                                for x in consumer_positions)
    if not consumers_after_clock:
        raise AuditError("a Clock protocol consumer is not after ClockDxe in APRIORI")
    return {
        "apriori_guid": APRIORI_GUID,
        "apriori_entry_count": len(apriori),
        "apriori_order": apriori,
        "chain": chain,
        "dependency_edges": edges,
        "all_dependencies_precede_consumers": ordered,
        "dep_exact_match": True,
        "clock_protocol_pe_occurrences": clock_pe_occurrences,
        "clock_protocol_depex_occurrences": clock_depex_occurrences,
        "clock_consumer_apriori_positions": consumer_positions,
        "all_clock_consumers_after_clockd": consumers_after_clock,
        "protocol_guid_occurrence_meaning": (
            "PE occurrences identify the provider plus r233-disassembled callers; "
            "DEPEX occurrences identify additional declared protocol consumers"),
        "r233_caller_pe_hash_comparison": caller_hashes,
        "prior_same_pe_caller_sites": prior_callers,
        "static_conclusion": (
            "ClockDxe is in the actual FD APRIORI list at 1-based 34; "
            "its declared providers are earlier at 26-29, and its two caller "
            "modules are later at 38 and 51.  DxeCore queues APRIORI entries in "
            "list order and CoreDispatcher runs to completion before BDS Entry."),
        "runtime_same_boot_proven": False,
        "runtime_evidence": (
            "r233 B photo/load-order inference belongs to an earlier boot/build; "
            "no ClockDxe load, InstallMultipleProtocolInterfaces result, or Clock "
            "protocol version read exists in the current build's same-boot logs."),
    }


def analyze_fv_growth(fd: bytes, extracted: dict[str, Any], *, fdf_text: str | None = None,
                      genfv_text: str | None = None, fvmain_text: str | None = None) -> dict[str, Any]:
    rules = parse_fdf_constraints(fdf_text) if fdf_text is not None else None
    if rules is not None:
        if rules["fd"]["size"] != len(fd):
            raise AuditError("FD size differs from FDF declaration")
        if rules["fd"]["block_size"] * rules["fd"]["num_blocks"] != rules["fd"]["size"]:
            raise AuditError("FDF FD block geometry is inconsistent")
        if rules["fvmain"]["num_blocks"] != 0:
            raise AuditError("FvMain is no longer NumBlocks=0 auto-sized")
    inner_fv = extracted["inner_fv"]
    inner_files = sorted(inner_fv["files"], key=lambda f: f["offset"])
    if not inner_files:
        raise AuditError("inner FV has no FFS files")
    if inner_files[0]["offset"] != inner_fv["header_length"]:
        raise AuditError("first FFS file does not follow FV header")
    all_8_aligned = all(f["offset"] % 8 == 0 for f in inner_files)
    if not all_8_aligned:
        raise AuditError("FFS file offset is not 8-byte aligned")
    last = inner_files[-1]
    last_end = last["offset"] + last["size"]
    used_aligned = fd_audit.align_up(last_end, 8)
    block_size = rules["fvmain"]["block_size"] if rules else 0x40
    rounded_total = fd_audit.align_up(used_aligned, block_size)
    inner_total = inner_fv["length"]
    if inner_total % block_size != 0:
        raise AuditError("FVMAIN total is not a multiple of FvMain BlockSize")
    if rounded_total != inner_total:
        raise AuditError("FVMAIN total does not equal the next block-rounded used size")
    inner_free = inner_total - used_aligned

    outer = extracted["outer"]
    outer_files = sorted(outer["files"], key=lambda f: f["offset"])
    outer_last = outer_files[-1]
    outer_used_unrounded = outer_last["offset"] + outer_last["size"]
    outer_used_aligned = fd_audit.align_up(outer_used_unrounded, 8)
    outer_free = outer["length"] - outer_used_aligned
    if outer_last["type"] != 0x0B:
        raise AuditError("last FVMAIN_COMPACT file is not the compressed FV image")
    if rules is not None:
        if rules["fvmain_compact"]["region_offset"] + rules["fvmain_compact"]["region_size"] != len(fd):
            raise AuditError("FVMAIN_COMPACT region does not reach FD end")
    if fvmain_text is not None:
        m_total = re.search(r"EFI_FV_TOTAL_SIZE\s*=\s*0x([0-9a-fA-F]+)", fvmain_text)
        m_used = re.search(r"EFI_FV_TAKEN_SIZE\s*=\s*0x([0-9a-fA-F]+)", fvmain_text)
        if not m_total or not m_used:
            raise AuditError("FVMAIN.Fv.txt is missing size lines")
        if int(m_total.group(1), 16) != inner_total or int(m_used.group(1), 16) != used_aligned:
            raise AuditError("FVMAIN.Fv.txt disagrees with parsed inner FV")
    genfv = inspect_genfv_growth(genfv_text) if genfv_text is not None else None
    if genfv is not None and not genfv["automatic_growth_when_numblocks_zero"]:
        raise AuditError("GenFv source does not establish NumBlocks=0 automatic growth")
    return {
        "fd": {"bytes": len(fd), "sha256": sha256_bytes(fd)},
        "fvmain": {
            "total_bytes": inner_total, "used_after_ffs_8byte_alignment": used_aligned,
            "reported_free_bytes": inner_free, "block_size": block_size,
            "block_count": inner_total // block_size, "ffs_count": len(inner_files),
            "all_ffs_offsets_8_aligned": all_8_aligned,
            "last_ffs_guid": last["guid"], "last_ffs_offset": last["offset"],
            "last_ffs_size": last["size"], "last_ffs_unaligned_end": last_end,
            "last_ffs_aligned_end": used_aligned,
            "num_blocks_equals_zero": (rules["fvmain"]["num_blocks"] == 0) if rules else None,
        },
        "fvmain_compact": {
            "total_bytes": outer["length"], "used_after_8byte_alignment": outer_used_aligned,
            "unused_bytes": outer_free, "last_file_type": f"0x{outer_last['type']:x}",
            "last_file_offset": outer_last["offset"], "last_file_size": outer_last["size"],
            "compressed_ffs_size": outer_last["size"],
            "decompressed_inner_bytes": len(extracted["inner"]),
            "decompressed_inner_sha256": sha256_bytes(extracted["inner"]),
        },
        "fdf": rules,
        "genfv_auto_growth": genfv,
        "derived_conclusion": (
            "FVMAIN has NumBlocks=0 and is sized by GenFv to ceil(used/0x40)*0x40. "
            "The observed 8-byte tail is only the final block/FFS alignment tail; "
            "it is not a hard cap. The real capacity boundary is the fixed 0x5f8000 "
            "FVMAIN_COMPACT region inside the fixed 0x600000 FD; its actual aligned "
            "unused bytes are shown above. Content compression ratio is not assumed."),
    }


def _line_number(lines: list[str], needle: str, start: int = 0) -> int | None:
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    return None


def analyze_darwinboot_path(catalog: dict[str, Any], apriori: list[dict[str, Any]] | None,
                            source_text: str, boot_source_text: str) -> dict[str, Any]:
    lines = source_text.splitlines()
    boot_lines = boot_source_text.splitlines()
    boot_fn = next((i + 1 for i, line in enumerate(lines) if line.strip() == "Boot ("), None)
    adt_line = _line_number(lines, "if (!AdtNode (Tree, TreeSize", (boot_fn or 1) - 1)
    keep_line = _line_number(lines, "if (KeepPacked", (adt_line or 1) - 1)
    trust_line = _line_number(lines, "Status = ReadFile (Root, TreePath, SIZE_16MB, &TrustCaches", (keep_line or 1) - 1)
    map_loop_line = _line_number(lines, "for (Attempt = 0; Attempt < 3; Attempt++)", (keep_line or 1) - 1)
    ebs_line = _line_number(lines, "Status = gBS->ExitBootServices (mImage, Key);", (map_loop_line or 1) - 1)
    post_ebs_line = _line_number(lines, "if (!EFI_ERROR (Status)) {", (ebs_line or 1) - 1)
    rpm_copy_line = _line_number(lines, "CopyMem ((UINT8 *)(UINTN)(TreeAddress + RpmObservationOffset),")
    entry_line = _line_number(lines, "DarwinBootEntry (EFI_HANDLE ImageHandle")
    probe_refs = [i + 1 for i, line in enumerate(lines)
                  if re.search(r"mEficlock|Eficlock|241AFAE6|CLOCK_PROTOCOL", line)]
    boot_locate_line = _line_number(boot_lines, "gBS->LocateProtocol (&gUniXNULoaderProtocolGuid")
    boot_call_line = _line_number(boot_lines, "Loader->Boot (Loader, &Request);")
    chain_ok = all(x is not None for x in (adt_line, keep_line, trust_line,
                                           map_loop_line, ebs_line, post_ebs_line))
    pre_ebs = bool(chain_ok and adt_line < keep_line < trust_line < map_loop_line < ebs_line < post_ebs_line)
    if not pre_ebs:
        raise AuditError("DarwinBoot insertion/window ordering changed")
    if probe_refs:
        raise AuditError("current DarwinBoot source unexpectedly already contains a clock probe")
    db = _module_by_name(catalog, "DarwinBoot")
    clock = _module_by_name(catalog, "ClockDxe")
    bds = _module_by_name(catalog, "BdsDxe")
    apriori_guids = {e["guid"] for e in apriori or []}
    return {
        "clock_module": {"name": "ClockDxe", "guid": clock["file"]["guid"],
                         "apriori_index_1_based": _apriori_index(apriori or [], "ClockDxe", catalog)},
        "bds_module": {"name": "BdsDxe", "guid": bds["file"]["guid"],
                       "apriori_index_1_based": _apriori_index(apriori or [], "BdsDxe", catalog)},
        "darwinboot_module": {
            "name": "DarwinBoot", "guid": db["file"]["guid"],
            "ffs_type": f"0x{db['file']['type']:x}",
            "apriori_member": db["file"]["guid"] in apriori_guids,
            "has_depex_section": db["depex"] is not None,
            "sections": [f"0x{s['type']:x}" for s in db["sections"]],
        },
        "source_lines": {
            "DarwinBootEntry": entry_line,
            "Boot": boot_fn,
            "AdtNode_parse": adt_line,
            "KeepPacked_validation": keep_line,
            "trustcache_read": trust_line,
            "final_GetMemoryMap_loop": map_loop_line,
            "ExitBootServices_call": ebs_line,
            "post_EBS_success": post_ebs_line,
            "existing_staged_RpmObservation_copy": rpm_copy_line,
            "UniXNULib_Boot_locate_loader": boot_locate_line,
            "UniXNULib_Boot_call_loader": boot_call_line,
        },
        "runtime_probe_references_in_current_source": probe_refs,
        "pre_ebs_window_ordered": pre_ebs,
        "candidate_insertion": {
            "function": "DarwinBoot.c::Boot",
            "after": "successful AdtNode() parse and KeepPacked validation",
            "source_line_anchor": keep_line,
            "before": "trustcache/addon/policy reads, all allocations, and the final GetMemoryMap/EBS loop",
            "requires_new_adtnode_offset_parameter": True,
            "calls": ["gBS->LocateProtocol(clock GUID, NULL, &iface) once",
                      "read UINT64 at interface+0 (version) only when LocateProtocol is success and iface != NULL"],
            "forbidden": ["ConnectController", "LoadImage", "protocol table method call", "pointer in record/COM"],
            "record_copy_after_successful_ExitBootServices": True,
            "not_inside_EBS_retry_loop": True,
            "default_off_mechanism": {
                "proposed": "only a dedicated future M2a build carries the zeroed 64-byte ADT property; default board.toml is unchanged",
                "new_boot_argument": False,
                "property": m2a.PROPERTY_NAME,
            },
        },
        "path_conclusion": (
            "Static path is complete: DxeCore CoreDispatcher runs all APRIORI drivers, "
            "including ClockDxe (34), before CoreDispatcher returns and DxeMain calls "
            "gBds->Entry; DarwinBoot has no DEPEX and is a UEFI 2.0 driver, so it is "
            "dispatched in the same DXE phase.  At Boot(), the final GetMemoryMap/EBS "
            "loop is still ahead, giving a pre-EBS LocateProtocol window.  No same-boot "
            "runtime proof of ClockDxe dispatch or protocol version exists yet."),
    }


def analyze_dxecore_sources(*, dispatcher_text: str, dependency_text: str,
                            dxemain_text: str, bds_text: str) -> dict[str, Any]:
    dispatcher = inspect_dispatcher_source(dispatcher_text)
    dependency = inspect_dependency_source(dependency_text)
    dxemain = inspect_dxecore_order(dxemain_text)
    bds = inspect_bds_source(bds_text)
    if not dispatcher["apriori_sets_dependent_false"] or not dispatcher["apriori_appends_scheduled_queue"]:
        raise AuditError("DxeCore APRIORI scheduling source no longer matches")
    if not dependency["null_depex_is_uefi_2_driver"]:
        raise AuditError("DxeCore null-DEPEX qualification changed")
    if not dxemain["dispatcher_precedes_bds_entry"]:
        raise AuditError("DxeCore dispatcher/BDS order changed")
    return {
        "dispatcher": dispatcher, "dependency": dependency,
        "dxemain": dxemain, "bds": bds,
        "sha256": {"dispatcher": sha256_text(dispatcher_text),
                   "dependency": sha256_text(dependency_text),
                   "dxemain": sha256_text(dxemain_text), "bds": sha256_text(bds_text)},
    }


def _canonical_json_sha256(value: Any) -> str:
    return sha256_bytes(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":")).encode("utf-8"))


def analyze_r2119(report: dict[str, Any]) -> dict[str, Any]:
    stored = report.get("report_sha256")
    body = dict(report)
    body.pop("report_sha256", None)
    actual = _canonical_json_sha256(body)
    if stored is not None and stored != actual:
        raise AuditError("R2.119 canonical report hash mismatch")
    counts = report.get("condition_counts", {})
    decisions = report.get("decisions", {})
    return {
        "source_commit": R2119_COMMIT,
        "report_round": report.get("round"),
        "report_sha256": stored,
        "canonical_hash_matches": (stored == actual),
        "decisions": decisions,
        "version_conditions_total": counts.get("total"),
        "current_model_true": counts.get("current_model_true"),
        "observed": counts.get("observed"),
        "partial": counts.get("partial"),
        "missing_or_unknown": counts.get("missing_or_unknown"),
        "recommend_r2118_single_boot_for_version_decision": (
            report.get("recommendation", {}).get("recommend_r2118_single_boot_for_version_decision")),
        "constraints": [
            "RPM VERSION/OPEN review is not ready; hardware evidence is not ready.",
            "R3 and production gate remain unauthorized and unchanged.",
            "R2.118 CB-HEV is not RPMTransportCold and cannot substitute the missing 40-byte record.",
            "A standalone EFIClock record is not RPM handshake, predecessor-stop, FIFO ownership, or REBS evidence.",
            "No cross-boot splicing and no new AP/RPM writer are permitted.",
        ],
    }


def analyze_record_design() -> dict[str, Any]:
    return {
        "property": m2a.PROPERTY_NAME,
        "record_size": m2a.RECORD_SIZE,
        "record_version": m2a.RECORD_VERSION,
        "magic": "ECLK",
        "crc": "IEEE CRC-32 over bytes 0..59, little-endian at offset 60",
        "flags": {
            "attempted": f"0x{m2a.FLAG_ATTEMPTED:08x}",
            "locate_called": f"0x{m2a.FLAG_LOCATE_CALLED:08x}",
            "locate_success": f"0x{m2a.FLAG_LOCATE_SUCCESS:08x}",
            "interface_nonnull": f"0x{m2a.FLAG_INTERFACE_NONNULL:08x}",
            "version_read": f"0x{m2a.FLAG_VERSION_READ:08x}",
            "version_match": f"0x{m2a.FLAG_VERSION_MATCH:08x}",
        },
        "pointer_fields": False,
        "allowed_locate_calls": 1,
        "allowed_table_method_calls": 0,
        "expected_version": f"0x{UEFI_CLOCK_PROTOCOL_VERSION:016x}",
        "outcomes": ["ok", "protocol-missing", "null-interface", "version-mismatch"],
        "payload_floor": "exact 64-byte zero placeholder; default board.toml unchanged in M1.1",
        "insertion": "DarwinBoot::Boot after AdtNode/KeepPacked validation; copy after successful EBS only",
        "default_off": "property absence -> no LocateProtocol call; no new boot argument",
    }


def build_report(*, fd_path: Path, fdf_path: Path | None, genfv_source: Path | None,
                 dispatcher_source: Path | None, dependency_source: Path | None,
                 dxemain_source: Path | None, bds_source: Path | None,
                 darwinboot_source: Path, unixnu_boot_source: Path,
                 fvmain_text_path: Path | None, r2119_json: Path | None) -> dict[str, Any]:
    fd = fd_path.read_bytes()
    extracted = fd_audit.extract_inner_fv(fd)
    catalog = build_catalog(extracted)
    apriori = find_apriori(extracted, catalog)
    scheduling = analyze_scheduling(fd, extracted, catalog)
    fdf_text = fdf_path.read_text(encoding="utf-8") if fdf_path else None
    genfv_text = genfv_source.read_text(encoding="utf-8") if genfv_source else None
    fvmain_text = fvmain_text_path.read_text(encoding="utf-8") if fvmain_text_path else None
    fv_growth = analyze_fv_growth(fd, extracted, fdf_text=fdf_text,
                                  genfv_text=genfv_text, fvmain_text=fvmain_text)
    darwin = analyze_darwinboot_path(
        catalog, apriori, darwinboot_source.read_text(encoding="utf-8"),
        unixnu_boot_source.read_text(encoding="utf-8"))
    dxe = None
    if all(p is not None for p in (dispatcher_source, dependency_source,
                                   dxemain_source, bds_source)):
        dxe = analyze_dxecore_sources(
            dispatcher_text=dispatcher_source.read_text(encoding="utf-8"),
            dependency_text=dependency_source.read_text(encoding="utf-8"),
            dxemain_text=dxemain_source.read_text(encoding="utf-8"),
            bds_text=bds_source.read_text(encoding="utf-8"))
    budget_summary = None
    if POST_M0_EVIDENCE.is_file():
        post = json.loads(POST_M0_EVIDENCE.read_text(encoding="utf-8"))
        pb = post.get("budget", {})
        budget_summary = {
            "source_evidence": "tools/a540/evidence/20g81-eficlock-post-m0-build-audit.json",
            "source_evidence_sha256": sha256_file(POST_M0_EVIDENCE),
            "fvmain": pb.get("fvmain"),
            "payload": pb.get("payload"),
            "rebs": pb.get("rebs"),
        }
    r2119 = analyze_r2119(json.loads(r2119_json.read_text(encoding="utf-8"))) if r2119_json else None
    return {
        "schema": 1,
        "kind": "cheeseburger-eficlock-m1-1-preconditions",
        "scope": "offline static scheduling/budget analysis and host-only M2a record model; no runtime probe or hardware access",
        "inputs": {
            "fd_sha256": sha256_bytes(fd), "fd_bytes": len(fd),
            "m1_evidence_sha256": sha256_file(M1_EVIDENCE) if M1_EVIDENCE.is_file() else None,
            "fdf_sha256": sha256_text(fdf_text) if fdf_text is not None else None,
            "genfv_source_sha256": sha256_text(genfv_text) if genfv_text is not None else None,
            "darwinboot_source_sha256": sha256_file(darwinboot_source),
            "unixnu_boot_source_sha256": sha256_file(unixnu_boot_source),
            "r2119_json_sha256": sha256_file(r2119_json) if r2119_json else None,
        },
        "scheduling": scheduling,
        "dxecore_source_checks": dxe,
        "darwinboot_window": darwin,
        "fv_growth": fv_growth,
        "budget_crosscheck": budget_summary,
        "record_design": analyze_record_design(),
        "r2119_constraints": r2119,
        "qualification": {
            "offline_only": True, "hardware": False,
            "runtime_probe_implemented": False,
            "default_runtime_or_board_changed": False,
            "boot_image_packed": False,
            "protocol_method_called": False,
            "pointer_recorded_or_printed": False,
            "rpm_or_power_operation": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fd", type=Path, required=True)
    p.add_argument("--fdf", type=Path)
    p.add_argument("--genfv-source", type=Path)
    p.add_argument("--dispatcher-source", type=Path)
    p.add_argument("--dependency-source", type=Path)
    p.add_argument("--dxemain-source", type=Path)
    p.add_argument("--bds-source", type=Path)
    p.add_argument("--darwinboot-source", type=Path,
                   default=ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c")
    p.add_argument("--unixnu-boot-source", type=Path,
                   default=ROOT / "package/UniXNUPkg/Library/UniXNULib/Boot.c")
    p.add_argument("--fvmain-text", type=Path)
    p.add_argument("--r2119-json", type=Path)
    p.add_argument("--output", type=Path)
    a = p.parse_args(argv)
    try:
        report = build_report(
            fd_path=a.fd, fdf_path=a.fdf, genfv_source=a.genfv_source,
            dispatcher_source=a.dispatcher_source, dependency_source=a.dependency_source,
            dxemain_source=a.dxemain_source, bds_source=a.bds_source,
            darwinboot_source=a.darwinboot_source,
            unixnu_boot_source=a.unixnu_boot_source,
            fvmain_text_path=a.fvmain_text, r2119_json=a.r2119_json)
    except (OSError, AuditError, json.JSONDecodeError) as exc:
        p.exit(2, f"eficlock M1.1 audit failed: {exc}\n")
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if a.output:
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
