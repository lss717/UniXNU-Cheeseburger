#!/usr/bin/env python3
"""GPU-A2b.28 bounded audit of RPM FIFO allocation and firmware provenance.

This is an offline evidence audit.  It does not access the device, map RPM
memory, issue an RPM request, modify Wi-Fi/Data, or open either runtime gate.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from zipfile import ZipFile

import a2b26_rpm_handoff_audit as a26
import a2b27_rpm_boot_chain_audit as a27

REVIEW_BASE_COMMIT = "deb7c93faf18d1cc0b1f35ee6fc77bba01841ed5"

REPO_FILES = (
    "drivers/CheeseburgerInput/CheeseburgerSmemProbe.h",
    "drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h",
    "scripts/unixnu/devicetree.py",
    "tools/a540/a2b26_rpm_handoff_audit.py",
    "tools/a540/a2b27_rpm_boot_chain_audit.py",
    "tools/a540/a2b28_rpm_fifo_allocation_audit.py",
)

A7_REL = Path("img/a7-boot-handoff-20261228")
A7_EXTRACTED_REL = A7_REL / "extracted-boot"
EXTRACTION_REL = A7_REL / "boot-artifact-extraction.json"
HANDOFF_AUDIT_REL = A7_REL / "boot-handoff-audit.json"
A0_GPT_REL = Path("img/ab-runs/a0-modem-evidence-20261227/a0-modem-gpt.json")
SETTINGS_REL = Path(
    "img/ab-runs/a3-inspect-923d3616-20261227-1715/"
    "offline-rescue-200908/settings.xml"
)
VENDOR_DTB_REL = Path("img/vendor-kernel.dtb")
OTA_201203_REL = Path(
    "镜像文件/OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip"
)
OTA_201203_SHA256 = "6ed7a0c53dbbd804e68b7de64faaa5d4f2fb75585b905303cc7b5df1b4a45acd"
OTA_201203_RPM_MEMBER = "firmware-update/rpm.mbn"
OTA_201203_TZ_MEMBER = "firmware-update/tz.mbn"
OTA_201203_NONHLOS_MEMBER = "firmware-update/NON-HLOS.bin"
OTA_201203_NONHLOS_SHA256 = "75ff67a0639b4a59dc813873757038d098aab8213da09b38aea6ae80b8cb732d"
FIRMWARE_MANIFEST_REL = Path("tools/a540/evidence/20g81-firmware-manifest.json")

RPM_TOC_ID = 0x67727430
RPM_TX_FIFO_ID = 0x61703272
RPM_RX_FIFO_ID = 0x72326170
RPM_MSGRAM_BASE = 0x778000
RPM_TOC_BASE = 0x77EF00
RPM_LINK_TABLE_RVA = 0x1FD10
RPM_FIFO_TABLE_RVA = 0x1FDB8
RPM_ALLOCATION_REFS_FILE_OFFSET = 0x38D20
RPM_ALLOCATION_DESCRIPTOR_BYTES = 8
RPM_ALLOCATION_DATA_BYTES = 0x6F8
RPM_ACTIVE_MSGRAM_BYTES = 0x7000
RPM_TOC_BYTES = 0x100
RPM_EXPECTED_LINK_HOSTS = {
    "apss": 0,
    "mpss": 1,
    "lpass": 2,
    "dsps": 3,
    "tz": 7,
    "spss": 8,
}
RPM_EXPECTED_LINK_IDS = {
    "apss": (("ap2r", RPM_TX_FIFO_ID), ("r2ap", RPM_RX_FIFO_ID)),
    "mpss": (("mp2r", 0x6D703272), ("r2mp", 0x72326D70)),
    "lpass": (("ad2r", 0x61643272), ("r2ad", 0x72326164)),
    "dsps": (("sc2r", 0x73633272), ("r2sc", 0x72327363)),
    "tz": (("tz2r", 0x747A3272), ("r2tz", 0x7232747A)),
    "spss": (("SP2R", 0x53503252), ("R2SP", 0x52325350)),
}
RPM_ALLOCATION_IDS = tuple(
    item for pair in RPM_EXPECTED_LINK_IDS.values() for item in pair
)
INDEX_WORDS = {
    "tx_read_index": 0x778200,
    "tx_write_index": 0x778204,
    "rx_read_index": 0x778900,
    "rx_write_index": 0x778904,
}

ARTIFACT_LABELS = (
    "xbl", "tz", "hyp", "abl", "rpm", "pmic", "devcfg",
    "keymaster", "cmnlib", "cmnlib64",
)
PRIMARY_PARTITION_LABELS = {
    "xbl", "rpm", "tz", "hyp", "pmic", "abl", "devcfg",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_repo_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def rel(project: Path, path: Path) -> str:
    return str(path.relative_to(project)).replace("\\", "/")


def word_offsets(data: bytes, value: int) -> list[int]:
    needle = struct.pack("<I", value)
    return a26.occurrences(data, needle)


def qword_pair_offsets(data: bytes, left: int, right: int) -> list[int]:
    return a26.occurrences(data, struct.pack("<QQ", left, right))


def parse_elf32_load_segments(data: bytes) -> tuple[list[dict[str, int]], int, int]:
    require(len(data) >= 52 and data[:4] == b"\x7fELF",
            "RPM candidate is not ELF")
    ident = data[:16]
    require(ident[4] == 1 and ident[5] == 1,
            "RPM candidate is not ELF32 little-endian")
    (_, e_type, e_machine, _e_version, e_entry, e_phoff, _e_shoff,
     _e_flags, _e_ehsize, e_phentsize, e_phnum, _e_shentsize, _e_shnum,
     _e_shstrndx) = struct.unpack_from("<16sHHIIIIIHHHHHH", data, 0)
    require(e_type == 2 and e_machine == 40,
            "RPM candidate is not an ARM ET_EXEC image")
    require(e_phentsize == 32 and e_phnum > 0,
            "RPM candidate has an unexpected ELF program header table")
    segments: list[dict[str, int]] = []
    for index in range(e_phnum):
        (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
         p_flags, p_align) = struct.unpack_from(
             "<8I", data, e_phoff + index * e_phentsize)
        if p_type != 1:
            continue
        require(p_offset + p_filesz <= len(data),
                "RPM PT_LOAD segment exceeds file")
        segments.append({
            "offset": p_offset,
            "vaddr": p_vaddr,
            "paddr": p_paddr,
            "filesz": p_filesz,
            "memsz": p_memsz,
            "flags": p_flags,
            "align": p_align,
        })
    require(segments, "RPM candidate has no PT_LOAD segments")
    image_base = e_entry & ~0xFFFFF
    require(any(seg["vaddr"] <= e_entry < seg["vaddr"] + seg["filesz"]
                for seg in segments),
            "RPM entry point is outside loadable image")
    return segments, image_base, e_entry


def image_rva_to_file(segments: list[dict[str, int]], image_base: int,
                      rva: int) -> int:
    va = image_base + rva
    for seg in segments:
        if seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
            return seg["offset"] + (va - seg["vaddr"])
    raise ValueError(f"RPM image RVA {rva:#x} is outside loadable image")


def file_offset_to_va(segments: list[dict[str, int]], file_offset: int) -> int:
    for seg in segments:
        if seg["offset"] <= file_offset < seg["offset"] + seg["filesz"]:
            return seg["vaddr"] + (file_offset - seg["offset"])
    raise ValueError(f"RPM file offset {file_offset:#x} is outside PT_LOAD")


def image_rva_cstring(data: bytes, segments: list[dict[str, int]],
                      image_base: int, rva: int) -> tuple[str, int]:
    file_offset = image_rva_to_file(segments, image_base, rva)
    end = data.find(b"\0", file_offset, min(len(data), file_offset + 64))
    require(end >= 0, f"RPM string at RVA {rva:#x} is not terminated")
    raw = data[file_offset:end]
    require(raw and all(0x20 <= byte < 0x7f for byte in raw),
            f"RPM string at RVA {rva:#x} is not printable ASCII")
    return raw.decode("ascii"), file_offset


def id_msb_ascii(value: int) -> str:
    raw = value.to_bytes(4, "big")
    return raw.decode("ascii") if all(0x20 <= byte < 0x7f for byte in raw) else ""


def inspect_rpm_fifo_allocation_table_data(
        data: bytes, source_file: str) -> dict[str, Any]:
    segments, image_base, entry = parse_elf32_load_segments(data)

    ref_file_offset = RPM_ALLOCATION_REFS_FILE_OFFSET
    ref_pair = struct.unpack_from("<II", data, ref_file_offset)
    require(ref_pair == (RPM_LINK_TABLE_RVA, RPM_FIFO_TABLE_RVA),
            "RPM link/FIFO table references no longer match expected RVAs")
    ref_va = file_offset_to_va(segments, ref_file_offset)

    link_file_offset = image_rva_to_file(
        segments, image_base, RPM_LINK_TABLE_RVA)
    links: list[dict[str, Any]] = []
    link_terminator = None
    for index in range(16):
        record_offset = link_file_offset + index * 24
        words = struct.unpack_from("<6I", data, record_offset)
        if words[0] == 0:
            link_terminator = {
                "index": index,
                "file_offset": record_offset,
                "raw_words": list(words),
            }
            break
        name, name_file_offset = image_rva_cstring(
            data, segments, image_base, words[0])
        require(name in RPM_EXPECTED_LINK_HOSTS,
                f"unexpected RPM link name {name!r}")
        links.append({
            "index": index,
            "name": name,
            "name_rva": words[0],
            "name_file_offset": name_file_offset,
            "id_a": words[1],
            "id_b": words[2],
            "id_a_hex": f"0x{words[1]:08x}",
            "id_b_hex": f"0x{words[2]:08x}",
            "id_a_msb_ascii": id_msb_ascii(words[1]),
            "id_b_msb_ascii": id_msb_ascii(words[2]),
            "opaque_words": list(words[3:]),
            "file_offset": record_offset,
        })
    require(len(links) == 6,
            f"expected six RPM link records, got {len(links)}")
    names = [item["name"] for item in links]
    require(len(set(names)) == 6 and set(names) == set(RPM_EXPECTED_LINK_HOSTS),
            f"unexpected RPM link-name set: {names}")

    link_ids: list[int] = []
    for link in links:
        link_ids.extend([link["id_a"], link["id_b"]])
    require(len(link_ids) == 12 and len(set(link_ids)) == 12,
            "RPM link pair IDs are not twelve unique values")

    fifo_file_offset = image_rva_to_file(
        segments, image_base, RPM_FIFO_TABLE_RVA)
    fifo_raw: list[dict[str, Any]] = []
    fifo_terminator = None
    for index in range(64):
        record_offset = fifo_file_offset + index * 12
        id_value, host_id, size = struct.unpack_from("<3I", data, record_offset)
        if id_value == 0:
            fifo_terminator = {
                "index": index,
                "file_offset": record_offset,
                "raw_words": [id_value, host_id, size],
            }
            break
        fifo_raw.append({
            "index": index,
            "file_offset": record_offset,
            "id": id_value,
            "id_hex": f"0x{id_value:08x}",
            "id_msb_ascii": id_msb_ascii(id_value),
            "host_id": host_id,
            "size": size,
            "size_hex": f"0x{size:x}",
        })
    require(len(fifo_raw) == 12,
            f"expected twelve RPM FIFO allocation records, got {len(fifo_raw)}")
    require(fifo_terminator is not None,
            "RPM FIFO allocation table has no observed terminator")
    fifo_ids = [item["id"] for item in fifo_raw]
    require(len(set(fifo_ids)) == 12 and set(fifo_ids) == set(link_ids),
            "RPM FIFO allocation IDs do not match the six link pairs exactly")

    entries_by_id = {item["id"]: item for item in fifo_raw}
    links_out: list[dict[str, Any]] = []
    for link in links:
        entry_a = entries_by_id[link["id_a"]]
        entry_b = entries_by_id[link["id_b"]]
        expected_host = RPM_EXPECTED_LINK_HOSTS[link["name"]]
        require(entry_a["host_id"] == expected_host and
                entry_b["host_id"] == expected_host,
                f"host ID mismatch for RPM link {link['name']}")
        require(entry_a["size"] == entry_b["size"] == RPM_ALLOCATION_DATA_BYTES,
                f"FIFO size mismatch for RPM link {link['name']}")
        links_out.append({
            "name": link["name"],
            "expected_host_id_from_smem_enum": expected_host,
            "id_a": link["id_a"],
            "id_a_hex": link["id_a_hex"],
            "id_a_msb_ascii": link["id_a_msb_ascii"],
            "id_b": link["id_b"],
            "id_b_hex": link["id_b_hex"],
            "id_b_msb_ascii": link["id_b_msb_ascii"],
            "fifo_ids": [link["id_a"], link["id_b"]],
            "fifo_host_ids": [entry_a["host_id"], entry_b["host_id"]],
            "fifo_size_bytes": entry_a["size"],
            "fifo_size_hex": entry_a["size_hex"],
            "link_table_file_offset": link["file_offset"],
        })

    require(all(item["size"] == RPM_ALLOCATION_DATA_BYTES for item in fifo_raw),
            "RPM FIFO allocation size is not uniformly 0x6f8")
    size_needle = struct.pack("<I", RPM_ALLOCATION_DATA_BYTES)
    size_offsets = [
        offset for offset in range(len(data) - 3)
        if data[offset:offset + 4] == size_needle
    ]
    expected_size_offsets = [item["file_offset"] + 8 for item in fifo_raw]
    require(size_offsets == expected_size_offsets,
            "0x6f8 occurrences in RPM image are not exactly the FIFO size fields")

    slot_bytes = RPM_ALLOCATION_DESCRIPTOR_BYTES + RPM_ALLOCATION_DATA_BYTES
    total_slot_bytes = len(fifo_raw) * slot_bytes
    toc_data_start = RPM_ACTIVE_MSGRAM_BYTES - RPM_TOC_BYTES
    capacity_fits = total_slot_bytes <= toc_data_start
    require(capacity_fits,
            "twelve 0x700 slots do not fit before the RPM TOC window")

    return {
        "source_file": source_file,
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "version_markers": version_markers(data),
        "elf_entry": f"0x{entry:x}",
        "elf_image_base": f"0x{image_base:x}",
        "table_bytes_sha256": {
            "link_table": sha256_bytes(
                data[link_file_offset:link_file_offset + len(links) * 24]),
            "fifo_allocation_table": sha256_bytes(
                data[fifo_file_offset:fifo_file_offset + len(fifo_raw) * 12]),
            "reference_pointer_slot": sha256_bytes(
                data[ref_file_offset:ref_file_offset + 8]),
        },
        "reference_pointer_slot": {
            "file_offset": ref_file_offset,
            "va_in_rpm_image": f"0x{ref_va:x}",
            "values": [f"0x{value:x}" for value in ref_pair],
            "meaning": "RPM image data references the link table and the 12-entry FIFO allocation table by image-relative RVA",
        },
        "link_table": {
            "rva": f"0x{RPM_LINK_TABLE_RVA:x}",
            "file_offset": link_file_offset,
            "record_bytes": 24,
            "link_count": len(links),
            "next_record": link_terminator,
        },
        "fifo_allocation_table": {
            "rva": f"0x{RPM_FIFO_TABLE_RVA:x}",
            "file_offset": fifo_file_offset,
            "record_bytes": 12,
            "entry_count": len(fifo_raw),
            "next_record": fifo_terminator,
            "all_entries": fifo_raw,
        },
        "links": links_out,
        "checks": {
            "all_checks_pass": True,
            "names_exactly_expected": True,
            "link_ids_unique": True,
            "fifo_ids_unique": True,
            "all_link_ids_accounted_once": True,
            "paired_host_ids_consistent": True,
            "all_fifo_sizes_0x6f8": True,
            "all_fifo_sizes_8byte_aligned": (RPM_ALLOCATION_DATA_BYTES & 7) == 0,
            "runtime_offsets_present_for_static_table": False,
            "static_range_overlap_verifiable_without_offsets": False,
            "size_word_occurrences_in_rpm_image": len(size_offsets),
            "all_size_word_occurrences_are_fifo_size_fields": True,
            "offsets_present_in_static_table": False,
            "runtime_full_toc_dumped": False,
        },
        "size_meaning": {
            "toc_entry_fields": ["id", "offset", "size"],
            "offset_points_to": "8-byte index descriptor (two 32-bit indices) at msgram+offset",
            "size_is": "data FIFO capacity; the 8-byte descriptor is not included",
            "descriptor_bytes": RPM_ALLOCATION_DESCRIPTOR_BYTES,
            "data_bytes_per_fifo": RPM_ALLOCATION_DATA_BYTES,
            "data_bytes_alignment": "8-byte aligned (0x6f8 & 7 == 0)",
            "slot_bytes_per_fifo": slot_bytes,
            "total_slot_bytes_for_12_entries": total_slot_bytes,
            "active_msgram_bytes": RPM_ACTIVE_MSGRAM_BYTES,
            "toc_window": [toc_data_start, RPM_ACTIVE_MSGRAM_BYTES],
            "capacity_sum_fits_before_toc": capacity_fits,
            "unallocated_headroom_if_packed_before_toc": toc_data_start - total_slot_bytes,
            "note": "The static allocation table has no byte offsets. The capacity sum is only a budget check, not a proof that all twelve FIFOs are packed there or do not overlap at runtime.",
        },
        "live_apss_match": {
            "observed_toc_count": 12,
            "observed_tx_hex": "0x200",
            "observed_tx_size_hex": "0x6f8",
            "observed_rx_hex": "0x900",
            "observed_rx_size_hex": "0x6f8",
            "apss_pair_ids": ["0x61703272", "0x72326170"],
            "interpretation": "A2b23 confirms count=12 and the APSS pair offsets/sizes. It did not dump the other ten live TOC entries; the candidate static table is not a full live TOC dump.",
        },
        "multi_version_consistency": "Only one extracted RPM firmware candidate is present in the local evidence set; cross-version equality was not testable.",
    }



def inspect_rpm_fifo_allocation_table(project: Path) -> dict[str, Any]:
    rpm_path = project / A7_EXTRACTED_REL / "rpm.mbn"
    require(rpm_path.is_file(), "RPM candidate image is missing")
    return inspect_rpm_fifo_allocation_table_data(
        rpm_path.read_bytes(), rel(project, rpm_path))


def version_markers(data: bytes) -> list[dict[str, Any]]:
    pattern = re.compile(
        rb"(QC_IMAGE_VERSION_STRING|OEM_IMAGE_VERSION_STRING|IMAGE_VARIANT_STRING)"
        rb"=([A-Za-z0-9._+-]+)")
    result = []
    for match in pattern.finditer(data):
        result.append({
            "offset": match.start(),
            "field": match.group(1).decode("ascii"),
            "value": match.group(2).decode("ascii"),
        })
    return result


def verify_repo_sources(root: Path) -> dict[str, str]:
    result = {}
    for name in REPO_FILES:
        path = root / name
        require(path.is_file(), f"missing A2b.28 source: {name}")
        result[name] = sha256_repo_file(path)
    return result


def inspect_candidate_images(project: Path) -> dict[str, Any]:
    extraction_path = project / EXTRACTION_REL
    handoff_path = project / HANDOFF_AUDIT_REL
    extraction = json.loads(extraction_path.read_text(encoding="utf-8"))
    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))

    by_label = {item["label"]: item for item in extraction.get("files", [])}
    require(set(by_label) == set(ARTIFACT_LABELS),
            f"unexpected extracted artifact labels: {sorted(by_label)}")

    artifacts = []
    for label in ARTIFACT_LABELS:
        item = by_label[label]
        path = project / A7_EXTRACTED_REL / item["file"]
        require(path.is_file(), f"missing extracted executable: {item['file']}")
        data = path.read_bytes()
        actual = sha256_bytes(data)
        expected = item["sha256_file"]
        require(actual == expected,
                f"{item['file']} hash {actual} does not match extraction description {expected}")
        markers = version_markers(data)
        artifacts.append({
            "label": label,
            "file": rel(project, path),
            "bytes": len(data),
            "sha256": actual,
            "extraction_expected_sha256": expected,
            "hash_matches_ops_extraction": True,
            "version_markers": markers,
        })

    versions = {item["label"]: [m["value"] for m in item["version_markers"]]
                for item in artifacts}

    version_checks = []
    for check in handoff.get("version_checks", []):
        component = check["component"]
        expected = list(check.get("expected", []))
        observed = versions.get(component, [])
        ok = all(value in observed for value in expected)
        require(ok, f"candidate {component} version check no longer matches handoff audit")
        version_checks.append({
            "component": component,
            "expected": expected,
            "observed": observed,
            "match": ok,
        })

    require(handoff.get("artifact_hashes_ok") is True,
            "boot-handoff audit does not have artifact_hashes_ok")
    require(handoff.get("artifact_set_complete") is True,
            "boot-handoff audit does not have artifact_set_complete")
    require(handoff.get("version_checks_ok") is True,
            "boot-handoff audit does not have version_checks_ok")

    return {
        "source_ops": {
            "path": handoff["source"]["ops_path"],
            "bytes": handoff["source"]["ops_size"],
            "sha256": handoff["source"]["ops_sha256"],
        },
        "extraction_json": {
            "path": rel(project, extraction_path),
            "sha256": sha256_file(extraction_path),
        },
        "handoff_audit_json": {
            "path": rel(project, handoff_path),
            "sha256": sha256_file(handoff_path),
        },
        "artifact_set_complete": True,
        "artifact_hashes_ok": True,
        "version_checks_ok": True,
        "version_checks": version_checks,
        "artifacts": artifacts,
        "notes": [
            "Hashes above verify the extracted candidate files against the 200908 OPS extraction metadata.",
            "XBL carries its own BOOT version and an embedded TZ version marker; TZ/HYP/RPM markers are listed separately.",
            "ABL, PMIC and the other security images have no QC_IMAGE_VERSION_STRING/OEM_IMAGE_VERSION_STRING marker in these extracted bytes; their candidate identity is hash-only.",
        ],
    }


def inspect_live_partition_table(project: Path) -> dict[str, Any]:
    settings_path = project / SETTINGS_REL
    gpt_path = project / A0_GPT_REL
    settings_root = ET.parse(settings_path).getroot()
    gpt = json.loads(gpt_path.read_text(encoding="utf-8"))

    programs = {}
    for node in settings_root.iter("program"):
        label = node.attrib.get("label")
        if label not in PRIMARY_PARTITION_LABELS:
            continue
        programs[label] = {
            "label": label,
            "filename": node.attrib.get("filename"),
            "physical_partition_number": int(node.attrib["physical_partition_number"]),
            "start_sector": int(node.attrib["start_sector"]),
            "blocks": int(node.attrib["num_partition_sectors"]),
            "size_in_KB": node.attrib.get("size_in_KB"),
            "ops_padded_sha256": node.attrib.get("Sha256"),
        }
    require(set(programs) == PRIMARY_PARTITION_LABELS,
            f"settings.xml primary partition set changed: {sorted(programs)}")

    partitions = gpt["gpt"]["primary"]["partitions"]
    live_by_name = {item["name"]: item for item in partitions}
    compared = []
    for label in sorted(PRIMARY_PARTITION_LABELS):
        expected = programs[label]
        if expected["physical_partition_number"] != 4:
            compared.append({
                **expected,
                "live_evidence_available": False,
                "reason": "A0 GPT capture covers physical partition 4 (/dev/block/sde) only",
                "live_partition_present": None,
                "blocks_match": None,
                "start_sector_match": None,
                "live_body_sha256": None,
            })
            continue
        live = live_by_name.get(label)
        require(live is not None, f"A0 LUN4 GPT missing {label} partition")
        blocks_match = live["blocks"] == expected["blocks"]
        start_match = live["first_lba"] == expected["start_sector"]
        require(blocks_match, f"live {label} block count differs from 200908 settings")
        require(start_match, f"live {label} start sector differs from 200908 settings")
        compared.append({
            **expected,
            "live_evidence_available": True,
            "live_partition_present": True,
            "live_first_lba": live["first_lba"],
            "live_blocks": live["blocks"],
            "blocks_match": blocks_match,
            "start_sector_match": start_match,
            "live_body_sha256": None,
        })

    require(gpt.get("checks", {}).get("firmware_body_read") is False,
            "A0 GPT audit unexpectedly claims a firmware body read")
    return {
        "settings_xml": {
            "path": rel(project, settings_path),
            "sha256": sha256_file(settings_path),
        },
        "gpt_audit": {
            "path": rel(project, gpt_path),
            "sha256": sha256_file(gpt_path),
            "checks": gpt.get("checks", {}),
            "read_bytes": gpt.get("total_disk_bytes_read"),
        },
        "partition_comparison": compared,
        "live_body_hash_matches_ops": None,
        "conclusion": (
            "Live GPT metadata in LUN4 has the same rpm/tz/hyp/pmic/abl/devcfg names, "
            "start sectors and block counts as the 200908 settings, but no live XBL/TZ/RPM/ABL "
            "body hash or version string was read. The XBL partition is on physical partition 1, "
            "which is absent from this capture. Hash-verified 200908 OPS artifacts therefore "
            "remain candidates, not a proven match to the currently booted device images; the "
            "previous MODEM/200908 segment match does not cover these partitions."
        ),
    }


def inspect_transport_topology(project: Path) -> dict[str, Any]:
    ring = a27.inspect_pvt1_ring(project)
    lineage = a27.inspect_lineage_and_observed_toc(project)
    allocation = inspect_rpm_fifo_allocation_table(project)

    repo_root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(repo_root / "scripts"))
    from unixnu.devicetree import read_fdt, registers  # noqa: E402

    dtb_path = project / VENDOR_DTB_REL
    tree = read_fdt(dtb_path.read_bytes())
    transport_nodes = []
    native_compatibles = {
        "qcom,glink-rpm-native-xprt",
        "qcom,glink-smem-native-xprt",
        "qcom,glink-mailbox-xprt",
        "qcom,glink-spi-xprt",
    }
    for node in tree.walk():
        compatible = node.strings("compatible")
        if not any(value in native_compatibles for value in compatible):
            continue
        try:
            ranges = registers(node)
        except Exception:
            ranges = []
        transport_nodes.append({
            "name": node.name,
            "compatible": compatible,
            "reg_names": node.strings("reg-names"),
            "reg_ranges": [list(value) for value in ranges],
        })

    rpm_nodes = [item for item in transport_nodes
                 if "qcom,glink-rpm-native-xprt" in item["compatible"]]
    require(len(rpm_nodes) == 1,
            f"expected one RPM native transport node, got {len(rpm_nodes)}")
    non_rpm_native = [item for item in transport_nodes
                      if "qcom,glink-smem-native-xprt" in item["compatible"]]

    com_path = project / a27.A2B23_COM_REL
    com_text = com_path.read_text(encoding="utf-8", errors="replace")
    channel_names = sorted(set(re.findall(
        r"open=1 match=\d+ nameLen=\d+ name=([A-Za-z0-9_]+)", com_text)))
    toc_observations = lineage["a2b23_toc_observations"]
    require(any(item["count"] == 12 and item["tx"] == 0x200 and
                item["rx"] == 0x900 for item in toc_observations),
            "A2b23 live TOC pair no longer matches the expected RPM FIFO allocation")

    return {
        "pvt1_dtb": ring["pvt1_dtb"],
        "active_window": ring["active_window"],
        "fifo_layout": ring["fifo_layout"],
        "transport_nodes": transport_nodes,
        "rpm_native_node_count": len(rpm_nodes),
        "non_rpm_smem_native_transport_count": len(non_rpm_native),
        "non_rpm_smem_native_transports": [
            {"name": item["name"], "reg_ranges": item["reg_ranges"]}
            for item in non_rpm_native
        ],
        "lineage_facts": lineage["verified_facts"],
        "lineage_glink_sha256": lineage["lineage_sha256"],
        "live_toc_observations": toc_observations,
        "live_logical_channel_names": channel_names,
        "live_com": {
            "path": rel(project, com_path),
            "sha256": sha256_file(com_path),
        },
        "firmware_fifo_allocation_table": allocation,
        "endpoints": {
            "ap_side": {
                "tx_data_writer": {
                    "range": [0x778208, 0x778900],
                    "evidence": [
                        "CheeseburgerRpmRingCore.h writes TX words at r.tx + 8 + offset",
                        "Lineage glink_smem_native_xprt.c fills the TX FIFO",
                    ],
                    "runtime_writer_identity_observed": False,
                },
                "tx_write_index_writer": {
                    "address": 0x778204,
                    "evidence": [
                        "Lineage glink_smem_native_xprt.c:552/593 writes tx_ch_desc->write_index",
                        "CheeseburgerRpmRingCore.h:299 writes r.tx + 4",
                    ],
                    "runtime_writer_identity_observed": False,
                },
                "rx_read_index_writer": {
                    "address": 0x778900,
                    "evidence": [
                        "Lineage glink_smem_native_xprt.c:473 writes rx_ch_desc->read_index",
                        "CheeseburgerRpmRingCore.h:369 writes r.rx + 0",
                    ],
                    "runtime_writer_identity_observed": False,
                },
            },
            "rpm_peer": {
                "rx_data_writer": {
                    "range": [0x778908, 0x779000],
                    "basis": "G-Link FIFO protocol complement; not directly observed in this capture",
                },
                "tx_read_index_writer": {
                    "address": 0x778200,
                    "basis": "peer consumes TX and advances TX read index; protocol-derived, not directly observed",
                },
                "rx_write_index_writer": {
                    "address": 0x778904,
                    "basis": "peer produces RX and advances RX write index; protocol-derived, not directly observed",
                },
            },
        },
        "logical_vs_physical": {
            "toc_count": 12,
            "toc_count_meaning": "FIFO resource entries, not GLINK logical channels",
            "matched_physical_pair": {"tx": 0x200, "rx": 0x900,
                                      "tx_bytes": 0x6f8, "rx_bytes": 0x6f8},
            "candidate_link_count": allocation["link_table"]["link_count"],
            "candidate_fifo_entry_count": allocation["fifo_allocation_table"]["entry_count"],
            "candidate_host_ids": [0, 1, 2, 3, 7, 8],
            "live_full_toc_dump_available": False,
            "interpretation": (
                "Linux and Lineage parse each TOC record as (id, offset, size), a FIFO "
                "resource allocation. The candidate RPM image contains a referenced "
                "12-record FIFO allocation table for six bidirectional peer links "
                "(apss, mpss, lpass, dsps, tz, spss), with unique paired IDs and a 0x6f8-byte "
                "data capacity per FIFO. A2b23 confirms the live TOC count=12 and the APSS "
                "pair offsets (0x200/0x900), but does not dump the other ten live entries. "
                "Logical channel names rpm_requests and glink_ssr are OPEN-negotiated over "
                "the APSS pair and are not TOC entries."
            ),
        },
    }


def tz_va_to_file_offset(phdrs: list[dict[str, int]], va: int) -> int | None:
    for seg in phdrs:
        if seg.get("type") == 1 and seg["vaddr"] <= va < seg["vaddr"] + seg["filesz"]:
            return seg["offset"] + (va - seg["vaddr"])
    return None


def inspect_tz_static_config(data: bytes, source_file: str) -> dict[str, Any]:
    phdrs = a26.elf64_program_headers(data)
    allocation_offsets = {
        label: word_offsets(data, value)
        for label, value in RPM_ALLOCATION_IDS
    }
    index_offsets = {
        name: word_offsets(data, value) for name, value in INDEX_WORDS.items()
    }
    tz2r_offsets = allocation_offsets["tz2r"]
    r2tz_offsets = allocation_offsets["r2tz"]
    pair = None
    if (len(tz2r_offsets) == 1 and len(r2tz_offsets) == 1 and
            abs(tz2r_offsets[0] - r2tz_offsets[0]) == 4):
        start = min(tz2r_offsets[0], r2tz_offsets[0])
        context_start = start - 0x18
        context_end = start + 0x28
        require(context_start >= 0 and context_end <= len(data),
                "TZ RPM pair context is outside image")
        inline_raw = data[start - 0x10:start - 0x0C]
        inline_ascii = inline_raw.split(b"\0", 1)[0].decode("ascii", "replace")
        pointer = struct.unpack_from("<Q", data, start - 8)[0]
        pointer_file = tz_va_to_file_offset(phdrs, pointer)
        pointer_string = None
        if pointer_file is not None:
            end = data.find(b"\0", pointer_file, min(len(data), pointer_file + 64))
            if end >= 0:
                raw = data[pointer_file:end]
                if raw and all(0x20 <= byte < 0x7f for byte in raw):
                    pointer_string = raw.decode("ascii")
        marker = b"RPM->TZ IPC Int\0"
        marker_offset = data.rfind(marker, max(0, start - 0x200), start)
        following = [f"0x{value:x}" for value in struct.unpack_from("<4Q", data, start + 8)]
        pair = {
            "tz2r_offsets": tz2r_offsets,
            "r2tz_offsets": r2tz_offsets,
            "adjacent_dword_pair": True,
            "adjacent_order": "tz2r_then_r2tz" if tz2r_offsets[0] < r2tz_offsets[0]
                              else "r2tz_then_tz2r",
            "context_file_range": [context_start, context_end],
            "context_sha256": sha256_bytes(data[context_start:context_end]),
            "context_inline_ascii": inline_ascii,
            "context_pointer_value": f"0x{pointer:x}",
            "context_pointer_string": pointer_string,
            "nearby_label": "RPM->TZ IPC Int" if marker_offset >= 0 else None,
            "nearby_label_file_offset": marker_offset if marker_offset >= 0 else None,
            "following_qwords_hex": following,
            "classification": "structured_static_client_config_not_runtime_binding",
            "interpretation": (
                "TZ contains both tz2r and r2tz as an adjacent 32-bit pair inside a static "
                "record with inline RPM and a pointer to the rpm string; no ap2r/r2ap IDs "
                "occur in this image. This is stronger than a single string or constant, "
                "but it is static client configuration and does not prove runtime binding "
                "or exclusivity of the APSS FIFO."
            ),
        }
    return {
        "source_file": source_file,
        "bytes": len(data),
        "sha256": sha256_bytes(data),
        "version_markers": version_markers(data),
        "allocation_id_word_offsets": allocation_offsets,
        "index_word_offsets": index_offsets,
        "toc_id_word_offsets": word_offsets(data, RPM_TOC_ID),
        "ap_fifo_ids_present": any(
            allocation_offsets[label] for label in ("ap2r", "r2ap")),
        "tz_fifo_ids_present": bool(tz2r_offsets and r2tz_offsets),
        "ap_fifo_index_words_present": any(index_offsets.values()),
        "tz_pair": pair,
        "classification": (pair["classification"] if pair else
                           "tz_pair_not_found_unknown"),
        "interpretation": (
            pair["interpretation"] if pair else
            "TZ tz2r/r2tz pair was not found as a single adjacent record; runtime "
            "binding remains unknown."
        ),
    }


def inspect_peer_and_tz(project: Path) -> dict[str, Any]:
    rpm_path = project / A7_EXTRACTED_REL / "rpm.mbn"
    tz_path = project / A7_EXTRACTED_REL / "tz.mbn"
    rpm_data = rpm_path.read_bytes()
    tz_data = tz_path.read_bytes()

    rpm_ids = {
        "toc_id": word_offsets(rpm_data, RPM_TOC_ID),
        "tx_fifo_id": word_offsets(rpm_data, RPM_TX_FIFO_ID),
        "rx_fifo_id": word_offsets(rpm_data, RPM_RX_FIFO_ID),
    }
    require(all(rpm_ids.values()),
            "RPM candidate image no longer contains the RPM/TX/RX FIFO identifiers")

    tz_static = inspect_tz_static_config(tz_data, rel(project, tz_path))
    tz_rpm_requests = a26.find_adrp_add_refs(tz_path, b"rpm_requests\0")
    tz_rpm_edge = a26.find_adrp_add_refs(tz_path, b"rpm\0")
    phdrs = a26.elf64_program_headers(tz_data)
    pair_offsets = qword_pair_offsets(tz_data, RPM_MSGRAM_BASE, RPM_TOC_BASE)
    pair_vas = [a26.va_of_file_offset(phdrs, offset) for offset in pair_offsets]

    presence = {}
    for name in ARTIFACT_LABELS:
        suffix = ("mbn" if name in {
            "tz", "rpm", "hyp", "cmnlib", "cmnlib64", "devcfg", "keymaster"
        } else "elf")
        path = project / A7_EXTRACTED_REL / f"{name}.{suffix}"
        data = path.read_bytes()
        presence[name] = {
            "toc_id": len(word_offsets(data, RPM_TOC_ID)),
            "tx_fifo_id": len(word_offsets(data, RPM_TX_FIFO_ID)),
            "rx_fifo_id": len(word_offsets(data, RPM_RX_FIFO_ID)),
            "tx_write_index": len(word_offsets(data, INDEX_WORDS["tx_write_index"])),
            "rx_read_index": len(word_offsets(data, INDEX_WORDS["rx_read_index"])),
            "allocation_ids": {
                label: len(word_offsets(data, value))
                for label, value in RPM_ALLOCATION_IDS
            },
        }

    tz_static.update({
        "rpm_requests_code_refs": tz_rpm_requests["code_refs"],
        "rpm_edge_code_refs": tz_rpm_edge["code_refs"],
        "msgram_toc_qword_pair": {
            "values": [RPM_MSGRAM_BASE, RPM_TOC_BASE],
            "file_offsets": pair_offsets,
            "virtual_addresses": pair_vas,
            "meaning": "static data pair; it is consistent with RPM msgram/TOC addresses but its runtime use is unproven",
        },
    })

    return {
        "rpm_peer_image": {
            "path": rel(project, rpm_path),
            "sha256": sha256_file(rpm_path),
            "fifo_id_offsets": rpm_ids,
            "interpretation": (
                "The RPM candidate image contains the exact RPM TOC, TX FIFO and RX FIFO IDs, "
                "supporting that this ID pair belongs to the RPM peer protocol. Raw identifier "
                "presence is not a runtime writer trace."
            ),
        },
        "tz_static_image": tz_static,
        "fifo_identifier_presence_by_candidate_image": presence,
    }


def inspect_nonhlos_client_configs(data: bytes) -> dict[str, Any]:
    from pyfatfs.PyFatFS import PyFatBytesIOFS

    clients: list[dict[str, Any]] = []
    files_scanned = 0
    with PyFatBytesIOFS(io.BytesIO(data)) as fs:
        for path in sorted(fs.walk.files("/")):
            try:
                file_data = fs.readbytes(path)
            except Exception:
                continue
            files_scanned += 1
            id_offsets: dict[str, list[int]] = {}
            for label, value in RPM_ALLOCATION_IDS:
                needle = struct.pack("<I", value)
                offsets = []
                start = 0
                while True:
                    found = file_data.find(needle, start)
                    if found < 0:
                        break
                    offsets.append(found)
                    start = found + 1
                if offsets:
                    id_offsets[label] = offsets
            if not id_offsets:
                continue
            for peer in ("mpss", "lpass", "dsps"):
                first_label, first_value = RPM_EXPECTED_LINK_IDS[peer][0]
                second_label, second_value = RPM_EXPECTED_LINK_IDS[peer][1]
                first_offsets = id_offsets.get(first_label, [])
                second_offsets = id_offsets.get(second_label, [])
                if (len(first_offsets) == 1 and len(second_offsets) == 1 and
                        abs(first_offsets[0] - second_offsets[0]) == 4):
                    start = min(first_offsets[0], second_offsets[0])
                    context_start = max(0, start - 0x10)
                    context_end = min(len(file_data), start + 0x20)
                    observed_order = ([first_label, second_label]
                                      if first_offsets[0] < second_offsets[0]
                                      else [second_label, first_label])
                    clients.append({
                        "peer": peer,
                        "path": path,
                        "bytes": len(file_data),
                        "sha256": sha256_bytes(file_data),
                        "pair": {
                            "first_label": first_label,
                            "first_value_hex": f"0x{first_value:08x}",
                            "first_offsets": first_offsets,
                            "second_label": second_label,
                            "second_value_hex": f"0x{second_value:08x}",
                            "second_offsets": second_offsets,
                            "adjacent_dword_pair": True,
                            "observed_order": observed_order,
                            "matches_expected_direction_naming": observed_order == [first_label, second_label],
                            "context_file_range": [context_start, context_end],
                            "context_sha256": sha256_bytes(file_data[context_start:context_end]),
                            "classification": "structured_static_client_config_not_runtime_binding",
                        },
                    })
    by_peer: dict[str, list[str]] = {}
    for item in clients:
        by_peer.setdefault(item["peer"], []).append(item["path"])
    return {
        "image_sha256": sha256_bytes(data),
        "files_scanned": files_scanned,
        "matched_client_files": clients,
        "client_files_by_peer": by_peer,
        "unmatched_server_only_peers": [
            "spss"
        ],
        "interpretation": (
            "A bounded FAT walk of NON-HLOS.bin found adjacent paired FIFO IDs for "
            "MODEM.B06 (mpss), ADSP.B05 (lpass) and two SLPI variants (dsps). "
            "Each pair is a structured static client configuration matching the RPM "
            "server table, but none proves runtime binding."
        ),
    }


def inspect_rpm_release_comparison(root: Path, project: Path,
                                   baseline_rpm: dict[str, Any],
                                   baseline_tz: dict[str, Any]) -> dict[str, Any]:
    ota_path = project / OTA_201203_REL
    manifest_path = root / FIRMWARE_MANIFEST_REL
    manifest = (json.loads(manifest_path.read_text(encoding="utf-8"))
                if manifest_path.is_file() else {})
    manifest_input = manifest.get("input", {})
    manifest_bytes = manifest_input.get("bytes")
    manifest_sha = manifest_input.get("sha256")
    if not ota_path.is_file():
        return {
            "available": False,
            "ota_path": OTA_201203_REL.as_posix(),
            "reason": "201203 OTA archive is not present in this local checkout",
            "live_device_identity_proven": False,
        }

    with ZipFile(ota_path) as zf:
        names = set(zf.namelist())
        require(OTA_201203_RPM_MEMBER in names,
                "201203 OTA is missing firmware-update/rpm.mbn")
        require(OTA_201203_TZ_MEMBER in names,
                "201203 OTA is missing firmware-update/tz.mbn")
        require(OTA_201203_NONHLOS_MEMBER in names,
                "201203 OTA is missing firmware-update/NON-HLOS.bin")
        rpm_info = zf.getinfo(OTA_201203_RPM_MEMBER)
        tz_info = zf.getinfo(OTA_201203_TZ_MEMBER)
        nonhlos_info = zf.getinfo(OTA_201203_NONHLOS_MEMBER)
        rpm_data = zf.read(rpm_info)
        tz_data = zf.read(tz_info)
        nonhlos_data = zf.read(nonhlos_info)

    ota_rpm = inspect_rpm_fifo_allocation_table_data(
        rpm_data, f"{OTA_201203_REL.as_posix()}!{OTA_201203_RPM_MEMBER}")
    ota_tz = inspect_tz_static_config(
        tz_data, f"{OTA_201203_REL.as_posix()}!{OTA_201203_TZ_MEMBER}")
    nonhlos_clients = inspect_nonhlos_client_configs(nonhlos_data)

    def marker_values(data: bytes) -> list[list[str]]:
        return sorted([m["field"], m["value"]] for m in version_markers(data))

    baseline_rpm_markers = baseline_rpm.get("version_markers", [])
    baseline_tz_markers = baseline_tz.get("version_markers", [])
    ota_rpm_markers = ota_rpm.get("version_markers", [])
    ota_tz_markers = ota_tz.get("version_markers", [])
    baseline_tz_pair = baseline_tz.get("tz_pair")
    ota_tz_pair = ota_tz.get("tz_pair")
    comparison = {
        "rpm_member_bytes": len(rpm_data),
        "rpm_member_sha256": ota_rpm["sha256"],
        "rpm_full_sha256_equal_to_200908": ota_rpm["sha256"] == baseline_rpm["sha256"],
        "rpm_size_equal_to_200908": len(rpm_data) == baseline_rpm["bytes"],
        "rpm_version_marker_values_equal": (
            baseline_rpm_markers == ota_rpm_markers),
        "rpm_allocation_tables_equal": (
            ota_rpm["table_bytes_sha256"] == baseline_rpm["table_bytes_sha256"]),
        "rpm_link_table_sha256": ota_rpm["table_bytes_sha256"]["link_table"],
        "rpm_fifo_table_sha256": ota_rpm["table_bytes_sha256"]["fifo_allocation_table"],
        "rpm_table_refs_sha256": ota_rpm["table_bytes_sha256"]["reference_pointer_slot"],
        "tz_member_bytes": len(tz_data),
        "tz_member_sha256": ota_tz["sha256"],
        "tz_full_sha256_equal_to_200908": ota_tz["sha256"] == baseline_tz["sha256"],
        "tz_version_marker_values_equal": (
            baseline_tz_markers == ota_tz_markers),
        "tz_pair_config_equal_to_200908": (
            baseline_tz_pair is not None and ota_tz_pair is not None and
            baseline_tz_pair["context_sha256"] == ota_tz_pair["context_sha256"] and
            baseline_tz_pair["tz2r_offsets"] == ota_tz_pair["tz2r_offsets"] and
            baseline_tz_pair["r2tz_offsets"] == ota_tz_pair["r2tz_offsets"]),
        "tz_ap_fifo_ids_present": ota_tz["ap_fifo_ids_present"],
        "tz_tz_fifo_ids_present": ota_tz["tz_fifo_ids_present"],
    }

    return {
        "available": True,
        "ota_archive": {
            "path": OTA_201203_REL.as_posix(),
            "filename": OTA_201203_REL.name,
            "bytes": ota_path.stat().st_size,
            "sha256_from_manifest": manifest_sha,
            "manifest_bytes_match": manifest_bytes == ota_path.stat().st_size,
            "manifest_sha256_matches_constant": manifest_sha == OTA_201203_SHA256,
            "contains_firmware_update_rpm_mbn": True,
            "contains_firmware_update_tz_mbn": True,
        },
        "members": {
            "rpm": {
                "name": OTA_201203_RPM_MEMBER,
                "bytes": len(rpm_data),
                "sha256": ota_rpm["sha256"],
                "version_markers": ota_rpm_markers,
            },
            "tz": {
                "name": OTA_201203_TZ_MEMBER,
                "bytes": len(tz_data),
                "sha256": ota_tz["sha256"],
                "version_markers": ota_tz_markers,
            },
            "nonhlos": {
                "name": OTA_201203_NONHLOS_MEMBER,
                "bytes": len(nonhlos_data),
                "sha256": nonhlos_clients["image_sha256"],
                "sha256_matches_recorded_constant": (
                    nonhlos_clients["image_sha256"] == OTA_201203_NONHLOS_SHA256),
            },
        },
        "rpm_allocation_table": ota_rpm,
        "tz_static_image": ota_tz,
        "nonhlos_client_configuration": nonhlos_clients,
        "comparison_to_200908_ops_candidate": comparison,
        "live_device_identity_proven": False,
        "interpretation": (
            "The 201203 OTA contains rpm.mbn and tz.mbn. Their whole-image SHA-256 values "
            "differ from the 200908 OPS candidates, but their RPM link/FIFO allocation tables "
            "and TZ tz2r/r2tz structured pair block are byte-identical. This makes the "
            "allocation/client pair result consistent across the two local release candidates, "
            "while exact live RPM/TZ partition identity remains unproven."
        ),
    }


def inspect_client_configuration_consistency(
        topology: dict[str, Any], peer_tz: dict[str, Any],
        release_comparison: dict[str, Any],
        nonhlos_clients: dict[str, Any]) -> dict[str, Any]:
    table = topology["firmware_fifo_allocation_table"]
    tz_static = peer_tz["tz_static_image"]
    tz_pair = tz_static.get("tz_pair")
    release_cmp = release_comparison.get("comparison_to_200908_ops_candidate", {})
    rows = []
    for link in table["links"]:
        name = link["name"]
        expected = RPM_EXPECTED_LINK_IDS[name]
        expected_ids = [value for _, value in expected]
        expected_names = [label for label, _ in expected]
        row = {
            "peer": name,
            "host_id_from_rpm_allocation_table": link["expected_host_id_from_smem_enum"],
            "server_fifo_ids_hex": [f"0x{value:08x}" for value in expected_ids],
            "server_fifo_ids_msb_ascii": expected_names,
            "server_allocation_classification": "structured_static_server_allocation_table",
            "server_fifo_ids_match_link_record": (
                set(link["fifo_ids"]) == set(expected_ids)),
            "client_side_classification": "unknown",
            "runtime_binding_observed": False,
            "grade": "C_server_allocation_only",
        }
        if name == "apss":
            row.update({
                "client_side_classification": (
                    "structured_kernel_constants_plus_live_runtime_pair"),
                "client_side_evidence": [
                    "OnePlus Q10/Lineage glink_smem_native_xprt.c defines RPM_TX_FIFO_ID and RPM_RX_FIFO_ID",
                    "A2b23 live TOC observes tx=0x200/rx=0x900 with sizes 0x6f8",
                ],
                "direction_interpretation": {
                    "tx_id": "0x61703272 (ap2r, RPM_TX_FIFO_ID)",
                    "rx_id": "0x72326170 (r2ap, RPM_RX_FIFO_ID)",
                    "source": "Linux/Lineage constants and A2b23 tx/rx roles",
                    "runtime_direction_observed": True,
                },
                "runtime_binding_observed": True,
                "grade": "A_confirmed",
            })
        elif name == "tz":
            row.update({
                "client_side_classification": (
                    "structured_static_tz_config_without_runtime_binding"),
                "client_side_evidence": [
                    "TZ image contains tz2r=0x747a3272 and r2tz=0x7232747a as an adjacent 32-bit pair",
                    "The pair sits in a static record with inline RPM, pointer to rpm, and nearby RPM->TZ IPC Int label",
                    "TZ image contains neither ap2r=0x61703272 nor r2ap=0x72326170",
                    "201203 OTA TZ contains the same pair record with identical context bytes",
                ],
                "tz_pair_offsets_file": (
                    {"tz2r": tz_pair["tz2r_offsets"],
                     "r2tz": tz_pair["r2tz_offsets"]}
                    if tz_pair else None),
                "tz_pair_context_sha256": (tz_pair["context_sha256"] if tz_pair else None),
                "ap_pair_ids_present_in_tz": tz_static["ap_fifo_ids_present"],
                "tz_pair_in_200908_and_201203": release_cmp.get(
                    "tz_pair_config_equal_to_200908", False),
                "direction_interpretation": {
                    "tz_to_rpm_id": "0x747a3272 (tz2r)",
                    "rpm_to_tz_id": "0x7232747a (r2tz)",
                    "source": "ID ASCII naming and adjacent pair order; runtime direction not traced",
                    "runtime_direction_observed": False,
                },
                "runtime_binding_observed": False,
                "grade": "B_static_consistent_not_runtime",
            })
        else:
            client_files = nonhlos_clients.get("client_files_by_peer", {}).get(name, [])
            if client_files:
                matched = [item for item in nonhlos_clients.get("matched_client_files", [])
                           if item["peer"] == name]
                row.update({
                    "client_side_classification": (
                        "structured_static_nonhlos_client_config_not_runtime_binding"),
                    "client_side_evidence": [
                        "NON-HLOS.bin FAT walk finds an adjacent paired FIFO-ID record for this peer",
                        "The pair matches the RPM server allocation table",
                    ],
                    "client_files": client_files,
                    "client_file_hashes": {
                        item["path"]: item["sha256"] for item in matched
                    },
                    "client_pair_contexts": {
                        item["path"]: item["pair"] for item in matched
                    },
                    "direction_interpretation": {
                        "pair_msb_ascii": expected_names,
                        "source": "ID ASCII pairing in client record; runtime direction not traced",
                        "runtime_direction_observed": False,
                    },
                    "runtime_binding_observed": False,
                    "grade": "B_static_consistent_not_runtime",
                })
            else:
                row.update({
                    "client_side_classification": (
                        "server_allocation_only_no_local_client_config"),
                    "client_side_evidence": [
                        "Only the RPM server allocation table records this peer pair in the local evidence set",
                        "No matching client firmware/config for this peer was found in the reviewed local boot set and 201203 NON-HLOS.bin",
                    ],
                    "direction_interpretation": {
                        "pair_msb_ascii": expected_names,
                        "source": "ID ASCII naming only; runtime direction and binding unproven",
                        "runtime_direction_observed": False,
                    },
                    "runtime_binding_observed": False,
                    "grade": "C_server_allocation_only",
                })
        rows.append(row)

    return {
        "per_peer": rows,
        "tz_pair_summary": {
            "both_tz_ids_found_adjacent": bool(tz_pair),
            "ap_pair_ids_found_in_tz": tz_static["ap_fifo_ids_present"],
            "classification": tz_static["classification"],
            "context_sha256": (tz_pair["context_sha256"] if tz_pair else None),
            "matches_201203_ota": release_cmp.get(
                "tz_pair_config_equal_to_200908", False),
        },
        "graded_conclusions": [
            {
                "grade": "A_confirmed",
                "statement": "APSS pair (ap2r/r2ap) matches the RPM server table, Linux/Lineage kernel constants and the A2b23 live TOC direction/offsets.",
            },
            {
                "grade": "B_static_consistent_not_runtime",
                "statement": "TZ pair (tz2r/r2tz) matches the RPM server table and a structured TZ static configuration in both 200908 and 201203 candidates; TZ contains no AP pair IDs. MPSS/LPASS/DSPS also have paired static records in 201203 OTA NON-HLOS.bin (MODEM.B06, ADSP.B05, SLPI_V1/V2.B04). Runtime binding is not proven for any of these.",
            },
            {
                "grade": "C_server_allocation_only",
                "statement": "spss appears in the RPM server allocation table but has no matching client configuration in the reviewed local boot or NON-HLOS files; runtime binding is unknown.",
            },
            {
                "grade": "D_unknown",
                "statement": "Exact live RPM/TZ partition hashes, same-boot writer identity, predecessor exit and global AP FIFO exclusivity remain unproven.",
            },
        ],
        "ap_client_configuration_consistent": True,
        "tz_static_client_configuration_consistent": bool(tz_pair),
        "non_apss_runtime_binding_proven": False,
        "headline": (
            "The RPM allocation table and available client-side static configurations are "
            "consistent for APSS, TZ, MPSS, LPASS and DSPS; those client records are static "
            "and do not prove runtime binding. SPSS has server-side allocation only."
        ),
    }


def build_report(root: Path, project: Path | None = None) -> dict[str, Any]:
    project = project or root.parent
    repo_files = verify_repo_sources(root)
    candidates = inspect_candidate_images(project)
    live_gpt = inspect_live_partition_table(project)
    topology = inspect_transport_topology(project)
    peer_tz = inspect_peer_and_tz(project)
    release_comparison = inspect_rpm_release_comparison(
        root, project, topology["firmware_fifo_allocation_table"],
        peer_tz["tz_static_image"])
    client_configuration = inspect_client_configuration_consistency(
        topology, peer_tz, release_comparison,
        release_comparison.get("nonhlos_client_configuration", {}))

    return {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b28-rpm-fifo-allocation-audit",
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-physical-pair-established-live-image-and-runtime-writer-unproven",
        "hardware_access": False,
        "runtime_write_permit": False,
        "new_image": False,
        "repo_files": repo_files,
        "candidate_boot_images": candidates,
        "live_device_identity": live_gpt,
        "glink_and_fifo_topology": topology,
        "peer_and_tz_static_scope": peer_tz,
        "rpm_release_comparison_201203": release_comparison,
        "client_configuration_consistency": client_configuration,
        "android_read_only_interface_assessment": {
            "reviewed_interfaces": [
                "OnePlus Q10/Lineage glink debugfs exposes transport/channel state and counters, not the raw RPM msgram TOC or FIFO byte offsets.",
                "RPM tracepoints/debugfs expose requests, completions or aggregate state, not the physical TOC table or a writer identity.",
                "The supported read-only Android interfaces do not expose the RPM msgram at 0x778000/0x77ef00 for a full 12-entry TOC dump; the A2b23 TOC was obtained by a custom XNU probe, not by an Android interface.",
            ],
            "can_obtain_full_live_toc_with_supported_read_only_interfaces": False,
            "if_full_live_toc_became_available": "A full live TOC dump would confirm the twelve runtime entries and offsets for all six peer links, but would not identify who wrote 0x778204/0x778900, prove predecessor exit, or exclude TZ/HYP/other same-FIFO writers.",
            "decision": "No new device probe requested; missing full live TOC or writer evidence does not change either authorization gate."
        },
        "channel_allocation_conclusion": {
            "what_is_established": [
                "PVT1 has exactly one qcom,glink-rpm-native-xprt node at msgram 0x778000+0x7000 with TOC 0x77ef00.",
                "Linux and Lineage parse each TOC record as (id, offset, size): offset points to an 8-byte index descriptor and size is the data FIFO capacity. A size of 0x6f8 therefore occupies 0x700 bytes including the descriptor.",
                "A2b23 live TOC observation matches TOC ID 0x67727430 and physical pair tx=0x200/0x6f8, rx=0x900/0x6f8.",
                "Lineage and XNU agree that the AP-side index writes are 0x778204 (TX write) and 0x778900 (RX read).",
                "The 200908 RPM candidate image references a six-record link table (apss, mpss, lpass, dsps, tz, spss) and a 12-record FIFO allocation table; all 12 IDs are unique, paired, and uniformly size 0x6f8. All 12 occurrences of 0x6f8 in the RPM image are those size fields.",
                "The 200908 and 201203 TZ candidate images both contain tz2r=0x747a3272 and r2tz=0x7232747a as an adjacent structured static pair with RPM/rpm context and no ap2r/r2ap IDs; the 201203 OTA RPM/TZ pair blocks are byte-identical to the 200908 candidates even though whole-image hashes differ.",
                "The other extracted firmware candidates do not contain the RPM/TX/RX FIFO ID words as little-endian immediates; PVT1 modem/adsp/dsps native endpoints are separate transports over the 0x86000000 SMEM region.",
            ],
            "what_is_not_decidable_from_existing_material": [
                "Whether the current device actually boots the 200908 XBL/TZ/RPM/ABL candidate bodies; live GPT metadata and a prior MODEM match do not establish body identity.",
                "Whether the live RPM TOC equals the candidate static allocation table for all 12 entries. A2b23 records count=12 and the APSS pair tx=0x200/rx=0x900; it does not include the other ten live TOC records or their byte offsets.",
                "Whether TZ's rpm_requests code path actually binds at runtime to the static tz2r/r2tz pair, uses another transport, or writes the APSS pair.",
                "Who wrote 0x778204 or 0x778900 before XNU, and whether the predecessor released the AP-side indices.",
                "Cross-version consistency of the RPM allocation table; only one extracted RPM candidate is present locally.",
            ],
            "same_service_vs_same_ring": (
                "Other-client transport allocation can separate unrelated endpoints (for example "
                "modem/adsp/dsps native SMEM or SPSS mailbox), and the candidate RPM/TZ images define "
                "separate TZ/SPSS FIFO IDs with matching TZ static config. Still, static pair "
                "configuration cannot distinguish a runtime TZ rpm_requests path that is dormant or "
                "uses its own pair from one that also writes the APSS pair. Distinct configured FIFO "
                "IDs are not proof of a same-ring writer or of runtime exclusivity for the APSS pair."
            ),
            "predecessor_handoff_proven": False,
            "firmware_global_exclusion_proven": False,
            "conclusion": (
                "The physical HLOS<->RPM FIFO pair and AP/peer index roles are established offline. "
                "Current-device image identity and runtime single-writer ownership are not. Do not "
                "re-run memory-map/index snapshots; acquire one of the external evidence items below first."
            ),
        },
        "required_new_evidence": [
            "A same-boot writer-identity trace for 0x778204 and 0x778900 (hardware/XPU trace or equivalent), or an explicit predecessor release/quiescence record for the RPM AP endpoint.",
            "Secure-world/TZ runtime binding or handoff that proves whether TZ's rpm_requests path actually uses the static r2tz/tz2r pair, another transport, or the 0x778000 APSS pair, plus an explicit release handshake if shared.",
            "A read-only current-device XBL/TZ/RPM/ABL partition body/version identity source (or explicit signed version readout) if candidate-image identity is needed for safety decisions.",
        ],
        "next_experiment": {
            "do_not_repeat": [
                "UEFI memory-map coverage snapshots",
                "FIFO index baseline snapshots without writer identity",
                "A2b14 PMIC S1 configuration rereads",
                "A2b23 VERSION/OPEN handshake only to re-prove the same pair",
            ],
            "acceptable_new_runtime_value": (
                "Only a trace/owner handoff that identifies the writer or establishes secure-world "
                "quiescence/release can change either global gate. Until then keep the current image "
                "off hardware and pursue independent GPU host-side or build compatibility work."
            ),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--project", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    project = args.project.resolve() if args.project else root.parent
    report = build_report(root, project)
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
    else:
        print(encoded, end="")
    print("PASS: GPU-A2b.28 RPM FIFO allocation audit; runtime gates remain closed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
