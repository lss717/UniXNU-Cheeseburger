#!/usr/bin/env python3
"""GPU-A2b.28 bounded audit of RPM FIFO allocation and firmware provenance.

This is an offline evidence audit.  It does not access the device, map RPM
memory, issue an RPM request, modify Wi-Fi/Data, or open either runtime gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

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

RPM_TOC_ID = 0x67727430
RPM_TX_FIFO_ID = 0x61703272
RPM_RX_FIFO_ID = 0x72326170
RPM_MSGRAM_BASE = 0x778000
RPM_TOC_BASE = 0x77EF00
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
        result[name] = sha256_file(path)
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
            "matched_physical_pair": {"tx": 0x200, "rx": 0x900,
                                      "tx_bytes": 0x6f8, "rx_bytes": 0x6f8},
            "interpretation": (
                "The 12-entry TOC enumerates GLINK logical channels (the COM confirms "
                "rpm_requests and glink_ssr by name); a logical channel does not by itself "
                "prove a separate physical FIFO or a writer identity. The A2b23 log does not "
                "dump all 12 TOC pairs, so it cannot allocate every logical client's physical pair."
            ),
        },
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

    tz_rpm_requests = a26.find_adrp_add_refs(tz_path, b"rpm_requests\0")
    tz_rpm_edge = a26.find_adrp_add_refs(tz_path, b"rpm\0")
    phdrs = a26.elf64_program_headers(tz_data)
    pair_offsets = qword_pair_offsets(tz_data, RPM_MSGRAM_BASE, RPM_TOC_BASE)
    pair_vas = [a26.va_of_file_offset(phdrs, offset) for offset in pair_offsets]

    tz_fifo_words = {
        "toc_id": word_offsets(tz_data, RPM_TOC_ID),
        "tx_fifo_id": word_offsets(tz_data, RPM_TX_FIFO_ID),
        "rx_fifo_id": word_offsets(tz_data, RPM_RX_FIFO_ID),
        **{name: word_offsets(tz_data, value) for name, value in INDEX_WORDS.items()},
    }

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
        }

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
        "tz_static_image": {
            "path": rel(project, tz_path),
            "sha256": sha256_file(tz_path),
            "rpm_requests_code_refs": tz_rpm_requests["code_refs"],
            "rpm_edge_code_refs": tz_rpm_edge["code_refs"],
            "msgram_toc_qword_pair": {
                "values": [RPM_MSGRAM_BASE, RPM_TOC_BASE],
                "file_offsets": pair_offsets,
                "virtual_addresses": pair_vas,
                "meaning": "static data pair; it is consistent with RPM msgram/TOC addresses but its runtime use is unproven",
            },
            "fifo_id_word_offsets": tz_fifo_words,
            "direct_fifo_id_words_present": any(
                tz_fifo_words[name] for name in ("toc_id", "tx_fifo_id", "rx_fifo_id")),
            "fifo_index_word_offsets_present": any(
                tz_fifo_words[name] for name in INDEX_WORDS),
            "interpretation": (
                "TZ contains RPM service-name code references and a static 0x778000/0x77ef00 pair, "
                "but no direct little-endian TOC/TX/RX FIFO ID or FIFO index address words were found. "
                "This cannot prove it never computes or accesses the same ring, and it does not prove "
                "that it writes 0x778204/0x778900 in this boot."
            ),
        },
        "fifo_identifier_presence_by_candidate_image": presence,
    }


def build_report(root: Path, project: Path | None = None) -> dict[str, Any]:
    project = project or root.parent
    repo_files = verify_repo_sources(root)
    candidates = inspect_candidate_images(project)
    live_gpt = inspect_live_partition_table(project)
    topology = inspect_transport_topology(project)
    peer_tz = inspect_peer_and_tz(project)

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
        "channel_allocation_conclusion": {
            "what_is_established": [
                "PVT1 has exactly one qcom,glink-rpm-native-xprt node at msgram 0x778000+0x7000 with TOC 0x77ef00.",
                "A2b23 live TOC observation matches TOC ID 0x67727430 and physical pair tx=0x200/0x6f8, rx=0x900/0x6f8.",
                "Lineage and XNU agree that the AP-side index writes are 0x778204 (TX write) and 0x778900 (RX read).",
                "The RPM candidate image contains the same RPM/TX/RX FIFO identifiers; the other extracted firmware candidates do not contain those identifier words as little-endian immediates.",
                "PVT1's modem/adsp/dsps GLINK native endpoints are separate transports over the 0x86000000 SMEM region; they are not the 0x778000 RPM msgram transport.",
            ],
            "what_is_not_decidable_from_existing_material": [
                "Whether the current device actually boots the 200908 XBL/TZ/RPM/ABL candidate bodies; live GPT metadata and a prior MODEM match do not establish body identity.",
                "Whether TZ executes an rpm_requests client on the same RPM ring in the same boot.",
                "Who wrote 0x778204 or 0x778900 before XNU, and whether the predecessor released the AP-side indices.",
                "The physical FIFO pair allocated to all 12 logical TOC channels; A2b23 records the count and matching RPM pair but not the full TOC dump.",
            ],
            "same_service_vs_same_ring": (
                "Other-client transport allocation can separate unrelated endpoints (for example "
                "modem/adsp/dsps native SMEM or SPSS mailbox), but it cannot distinguish a TZ "
                "rpm_requests reference that is dormant/different-transport from one that uses the "
                "same RPM native FIFO. A same-service reference is not proof of a same-ring writer."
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
            "Secure-world/TZ build-time or runtime channel binding that proves whether TZ's rpm_requests path is inactive, uses a different transport, or shares the 0x778000 RPM pair, plus an explicit release handshake if shared.",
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
