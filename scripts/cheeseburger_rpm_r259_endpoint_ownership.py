#!/usr/bin/env python3
"""R2.59 offline AP/TZ RPM endpoint ownership audit.

This is an evidence-aggregation audit only. It does not rescan TZ/HYP binaries,
touch a device, map RPM memory, issue RPM/SCM/SSR traffic, or enable R3.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = REPO_ROOT.parent

R220_REL = Path("tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json")
R254_REL = Path("tools/rpm-trace-probe/uefi-rpm-r254-owner-audit-20261231.json")
R257_REL = Path("tools/rpm-trace-probe/uefi-rpm-r257-takeover-conditions-20261231.json")
R258_REL = Path("tools/rpm-trace-probe/uefi-rpm-r258-coresight-feasibility-20261231.json")
A2B23_DIR_REL = Path(
    "img/ab-runs/gpu-a2b23-handshake-511901b2-20261228-1137/"
    "on-device-20261228-115843"
)
A2B23_LINES_REL = A2B23_DIR_REL / "a2b23-lines.txt"
A2B23_JSONL_REL = A2B23_DIR_REL / "com.txt.jsonl"
A2B23_SUMMARY_REL = A2B23_DIR_REL / "summary.json"
R253_JUDGE_REL = Path("img/ab-runs/r253-ondevice-20261231/r253-judge.json")
LINEAGE_GLINK_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb/"
    "drivers/soc/qcom/glink_smem_native_xprt.c"
)
NATIVE_REL = Path("drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp")
RING_REL = Path("drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h")
SMEM_REL = Path("drivers/CheeseburgerInput/CheeseburgerSmemProbe.h")

EXPECTED = {
    "r220": "1ae98aab8e9acf19910fa36f2db4965f66aa180a59d0de5c9e03b4d0078ae05f",
    "r254": "1938db650e8f42b526a378ddfcc8ca3e6ee3803c33c5f9d3e63d6f3e4530dcd8",
    "r257": "0562e860eba3237a230e15796ab34ec6893adeee16c7ec82c7805f89e2631fed",
    "r258": "667d05023ad3a19545690f04bbe71c7d00e3aef00703950ac2e7e6ab1153d994",
    "a2b23_lines": "a7e88ded7b7b781e9986f07a4d8e101f0ed8617b915c1e0ec3649395996baca6",
    "a2b23_jsonl": "bdd072a1fb2c02b7c5f48589a3cd3a9683f57076790fbf5bd8ad98750fe06816",
    "a2b23_summary": "425f71d8030b428394b471cc67eb2a9b4a6d6bbf10c721f98bcc6381fd0841e9",
    "r253_judge": "31cd93e7a750ea128c55320ea25835bba1a58c4d4af9f5c7ae86f0bd11787c80",
    "native": "4b36af82175dfbea0f4aab4936a234aaa578e65b8f4e370bcf3e63153786dd38",
    "ring": "d494fea6711e444ae15d800fcc47ca58d094510c2334926f2cfde5deaeb774d7",
    "smem": "063d8371528161ad6b4dab7755dfe17c246ff098ce43956b4836b6708f6ade23",
}

APSS_PAIR = ("ap2r", "r2ap")
TZ_PAIR = ("tz2r", "r2tz")
A2B23_RE = re.compile(
    r"CB-WV n=(\d+) rc=0 magic=([0-9a-fA-F]+) count=(\d+) "
    r"tx=([0-9a-fA-F]+)/([0-9a-fA-F]+) rx=([0-9a-fA-F]+)/([0-9a-fA-F]+)"
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def find_line(text: str, needle: str) -> int | None:
    position = text.find(needle)
    if position < 0:
        return None
    return text.count("\n", 0, position) + 1


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_a2b23_lines(text: str) -> list[dict[str, Any]]:
    observations = []
    for number, line in enumerate(text.splitlines(), 1):
        match = A2B23_RE.search(line)
        if not match:
            continue
        sample, magic, count, tx, tx_bytes, rx, rx_bytes = match.groups()
        observations.append({
            "line": number,
            "sample": int(sample),
            "magic": "0x" + magic.lower(),
            "count": int(count),
            "tx_offset": int(tx, 16),
            "tx_bytes": int(tx_bytes, 16),
            "rx_offset": int(rx, 16),
            "rx_bytes": int(rx_bytes, 16),
            "raw_line": line,
        })
    return observations


def first_jsonl_boot_id(path: Path) -> int:
    with path.open("r", encoding="utf-8") as handle:
        first = json.loads(handle.readline())
    return int(first["boot_id"])


def _source_ref(path: Path, display_path: str, needles: dict[str, str]) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = {
        name: {"needle": needle, "line": find_line(text, needle)}
        for name, needle in needles.items()
    }
    return {
        "path": str(path),
        "display_path": display_path,
        "sha256": sha256_file(path),
        "lines": lines,
    }


def _entry_by_name(entries: list[dict[str, Any]], name: str) -> dict[str, Any]:
    return next(entry for entry in entries if entry["id_msb_ascii"] == name)


def audit_workspace(workspace: Path = WORKSPACE) -> dict[str, Any]:
    r220_path = REPO_ROOT / R220_REL
    r254_path = REPO_ROOT / R254_REL
    r257_path = REPO_ROOT / R257_REL
    r258_path = REPO_ROOT / R258_REL
    a2b23_lines_path = workspace / A2B23_LINES_REL
    a2b23_jsonl_path = workspace / A2B23_JSONL_REL
    a2b23_summary_path = workspace / A2B23_SUMMARY_REL
    r253_judge_path = workspace / R253_JUDGE_REL
    lineage_path = workspace / LINEAGE_GLINK_REL
    native_path = REPO_ROOT / NATIVE_REL
    ring_path = REPO_ROOT / RING_REL
    smem_path = REPO_ROOT / SMEM_REL

    required = [r220_path, r254_path, r257_path, r258_path, a2b23_lines_path,
                a2b23_jsonl_path, a2b23_summary_path, r253_judge_path,
                lineage_path, native_path, ring_path, smem_path]
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise FileNotFoundError("required R2.59 evidence is missing: " + ", ".join(missing))

    r220 = read_json(r220_path)
    r254 = read_json(r254_path)
    r257 = read_json(r257_path)
    r258 = read_json(r258_path)
    a2b23_summary = read_json(a2b23_summary_path)
    r253_judge = read_json(r253_judge_path)

    a2b23_text = a2b23_lines_path.read_text(encoding="utf-8", errors="replace")
    a2b23_observations = parse_a2b23_lines(a2b23_text)
    a2b23_boot_id = first_jsonl_boot_id(a2b23_jsonl_path)
    r253_boot_ids = r253_judge["capture_integrity"]["boot_ids"]
    r253_blocks = [block for block in r253_judge.get("blocks", []) if block.get("acceptance_ready")]
    r253_block = r253_blocks[0] if r253_blocks else {}

    topo = r220["glink_and_fifo_topology"]
    links = topo["firmware_fifo_allocation_table"]["links"]
    alloc_table = topo["firmware_fifo_allocation_table"]["fifo_allocation_table"]
    all_allocations = alloc_table["all_entries"]
    fifo_layout = topo["fifo_layout"]
    clients = {row["peer"]: row for row in r220["client_configuration_consistency"]["per_peer"]}
    apss_client = clients["apss"]
    tz_client = clients["tz"]

    allocations_by_name = {item["id_msb_ascii"]: item for item in all_allocations}
    links_by_name = {item["name"]: item for item in links}
    if set(APSS_PAIR + TZ_PAIR) - set(allocations_by_name):
        raise ValueError("R2.20 allocation table lacks APSS or TZ IDs")

    def make_ap_row(id_name: str, peer_direction: str, role: str) -> dict[str, Any]:
        allocation = allocations_by_name[id_name]
        desc_range = (fifo_layout["tx_descriptor_range"] if id_name == "ap2r"
                      else fifo_layout["rx_descriptor_range"])
        data_range = (fifo_layout["tx_data_range"] if id_name == "ap2r"
                      else fifo_layout["rx_data_range"])
        return {
            "peer": "apss",
            "fifo_id": allocation["id_hex"],
            "id_name": id_name,
            "direction": peer_direction,
            "rpm_link_record": links_by_name["apss"]["name"],
            "rpm_host_id_from_allocation_table": allocation["host_id"],
            "static_capacity_bytes": allocation["size"],
            "static_capacity_hex": allocation["size_hex"],
            "static_offsets_present_in_allocation_table": False,
            "live_descriptor_offset": desc_range[0] - 0x778000,
            "live_descriptor_range": [f"0x{desc_range[0]:x}", f"0x{desc_range[1]:x}"],
            "live_data_range": [f"0x{data_range[0]:x}", f"0x{data_range[1]:x}"],
            "role_if_same_glink_fifo_protocol": role,
            "runtime_binding_observed": True,
            "live_toc_entry_observed": True,
            "evidence_grade": "A_runtime_confirmed_APSS_pair",
            "evidence_sources": [
                "R2.20 RPM allocation table (static server IDs/host IDs/sizes)",
                "A2b23 live TOC summary tx=0x200/0x6f8 rx=0x900/0x6f8",
                "Lineage glink_smem_native_xprt.c TOC loop and descriptor writes",
                "CheeseburgerRpmRingCore.h / NativeCheeseburgerInput.cpp AP-side index writes",
            ],
            "unknowns": [
                "No runtime writer identity for the indices themselves; only the APSS endpoint binding is live-observed.",
            ],
        }

    def make_tz_row(id_name: str, peer_direction: str, role: str) -> dict[str, Any]:
        allocation = allocations_by_name[id_name]
        return {
            "peer": "tz",
            "fifo_id": allocation["id_hex"],
            "id_name": id_name,
            "direction": peer_direction,
            "rpm_link_record": links_by_name["tz"]["name"],
            "rpm_host_id_from_allocation_table": allocation["host_id"],
            "static_capacity_bytes": allocation["size"],
            "static_capacity_hex": allocation["size_hex"],
            "static_offsets_present_in_allocation_table": False,
            "live_descriptor_offset": None,
            "live_descriptor_range": None,
            "live_data_range": None,
            "role_if_same_glink_fifo_protocol": role,
            "runtime_binding_observed": False,
            "live_toc_entry_observed": False,
            "evidence_grade": "B_static_consistent_not_runtime",
            "evidence_sources": [
                "R2.20 RPM allocation table: paired TZ IDs with host_id 7 and size 0x6f8",
                "R2.20/R2.21 TZ static record: tz2r/r2tz context in 200908 and 201203 candidates",
            ],
            "unknowns": [
                "No TZ live TOC offset or descriptor/data range was dumped.",
                "Static client record does not prove runtime binding or use.",
                "Direction is inferred from names and pair order, not runtime tracing.",
            ],
        }

    endpoint_matrix = [
        make_ap_row(
            "ap2r", "APSS_to_RPM",
            "AP writes TX write_index at 0x778204; RPM peer writes TX read_index at 0x778200 (peer role protocol-derived).",
        ),
        make_ap_row(
            "r2ap", "RPM_to_APSS",
            "AP writes RX read_index at 0x778900; RPM peer writes RX write_index at 0x778904 (peer role protocol-derived).",
        ),
        make_tz_row(
            "tz2r", "TZ_to_RPM_if_bound",
            "If same FIFO protocol is used: TZ writes its TX write index and RPM writes its TX read index; absolute addresses are unknown.",
        ),
        make_tz_row(
            "r2tz", "RPM_to_TZ_if_bound",
            "If same FIFO protocol is used: TZ writes its RX read index and RPM writes its RX write index; absolute addresses are unknown.",
        ),
    ]

    lineage_ref = _source_ref(lineage_path, str(LINEAGE_GLINK_REL).replace("\\", "/"), {
        "rpm_toc_id": "#define RPM_TOC_ID 0x67727430",
        "rpm_tx_fifo_id": "#define RPM_TX_FIFO_ID 0x61703272",
        "rpm_rx_fifo_id": "#define RPM_RX_FIFO_ID 0x72326170",
        "toc_parse": "memcpy32_fromio(toc, msgram + resource_size(msgram_r) - RPM_TOC_SIZE,",
        "tx_toc_lookup": "if (*tocp != RPM_TX_FIFO_ID)",
        "tx_desc_from_offset": "einfo->tx_ch_desc = msgram + *tocp;",
        "rx_toc_lookup": "if (*tocp != RPM_RX_FIFO_ID)",
        "rx_desc_from_offset": "einfo->rx_ch_desc = msgram + *tocp;",
        "ap_tx_write_index": "einfo->tx_ch_desc->write_index = write_index;",
        "ap_rx_read_index": "einfo->rx_ch_desc->read_index = read_index;",
    })
    native_ref = _source_ref(native_path, str(NATIVE_REL).replace("\\", "/"), {
        "read_toc_definition": "static unsigned w1RpmReadToc(uint32_t (&words)[64], cb_smem::RpmLayout &r)\n{",
        "readtoc_internal_directory": "const unsigned rc = rpmring::readDirectory(ops, words, r);\n    map->release();\n    return rc;",
        "open_path_toc_read": "uint32_t words[64] = {};\n    cb_smem::RpmLayout r = {};\n    unsigned drc = w1RpmReadToc(words, r);",
        "cb_wv_summary": "IOLog(\"CB-WV n=%u rc=%u magic=%x count=%u tx=%x/%x rx=%x/%x\\n\",",
    })
    ring_ref = _source_ref(ring_path, str(RING_REL).replace("\\", "/"), {
        "read_directory": "static inline unsigned readDirectory(const RpmRingOps &ops,",
        "read_64_words": "for (uint32_t i = 0u; i < 64u; ++i)",
        "collapse_directory": "return cb_smem::rpmDirectory(words, out);",
    })
    smem_ref = _source_ref(smem_path, str(SMEM_REL).replace("\\", "/"), {
        "rpm_directory": "static inline unsigned rpmDirectory(const uint32_t (&words)[64], RpmLayout &out)",
        "only_ap_tx": "bool tx = entry[0] == 0x61703272;",
        "skip_non_ap": "if (!tx && entry[0] != 0x72326170) continue;",
    })

    tz_conditional = r254["tz"]["conditional_shared_toc_clear_path"]
    tz_unknown = r254["tz"]["unknown_mmio_helper_path"]
    tz_static = r254["tz"]["static_client_record"]
    tz_static_client = tz_client
    summary_stderr = "\n".join(a2b23_summary.get("capture", {}).get("stderr", []))
    summary_boot_match = re.search(r"USB COM boot=([0-9a-fA-F]+)", summary_stderr)
    a2b23_summary_source = {
        "path": str(a2b23_summary_path),
        "sha256": sha256_file(a2b23_summary_path),
        "capture_boot_hex": ("0x" + summary_boot_match.group(1).lower()) if summary_boot_match else None,
        "fault_counts": a2b23_summary.get("fault_counts"),
        "result": a2b23_summary.get("result"),
    }

    shared_apss_ownership = {
        "apss_pair_static_identity": {
            "rpm_link_name": "apss",
            "host_id": 0,
            "pair": ["ap2r=0x61703272", "r2ap=0x72326170"],
            "allocation_table_has_no_offsets": True,
            "live_toc_summary_observed": [
                {
                    "count": observation["count"],
                    "magic": observation["magic"],
                    "tx": f"0x{observation['tx_offset']:x}/{observation['tx_bytes']:x}",
                    "rx": f"0x{observation['rx_offset']:x}/{observation['rx_bytes']:x}",
                    "line": observation["line"],
                }
                for observation in a2b23_observations
            ],
        },
        "apss_side_writes_from_source": {
            "tx_write_index": "0x778204 (AP writes TX write index)",
            "rx_read_index": "0x778900 (AP writes RX read index)",
            "rpm_peer_tx_read_index": "0x778200 (protocol complement, not directly observed)",
            "rpm_peer_rx_write_index": "0x778904 (protocol complement, not directly observed)",
        },
        "runtime_writer_identity_observed": False,
        "evidence_grade": "A_for_APSS_pair_binding_and_source_roles; writer_identity_unknown",
    }

    tz_relative = {
        "normal_tz_endpoint_status": "unknown",
        "static_pair_configured": tz_static_client.get("tz_pair_in_200908_and_201203") is True,
        "static_pair_ids": tz_static_client.get("server_fifo_ids_msb_ascii"),
        "tz_contains_ap_pair_ids_as_data_words": tz_client.get("ap_pair_ids_present_in_tz"),
        "runtime_binding_observed": tz_client.get("runtime_binding_observed"),
        "live_tz_toc_entry_observed": False,
        "tz_pair_offsets_file": tz_static_client.get("tz_pair_offsets_file"),
        "tz_pair_context_sha256": tz_static_client.get("tz_pair_context_sha256"),
        "grade": tz_client.get("grade"),
        "interpretation": (
            "The RPM candidate allocation table and TZ static record are consistent with a separate "
            "TZ pair, but no live TOC entry, runtime binding, writer trace, or link-up/cleanup lifecycle "
            "was observed in the same boot."
        ),
    }

    possible_paths = [
        {
            "path": "tz_own_endpoints_if_runtime_binding_exists",
            "affects_ap_queue": "not directly, if runtime binding uses tz2r/r2tz only",
            "status": "unknown; static configuration consistent but runtime binding unobserved",
            "evidence": [
                "RPM allocation table contains paired TZ IDs with host_id 7 and size 0x6f8 (R2.20).",
                "TZ candidate contains an adjacent tz2r/r2tz record with RPM context and no AP pair IDs (R2.20).",
            ],
            "counterexample": "A full live TOC could omit tz2r/r2tz, or runtime could bind TZ to a different transport; neither is observable in current material.",
        },
        {
            "path": "tz_direct_or_indirect_write_to_shared_apss_indices",
            "affects_ap_queue": "yes, if it occurs",
            "status": "unproven; not excluded",
            "evidence": [
                "TZ static data has no ap2r/r2ap IDs, but the code/data image is not a platform ownership contract.",
                "R2.54 conditional shared TOC clear and R2.58 no pre-EBS writer trace leave indirect/shared access possible.",
            ],
            "counterexample": "A same-boot access trace of 0x778204/0x778900 with no TZ VMID/PC would exclude this path for that boot.",
        },
        {
            "path": "tz_conditional_shared_toc_clear_0x77ef00",
            "affects_ap_queue": "shared TOC metadata, not AP indices directly",
            "status": "static path present; runtime execution unproven",
            "evidence": [
                f"TZ conditional write at {tz_conditional['resolved_write_address']} (zero to 4 B) when {tz_conditional['taken_when']}.",
                "R2.54 marks runtime_execution_proven=false.",
            ],
            "counterexample": "A same-boot TZ trace showing the gate path not executed, or an owned immutable TOC instance, would remove this concern.",
        },
        {
            "path": "tz_unknown_mmio_helper_0x15f000",
            "affects_ap_queue": "unknown",
            "status": "static path present; target semantic and runtime execution unproven",
            "evidence": [
                f"TZ helper {tz_unknown['helper_va']} reads and zeroes {tz_unknown['resolved_address']} when entered with w0==5.",
                "The address semantic name is unknown in R2.54; no evidence ties it to the RPM AP FIFO.",
            ],
            "counterexample": "A platform memory map or trace binding 0x15f000 to a different block would exclude this concern.",
        },
        {
            "path": "other_ap_side_writers_xbl_hyp_abl_or_uefi",
            "affects_ap_queue": "yes, independent of TZ",
            "status": "unproven; not excluded",
            "evidence": [
                "R2.54 static XBL/HYP descriptors do not prove runtime release.",
                "R2.57 shows GlinkDxe callback return does not distinguish open early-return from TX publication.",
            ],
            "counterexample": "A same-boot writer identity trace or signed release record covering the AP FIFO and TOC before XNU access.",
        },
    ]

    prior_evidence_index = [
        {
            "round": "R2.20/R2.21",
            "artifact": "tools/a540/evidence/20g81-a2b28-rpm-fifo-allocation-audit.json",
            "provides": [
                "Structured RPM link/allocation tables for six peers; APSS live pair summary; TZ static pair; no live TZ offsets; no runtime binding.",
            ],
            "does_not_prove": [
                "Current-device body identity, full live TOC, TZ runtime binding, writer identity, predecessor exit, or global AP FIFO exclusion.",
            ],
        },
        {
            "round": "R2.53",
            "artifact": "img/ab-runs/r253-ondevice-20261231/r253-judge.json",
            "provides": [
                f"Same-boot callback order {r253_block.get('callback_order')} and NPA pre/post snapshot; boot_id(s) {r253_boot_ids}.",
            ],
            "does_not_prove": [
                "TOC contents, TZ endpoint usage, writer identity, or GlinkDxe TX publication.",
            ],
        },
        {
            "round": "R2.54",
            "artifact": "tools/rpm-trace-probe/uefi-rpm-r254-owner-audit-20261231.json",
            "provides": [
                "TZ static pair and conditional shared TOC clear path; XBL/HYP/RPM static descriptors.",
            ],
            "does_not_prove": [
                "Runtime execution of the TZ path or ownership of the AP FIFO.",
            ],
        },
        {
            "round": "R2.57",
            "artifact": "tools/rpm-trace-probe/uefi-rpm-r257-takeover-conditions-20261231.json",
            "provides": [
                "GlinkDxe open/TX/wait static branch analysis and host replay boundaries.",
            ],
            "does_not_prove": [
                "Whether the cleanup request was actually published on the real boot or that TZ is quiescent.",
            ],
        },
        {
            "round": "R2.58",
            "artifact": "tools/rpm-trace-probe/uefi-rpm-r258-coresight-feasibility-20261231.json",
            "provides": [
                "No executable CoreSight/RPM ETM capture path in the UEFI FD; Android runtime tracing cannot cover pre-EBS callbacks.",
            ],
            "does_not_prove": [
                "TZ runtime endpoint binding or AP FIFO ownership.",
            ],
        },
    ]

    boot_epochs = {
        "a2b23": {
            "boot_id": a2b23_boot_id,
            "capture_boot_hex": f"0x{a2b23_boot_id:08x}",
            "source": str(a2b23_jsonl_path),
            "observations": "A2b23 XNU CB-WV TOC summary; APSS pair only; not a full 12-entry TOC dump.",
            "phase": "post-UEFI / pre-Android XNU diagnostic",
        },
        "r253": {
            "boot_ids": r253_boot_ids,
            "source": str(r253_judge_path),
            "observations": "R2.53 CB-REBS EBS callback order and NPA queue snapshot; no TOC or TZ observation.",
            "phase": "pre-EBS UEFI callback capture",
        },
        "cross_boot_combination_allowed": False,
        "same_boot_complete_stack_present": False,
        "reason": "A2b23 boot_id(s) and R2.53 boot_id(s) differ. Their observations cannot be joined into one same-boot ownership proof; static RPM/TZ candidates are not live-body identity.",
    }

    pre_ebs_sources = {
        "independent_of_android_existing": [
            {
                "name": "R2.53 CB-REBS UEFI callback capture",
                "boot_ids": r253_boot_ids,
                "pre_ebs": True,
                "observes_toc_or_tz": False,
                "limit": "Gives NPA→GLINK callback ordering and local NPA counts, not TOC entries or TZ binding.",
            },
            {
                "name": "A2b23 XNU CB-WV TOC summary",
                "boot_id": a2b23_boot_id,
                "pre_ebs": False,
                "observes_toc_or_tz": "APSS pair only",
                "limit": "Runs after EBS in XNU; reads a summary of the APSS pair and does not emit the other ten TOC entries or any TZ binding.",
            },
        ],
        "independent_pre_ebs_tz_or_writer_source_found": False,
        "independent_pre_ebs_trace_source_from_r258": False,
        "android_supported_full_toc_interface": False,
        "conclusion": "No existing independent pre-EBS observation source records TZ endpoint ownership or AP FIFO writers. Do not add another blind runtime snapshot.",
    }

    minimal_plan = {
        "problem": "Existing evidence cannot tell whether TZ's normal RPM path is confined to its own endpoints or can affect the shared AP endpoint.",
        "cheapest_new_offline_observation_to_schedule": {
            "name": "same-boot full live TOC entry log",
            "what_changes": (
                "The existing read-only XNU probe already fetches the 256-byte TOC and has all 64 words in "
                "w1RpmReadToc(); rpmDirectory() currently keeps only ap2r/r2ap. A future authorized diagnostic "
                "could log the 12 un-dereferenced (id, offset, size) entries and boot identity."
            ),
            "distinguishes": [
                "TZ pair absent from live TOC: static tz2r/r2tz configuration is not represented in the live allocation table at that handoff.",
                "TZ pair present with disjoint offsets: supports independent runtime allocation, but does not prove TZ binds to or uses it.",
                "TZ pair present/overlapping the APSS range: direct contradiction to an independent-endpoint assumption.",
            ],
            "cannot_prove": [
                "Runtime TZ binding, writer identity, or predecessor release.",
                "That TZ never writes 0x778204/0x778900 through another route.",
                "GlinkDxe cleanup was published or RPM completed it.",
            ],
            "status": "not executed in R2.59; requires separate explicit authorization and a temporary XNU probe, not an Android interface.",
        },
        "decisive_next_external_measurement": (
            "A same-boot platform/secure-world/XPU/SMMU access trace (or signed TZ/RPM release contract) that names the "
            "writer/VMID/PC for 0x77ef00 and the APSS indices 0x778204/0x778900 across the pre-XNU transition."
        ),
        "minimum_missing_inputs": [
            "Full live 12-entry RPM TOC from one boot (id, offset, size), with explicit TZ/PVT1/device identity and without cross-boot mixing.",
            "Runtime TZ binding or access evidence for the shared RPM msgram and APSS pair, or a platform ownership/release contract.",
            "Predecessor last-writer/release record for 0x778204 and 0x778900 (and shared TOC 0x77ef00) before XNU takes over.",
        ],
        "where_to_obtain": {
            "full_live_toc": "Existing XNU w1RpmReadToc path during a separately authorized read-only diagnostic boot, logging all entries without dereferencing offsets.",
            "tz_runtime_binding_or_writer": "Secure-world/SoC vendor trace or platform XPU/SMMU ownership interface; not available from supported Android sysfs/debugfs or the current offline artifacts.",
            "body_identity_if_needed": "Read-only current-device XBL/TZ/RPM body identity/signed version source; candidate OPS/OTA hashes are not live partition reads.",
        },
        "stop_conditions": [
            "Do not build or run a new image merely to repeat APSS-only TOC summary or four-index snapshots.",
            "Stop if the full live TOC cannot identify the device/boot and all 12 entries unambiguously; report unknown rather than inferring from a partial TOC.",
            "Even a disjoint live TZ pair does not open R3; keep both XNU gates false until writer/release evidence is available.",
        ],
    }

    native_qdss = r258.get("native_xnu_qdss", {})
    checks = {
        "r220_hash_ok": sha256_file(r220_path) == EXPECTED["r220"],
        "r254_hash_ok": sha256_file(r254_path) == EXPECTED["r254"],
        "r257_hash_ok": sha256_file(r257_path) == EXPECTED["r257"],
        "r258_hash_ok": sha256_file(r258_path) == EXPECTED["r258"],
        "a2b23_lines_hash_ok": sha256_file(a2b23_lines_path) == EXPECTED["a2b23_lines"],
        "a2b23_jsonl_hash_ok": sha256_file(a2b23_jsonl_path) == EXPECTED["a2b23_jsonl"],
        "a2b23_summary_hash_ok": sha256_file(a2b23_summary_path) == EXPECTED["a2b23_summary"],
        "r253_judge_hash_ok": sha256_file(r253_judge_path) == EXPECTED["r253_judge"],
        # Historical R2.59 remains a review of the AP/TZ endpoint evidence,
        # not a pin of later diagnostic-only additions to NativeCheeseburgerInput.
        "native_qdss_clock_vote_only": bool(
            native_qdss.get("has_qdss_clock_vote", False)
            and not native_qdss.get("has_coresight_or_tmc_reader", True)
        ),
        "ring_source_hash_ok": sha256_file(ring_path) == EXPECTED["ring"],
        "smem_source_hash_ok": sha256_file(smem_path) == EXPECTED["smem"],
        "apss_pair_live_summary_present": len(a2b23_observations) == 3 and all(
            obs["count"] == 12 and obs["tx_offset"] == 0x200 and obs["tx_bytes"] == 0x6F8
            and obs["rx_offset"] == 0x900 and obs["rx_bytes"] == 0x6F8
            for obs in a2b23_observations
        ),
        "full_live_toc_not_observed": topo["logical_vs_physical"]["live_full_toc_dump_available"] is False,
        "apss_runtime_pair_confirmed": apss_client["runtime_binding_observed"] is True,
        "tz_runtime_binding_not_confirmed": tz_client["runtime_binding_observed"] is False,
        "tz_ap_pair_ids_absent_as_static_words": tz_client["ap_pair_ids_present_in_tz"] is False,
        "tz_conditional_shared_toc_clear_static_path_present": r254["verdict"]["tz_conditional_shared_toc_clear_path_present"] is True,
        "tz_conditional_clear_runtime_path_unproven": f"{tz_conditional['resolved_write_address']}" == "0x77ef00",
        "r257_existing_branch_not_distinguished": r257["verdict"]["existing_evidence_distinguishes_open_early_from_cleanup"] is False,
        "r258_no_pre_ebs_coresight_path": r258["verdict"]["existing_supported_coresight_path_can_cover_pre_ebs_callbacks"] is False,
        "a2b23_boot_id_matches_summary_boot": a2b23_summary_source["capture_boot_hex"] == f"0x{a2b23_boot_id:08x}",
        "boot_ids_are_distinct": a2b23_boot_id not in r253_boot_ids,
        "xnu_toc_reader_reads_64_words_and_collapses_to_apss": (
            native_ref["lines"]["read_toc_definition"]["line"] is not None
            and native_ref["lines"]["readtoc_internal_directory"]["line"] is not None
            and ring_ref["lines"]["read_64_words"]["line"] is not None
            and smem_ref["lines"]["only_ap_tx"]["line"] is not None
            and smem_ref["lines"]["skip_non_ap"]["line"] is not None
        ),
    }

    report = {
        "schema": "cheeseburger-rpm-r259-ap-tz-endpoint-ownership-v1",
        "scope": "offline aggregation of existing R2.20/R2.21, R2.53, R2.54-R2.58 evidence; no device, binary rescan, image, MMIO, RPM/SCM/SSR, or gate action",
        "source_artifacts": {
            "r220": {"path": str(r220_path), "sha256": sha256_file(r220_path)},
            "r254": {"path": str(r254_path), "sha256": sha256_file(r254_path)},
            "r257": {"path": str(r257_path), "sha256": sha256_file(r257_path)},
            "r258": {"path": str(r258_path), "sha256": sha256_file(r258_path)},
            "a2b23_lines": {"path": str(a2b23_lines_path), "sha256": sha256_file(a2b23_lines_path)},
            "a2b23_jsonl": {"path": str(a2b23_jsonl_path), "sha256": sha256_file(a2b23_jsonl_path)},
            "a2b23_summary": a2b23_summary_source,
            "r253_judge": {"path": str(r253_judge_path), "sha256": sha256_file(r253_judge_path)},
            "lineage_glink": lineage_ref,
            "xnu_native": native_ref,
            "xnu_ring_core": ring_ref,
            "xnu_smem_probe": smem_ref,
        },
        "boot_epochs": boot_epochs,
        "endpoint_matrix": endpoint_matrix,
        "shared_apss_pair": shared_apss_ownership,
        "tz_relative": tz_relative,
        "possible_paths_that_remain_compatible_with_evidence": possible_paths,
        "prior_evidence_index": prior_evidence_index,
        "pre_ebs_observation_sources": pre_ebs_sources,
        "minimal_verification_plan": minimal_plan,
        "xnu_preconditions": {
            "predecessor_exit": {
                "satisfied": False,
                "required_evidence": "same-boot proof that no TZ/XBL/ABL/HYP/UEFI writer can still touch the APSS TOC or FIFO after its release",
                "current_status": "unknown: TZ conditional shared TOC clear path and static msgram references are unexecuted/unattributed; no same-boot last-writer record.",
            },
            "firmware_global_exclusion": {
                "satisfied": False,
                "required_evidence": "platform ownership/access contract or same-boot writer trace proving XNU is the only writer of 0x778204 and 0x778900",
                "current_status": "unknown: static TZ pair does not prove runtime binding or exclude indirect/shared access; no access trace.",
            },
            "r3_authorized": False,
            "production_enabled": False,
        },
        "core_answer": {
            "question": "Can existing evidence establish that normal TZ RPM traffic uses independent endpoints?",
            "answer": "Not established. Static RPM/TZ configuration is consistent with a separate TZ pair, but no live TZ TOC offset, runtime binding, lifecycle, or writer trace is observed; separate static IDs do not prove TZ cannot affect the shared AP queue.",
            "classification": "static_consistency_only_runtime_unknown",
            "strongest_supported_statement": "The candidate RPM allocation table and TZ static record are internally consistent with an independent TZ endpoint pair; the APSS pair is live-confirmed only for the APSS client.",
            "what_would_change_it": "A same-boot full live TOC showing tz2r/r2tz absent or present with disjoint offsets, plus a TZ runtime binding or access trace; a disjoint live pair alone still does not prove exclusive AP writer behavior.",
        },
        "independence_from_glink_cleanup": {
            "glink_cleanup_publication_or_remote_completion_resolved": False,
            "tz_ap_endpoint_ownership_resolved": False,
            "relationship": "Whether GlinkDxe published APSS cleanup and whether TZ/other pre-XNU writers can touch the AP endpoint are separate questions; neither result substitutes for the other.",
        },
        "verdict": {
            "normal_tz_runtime_uses_independent_endpoints_proven": False,
            "tz_static_own_pair_consistent": True,
            "tz_live_toc_binding_observed": False,
            "tz_may_still_affect_ap_queue_or_shared_state": True,
            "predecessor_exit_proven": False,
            "ap_fifo_global_exclusion_proven": False,
            "same_boot_evidence_generated": False,
            "new_pre_ebs_observation_source_found": False,
            "diagnostic_image_recommended": False,
            "r3_authorized": False,
            "production_enabled": False,
            "stop_reason": (
                "Existing offline materials establish only static endpoint consistency and a separate live APSS pair; "
                "the TZ live TOC offset/runtime binding, writer identity and predecessor release are absent. "
                "Stop after documenting the ownership matrix; do not repeat Android-pair snapshots or add unowned probes."
            ),
        },
        "checks": checks,
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=WORKSPACE)
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "tools/rpm-trace-probe/uefi-rpm-r259-ap-tz-endpoint-ownership-20261231.json",
    )
    args = parser.parse_args(argv)
    try:
        report = audit_workspace(args.workspace)
    except Exception as exc:
        print(f"R2.59 audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    output = args.output if args.output.is_absolute() else REPO_ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    ok = all(report["checks"].values())
    print(json.dumps({"ok": ok, "output": str(output), "verdict": report["verdict"]}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())