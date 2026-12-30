#!/usr/bin/env python3
"""Offline R2.37 NpaDxe rpm_mq lifecycle and DxeCore EBS observability audit."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
R233_REPORT_REL = Path("tools/rpm-trace-probe/uefi-rpm-r233-audit-20261230.json")
A_FD_REL = Path("img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd")
EXTRACTED_A_REL = Path("img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/extracted/A")
BINARIES_REL = Path("img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries")

EXPECTED = {
    "A_fd": "d5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182",
    "DxeCore": "0d29db8c1de2067c01a20f25ee3cc2a22c94cf1142abf009f7c97ee55cdc92c9",
    "GlinkDxe": "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba",
    "NpaDxe": "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5",
}
EXPECTED_SIZES = {"DxeCore": 0x54000, "GlinkDxe": 0xc000, "NpaDxe": 0x1b000}
CALLBACK_RVA = {"NpaDxe": 0x1548, "GlinkDxe": 0x4c18}

NPA_PROBES = [
    ("0xdc84", 0xdc84, "8b000094", "initialization calls 0xdeb0"),
    ("0xdc88", 0xdc88, "600600f9", "stores allocated context at NpaDxe+0x18c00"),
    ("0xdeb0", 0xdeb0, "f657bda9", "single rpm_mq context allocator entry"),
    ("0xdec0", 0xdec0, "00058052", "context allocation size 0x28"),
    ("0xdee4", 0xdee4, "e8030032", "initializes next message id to 1"),
    ("0xdeec", 0xdeec, "680200b9", "stores next message id at context+0"),
    ("0xdef0", 0xdef0, "13080094", "allocates list header via 0xff3c"),
    ("0xdf14", 0xdf14, "0a080094", "allocates node for initial free list"),
    ("0xdf48", 0xdf48, "24080094", "appends preallocated node to free list"),
    ("0x1201c", 0x1201c, "f44fbea9", "Npa allocation wrapper entry"),
    ("0x1203c", 0x1203c, "23040094", "Npa allocation wrapper calls 0x130c8"),
    ("0x1206c", 0x1206c, "600000b4", "Npa free wrapper entry"),
    ("0x12074", 0x12074, "1c040014", "Npa free wrapper branches to 0x130e4"),
    ("0x130cc", 0x130cc, "28ad47f9", "OSAL allocation methods loaded through 0x18f58"),
    ("0x130d4", 0x130d4, "024940f9", "allocation method +0x90"),
    ("0x130e8", 0x130e8, "28ad47f9", "OSAL free methods loaded through 0x18f58"),
    ("0x130f0", 0x130f0, "014d40f9", "free method +0x98"),
    ("0x12fb4", 0x12fb4, "f44fbea9", "LocateProtocol helper for non-standard GUID 0xae37b942..."),
    ("0x12fd4", 0x12fd4, "00000391", "GUID pointer to 0x180c0"),
    ("0x12fdc", 0x12fdc, "28a140f9", "loads gBS LocateProtocol"),
    ("0x12fe0", 0x12fe0, "00013fd6", "calls LocateProtocol"),
    ("0xe00c", 0xe00c, "fa67bba9", "rpm_mq post/create request path"),
    ("0xe088", 0xe088, "b7660029", "stores msg_id and set/type into node+0/+4"),
    ("0xe08c", 0xe08c, "b6520129", "stores resource and id into node+8/+c"),
    ("0xe0a0", 0xe0a0, "1f080071", "compares context+0x10 count with 2"),
    ("0xe0d0", 0xe0d0, "600e40f9", "loads context+0x18 holding-list pointer"),
    ("0xe0d8", 0xe0d8, "c0070094", "appends deferred node to holding list"),
    ("0xe0e0", 0xe0e0, "e00313aa", "forwards immediate request to send path"),
    ("0xe17c", 0xe17c, "600a40f9", "send path loads context+0x10 list pointer"),
    ("0xe180", 0xe180, "96070094", "send path appends node to context+0x10 list"),
    ("0xe280", 0xe280, "f44fbea9", "drains holding list while context+0x10 count <= 1"),
    ("0xe29c", 0xe29c, "600e40f9", "drain path loads context+0x18 list"),
    ("0xe2a8", 0xe2a8, "600a40f9", "drain path reads context+0x10 count"),
    ("0xe2c4", 0xe2c4, "f44fbea9", "lookup/wait path searches +0x08/+0x10/+0x18"),
    ("0xe31c", 0xe31c, "f85fbca9", "wait helper for one list/msg_id"),
    ("0xe3b0", 0xe3b0, "c8624cb9", "loads waiter-activity counter 0x18c60"),
    ("0xe3bc", 0xe3bc, "c9620cb9", "increments waiter counter before wait callback"),
    ("0xe3f4", 0xe3f4, "ca624cb9", "reloads waiter counter after wait"),
    ("0xe418", 0xe418, "cb620cb9", "decrements waiter counter after wait"),
    ("0xe454", 0xe454, "f657bda9", "completion handler entry"),
    ("0xe50c", 0xe50c, "1b070094", "removes matched node from context+0x10"),
    ("0xe530", 0xe530, "d6010034", "branches on matched node being sending-list head"),
    ("0xe534", 0xe534, "e00313aa", "in-order completion calls retire 0xe680"),
    ("0xe540", 0xe540, "600640f9", "in-order path loads +0x08 completed list"),
    ("0xe568", 0xe568, "600640f9", "out-of-order path loads +0x08 list"),
    ("0xe5b4", 0xe5b4, "600640f9", "out-of-order path appends to +0x08"),
    ("0xe680", 0xe680, "f44fbea9", "rpm_retire_msg entry"),
    ("0xe6dc", 0xe6dc, "801240f9", "retire path loads free-list pointer context+0x20"),
    ("0xe6ec", 0xe6ec, "3b060014", "retire path appends zeroed node to free list"),
    ("0xffd0", 0xffd0, "000440b9", "list count helper reads u32 at list+4"),
    ("0xffd8", 0xffd8, "080840f9", "list append helper"),
    ("0x10014", 0x10014, "e80300aa", "list pop-head helper"),
    ("0x10178", 0x10178, "e80300aa", "list remove-current helper"),
]

DXECORE_PROBES = [
    ("0x2bc0", 0x2bc0, "fd7bbda9", "CoreExitBootServices entry"),
    ("0x2bdc", 0x2bdc, "e1050094", "pre-EBS notification call"),
    ("0x2bf8", 0x2bf8, "ea250094", "CoreTerminateMemoryMap call"),
    ("0x2c18", 0x2c18, "d2050094", "gEfiEventExitBootServicesGuid notification call"),
    ("0x4130", 0x4130, "fd7bbba9", "CoreDispatchEventNotifies entry"),
    ("0x41c0", 0x41c0, "288742a9", "loads NotifyFunction and NotifyContext from IEVENT"),
    ("0x41c4", 0x41c4, "e00319aa", "passes event as first argument"),
    ("0x41c8", 0x41c8, "00013fd6", "indirect callback invocation"),
    ("0x41cc", 0x41cc, "e00314aa", "first instruction after callback returns"),
    ("0x4360", 0x4360, "fd7bbba9", "CoreNotifySignalList entry"),
    ("0x40f0", 0x40f0, "1f041872", "CoreCreateEventEx entry"),
    ("0x42b0", 0x42b0, "fd7bbea9", "CoreNotifyEvent entry"),
]

QUEUES = [
    {"context_field": "+0x18", "name": "holding", "count_at": "list+0x04",
     "producer": "0xe00c: set==0 and count(+0x10)>=2", "consumer": "0xe280 -> 0xe7f4 pop -> 0xe164",
     "meaning": "created but deferred before submission"},
    {"context_field": "+0x10", "name": "in_flight", "count_at": "list+0x04",
     "producer": "0xe164 appends before send", "consumer": "0xe454 removes at 0xe50c; head retires at 0xe680; non-head enters +0x08",
     "meaning": "submitted or queued for transport and not yet completed/reassigned"},
    {"context_field": "+0x08", "name": "completed_unretired", "count_at": "list+0x04",
     "producer": "0xe454 out-of-order completion path appends", "consumer": "0xe540..0xe668 retires when predecessor window permits",
     "meaning": "response completed but object not yet retired"},
    {"context_field": "+0x20", "name": "free", "count_at": "list+0x04",
     "producer": "0xdeb0 preallocates 50; 0xe680 appends retired nodes", "consumer": "0xe00c pops; empty free list allocates a new node",
     "meaning": "recycled objects, not requests"},
]
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_pe(raw: bytes) -> dict[str, Any]:
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError("not an MZ image")
    pe = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[pe:pe + 4] != b"PE\0\0":
        raise ValueError("bad PE signature")
    machine, section_count = struct.unpack_from("<HH", raw, pe + 4)
    optional_size = struct.unpack_from("<H", raw, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    if magic != 0x20B:
        raise ValueError(f"unsupported optional header magic {magic:#x}")
    entry = struct.unpack_from("<I", raw, opt + 16)[0]
    image_base = struct.unpack_from("<Q", raw, opt + 24)[0]
    size_of_image = struct.unpack_from("<I", raw, opt + 56)[0]
    sections = []
    sec = opt + optional_size
    for index in range(section_count):
        off = sec + index * 40
        name = raw[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", raw, off + 8)
        sections.append({
            "name": name,
            "virtual_size": vsize,
            "virtual_address": va,
            "raw_size": raw_size,
            "raw_pointer": raw_ptr,
            "rva_end": va + max(vsize, raw_size),
        })
    return {
        "machine": machine,
        "entry_rva": entry,
        "preferred_image_base": image_base,
        "size_of_image": size_of_image,
        "sections": sections,
    }


def section_for(pe: dict[str, Any], rva: int) -> dict[str, Any] | None:
    for sec in pe["sections"]:
        if sec["virtual_address"] <= rva < sec["virtual_address"] + sec["virtual_size"]:
            return sec
    return None


def check_probes(raw: bytes, probes: list[tuple[str, int, str, str]]) -> list[dict[str, Any]]:
    result = []
    for rva_text, rva, expected_hex, meaning in probes:
        actual = raw[rva:rva + 4].hex()
        result.append({
            "rva": rva_text,
            "expected_hex": expected_hex,
            "actual_hex": actual,
            "matches": actual == expected_hex,
            "meaning": meaning,
        })
    return result


def module_report(kind: str, raw: bytes, path: Path) -> dict[str, Any]:
    pe = parse_pe(raw)
    probes = NPA_PROBES if kind == "NpaDxe" else (DXECORE_PROBES if kind == "DxeCore" else [])
    checked = check_probes(raw, probes) if probes else []
    result = {
        "path": str(path).replace("\\", "/"),
        "bytes": len(raw),
        "sha256": sha256(raw),
        "expected_sha256": EXPECTED[kind],
        "sha256_matches": sha256(raw) == EXPECTED[kind],
        "expected_size": EXPECTED_SIZES[kind],
        "size_matches": len(raw) == EXPECTED_SIZES[kind],
        "pe": pe,
        "probes": checked,
        "probes_match": all(item["matches"] for item in checked),
    }
    if kind in CALLBACK_RVA:
        cb = CALLBACK_RVA[kind]
        sec = section_for(pe, cb)
        result["callback"] = {
            "rva": hex(cb),
            "section": sec["name"] if sec else None,
            "inside_text": bool(sec and sec["name"] == ".text"),
            "runtime_address_rule": f"ImageBase + 0x{cb:x}",
        }
    if kind == "NpaDxe":
        result["mq_globals"] = {
            "mq_context_pointer_rva": "0x18c00",
            "mq_context_pointer_section": (section_for(pe, 0x18C00) or {}).get("name"),
            "waiter_activity_rva": "0x18c60",
            "waiter_activity_section": (section_for(pe, 0x18C60) or {}).get("name"),
        }
    if kind == "DxeCore":
        result["ebs_observation_anchors"] = {
            "CoreExitBootServices": "0x2bc0",
            "EBS_group_notify_call": "0x2c18",
            "CoreDispatchEventNotifies": "0x4130",
            "notify_load": "0x41c0",
            "notify_call": "0x41c8",
            "notify_return": "0x41cc",
            "CoreNotifySignalList": "0x4360",
            "CoreCreateEventEx": "0x40f0",
            "CoreNotifyEvent": "0x42b0",
        }
    return result
def build_report(workspace: Path, repo_root: Path) -> dict[str, Any]:
    r233_path = repo_root / R233_REPORT_REL
    r233 = json.loads(r233_path.read_text(encoding="utf-8"))
    a_fd_path = workspace / A_FD_REL
    a_fd_raw = a_fd_path.read_bytes()
    modules = r233["module_identity"]["A"]["modules"]
    loaded = {}
    paths = {
        "DxeCore": workspace / EXTRACTED_A_REL / "DxeCore.efi",
        "GlinkDxe": workspace / BINARIES_REL / "GlinkDxe.efi",
        "NpaDxe": workspace / BINARIES_REL / "NpaDxe.efi",
    }
    for kind, path in paths.items():
        raw = path.read_bytes()
        loaded[kind] = module_report(kind, raw, path)
        loaded[kind]["r233_ffs_guid"] = modules[kind]["guid"]
        loaded[kind]["r233_ffs_offset_in_decompressed_blob"] = modules[kind]["ffs_offset_in_decompressed_blob"]
        loaded[kind]["r233_pe_bytes"] = modules[kind]["pe_bytes"]
        loaded[kind]["r233_pe_sha256"] = modules[kind]["pe_sha256"]
        loaded[kind]["r233_identity_matches_extracted"] = (
            modules[kind]["pe_bytes"] == len(raw) and modules[kind]["pe_sha256"] == sha256(raw)
        )

    all_static = all(item["sha256_matches"] and item["size_matches"] and item["probes_match"]
                     for item in loaded.values())
    all_linked = all(item["r233_identity_matches_extracted"] for item in loaded.values())
    smoke_log = workspace / "img/ab-runs/r237-npa-ebs-audit-20261230/r237-dxecore-build.log"
    smoke = {
        "performed": "yes, isolated Mac APFS clone of the fixed EDK2/source inputs",
        "result": "compile-only pass (not booted, not packaged, not equivalent to A)",
        "source_root": "/Users/lss/ios16/r237-dxecore-probe-59xx/edk2-msm8998-186b2512",
        "build_command": "build -s -n 0 -a AARCH64 -t CLANG38 -p Platforms/Msm8998Pkg/Device/oneplus/cheeseburger/cheeseburger.dsc -m MdeModulePkg/Core/Dxe/DxeMain.inf -b DEBUG",
        "built_dxecore_bytes": 344064,
        "built_dxecore_sha256": "018e7d4a9c3fe27561558164ca0e926379aa42992c17f609dd96f771e44f53b7",
        "build_log": "img/ab-runs/r237-npa-ebs-audit-20261230/r237-dxecore-build.log",
        "build_log_sha256": sha256(smoke_log.read_bytes()) if smoke_log.is_file() else None,
        "what_it_proves": "the reviewed capture core compiles into the exact rebuildable DxeCore source as AArch64 C and the callback/exit hook locations remain buildable in an isolated tree",
        "limit": "it does not prove runtime MQ readability or append a bootable observer; no binary is included or booted",
    }
    feasibility = {
        "npa_callback_boundary": {
            "status": "feasible-offline-contract",
            "how": "wrap CoreDispatchEventNotifies immediately before 0x41c8 and after return at 0x41cc",
            "can_observe": ["callback entry/return", "actual callback order", "observer sequence and monotonic tick"],
            "cannot_observe": ["NpaDxe internal close return", "queue contents", "last FIFO access"],
        },
        "image_identity_and_callback_address": {
            "status": "feasible-with-runtime-record",
            "how": "record actual ImageBase at load, verify exact A PE hash/range, compare callback with ImageBase+0x1548 or +0x4c18",
            "static_proof": "actual A NpaDxe/GlinkDxe PE hashes, sizes, section ranges, callbacks and MQ pointer offsets are in this report",
            "missing_runtime_value": "actual A-main same-boot loaded ImageBase values are not in existing A COM logs; the probe must record them",
        },
        "npa_mq_counts": {
            "status": "blocked-until-allocator-backend-and-provenance-validated",
            "how": "first identify the provider of GUID ae37b942-457f-4c91-a196-d9669fd347a3 used by NpaDxe+0x18f58; if its allocation path reaches DxeCore CoreAllocatePool, add a passive live-allocation registry and accept only context/list pointers matching live entries; otherwise instrument that provider explicitly",
            "why_blocked_now": "MQ context/lists are heap objects reached through NpaDxe+0x18c00; Npa wrappers use OSAL methods at NpaDxe+0x18f58 (+0x90 alloc, +0x98 free), not directly the gBS pointer at +0x189c8. The GUID/provider is not identified in the rebuildable EDK2 source excerpt; generic Boot Services has no non-destructive ownership query, and dereferencing an unvalidated pointer is forbidden",
            "fallback_if_no_registry": "record callback boundaries only and mark every count unknown; do not dereference NpaDxe+0x18c00",
        },
        "npa_close_status": {
            "status": "not-visible-from-dxecore-boundary",
            "how_to_get": "requires hooking Glink protocol close or NpaDxe 0x1550/0x1554; NPA callback discards return status",
        },
        "queue_drain": {
            "status": "not-proven-by-empty-snapshot",
            "why": "empty local lists at one post-callback sample do not prove remote RPM reset, absence of another writer, or atomicity",
        },
        "last_access_and_global_exclusion": {
            "status": "requires-external-trace-or-contract",
            "why": "DxeCore callback instrumentation cannot see XPU/SMMU/bus writes or an independent predecessor release",
        },
    }

    return {
        "schema": 1,
        "kind": "cheeseburger-rpm-r237-npa-ebs-observability-audit",
        "round": "R2.37",
        "date": "2026-12-30",
        "scope": "offline local-file audit and capture-contract design; no device, packaging, firmware/runtime edit, MMIO, or RPM/SCM/SSR request",
        "inputs": {
            "r233_audit": {"path": R233_REPORT_REL.as_posix(), "sha256": sha256(r233_path.read_bytes())},
            "A_main_fd": {"path": A_FD_REL.as_posix(), "bytes": len(a_fd_raw),
                          "sha256": sha256(a_fd_raw), "expected_sha256": EXPECTED["A_fd"]},
        },
        "actual_A_identity": {
            "fd_sha256_matches": sha256(a_fd_raw) == EXPECTED["A_fd"],
            "modules": loaded,
            "static_identity_and_probe_match": all_static,
            "r233_pe_identity_matches": all_linked,
            "runtime_image_base": "unknown: existing A COM does not record loaded addresses; same-boot probe must capture ImageBase",
        },
        "npa_rpm_mq_lifecycle": {
            "initialization": {
                "global_context_pointer_rva": "0x18c00",
                "allocator_entry": "0xdeb0",
                "allocator_call_site": "0xdc84 in NpaDxe init 0xdb58",
                "entry_call_to_init": "0x15f0 -> 0xdb58",
                "single_context": True,
                "context_allocation": "0x28 bytes; +0x00 next msg id initialized to 1; +0x08/+0x10/+0x18/+0x20 are DList pointers",
                "list_header_allocation": "four 0x18-byte headers; +0x00 link offset 0x20, +0x04 u32 count, +0x08 head, +0x10 tail",
                "preallocated_free_nodes": 50,
                "free_list_overflow": "0xe00c allocates another 0x28 node when free list is empty; 50 is not a hard cap",
            },
            "node": {
                "size": "0x28",
                "fields": {
                    "+0x00": "message id (u32)",
                    "+0x04": "set/type (u32, observed 0..2)",
                    "+0x08": "resource id (u32)",
                    "+0x0c": "id (u32)",
                    "+0x10": "state/vector pointer",
                    "+0x18": "completion/waiter object pointer",
                    "+0x20": "DList linkage",
                },
            },
            "queues": QUEUES,
            "transitions": [
                "new node: holding (+0x18) when set==0 and count(+0x10)>=2, else sending (+0x10)",
                "holding -> sending: 0xe280 when count(+0x10)<=1, 0xe7f4 pops, 0xe164 appends",
                "sending -> completion: 0xe454 removes matched node at 0xe50c; head retires via 0xe680; non-head inserts +0x08",
                "completed_unretired -> free: 0xe540..0xe668 retires eligible objects via 0xe680",
                "retired node -> free list (+0x20), never freed by rpm_mq",
            ],
            "double_count": "no double count at rest: node removed from source list before target insertion; transient gap during move is possible",
            "context_instances": "one per loaded NpaDxe instance; one global pointer 0x18c00 and one allocator call at 0xdc84; DxeCore should require exactly one verified NpaDxe image",
            "lifetime": "context and list headers are allocated at init and never freed by rpm_mq/retire; 0x1548 callback only closes Glink and uninstalls protocols; it does not cleanup/free MQ",
            "waiter_counter": "NpaDxe+0x18c60 increments before and decrements after the wait callback at 0xe31c; it is active waiter depth, not pending count",
            "directly_measurable_if_heap_verified": [
                "u32 count at each DList header +0x04",
                "next msg id at context+0x00",
                "waiter activity at NpaDxe+0x18c60",
            ],
            "inference_only": [
                "queue role meanings from static branch and log analysis",
                "holding or in_flight node implies unfinished NPA request at that instant",
                "completed_unretired means remote completion observed, object not retired",
            ],
            "allocation_backend": {
                "observed": "Npa wrappers 0x1201c/0x1206c dispatch through a service table at NpaDxe+0x18f58 methods +0x90/+0x98; gBS is separately at +0x189c8",
                "locate_protocol_guid": "ae37b942-457f-4c91-a196-d9669fd347a3 (NpaDxe+0x180c0)",
                "provider_identity": "unknown: GUID/provider is absent from the rebuildable EDK2/common tree excerpt and not identified in A audit",
                "consequence": "a generic DxeCore CoreAllocatePool hook may not observe these objects; validate the OSAL provider first; until then do not dereference NpaDxe+0x18c00",
            },
            "not_available": [
                "internal close return status from a DxeCore callback boundary",
                "message identity/payload without walking nodes",
                "remote RPM state, AP FIFO last writer, or global exclusion",
            ],
            "sum_policy": "report holding/in_flight/completed_unretired/free separately; do not sum when any component is unknown; unavailable count is 0xffffffff, never zero",
        },
        "dxecore_isolated_build_smoke": smoke,
        "dxecore_passive_observation": {
            "static_proof_all_matches": all_static,
            "identity_links_match": all_linked,
            "source_contract": {
                "CoreExitBootServices": "MdeModulePkg/Core/Dxe/DxeMain/DxeMain.c:759-804",
                "CoreDispatchEventNotifies": "MdeModulePkg/Core/Dxe/Event/Event.c:152-196, callback call at binary 0x41c8",
                "CoreNotifySignalList": "MdeModulePkg/Core/Dxe/Event/Event.c:238-257",
                "CoreCreateEventEx": "MdeModulePkg/Core/Dxe/Event/Event.c:398-500",
                "EDK2_revision": "e7aac7fc137e247edad22f7ee53b9a1fba227397",
                "DxeCore_actual_A_sha256": EXPECTED["DxeCore"],
            },
            "actual_A_callback_contract": {
                "event_group": "27ABF055-B1B8-4C26-8048-748F37BAA2DF",
                "npa_callback_rva": "0x1548",
                "npa_action": "calls 0xddc0 -> Glink protocol close, ignores status, then tail-branches to UninstallMultipleProtocolInterfaces",
                "npa_reads_mq_in_callback": False,
                "npa_waits_for_drain": False,
                "glink_callback_rva": "0x4c18",
                "glink_action": "APSS glink_ssr open/wait/txv/poll sequence",
                "static_expected_order": "NPA 0x1548 before GLINK 0x4c18 under APRIORI order and same-TPL reverse registration",
                "runtime_order": "unknown; capture must record actual observer sequence rather than enforce static expectation",
            },
            "feasibility": feasibility,
            "required_fail_closed_checks": [
                "record only after expected A FD/module hash policy matches",
                "capture actual ImageBase and verify callback == ImageBase+callback_rva",
                "verify live context/list allocations through DxeCore allocator provenance before dereference",
                "without provenance, record boundary only and mark counts unknown",
                "do not assume NPA-before-GLINK order; record actual sequence",
                "do not treat callback return or zero counts as drain/reset/exclusion",
            ],
            "latest_safe_sample_if_after_unreadable": "NPA_BEFORE is the last valid queue sample; never relabel it as NPA_AFTER. Current A does not unload NpaDxe or free MQ in callback, but after-callback access still requires a validated allocation registry; otherwise unknown. Alternative: a reviewed NpaDxe hook at 0x1554 or a provider-specific allocation/count hook, neither present in current A.",
        },
        "same_boot_capture_contract": {
            "record_header": "RpmEbsCapture.h: 4608 B total, 256 B header, 128 B event, 32 events, 4 attempts, magic REBS v1, trailing CRC32",
            "fields": ["boot nonce", "EBS attempt", "sequence", "monotonic tick", "stage", "flags/valid bits", "failure reason", "image base/callback", "validated MQ context", "four first/confirmation counts", "waiter activity", "message-id next"],
            "stages": ["ATTEMPT_BEGIN", "NPA_BEFORE", "NPA_AFTER", "GLINK_BEFORE", "GLINK_AFTER", "EBS_SUCCESS or EBS_FAILED"],
            "allocation": "preallocate the 4608-byte record in runtime-preserved memory before final memory map; callback path does no allocation and no Boot Services call",
            "handoff": "DxeCore seals after EBS group dispatch; DarwinBoot obtains the preallocated reference before ExitBootServices, reads/validates after EBS and copies to unixnu,rpm-ebs-capture-v1; XNU repeats CRC/nonce/image/stage validation",
            "failure_handling": "missing/unsealed/cross-boot/flaky/invalid-context samples produce blockers and unknown counts; never zero substitution",
            "cannot_prove": ["remote RPM reset", "RPM-side cleanup writer", "predecessor last access", "global AP FIFO exclusion"],
        },
        "one_minimal_validation": {
            "goal": "on a reviewed isolated DxeCore A variant, get one sealed record with stable NPA_BEFORE/NPA_AFTER counts, actual callback order and image bases",
            "can_rule_out_if_empty": "holding=0/in_flight=0/completed_unretired=0 at the post-NPA instant under validated context rules out those local queued states at that boundary",
            "can_detect_if_nonempty": "nonzero holding/in_flight/completed_unretired at NPA_AFTER refutes local queue-empty assumptions and stops",
            "cannot_rule_out": ["node in transient list move", "remote RPM reset", "another AP FIFO writer", "last access after callback"],
            "stop_conditions": ["image/allocator provenance mismatch", "cross-boot or unsealed record", "missing callback or interleaved order", "two-read count mismatch", "NPA_AFTER unfinished/completed-unretired/waiter nonzero", "pointer validation failure"],
            "rollback": "RAM-only A preview image, no flash; on failure return to previous A/Android and keep R3/production closed",
        },
        "gates": {
            "device_test_ready": False,
            "capture_prototype_host_test_required": True,
            "actual_order_observed": False,
            "npa_queue_drain_proven": False,
            "rpm_remote_reset_proven": False,
            "fifo_global_exclusion_proven": False,
            "production_enabled": False,
            "r3_enabled": False,
        },
        "answer": {
            "can_collect_effectively": "not with unmodified DxeCore alone; callback boundaries/order are feasible, MQ counts need a reviewed allocator-provenance hook",
            "next_action": "compile and run the isolated DxeCore observer prototype, then one RAM-only A test with a sealed same-boot record; no RPM write or production gate change",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, default=WORKSPACE)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report(args.workspace.resolve(), ROOT)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    print("static identity/probes match:", report["actual_A_identity"]["static_identity_and_probe_match"])
    print("NPA callback boundary:", report["dxecore_passive_observation"]["feasibility"]["npa_callback_boundary"]["status"])
    print("NPA mq counts:", report["dxecore_passive_observation"]["feasibility"]["npa_mq_counts"]["status"])
    print("device test ready:", report["gates"]["device_test_ready"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
