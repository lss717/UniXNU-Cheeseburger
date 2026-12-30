#!/usr/bin/env python3
"""Offline R2.36 RPM identity, SMEM/socinfo and NpaDxe rpm_mq audit.

The tool reads only local, already supplied files. It does not open a device,
map memory, send RPM/SCM/SSR requests, or create a boot image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import cheeseburger_rpm_partition_compare as partition_compare

OPS_RPM_REL = Path("img/a7-boot-handoff-20261228/extracted-boot/rpm.mbn")
OTA_GLOB = "*/OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip"
OTA_RPM_MEMBER = "firmware-update/rpm.mbn"
Q10_SOCINFO_REL = Path("img/OnePlusOSS-kernel-Q10-21038043/drivers/soc/qcom/socinfo.c")
Q10_SMEM_REL = Path("img/OnePlusOSS-kernel-Q10-21038043/include/soc/qcom/smem.h")
NPA_DXE_REL = Path("img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries/NpaDxe.efi")
ANDROID_METADATA_REL = Path("tools/rpm-trace-probe/android-metadata-20261229.json")
A0_GPT_REL = Path("img/ab-runs/a0-modem-evidence-20261227/a0-modem-gpt.json")
R233_AUDIT_REL = Path("tools/rpm-trace-probe/uefi-rpm-r233-audit-20261230.json")
RECORD_ROOTS = (Path("img/ab-runs"), Path("tools/rpm-trace-probe"))
TEXT_SUFFIXES = {".json", ".txt", ".md", ".log", ".xml", ".prop", ".csv", ".cfg", ".conf"}
MAX_RECORD_BYTES = 2 * 1024 * 1024
NPA_EXPECTED_SHA256 = "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5"

NPA_PROBES = (
    ("0x1548", 0x1548, "fd7bbfa9", "NpaDxe EBS notify callback prologue"),
    ("0x1550", 0x1550, "1c320094", "callback calls 0xddc0 (Glink protocol close path)"),
    ("0x1554", 0x1554, "a80000f0", "callback resumes after close returns; status not checked"),
    ("0x1590", 0x1590, "c0001fd6", "tail branch to gBS->UninstallMultipleProtocolInterfaces"),
    ("0xdc00", 0xdc00, "42300291", "RPMMasterLog initialization site"),
    ("0xdeb0", 0xdeb0, "f657bda9", "rpm_mq context allocator prologue"),
    ("0xdeec", 0xdeec, "680200b9", "initializes mq message-id counter to 1"),
    ("0xdef0", 0xdef0, "13080094", "allocates a list header (repeated four times)"),
    ("0xdf48", 0xdf48, "24080094", "appends each preallocated node to free list"),
    ("0xe00c", 0xe00c, "fa67bba9", "rpm_mq post/message creation path"),
    ("0xe098", 0xe098, "600a40f9", "loads context +0x10 list pointer"),
    ("0xe0a0", 0xe0a0, "1f080071", "compares sending-list count with 2"),
    ("0xe0e0", 0xe0e0, "e00313aa", "forwards non-deferred node to send path"),
    ("0xe17c", 0xe17c, "600a40f9", "loads context +0x10 list before append"),
    ("0xe180", 0xe180, "96070094", "calls list append helper 0xffd8"),
    ("0xe280", 0xe280, "f44fbea9", "drains holding list while sending list has room"),
    ("0xe29c", 0xe29c, "600e40f9", "loads context +0x18 holding-list pointer"),
    ("0xe3b0", 0xe3b0, "c8624cb9", "loads waiter-activity counter at 0x18c60"),
    ("0xe3bc", 0xe3bc, "c9620cb9", "increments waiter-activity counter around wait"),
    ("0xe3f4", 0xe3f4, "ca624cb9", "reloads waiter-activity counter"),
    ("0xe418", 0xe418, "cb620cb9", "decrements waiter-activity counter after wait"),
    ("0xe520", 0xe520, "63181391", "rpm_mq_completed log reference"),
    ("0xe680", 0xe680, "f44fbea9", "rpm_retire_msg prologue"),
    ("0xffd0", 0xffd0, "000440b9", "list count helper loads u32 at list+4"),
    ("0xffd4", 0xffd4, "c0035fd6", "list count helper returns"),
    ("0xffd8", 0xffd8, "080840f9", "list append helper loads tail pointer at list+0x10"),
    ("0x10004", 0x10004, "080440b9", "list append helper loads count at list+4"),
    ("0x1000c", 0x1000c, "090400b9", "list append helper stores count+1 at list+4"),
    ("0x10014", 0x10014, "e80300aa", "list pop helper prologue"),
    ("0x1003c", 0x1003c, "090540b9", "list pop helper loads count at list+4"),
    ("0x10044", 0x10044, "0a0500b9", "list pop helper stores count-1 at list+4"),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _display(path: Path, workspace: Path) -> str:
    try:
        return path.resolve().relative_to(workspace.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _candidate_bytes(workspace: Path) -> tuple[bytes, bytes, Path, Path]:
    ops_path = workspace / OPS_RPM_REL
    ops = ops_path.read_bytes()
    ota_zip = next(workspace.glob(OTA_GLOB), None)
    if ota_zip is None:
        raise FileNotFoundError(f"OTA archive not found: {workspace / OTA_GLOB}")
    with zipfile.ZipFile(ota_zip) as archive:
        ota = archive.read(OTA_RPM_MEMBER)
    return ops, ota, ops_path, ota_zip


def _scan_records(workspace: Path, uuids: list[str]) -> dict[str, Any]:
    needles = [token.encode("ascii") for token in ["OEM_IMAGE_UUID_STRING", *uuids]]
    scanned = 0
    skipped_large = 0
    skipped_binary = 0
    hits: list[dict[str, Any]] = []
    for rel in RECORD_ROOTS:
        root = workspace / rel
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            if "r236" in path.name.lower() or "r236" in path.parent.name.lower():
                continue
            if path.stat().st_size > MAX_RECORD_BYTES:
                skipped_large += 1
                continue
            raw = path.read_bytes()
            if b"\x00" in raw[:4096]:
                skipped_binary += 1
                continue
            scanned += 1
            for needle in needles:
                if needle in raw:
                    hits.append({
                        "path": _display(path, workspace),
                        "needle": needle.decode("ascii"),
                        "size": len(raw),
                        "sha256": sha256_bytes(raw),
                    })
    return {
        "roots": [str(rel).replace("\\", "/") for rel in RECORD_ROOTS],
        "extensions": sorted(TEXT_SUFFIXES),
        "generated_r236_excluded": True,
        "files_scanned": scanned,
        "skipped_large": skipped_large,
        "skipped_binary": skipped_binary,
        "hits": hits,
        "hit_count": len(hits),
        "conclusion": (
            "no scanned eligible record (text files <= 2 MiB) contains the searched RPM OEM UUID tokens; "
            "larger files remain outside this bounded scan" if not hits else
            "the listed records contain one or more searched UUID tokens; inspect each hit provenance"
        ),
    }


def _socinfo_audit(workspace: Path) -> dict[str, Any]:
    socinfo_path = workspace / Q10_SOCINFO_REL
    smem_path = workspace / Q10_SMEM_REL
    socinfo = socinfo_path.read_text(encoding="utf-8", errors="replace")
    smem = smem_path.read_text(encoding="utf-8", errors="replace")

    def macro(name: str) -> int | None:
        match = re.search(rf"^#define\s+{re.escape(name)}\s+(\d+)\s*$", socinfo, re.M)
        return int(match.group(1)) if match else None

    blocks = macro("SMEM_IMAGE_VERSION_BLOCKS_COUNT")
    block_size = macro("SMEM_IMAGE_VERSION_SINGLE_BLOCK_SIZE")
    total = macro("SMEM_IMAGE_VERSION_SIZE")
    name_size = macro("SMEM_IMAGE_VERSION_NAME_SIZE")
    variant_size = macro("SMEM_IMAGE_VERSION_VARIANT_SIZE")
    variant_offset = macro("SMEM_IMAGE_VERSION_VARIANT_OFFSET")
    oem_size = macro("SMEM_IMAGE_VERSION_OEM_SIZE")
    oem_offset = macro("SMEM_IMAGE_VERSION_OEM_OFFSET")
    apps = macro("SMEM_IMAGE_VERSION_PARTITION_APPS")
    current_zero_initialized = bool(re.search(r"static\s+int\s+current_image\s*;", socinfo))
    images_read_only = bool(re.search(
        r"static\s+struct\s+device_attribute\s+images\s*=\s*\n?\s*__ATTR\(images,\s*S_IRUGO,\s*msm_get_images,\s*NULL\)",
        socinfo,
    ))
    writable_image_attrs = len(re.findall(
        r"__ATTR\(image_(?:version|variant|crm_version),\s*S_IRUGO\s*\|\s*S_IWUSR", socinfo))
    get_images_uses_fixed_fields = all(token in socinfo for token in ["%-.75s", "%-.20s", "%-.33s"])
    writes_gated_to_apps = "current_image != SMEM_IMAGE_VERSION_PARTITION_APPS" in socinfo
    ops_uuid = "Q_SENTINEL_{A2663CE5-C09D-4D7A-B288-5100461EEFB0}_20200908_0002"
    full_length = len("OEM_IMAGE_UUID_STRING=" + ops_uuid)
    largest_field = max(x for x in (name_size, variant_size, oem_size) if x is not None)
    return {
        "sources": {
            "socinfo": {"path": str(Q10_SOCINFO_REL).replace("\\", "/"),
                        "sha256": sha256_bytes(socinfo_path.read_bytes())},
            "smem_header": {"path": str(Q10_SMEM_REL).replace("\\", "/"),
                            "sha256": sha256_bytes(smem_path.read_bytes())},
        },
        "table": {
            "smem_item": "SMEM_IMAGE_VERSION_TABLE" if "SMEM_IMAGE_VERSION_TABLE" in smem else None,
            "blocks": blocks,
            "block_bytes": block_size,
            "total_bytes": total,
            "apps_partition_index": apps,
            "current_image_default": 0 if current_zero_initialized else None,
            "current_image_default_is_apps": False if current_zero_initialized else None,
        },
        "fields": [
            {"name": "CRM", "offset": 0, "max_bytes": name_size},
            {"name": "Variant", "offset": variant_offset, "max_bytes": variant_size},
            {"name": "Version", "offset": oem_offset, "max_bytes": oem_size},
        ],
        "sysfs_contract": {
            "images": {"path": "/sys/devices/soc0/images", "mode": "S_IRUGO" if images_read_only else "unknown",
                       "returns": "non-empty blocks only; CRM, Variant, Version fields"},
            "single_image_attrs": {
                "paths": ["/sys/devices/soc0/image_version",
                          "/sys/devices/soc0/image_variant",
                          "/sys/devices/soc0/image_crm_version"],
                "mode": "S_IRUGO | S_IWUSR (write accepted only when current_image == APPS)" if writable_image_attrs == 3 else "unknown",
                "write_gate": "current_image == SMEM_IMAGE_VERSION_PARTITION_APPS (10)" if writes_gated_to_apps else "unknown",
            },
            "select_image": {"path": "/sys/devices/soc0/select_image",
                             "mode": "S_IRUGO | S_IWUSR",
                             "effect": "changes current_image for the single-image attributes; default is 0"},
        },
        "full_uuid_string_length": full_length,
        "largest_field_bytes": largest_field,
        "full_labeled_uuid_fits_one_field": bool(largest_field and full_length <= largest_field),
        "fixed_fields_are_same_three_strings": bool(
            get_images_uses_fixed_fields and
            (blocks, block_size, total, name_size, variant_size, variant_offset, oem_size, oem_offset)
            == (32, 128, 4096, 75, 20, 75, 33, 95)
        ),
        "same_boot_sysfs_sample_present": False,
        "direct_oem_uuid_export_proven": False,
        "conclusion": (
            "Q10 SMEM/socinfo exposes only fixed 75/20/33-byte CRM, Variant and Version fields; "
            "the complete OEM_IMAGE_UUID_STRING=... text does not fit in one field and no same-boot "
            "sysfs sample establishes that the UUID value is copied into one of them. Stop treating "
            "this as a direct UUID interface without a same-boot sample."
        ),
    }


def _npa_audit(npa_path: Path) -> dict[str, Any]:
    raw = npa_path.read_bytes()
    actual_sha = sha256_bytes(raw)
    probes = []
    for rva_text, rva, expected, meaning in NPA_PROBES:
        actual = raw[rva:rva + 4].hex()
        probes.append({"rva": rva_text, "expected_bytes": expected, "actual_bytes": actual,
                       "matches": actual == expected, "meaning": meaning})
    strings = {
        "npa_uefi_init": 0x15FD5,
        "rpm_mq.c": 0x16478,
        "rpm_holding_message": 0x16481,
        "rpm_mq_completed": 0x164C6,
        "rpm_sending_message": 0x1652D,
        "rpm_msg_wait": 0x1659A,
        "rpm_msg_wait_complete": 0x165C8,
        "rpm_retire_msg": 0x1661A,
        "RPMMasterLog": 0x163D7,
    }
    string_checks = {}
    for name, offset in strings.items():
        end = raw.find(b"\x00", offset)
        value = raw[offset:end].decode("ascii", "replace") if end > offset else ""
        string_checks[name] = {"rva": hex(offset), "value_prefix": value[:80],
                               "prefix_matches": value.startswith(name)}
    all_probes = all(item["matches"] for item in probes)
    all_strings = all(item["prefix_matches"] for item in string_checks.values())
    return {
        "image": {"path": _display(npa_path, npa_path.parents[5]), "bytes": len(raw),
                  "sha256": actual_sha, "expected_sha256": NPA_EXPECTED_SHA256,
                  "sha256_matches": actual_sha == NPA_EXPECTED_SHA256},
        "static_verification": {
            "all_instruction_probes_match": all_probes,
            "all_string_probes_match": all_strings,
            "basis": "fixed-file byte signatures and addresses from reviewed AArch64 disassembly; "
                     "the report does not treat a probe as valid if the expected image bytes differ",
        },
        "string_probes": string_checks,
        "instruction_probes": probes,
        "mq_model": {
            "global_root_rva": "0x18bf8",
            "global_mq_pointer_rva": "0x18c00",
            "mq_context_allocation_bytes": 40,
            "next_message_id_field": "context+0x00 (initialized to 1)",
            "list_pointer_fields": {
                "context+0x08": "additional completion/ordering list used by completion/wait lookup",
                "context+0x10": "sending list; count compared with 2 and receiving nodes before send",
                "context+0x18": "holding list used for deferred active-set requests",
                "context+0x20": "free-node list",
            },
            "list_header_bytes": 24,
            "list_count_field": "list+0x04 (u32), incremented by append 0xffd8 and decremented by pop 0x10014",
            "node_message_id_field": "node+0x00 (u32)",
            "node_resource_fields": "node+0x08 resource and node+0x0c id",
            "node_event_field": "node+0x18 (optional event/waiter handle)",
            "free_nodes_preallocated": 50,
            "waiter_activity_counter_rva": "0x18c60",
            "waiter_activity_counter_role": "incremented before rpm_msg_wait and decremented after it; not a pending-message total",
            "logging_handle_rva": "0x18c58",
            "rpmmasterlog_request": "0x2000 bytes requested at init via 0x12b80; conditional log backend",
            "internal_counts_exist": True,
            "fixed_public_count_interface_exists": False,
            "stable_non_heap_pending_counter_exists": False,
            "published_protocol_getter_found": False,
            "callable_or_readable_without_new_instrumentation": False,
            "reason": "the counts are u32 fields inside heap list headers reached only through "
                      "the heap pointer at 0x18c00 (and a second context allocation); no export, "
                      "protocol method, UEFI variable or handoff record returns them",
        },
        "callback_evidence": {
            "npa_callback": "NpaDxe 0x1548: calls 0xddc0 -> Glink protocol close, ignores close status, then tail-branches to UninstallMultipleProtocolInterfaces",
            "glink_callback": "GlinkDxe 0x4c18: builds APSS glink_ssr cleanup, glink_open, wait, glink_txv, and poll loop; no timeout or remote response parse",
            "npa_wait_or_drain_in_callback": False,
            "raw_log_output_in_sampled_boot": False,
            "what_counts_could_show": "presence/absence of queued or waiting rpm_mq nodes at a sampled callback point",
            "what_counts_cannot_show": ["remote RPM reset", "last writer or no writer after callback", "global AP FIFO exclusion"],
        },
        "result": ("verified_match" if (actual_sha == NPA_EXPECTED_SHA256 and all_probes and all_strings)
                   else "image_or_probe_mismatch"),
    }


def _callback_model_from_r233(r233_path: Path) -> dict[str, Any]:
    audit = json.loads(r233_path.read_text(encoding="utf-8"))
    findings = audit["r233c_A_exit_findings"]
    npa = findings["npa_callback_0x1548"]
    glink = findings["glink_callback_0x4c18"]
    return {
        "source": _display(r233_path, r233_path.parents[3]),
        "source_sha256": sha256_bytes(r233_path.read_bytes()),
        "static_expected_invocation_order": "NpaDxe 0x1548 before GlinkDxe 0x4c18",
        "runtime_order": "unknown",
        "same_event_group": {"npa": npa["registration"]["event_group"],
                             "glink": glink["registration"]["event_group"],
                             "same": npa["registration"]["event_group"] == glink["registration"]["event_group"]},
        "npa_registration": npa["registration"],
        "glink_registration": glink["registration"],
        "npa_path": npa["path"],
        "glink_path": glink["path"],
        "partial_order": {
            "npa_chain": ["npa_callback_start", "npa_close_call", "npa_close_return",
                          "npa_uninstall_call", "npa_callback_return"],
            "glink_chain": ["glink_callback_start", "glink_open_return", "glink_state_wait",
                            "glink_txv_loop", "glink_zero_index_scan", "glink_callback_return"],
            "cross_edge": "expected npa_callback_return before glink_callback_start; requires same-boot observation",
            "npa_drain_is_timestamp": False,
            "last_access_is_implied": False,
        },
        "limits": [npa["limits"], glink["what_it_proves"], glink["other_writers"]],
    }


def build_report(workspace: Path, repo_root: Path) -> dict[str, Any]:
    ops, ota, ops_path, ota_zip = _candidate_bytes(workspace)
    candidates = {"ops_200908": ops, "ota_201203": ota}
    comparison = partition_compare.analyze(candidates, ops, None, expected_partition_bytes=None)
    metadata = comparison["candidates"]
    ops_meta = metadata["ops_200908"]["metadata"]
    ota_meta = metadata["ota_201203"]["metadata"]
    uuid_ops = ops_meta["OEM_IMAGE_UUID_STRING"].get("value")
    uuid_ota = ota_meta["OEM_IMAGE_UUID_STRING"].get("value")
    record_scan = _scan_records(workspace, [x for x in (uuid_ops, uuid_ota) if x])
    android = json.loads((repo_root / ANDROID_METADATA_REL).read_text(encoding="utf-8"))
    return {
        "schema": 1,
        "kind": "cheeseburger-rpm-r236-identity-and-npa-audit",
        "round": "R2.36",
        "date": "2026-12-30",
        "scope": "offline local-file audit only; no device, firmware/runtime edit, boot image, MMIO, or RPM/SCM/SSR request",
        "candidate_identity": {
            "inputs": {"ops": _display(ops_path, workspace),
                       "ota_archive": _display(ota_zip, workspace),
                       "ota_member": OTA_RPM_MEMBER},
            "candidates": {
                key: {"bytes": value["bytes"], "sha256": value["sha256"],
                      "sha256_4k_padded": value["sha256_4k_padded"], "metadata": value["metadata"]}
                for key, value in metadata.items()
            },
            "same_qc_image_version": (
                ops_meta["QC_IMAGE_VERSION_STRING"].get("value") ==
                ota_meta["QC_IMAGE_VERSION_STRING"].get("value")
            ),
            "different_oem_image_uuid_string": bool(uuid_ops and uuid_ota and uuid_ops != uuid_ota),
            "uuid_raw_rva": {"ops": ops_meta["OEM_IMAGE_UUID_STRING"].get("relative_address"),
                             "ota": ota_meta["OEM_IMAGE_UUID_STRING"].get("relative_address")},
            "uuid_raw_file_offset": {"ops": ops_meta["OEM_IMAGE_UUID_STRING"].get("file_offset"),
                                     "ota": ota_meta["OEM_IMAGE_UUID_STRING"].get("file_offset")},
            "conclusion": "candidate identity is distinguishable by exact bytes and UUID; this does not select the live RPM",
        },
        "existing_device_records": {
            "metadata_source": _display(repo_root / ANDROID_METADATA_REL, workspace),
            "metadata_sha256": sha256_bytes((repo_root / ANDROID_METADATA_REL).read_bytes()),
            "fingerprint": android["device_build"]["fingerprint"],
            "running_kernel_build": android["running_kernel"]["proc_version"],
            "running_kernel_matches_ota_201203": android["running_kernel"]["matches_201203_ota_boot_linux_version"],
            "boot_read_status": android["unreadable_or_permission_denied"]["boot_partition_exact_22345000"]["status"],
            "a0_gpt_source": _display(workspace / A0_GPT_REL, workspace),
            "same_boot_rpm_or_rpmbak_body_present": False,
            "record_scan": record_scan,
            "conclusion": "device identity evidence is mixed (200908 fingerprint, 201203 kernel); no RPM body/UUID readback exists",
        },
        "smem_socinfo": _socinfo_audit(workspace),
        "npa_dxe": _npa_audit(workspace / NPA_DXE_REL),
        "callback_model": _callback_model_from_r233(repo_root / R233_AUDIT_REL),
        "evidence_stages": {
            "locally_verifiable_after_reviewed_instrumentation": [
                "both ExitBootServices callbacks' entry and return ordering on the same boot",
                "NpaDxe 0x1548 close call/return status and MQ list counts before close, after close return, and before callback return",
                "GlinkDxe 0x4c18 open result, TX publish, and four-index scan outcome",
                "EBS success after both callback returns",
            ],
            "requires_external_or_unavailable_source": [
                "true last access/writer of AP FIFO through/after callback return (XPU/SMMU/bus trace or signed owner contract)",
                "RPM-side reset write or remote completion attribution",
                "evidence that all NPA/RPM users stopped; queue counts alone do not cover other agents",
            ],
            "production_requires": [
                "all callback and MQ queue/wait evidence present for the same boot/session/request",
                "no post-callback writer or last access before XNU first access",
                "same image/FIFO identity and no unverified heap-layout dependence",
                "both predecessor-exit and global-exclusion gates independently proven",
            ],
        },
        "gates": {
            "runtime_firmware_identity_proven": False,
            "apss_link_reset_proven": False,
            "npa_drain_and_predecessor_exit_proven": False,
            "global_fifo_exclusion_proven": False,
            "device_test_ready": False,
            "production_enabled": False,
            "r3_enabled": False,
        },
        "next_action": {
            "most_actionable_offline": "run scripts/cheeseburger_rpm_partition_compare.py against an authorized same-boot rpm/rpmbak backup",
            "expected_new_information": "identifies OPS versus OTA candidate bytes and primary/backup consistency, while keeping live mapped RPM and handoff explicitly unknown",
            "if_no_backup_available": "only then implement a reviewed NpaDxe callback probe for MQ counts plus independent FIFO writer trace; do not run a count-only or callback-only probe",
            "reason_not_remote_pc_request": "current A and documented interfaces contain no RPM remote PC producer; repeated unsourced requests add no path to evidence",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    repo = Path(__file__).resolve().parents[1]
    parser.add_argument("--workspace", type=Path, default=repo.parent)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report(args.workspace.resolve(), repo)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    print("candidate UUIDs differ:", report["candidate_identity"]["different_oem_image_uuid_string"])
    print("record scan hits:", report["existing_device_records"]["record_scan"]["hit_count"])
    print("NpaDxe result:", report["npa_dxe"]["result"])
    print("device_test_ready:", report["gates"]["device_test_ready"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())