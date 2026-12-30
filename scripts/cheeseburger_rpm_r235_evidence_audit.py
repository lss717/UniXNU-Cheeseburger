#!/usr/bin/env python3
"""Offline R2.35c-e evidence and same-boot acquisition design audit.

The script only reads existing local reports, package files and kernel source.
It never opens a device, maps MMIO, sends RPM/SCM/SSR requests, or produces a
boot image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

OPS_RPM_REL = Path("img/a7-boot-handoff-20261228/extracted-boot/rpm.mbn")
BOOT_EXTRACT_REL = Path("img/a7-boot-handoff-20261228/boot-artifact-extraction.json")
SETTINGS_REL = Path("img/ab-runs/a3-inspect-923d3616-20261227-1715/offline-rescue-200908/settings.xml")
COMPARISON_REL = Path("img/ab-runs/a3-inspect-923d3616-20261227-1715/offline-rescue-200908/comparison-200908.json")
A0_GPT_REL = Path("img/ab-runs/a0-modem-evidence-20261227/a0-modem-gpt.json")
ANDROID_METADATA_REL = Path("tools/rpm-trace-probe/android-metadata-20261229.json")
KERNEL_BASELINE_REL = Path("tools/rpm-trace-probe/kernel-baseline-audit.json")
PEER_DIAGNOSTICS_REL = Path("tools/rpm-trace-probe/rpm-peer-diagnostics-audit-20261230.json")
Q10_RPM_LOG_REL = Path("img/OnePlusOSS-kernel-Q10-21038043/drivers/soc/qcom/rpm_log.c")
LINEAGE_RPM_LOG_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb/"
    "drivers/soc/qcom/rpm_log.c"
)
OTA_GLOB = "*/OnePlus5Hydrogen_23_OTA_065_all_2012030353_f743fd2428a00.zip"
RPM_MEMBER = "firmware-update/rpm.mbn"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def extract_rpm_version(raw: bytes) -> str | None:
    match = re.search(rb"QC_IMAGE_VERSION_STRING=(RPM\.[0-9A-Za-z.\-]+)", raw)
    return match.group(1).decode("ascii") if match else None


def parse_settings_rpm(path: Path) -> list[dict[str, str]]:
    root = ET.parse(path).getroot()
    rows = []
    for element in root.iter("program"):
        if element.attrib.get("filename") == "rpm.mbn":
            rows.append({key: element.attrib.get(key, "") for key in
                         ("filename", "label", "physical_partition_number", "start_sector",
                          "num_partition_sectors", "size_in_KB", "SizeInByteInSrc", "Sha256")})
    return rows


def _display_path(path: Path, workspace: Path) -> str:
    try:
        return path.resolve().relative_to(workspace.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def rpm_log_source_facts(path: Path, workspace: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    text = raw.decode("utf-8", "replace")
    return {
        "path": _display_path(path, workspace),
        "sha256": sha256_bytes(raw),
        "bytes": len(raw),
        "debugfs_read_only_node": "debugfs_create_file(\"rpm_log\", S_IRUGO" in text,
        "copy_uses_head_tail": "tail_idx = msm_rpm_log_read" in text and "head_idx = msm_rpm_log_read" in text,
        "starts_reader_at_head": "buf->read_idx = msm_rpm_log_read(pdata, MSM_RPM_LOG_PAGE_INDICES" in text and "MSM_RPM_LOG_HEAD" in text,
        "prints_raw_hex_bytes": '"0x%02X, "' in text,
        "writes_remote_buffer": any(token in text for token in ("writel", "memcpy_toio", "rpm_log_write")),
        "decoded_event_schema_in_source": any(token in text.lower() for token in
                                               ("event_type", "apss_reset", "glink_link_down", "peer_boot")),
        "local_buffer_limit": "PRINTED_LENGTH(pdata->log_len)" in text and "if (pos + PRINTED_LENGTH(msg_len) > buf_len)" in text,
        "recheck_ms": 50 if "RECHECK_TIME (50)" in text else None,
        "version_gate": "VERSION_8974" in text,
        "visible_fields_from_code": [
            "message length (version 0x1000: upper 16 bits minus 4)",
            "raw payload bytes printed as 0xXX",
        ],
    }


def build_report(workspace: Path, repo_root: Path, cleanup_report_path: Path) -> dict[str, Any]:
    cleanup = load_json(cleanup_report_path)
    boot_extract = load_json(workspace / BOOT_EXTRACT_REL)
    comparison = load_json(workspace / COMPARISON_REL)
    a0_gpt = load_json(workspace / A0_GPT_REL)
    android = load_json(repo_root / ANDROID_METADATA_REL)
    kernel_baseline = load_json(repo_root / KERNEL_BASELINE_REL)
    peer = load_json(repo_root / PEER_DIAGNOSTICS_REL)

    ops_raw = (workspace / OPS_RPM_REL).read_bytes()
    ops_version = extract_rpm_version(ops_raw)
    boot_extract_rpm = next(row for row in boot_extract["files"] if row["label"] == "rpm")
    settings_rows = parse_settings_rpm(workspace / SETTINGS_REL)

    ota_zip_path = next(workspace.glob(OTA_GLOB))
    with zipfile.ZipFile(ota_zip_path) as archive:
        ota_raw = archive.read(RPM_MEMBER)
        ota_metadata = archive.read("META-INF/com/android/metadata").decode("utf-8", "replace")
    ota_meta = dict(line.split("=", 1) for line in ota_metadata.splitlines() if "=" in line)
    ota_version = extract_rpm_version(ota_raw)

    gpt_rpm = [entry for entry in a0_gpt["gpt"]["primary"]["partitions"]
               if entry["name"] in ("rpm", "rpmbak")]
    for entry in gpt_rpm:
        entry["bytes"] = entry["blocks"] * a0_gpt["gpt"]["block_size"]

    cleanup_hashes = {
        "sha256": sha256_file(cleanup_report_path),
        "bytes": cleanup_report_path.stat().st_size,
    }
    ulog_any = []
    for candidate in cleanup["candidates"].values():
        for row in candidate["replay_cases"]:
            reached = row.get("execution_model", {}).get("ulog_related_pcs_reached", [])
            if reached:
                ulog_any.append({"allocator": row["allocator_condition"],
                                 "case": row["case"]["name"], "pcs": reached})

    q10_log = rpm_log_source_facts(workspace / Q10_RPM_LOG_REL, workspace)
    lineage_log = rpm_log_source_facts(workspace / LINEAGE_RPM_LOG_REL, workspace)
    source_facts = {"q10": q10_log, "lineage": lineage_log}
    same_semantics = all(
        source_facts[key]["debugfs_read_only_node"] and
        source_facts[key]["copy_uses_head_tail"] and
        source_facts[key]["prints_raw_hex_bytes"] and
        not source_facts[key]["writes_remote_buffer"] and
        not source_facts[key]["decoded_event_schema_in_source"]
        for key in ("q10", "lineage")
    )

    candidate_rows = {
        "ops_200908": {
            "package": "img/a7-boot-handoff-20261228/cheeseburger_23_O.01_200908.ops",
            "source_role": "local OPS package extraction, not a live partition readback",
            "rpm_bytes": len(ops_raw),
            "rpm_sha256": sha256_bytes(ops_raw),
            "rpm_sha256_matches_cleanup_report": sha256_bytes(ops_raw) == cleanup["candidates"]["ops_200908"]["sha256"],
            "rpm_sha256_4k_padded": boot_extract_rpm["sha256_4k_padded"],
            "settings_sha256_matches_4k_padded": all(
                row["Sha256"].lower() == boot_extract_rpm["sha256_4k_padded"].lower()
                for row in settings_rows) and len(settings_rows) == 2,
            "settings_entries": settings_rows,
            "qc_image_version": ops_version,
            "package_firmware_build": comparison["trusted_source"]["firmware_version"]["build_ids"]["rpm"],
            "package_build_path": comparison["trusted_source"]["build_path"],
        },
        "ota_201203": {
            "package": ota_zip_path.name,
            "source_role": "local OTA package member, not a live partition readback",
            "rpm_bytes": len(ota_raw),
            "rpm_sha256": sha256_bytes(ota_raw),
            "rpm_sha256_matches_cleanup_report": sha256_bytes(ota_raw) == cleanup["candidates"]["ota_201203"]["sha256"],
            "qc_image_version": ota_version,
            "ota_id": ota_meta.get("ota-id"),
            "post_build": ota_meta.get("post-build"),
            "post_timestamp": ota_meta.get("post-timestamp"),
            "rpm_label_equal_to_ops": ota_version == ops_version,
        },
    }

    device = {
        "serial_from_existing_capture": android["capture_boot"]["adb_target"],
        "capture_boot_id_sha256": android["capture_boot"]["boot_id_sha256_start"],
        "fingerprint": android["device_build"]["fingerprint"],
        "running_kernel_version": android["running_kernel"]["proc_version"],
        "running_kernel_matches_200908_ops_boot": android["running_kernel"]["matches_200908_ops_boot_linux_version"],
        "running_kernel_matches_201203_ota_boot": android["running_kernel"]["matches_201203_ota_boot_linux_version"],
        "boot_partition_read_status": android["unreadable_or_permission_denied"]["boot_partition_exact_22345000"]["status"],
        "rpm_partition_readback_present": False,
        "rpm_partition_readback_note": "no local same-boot rpm/rpmbak body readback was found; GPT metadata only",
        "gpt_rpm_entries": gpt_rpm,
        "gpt_checks_firmware_body_read": a0_gpt["checks"]["firmware_body_read"],
        "fingerprint_and_kernel_mixed_release_evidence": True,
    }
    versions_match = candidate_rows["ops_200908"]["qc_image_version"] == candidate_rows["ota_201203"]["qc_image_version"] is not None
    identity_conclusion = {
        "ops_package_identity": "supported by OPS metadata and exact extracted rpm.mbn hash",
        "ota_package_identity": "supported by OTA metadata and exact zip member hash",
        "live_running_rpm_identity": "unknown",
        "can_select_candidate_for_current_device": False,
        "why": [
            "Both package candidates report the same RPM version string.",
            "Device fingerprint is 200908 while running kernel build matches the 201203 OTA reference.",
            "Existing evidence has no same-boot rpm/rpmbak content hash; boot partition read was permission denied.",
            "GPT only proves rpm/rpmbak partition placement (128 blocks each at 4096 B), not content.",
        ],
        "minimum_missing_input": "same-boot read-only content hash/size of the active rpm partition (and preferably rpmbak) from an authorized root/recovery session; 233668 B is the candidate payload boundary, while the GPT partition is 524288 B",
    }

    ulog_static_checks = {
        key: value
        for key, value in cleanup["candidates"]["ops_200908"]["static_contract"]["checks"].items()
        if key.startswith("g_link_ulog_")
    }
    ulog_candidate = {
        "g_link_ulog_tag_rva": "0x2fe8",
        "only_code_reference_rva": "0x2fd4 inside 0x2fc4",
        "static_contract_checks": ulog_static_checks,
        "static_contract_matches_both_candidates": all(
            candidate["static_contract"]["checks"].get("g_link_ulog_string_at_0x2fe8")
            and candidate["static_contract"]["checks"].get("g_link_ulog_adr_at_0x2fd4")
            for candidate in cleanup["candidates"].values()
        ),
        "registration_helper_callers": ["0x2d92"],
        "cleanup_handler_direct_log_calls": [],
        "ulog_related_pcs_reached_in_all_replay_cases": ulog_any,
        "cleanup_path_reaches_g_link_ulog_init": bool(ulog_any),
        "event_write_observed": False,
        "limit": "No cleanup-specific event ID/request/seq/status is encoded by the modeled branch, and the only G-LINK ULOG string reference is outside the replay path. Absence of a direct call is not a proof that unrelated RTOS libraries never log.",
    }
    rpm_log = {
        "candidate_firmware_ulog": ulog_candidate,
        "kernel_readout": {
            "q10": q10_log,
            "lineage": lineage_log,
            "same_reviewed_semantics": same_semantics,
            "dtb": {
                "compatible": "qcom,rpm-log",
                "regs": peer["dtb"]["nodes"]["qcom,rpm-log@200000"]["regs"],
                "offset_version": peer["dtb"]["nodes"]["qcom,rpm-log@200000"]["qcom,offset-version"],
                "offset_log_len": peer["dtb"]["nodes"]["qcom,rpm-log@200000"]["qcom,offset-log-len"],
                "offset_log_len_mask": peer["dtb"]["nodes"]["qcom,rpm-log@200000"]["qcom,offset-log-len-mask"],
                "offset_page_buffer_addr": peer["dtb"]["nodes"]["qcom,rpm-log@200000"]["qcom,offset-page-buffer-addr"],
                "offset_page_indices": peer["dtb"]["nodes"]["qcom,rpm-log@200000"]["qcom,offset-page-indices"],
            },
            "surface": "/sys/kernel/debug/rpm_log",
            "read_only": True,
            "same_boot_sample_present": peer["rpm_firmware_log_assessment"]["current_boot_sample_present"],
            "android_only_consumer": peer["rpm_firmware_log_assessment"]["limits"][3],
            "retention_and_loss": "RPM owns a circular ULog; head/tail move monotonically and overwrite old bytes. The reader starts at the current head when opened, copies to a per-reader buffer, and breaks on malformed/unaligned entries or local output capacity. No persistent AP-side clear is performed.",
            "timebase": "driver prints no timestamp; any in-payload timestamp is undecoded",
            "cross_ebs": "RPM memory may remain mapped by firmware, but there is no reviewed UEFI/DarwinBoot or XNU reader/handoff path; persistence and semantic availability to XNU are unproven",
            "can_decode_reset_event": False,
            "can_prove_apss_reset": False,
            "can_prove_predecessor_exit": False,
            "can_prove_global_exclusion": False,
        },
        "verdict": "not sufficient for same-boot handoff proof; raw RPM ULog bytes or another Android boot cannot replace a decodable same-session producer",
    }

    design = {
        "scope": "future reviewed diagnostic only; no boot image is produced in R2.35/R2.36",
        "correlation_key": ["boot_id_or_nonce", "ebs_attempt", "session_id", "request_id", "fifo_base_size"],
        "clock_policy": "one documented monotonic counter with frequency; if stages can share a tick, require explicit same-boot order edges; reject mixed clocks",
        "callback_model": {
            "static_expectation": "On current A, APRIORI places GlinkDxe before NpaDxe; the same-TPL ExitBootServices notification order is statically expected to invoke NpaDxe 0x1548 before GlinkDxe 0x4c18, but no same-boot runtime order has been captured.",
            "runtime_order": "unknown",
            "npa_callback_chain": [
                "npa_callback_start (NpaDxe 0x1548)",
                "npa_close_call_start (0x1550 -> 0xddc0 -> Glink protocol +0x20)",
                "npa_close_call_return (0x1554; return status is ignored by caller)",
                "npa_queue_snapshot_after_close (inside 0x1548 before tail uninstall)",
                "npa_uninstall_call (tail branch at 0x1590 to gBS->UninstallMultipleProtocolInterfaces)",
                "npa_callback_return (uninstall returns to dispatcher)"
            ],
            "glink_callback_chain": [
                "glink_callback_start (GlinkDxe 0x4c18)",
                "glink_open_return (0x4cec; nonzero returns early at 0x4d34)",
                "glink_state_wait (0x4cf4..0x4d08)",
                "glink_txv_loop (0x4d0c..0x4d20)",
                "glink_zero_index_scan (0x4d28..0x4d30; poll 0x3d20 until callback low byte == 0)",
                "glink_callback_return (0x4d40)"
            ],
            "expected_cross_edge": "npa_callback_return before glink_callback_start is a static expectation only; if a capture disagrees or lacks order evidence, keep runtime_order unknown rather than repairing the order.",
            "npa_drain": "not a callback timestamp and not ordered after the Glink zero scan; it is a predicate that requires internal NPA rpm_mq queue/wait evidence at a stated sample point.",
            "last_access": "not implied by either callback return; requires a bus/XPU/SMMU or platform-owned last-writer record for the same FIFO.",
        },
        "timeline": [
            {"stage": "npa_callback_start", "required_record": "NpaDxe 0x1548 entry tick and image hash", "source_now": "not present"},
            {"stage": "npa_close_call_start", "required_record": "call at 0x1550 into 0xddc0 / Glink protocol close", "source_now": "not present"},
            {"stage": "npa_close_call_return", "required_record": "return at 0x1554 and close status before caller ignores it", "source_now": "not present"},
            {"stage": "npa_queue_snapshot_after_close", "required_record": "validated NpaDxe rpm_mq list counts and wait state while callback identity is live", "source_now": "internal objects only; no fixed public interface; no same-boot sample"},
            {"stage": "npa_callback_return", "required_record": "tail uninstall return and callback end", "source_now": "not present"},
            {"stage": "glink_callback_start", "required_record": "GlinkDxe 0x4c18 entry tick and image hash; order relative to NPA callback only if observed", "source_now": "not present"},
            {"stage": "open_result", "required_record": "glink_open return in same request/session", "source_now": "not present"},
            {"stage": "tx_publish", "required_record": "64-byte APSS cleanup frame and TX write before/after", "source_now": "not present"},
            {"stage": "peer_reset_write", "required_record": "RPM-side writer/PC 0x46ce and four target descriptor writes for apss/glink_ssr", "source_now": "not present; current rpm_log has no decoded schema and no documented runtime source has been found"},
            {"stage": "zero_scan", "required_record": "ordered tx_write/tx_read/rx_write/rx_read reads with same request and full coverage to EBS", "source_now": "not present"},
            {"stage": "predecessor_exit", "required_record": "authoritative last predecessor access/release record for same FIFO", "source_now": "not present"},
            {"stage": "ebs_success", "required_record": "EBS success tick after both callback returns", "source_now": "not present"},
            {"stage": "xnu_first_access", "required_record": "first XNU access/reply correlated to same request/session", "source_now": "not present"},
        ],
        "evidence_gates": {
            "link_reset": {
                "status": "unknown",
                "needed": ["registered apss/glink_ssr target", "command=0 request", "TX published", "four bound RPM 0x46ce writes", "ordered all-zero scan through EBS", "no post-zero write before EBS", "explicit callback/EBS ordering"],
                "counterexamples_rejected": ["no reply alone", "single all-zero snapshot", "missing registration", "wrong target", "missing writer", "write after zero", "open failure", "EBS before scan"],
            },
            "npa_drain_predecessor_exit": {
                "status": "unknown",
                "needed": ["internal NpaDxe rpm_mq pending/completion state at a reviewed sample point after close", "NpaDxe callback return", "last predecessor access/release record bound to same FIFO"],
                "counterexamples_rejected": ["void or status-ignoring close return", "AP-selected subset of zero indices", "queue count without validated object layout", "other-boot Android log"],
            },
            "ap_fifo_exclusion": {
                "status": "unknown",
                "needed": ["XPU/SMMU/access trace or signed platform owner contract for 0x778000/0x7000 and all AP writers"],
                "counterexamples_rejected": ["TOC id separation", "one local reader", "hallucinated exclusive owner from callback return"],
            },
        },
        "pass_stop": {
            "pass_model_only_if": ["all link-reset gate fields complete", "exact same boot/session/request/FIFO", "both callback chains complete and <= EBS success", "no post-zero write through EBS"],
            "stop_and_keep_unknown_if": ["any field missing or mismatched", "same-tick without order evidence", "RPM reset write not attributable", "NPA pending nonzero or unavailable", "predecessor or XPU writer unresolved"],
            "expected_measurement_cost": "not authorized/estimable; no producer path exists in current A",
            "rollback": "RAM-only A boot; no flash; on missing/mismatched record keep R3/production closed and return to Android",
        },
        "device_test_ready": False,
        "next_actions": {
            "most_actionable_offline": "When an authorized same-boot rpm/rpmbak backup is available, run scripts/cheeseburger_rpm_partition_compare.py and compare payload, 4K padding and whole-partition scopes separately.",
            "expected_new_information": "selects OPS or OTA candidate by exact bytes and reports primary/backup consistency; it does not prove the currently mapped RPM or handoff.",
            "minimal_handoff_probe_if_reviewed": "Instrument NpaDxe 0x1548 to snapshot the validated rpm_mq list counts before close, after close return and before callback return; pair with Glink callback order and an independent FIFO writer/last-access trace. Counts alone do not authorize production.",
            "no_more_source_less_requests": "No RPM remote PC producer exists in current A, rpm_log has no decoded schema, and callback return/all-zero scans cannot fill the gap; do not repeat a generic request without naming an interface.",
        },
    }

    return {
        "schema": 1,
        "kind": "cheeseburger-rpm-r235-evidence-and-design",
        "round": "R2.35c-e",
        "date": "2026-12-30",
        "scope": "offline existing-evidence audit and future acquisition design; no device, firmware/runtime edit, boot image, RPM/SCM/SSR request, or MMIO",
        "inputs": {
            "cleanup_report": {"path": _display_path(cleanup_report_path, workspace), **cleanup_hashes},
            "boot_artifact_extraction": _display_path(workspace / BOOT_EXTRACT_REL, workspace),
            "settings_xml": _display_path(workspace / SETTINGS_REL, workspace),
            "comparison_200908": _display_path(workspace / COMPARISON_REL, workspace),
            "a0_gpt": _display_path(workspace / A0_GPT_REL, workspace),
            "android_metadata": _display_path(repo_root / ANDROID_METADATA_REL, workspace),
            "kernel_baseline": _display_path(repo_root / KERNEL_BASELINE_REL, workspace),
            "peer_diagnostics": _display_path(repo_root / PEER_DIAGNOSTICS_REL, workspace),
            "q10_rpm_log_c": _display_path(workspace / Q10_RPM_LOG_REL, workspace),
            "lineage_rpm_log_c": _display_path(workspace / LINEAGE_RPM_LOG_REL, workspace),
        },
        "candidate_to_device_identity": {
            "candidates": candidate_rows,
            "same_qc_image_version_across_candidates": versions_match,
            "device_evidence": device,
            "conclusion": identity_conclusion,
            "kernel_baseline_reference": {
                "fingerprint": android["device_build"]["fingerprint"],
                "running_kernel_version": android["running_kernel"]["proc_version"],
                "config_raw_matches_both_boot_references": android["running_kernel"]["config_raw_sha256_matches_ops_200908"] and android["running_kernel"]["config_raw_sha256_matches_ota_201203"],
                "note": "matching kernel/config/module metadata is not an rpm partition readback",
            },
        },
        "rpm_log_assessment": rpm_log,
        "same_boot_verification_design": design,
        "gates": {
            "runtime_firmware_identity_proven": False,
            "apss_link_reset_proven": False,
            "npa_drain_and_predecessor_exit_proven": False,
            "global_exclusion_proven": False,
            "device_test_ready": False,
            "production_enabled": False,
            "r3_enabled": False,
        },
        "recommendation": "Do not build or boot another AP-only probe on current evidence. Collect the minimal same-boot RPM-side reset/writer record first; then re-evaluate NPA/predecessor/exclusion independently.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    repo = Path(__file__).resolve().parents[1]
    parser.add_argument("--workspace", type=Path, default=repo.parent)
    parser.add_argument("--cleanup-report", type=Path,
                        default=repo / "tools/rpm-trace-probe/uefi-rpm-r235-cleanup-audit-20261230.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report(args.workspace.resolve(), repo, args.cleanup_report.resolve())
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    print("identity:", report["candidate_to_device_identity"]["conclusion"]["live_running_rpm_identity"])
    print("rpm_log decodes reset event:", report["rpm_log_assessment"]["kernel_readout"]["can_decode_reset_event"])
    print("device_test_ready:", report["same_boot_verification_design"]["device_test_ready"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
