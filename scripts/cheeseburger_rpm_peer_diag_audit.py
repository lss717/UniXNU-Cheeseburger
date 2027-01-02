#!/usr/bin/env python3
"""R2.22 offline audit of RPM-produced diagnostics and peer reset evidence.

This tool only reads existing files. It does not access a device, debugfs,
physical memory, or RPM. It evaluates whether the reviewed Q10/Lineage kernel
and PVT1 DTB expose a read-only RPM-originated diagnostic surface that could
provide decodable APSS reset, GLINK link-down, renegotiation, or master events.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT.parent

Q10_REL = Path("img/OnePlusOSS-kernel-Q10-21038043")
LINEAGE_REL = Path(
    "img/wifi-fpd/lineage-9932c9e3-src/"
    "android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
)
CONFIG_REL = Path("img/android-kernel-identity-20261229-165008/proc_config.gz")
DTB_REL = Path("img/vendor-kernel.dtb")
HIST_DMESG_REL = Path("img/android-dmesg-ramoops.txt")
B3C_DEBUGFS_DIR_REL = Path("img/b3c-bt-analysis")
BASELINE_AUDIT_REL = Path("tools/rpm-trace-probe/kernel-baseline-audit.json")
ANDROID_METADATA_REL = Path("tools/rpm-trace-probe/android-metadata-20261229.json")
NATIVE_REL = Path("drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp")
SHARED_REL = Path("drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h")

REPO_INPUTS = (
    BASELINE_AUDIT_REL,
    ANDROID_METADATA_REL,
    NATIVE_REL,
    SHARED_REL,
)

SOURCE_FILES = (
    "drivers/soc/qcom/rpm_log.c",
    "drivers/soc/qcom/rpm_log.h",
    "drivers/soc/qcom/rpm_master_stat.c",
    "drivers/soc/qcom/rpm_stats.c",
    "drivers/soc/qcom/rpm_rail_stats.c",
    "drivers/soc/qcom/rpm_rbcpr_stats_v2.c",
    "drivers/soc/qcom/system_stats.c",
    "drivers/soc/qcom/rpm-smd-debug.c",
    "drivers/soc/qcom/Kconfig",
    "drivers/soc/qcom/Makefile",
    "Documentation/devicetree/bindings/arm/msm/rpm-log.txt",
    "Documentation/devicetree/bindings/arm/msm/rpm-master-stats.txt",
    "Documentation/devicetree/bindings/arm/msm/rpm-stats.txt",
)

TOKEN_CHECKS = {
    "drivers/soc/qcom/rpm_log.c": [
        'compatible = "qcom,rpm-log"',
        'debugfs_create_file("rpm_log"',
        "msm_rpm_log_file_read",
        "MSM_RPM_LOG_HEAD",
        "PRINTED_LENGTH",
        '0x%02X',
        "RECHECK_TIME",
        "iounmap",
    ],
    "drivers/soc/qcom/rpm_master_stat.c": [
        'debugfs_create_file("rpm_master_stats"',
        "numshutdowns",
        "shutdown_req",
        "wakeup_ind",
        "bringup_req",
        "bringup_ack",
        "wakeup_reason",
        "last_sleep_transition_duration",
        "active_cores",
    ],
    "drivers/soc/qcom/rpm_stats.c": [
        'debugfs_create_file("rpm_stats"',
        'debugfs_create_file("rpm_heap"',
        "msm_rpmstats_file_read",
    ],
    "drivers/soc/qcom/rpm_rail_stats.c": [
        'debugfs_create_file("rpm_rail_stats"',
        "msm_rpm_rail_stats_file_read",
    ],
    "drivers/soc/qcom/rpm_rbcpr_stats_v2.c": [
        'debugfs_create_file("rpm_rbcpr"',
        "msm_rpmrbcpr_file_read",
    ],
    "drivers/soc/qcom/system_stats.c": [
        'debugfs_create_file("system_stats"',
        "ss_file_show",
    ],
    "drivers/soc/qcom/rpm-smd-debug.c": [
        'debugfs_create_dir("rpm_send_msg"',
        'debugfs_create_file("message"',
        "msm_rpm_send_request",
    ],
    "drivers/soc/qcom/Kconfig": [
        "config MSM_RPM_LOG",
        "depends on DEBUG_FS",
        "depends on MSM_RPM_SMD",
        "config MSM_RPM_STATS_LOG",
    ],
    "drivers/soc/qcom/Makefile": [
        "obj-$(CONFIG_MSM_RPM_LOG) += rpm_log.o",
        "obj-$(CONFIG_MSM_RPM_STATS_LOG) += rpm_stats.o rpm_master_stat.o rpm_rail_stats.o system_stats.o",
    ],
}

MASTER_FIELDS = [
    "active_cores",
    "numshutdowns",
    "shutdown_req",
    "wakeup_ind",
    "bringup_req",
    "bringup_ack",
    "wakeup_reason",
    "last_sleep_transition_duration",
    "last_wake_transition_duration",
    "xo_count",
    "xo_last_entered_at",
    "xo_last_exited_at",
    "xo_accumulated_duration",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_repo_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def rel(path: Path) -> str:
    return str(path.relative_to(PROJECT)).replace("\\", "/")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def check_tokens(text: str, tokens: list[str]) -> dict[str, bool]:
    return {token: token in text for token in tokens}


def parse_config(path: Path) -> tuple[dict[str, str], bytes, bytes]:
    compressed = path.read_bytes()
    raw = gzip.decompress(compressed)
    flags: dict[str, str] = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            flags[key] = value
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            flags[line[2:].split(" is not set", 1)[0]] = "not-set"
    return flags, compressed, raw


def summarize_dtb_node(node: Any, registers_fn: Any) -> dict[str, Any]:
    result = {
        "name": node.name,
        "compatible": node.strings("compatible"),
        "enabled": node.enabled(),
        "regs": [list(item) for item in registers_fn(node)] if node.cells("reg") else [],
    }
    for key in (
        "qcom,rpm-addr-phys",
        "qcom,offset-version",
        "qcom,offset-page-buffer-addr",
        "qcom,offset-log-len",
        "qcom,offset-log-len-mask",
        "qcom,offset-page-indices",
        "qcom,master-stats-version",
        "qcom,master-offset",
        "qcom,sleep-stats-version",
    ):
        if node.properties.get(key):
            result[key] = node.cells(key)
    for key in ("qcom,masters", "qcom,reg-names"):
        if node.properties.get(key):
            result[key] = node.strings(key)
    return result


def inspect_native_integration_gap() -> dict[str, Any]:
    native = read_text(ROOT / NATIVE_REL)
    shared = read_text(ROOT / SHARED_REL)
    result = {
        "native_owner_session_sendFrame_count": native.count("w1RpmOwnerSession.sendFrame"),
        "native_owner_session_pollOne_count": native.count("w1RpmOwnerSession.pollOne"),
        "native_shared_bind_handshake_count": native.count("gRpmSharedEntry.bindAuthorizedHandshake"),
        "native_shared_authorize_production_count": native.count("gRpmSharedEntry.authorizeProduction"),
        "native_shared_submit_policy_count": native.count("submitV0WithPolicy"),
        "native_shared_submit_count": native.count("gRpmSharedEntry.submit"),
        "shared_entry_submit_requires_resource_submit": "resourceSubmitEnabled" in shared,
    }
    result["gap_detected"] = (
        result["native_owner_session_sendFrame_count"] > 0 and
        result["native_shared_submit_count"] == 0 and
        result["native_shared_submit_policy_count"] == 0 and
        result["native_shared_bind_handshake_count"] > 0
    )
    result["assessment"] = (
        "Native W1 diagnostic sends/polls still use w1RpmOwnerSession directly; "
        "gRpmSharedEntry is only bound in the isolated A2b24 handshake path, and "
        "RpmSharedEntry::submitV0WithPolicy requires resourceSubmitEnabled. "
        "The shared wire-ID/ledger/reply-dispatch path is therefore not exercised "
        "by the real Native W1 path."
    )
    result["unfinished_engineering_item"] = (
        "Add a non-production W1Diagnostic policy/role in RpmSharedEntry and route "
        "the Native W1 send/poll path through it, preserving W1Diagnostic admission "
        "and keeping resourceSubmitEnabled and production gates false. This can be "
        "host-tested against the real Native adapter without device authorization."
    )
    return result


def build_report(root: Path = ROOT, project: Path | None = None) -> dict[str, Any]:
    project = project or root.parent
    require((project / Q10_REL).is_dir(), "Q10 source tree is missing")
    require((project / LINEAGE_REL).is_dir(), "Lineage source tree is missing")
    require((project / CONFIG_REL).is_file(), "live proc_config.gz is missing")
    require((project / DTB_REL).is_file(), "vendor-kernel.dtb is missing")
    require((project / HIST_DMESG_REL).is_file(), "historical ramoops dmesg is missing")
    require((project / DTB_REL).is_file(), "vendor-kernel.dtb is missing")
    require((root / BASELINE_AUDIT_REL).is_file(), "kernel baseline audit is missing")
    require((root / ANDROID_METADATA_REL).is_file(), "android metadata audit is missing")

    repo_inputs = {rel_path.as_posix(): sha256_repo_file(root / rel_path)
                   for rel_path in REPO_INPUTS}

    q10_root = project / Q10_REL
    lineage_root = project / LINEAGE_REL
    source_inventory: dict[str, Any] = {}
    q10_tokens: dict[str, dict[str, bool]] = {}
    lineage_tokens: dict[str, dict[str, bool]] = {}
    for rel_path in SOURCE_FILES:
        qpath = q10_root / rel_path
        lpath = lineage_root / rel_path
        item: dict[str, Any] = {
            "q10_present": qpath.is_file(),
            "lineage_present": lpath.is_file(),
        }
        if qpath.is_file():
            item["q10_sha256"] = sha256_file(qpath)
        if lpath.is_file():
            item["lineage_sha256"] = sha256_file(lpath)
        source_inventory[rel_path] = item
        checks = TOKEN_CHECKS.get(rel_path)
        if checks:
            if qpath.is_file():
                q10_tokens[rel_path] = check_tokens(read_text(qpath), checks)
                require(all(q10_tokens[rel_path].values()),
                        f"Q10 source tokens changed: {rel_path}: {q10_tokens[rel_path]}")
            if lpath.is_file():
                lineage_tokens[rel_path] = check_tokens(read_text(lpath), checks)
                require(all(lineage_tokens[rel_path].values()),
                        f"Lineage source tokens changed: {rel_path}: {lineage_tokens[rel_path]}")

    config_path = project / CONFIG_REL
    flags, compressed, raw = parse_config(config_path)
    cfg_raw_sha = sha256_bytes(raw)
    baseline = json.loads((root / BASELINE_AUDIT_REL).read_text(encoding="utf-8"))
    metadata = json.loads((root / ANDROID_METADATA_REL).read_text(encoding="utf-8"))
    ops_cfg_hash = baseline["local_candidates"]["ops_200908_boot_candidate"]["embedded_config_sha256"]
    ota_cfg_hash = baseline["local_candidates"]["ota_201203_boot_reference"]["embedded_config_sha256"]
    config_flags = {
        "CONFIG_MSM_RPM_SMD": flags.get("CONFIG_MSM_RPM_SMD"),
        "CONFIG_MSM_RPM_LOG": flags.get("CONFIG_MSM_RPM_LOG"),
        "CONFIG_MSM_RPM_STATS_LOG": flags.get("CONFIG_MSM_RPM_STATS_LOG"),
        "CONFIG_MSM_RPM_RBCPR_STATS_V2_LOG": flags.get("CONFIG_MSM_RPM_RBCPR_STATS_V2_LOG"),
        "CONFIG_DEBUG_FS": flags.get("CONFIG_DEBUG_FS"),
    }

    import sys
    sys.path.insert(0, str(root / "scripts"))
    from unixnu.devicetree import read_fdt, registers  # noqa: E402

    dtb_bytes = (project / DTB_REL).read_bytes()
    tree = read_fdt(dtb_bytes)
    dtb_nodes: dict[str, Any] = {}
    for node in tree.walk():
        compatible = node.strings("compatible")
        if any(value in {
            "qcom,rpm-log",
            "qcom,rpm-master-stats",
            "qcom,rpm-stats",
            "qcom,rpm-rail-stats",
            "qcom,rpmrbcpr-stats",
            "qcom,system-stats",
        } for value in compatible):
            dtb_nodes[node.name] = summarize_dtb_node(node, registers)

    hist_lines = read_text(project / HIST_DMESG_REL).splitlines()
    probe_lines = [
        {"line": index + 1, "text": line}
        for index, line in enumerate(hist_lines)
        if "msm_rpm_log_probe: OK" in line
    ]
    kernel_lines = [
        {"line": index + 1, "text": line}
        for index, line in enumerate(hist_lines)
        if "Linux version " in line
    ]

    saved_debugfs: dict[str, Any] = {
        "b3c_json_files": [],
        "contains_rpm_log": False,
        "contains_rpm_master_stats": False,
        "contains_rpm_stats": False,
    }
    b3c_dir = project / B3C_DEBUGFS_DIR_REL
    if b3c_dir.is_dir():
        for path in sorted(b3c_dir.glob("*.json")):
            saved_debugfs["b3c_json_files"].append(path.name)
            text = read_text(path)
            saved_debugfs["contains_rpm_log"] |= "rpm_log" in text
            saved_debugfs["contains_rpm_master_stats"] |= "rpm_master_stats" in text
            saved_debugfs["contains_rpm_stats"] |= "rpm_stats" in text

    log_source = (q10_root / "drivers/soc/qcom/rpm_log.c").read_text(encoding="utf-8", errors="replace")
    master_source = (q10_root / "drivers/soc/qcom/rpm_master_stat.c").read_text(encoding="utf-8", errors="replace")
    log_read_only = (
        "writel" not in log_source and
        "iowrite" not in log_source and
        "memcpy_toio" not in log_source and
        ".write" not in log_source and
        "S_IW" not in log_source
    )

    surfaces = [
        {
            "name": "rpm_log",
            "kind": "rpm_firmware_ulog",
            "debugfs_path": "/sys/kernel/debug/rpm_log",
            "config_flag": "CONFIG_MSM_RPM_LOG",
            "config_enabled": config_flags["CONFIG_MSM_RPM_LOG"] == "y",
            "dtb_node": "qcom,rpm-log@200000",
            "dtb_node_present": any(
                item["compatible"] == ["qcom,rpm-log"] for item in dtb_nodes.values()),
            "read_only": log_read_only,
            "raw_hex_output": "0x%02X" in log_source,
            "no_write_fops_or_mmio_writes": log_read_only,
            "documented_decoder_in_tree": False,
            "peer_boot_tags_added_by_driver": False,
            "same_boot_handoff_consumer_in_xnu": False,
        },
        {
            "name": "rpm_master_stats",
            "kind": "rpm_master_statistics",
            "debugfs_path": "/sys/kernel/debug/rpm_master_stats",
            "config_flag": "CONFIG_MSM_RPM_STATS_LOG",
            "config_enabled": config_flags["CONFIG_MSM_RPM_STATS_LOG"] == "y",
            "dtb_node": "qcom,rpm-master-stats@778150",
            "dtb_node_present": any(
                item["compatible"] == ["qcom,rpm-master-stats"] for item in dtb_nodes.values()),
            "fields": MASTER_FIELDS,
            "statistics_not_event_stream": True,
            "can_prove_apss_reset": False,
            "can_prove_glink_link_down_or_renegotiation": False,
            "same_boot_handoff_consumer_in_xnu": False,
        },
        {
            "name": "rpm_stats",
            "kind": "rpm_sleep_statistics",
            "debugfs_path": "/sys/kernel/debug/rpm_stats",
            "config_enabled": config_flags["CONFIG_MSM_RPM_STATS_LOG"] == "y",
            "dtb_node_present": any(
                item["compatible"] == ["qcom,rpm-stats"] for item in dtb_nodes.values()),
            "statistics_not_event_stream": True,
        },
        {
            "name": "system_stats",
            "kind": "system_sleep_and_master_statistics",
            "debugfs_path": "/sys/kernel/debug/system_stats",
            "config_enabled": config_flags["CONFIG_MSM_RPM_STATS_LOG"] == "y",
            "dtb_node_present": any(
                item["compatible"] == ["qcom,system-stats"] for item in dtb_nodes.values()),
            "statistics_not_event_stream": True,
        },
        {
            "name": "rpm_rail_stats",
            "kind": "rpm_rail_statistics",
            "debugfs_path": "/sys/kernel/debug/rpm_rail_stats",
            "config_enabled": config_flags["CONFIG_MSM_RPM_STATS_LOG"] == "y",
            "dtb_node_present": any(
                item["compatible"] == ["qcom,rpm-rail-stats"] for item in dtb_nodes.values()),
            "statistics_not_event_stream": True,
        },
        {
            "name": "rpm_rbcpr",
            "kind": "rpm_power_calibration_statistics",
            "debugfs_path": "/sys/kernel/debug/rpm_rbcpr",
            "config_enabled": config_flags["CONFIG_MSM_RPM_RBCPR_STATS_V2_LOG"] == "y",
            "dtb_node_present": any(
                item["compatible"] == ["qcom,rpmrbcpr-stats"] for item in dtb_nodes.values()),
            "statistics_not_event_stream": True,
        },
        {
            "name": "rpm_send_msg_message",
            "kind": "write_only_rpm_request",
            "debugfs_path": "/sys/kernel/debug/rpm_send_msg/message",
            "read_only": False,
            "safe_for_this_audit": False,
            "reason": "S_IWUSR write-only node that submits an RPM request; explicitly excluded.",
        },
    ]

    log_evidence = {
        "surface_present_in_source": True,
        "config_enabled": config_flags["CONFIG_MSM_RPM_LOG"] == "y",
        "dtb_node_present": any(
            item["compatible"] == ["qcom,rpm-log"] for item in dtb_nodes.values()),
        "historical_probe_ok_only": bool(probe_lines),
        "current_boot_sample_present": False,
        "decoded_event_schema_available": False,
        "peer_boot_fields_visible_to_driver": [],
        "can_change_authorization_decision": False,
        "same_boot_handoff": False,
        "limits": [
            "rpm_log.c prints each RPM ULog payload as raw hexadecimal bytes; it does not decode event type, peer, boot id, or link state.",
            "The reviewed Q10 and Lineage trees contain no RPM ULog decoder or documented schema for APSS reset/GLINK link-down/renegotiation/master events.",
            "Reading the debugfs file only copies into a per-reader local buffer; it does not write or clear the RPM ring.",
            "The log is an Android-kernel diagnostic surface; it is not copied into a UEFI/DarwinBoot handoff record and is unavailable to XNU after the Android kernel exits.",
            "A historical ramoops boot (4.4.153-blu_spark-CUSTOM) contains msm_rpm_log_probe: OK; it is not the current boot and provides no payload evidence.",
        ],
    }

    master_evidence = {
        "surface_present_in_source": True,
        "config_enabled": config_flags["CONFIG_MSM_RPM_STATS_LOG"] == "y",
        "dtb_node_present": any(
            item["compatible"] == ["qcom,rpm-master-stats"] for item in dtb_nodes.values()),
        "fields": MASTER_FIELDS,
        "statistics_not_event_stream": True,
        "current_boot_sample_present": False,
        "can_prove_apss_reset": False,
        "can_prove_glink_link_down_or_renegotiation": False,
        "why_insufficient": (
            "Fields such as numshutdowns, shutdown_req, wakeup_ind, bringup_req and bringup_ack "
            "are per-master counters/stamps, not a sequenced event log. They carry no GLINK "
            "channel, AP FIFO owner, predecessor-release, peer generation, or same-boot XNU "
            "handoff identity; semantics across RPM reset/wrap are not established."
        ),
    }

    decision = {
        "peer_rpm_diagnostic_branch_status": "stop_at_field_boundary",
        "reason": (
            "The read-only /sys/kernel/debug/rpm_log surface exists in config, DTB and "
            "driver source, but the reviewed driver exposes only raw hexadecimal ULog "
            "payloads with no documented peer/boot event decoder. Master/sleep stats "
            "are not event streams and cannot establish APSS reset, GLINK link-down, "
            "renegotiation, predecessor exit, or exclusivity. No reviewed Android "
            "read-only surface can provide same-boot XNU handoff evidence."
        ),
        "minimal_optional_surface_check": {
            "recommended_for_authorization": False,
            "path": "/sys/kernel/debug/rpm_log",
            "minimal_read": "timeout 2 dd if=/sys/kernel/debug/rpm_log bs=4096 count=1 2>/dev/null",
            "requires": "root shell with debugfs mounted (read-only; do not open message write node)",
            "expected_output": "zero or more lines of '- 0xXX, 0xXX, ...' raw bytes, or empty output/timeout if no valid ULog messages",
            "stop_conditions": [
                "permission denied or debugfs not mounted",
                "empty output or timeout",
                "output is raw hex without a documented event decoder",
                "do not write, clear, or send to rpm_send_msg/message",
                "do not treat silence as absence of reset/link-down or exclusivity",
            ],
        },
        "next_minimum_evidence_that_can_change_decision": (
            "A same-boot platform/XPU writer/access record for 0x778204/0x778900, or a signed "
            "predecessor release/handoff record bound to that FIFO. Another Android boot's "
            "RPM log or master stats cannot substitute."
        ),
    }

    return {
        "schema": 1,
        "kind": "cheeseburger-rpm-peer-diagnostics-audit",
        "round": "R2.22",
        "date": "2026-12-30",
        "base_commit": "40c0b56d",
        "scope": "offline review of Q10/Lineage drivers, live 4.4.205 config, PVT1 DTB, historical ramoops and saved debugfs evidence; no device/MMIO/RPM access",
        "repo_inputs": repo_inputs,
        "source_inventory": source_inventory,
        "source_token_checks": {
            "q10": q10_tokens,
            "lineage": lineage_tokens,
        },
        "config": {
            "path": rel(config_path),
            "gzip_sha256": sha256_bytes(compressed),
            "raw_sha256": cfg_raw_sha,
            "raw_matches_ops_200908_boot_candidate": cfg_raw_sha == ops_cfg_hash,
            "raw_matches_ota_201203_boot_reference": cfg_raw_sha == ota_cfg_hash,
            "flags": config_flags,
            "current_boot_id_sha256": metadata.get("capture_boot", {}).get("boot_id_sha256_end"),
            "current_fingerprint": metadata.get("device_build", {}).get("fingerprint"),
        },
        "dtb": {
            "path": rel(project / DTB_REL),
            "sha256": sha256_bytes(dtb_bytes),
            "nodes": dtb_nodes,
            "rpmrbcpr_node_present": any(
                item["compatible"] == ["qcom,rpmrbcpr-stats"] for item in dtb_nodes.values()),
        },
        "historical_ramoops": {
            "path": rel(project / HIST_DMESG_REL),
            "sha256": sha256_file(project / HIST_DMESG_REL),
            "kernel_lines": kernel_lines[:3],
            "msm_rpm_log_probe_ok_lines": probe_lines,
            "same_boot_as_current": False,
            "note": "Historical 4.4.153-blu_spark-CUSTOM boot; only proves the driver probed there, not current live behavior or payload content.",
        },
        "saved_debugfs_evidence": saved_debugfs,
        "surfaces": surfaces,
        "rpm_firmware_log_assessment": log_evidence,
        "rpm_master_stats_assessment": master_evidence,
        "decision": decision,
        "native_integration_gap": inspect_native_integration_gap(),
        "gates": {
            "predecessor_handoff_proven": False,
            "firmware_global_exclusion_proven": False,
            "r3_paused": True,
            "production_enabled": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--project", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()
    root = args.root.resolve()
    project = args.project.resolve() if args.project else root.parent
    report = build_report(root, project)
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(encoded, encoding="utf-8", newline="\n")
    else:
        print(encoded, end="")
    print("PASS: R2.22 RPM peer diagnostics audit; no gate changed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())