#!/usr/bin/env python3
"""R2.96 offline audit of the residual UsbConfigDxe start-event slot.

This script only reads existing local artifacts.  It does not execute firmware,
open a device, or infer an active event from a non-zero pointer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r240_audit as fvbase  # noqa: E402
import cheeseburger_rpm_r244_fvpath_audit as fvpath  # noqa: E402
import cheeseburger_rpm_r293_usb_diag as usbdiag  # noqa: E402

DEFAULT_ARCHIVE = WORKSPACE / "img/ab-runs/r295-r2-usbdiag-20270101"
DEFAULT_R292 = WORKSPACE / "img/ab-runs/r292-r293-usb-diag-20270101/r292-usb-binary-audit.json"
DEFAULT_R264 = WORKSPACE / "img/ab-runs/r264-session-lease-20261231/r264-observation-summary.json"
DEFAULT_A_FD = WORKSPACE / "img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd"
START_EVENT_GUID = "1c0cffce-fc8d-4e44-8c78-9c9e5b530d36"
USBCONFIG_FFS_GUID = "4d3a82cdec7d3145ae5d4134fa4127b8"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def scan_guid_in_a_main(fd_path: Path) -> dict[str, Any]:
    raw = fd_path.read_bytes()
    inner, modules = fvbase.extract_inner(raw)
    guid = uuid.UUID(START_EVENT_GUID).bytes_le
    full_hits: list[dict[str, Any]] = []
    pe_count = 0
    for ffs_guid, offset, size in modules:
        payload = inner[offset + 24:offset + size]
        sections = fvbase.parse_sections(payload)
        candidate = next((body for _, _, typ, body in sections
                          if typ in (0x10, 0x12) and body[:2] == b"MZ"), None)
        if candidate is None:
            continue
        pe_count += 1
        count = candidate.count(guid)
        if count:
            full_hits.append({
                "ffs_guid": ffs_guid,
                "uses_start_guid": ffs_guid == USBCONFIG_FFS_GUID,
                "pe_bytes": len(candidate),
                "guid_occurrences": count,
            })
    return {
        "fd_sha256": sha256(raw),
        "inner_fv_bytes": len(inner),
        "ffs_module_count": len(modules),
        "pe_module_count": pe_count,
        "full_guid_hits": full_hits,
        "only_usbconfig_has_full_guid": (
            len(full_hits) == 1 and full_hits[0]["uses_start_guid"]),
        "note": "Four-byte GUID-fragment matches are not used because short fragments collide with unrelated PEs.",
    }


def _find_u64_hex(obj: Any, key_hint: str) -> int | None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key_hint in key.lower():
                if isinstance(value, int):
                    return value
                if isinstance(value, str):
                    try:
                        return int(value, 0)
                    except ValueError:
                        pass
        for value in obj.values():
            found = _find_u64_hex(value, key_hint)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for value in obj:
            found = _find_u64_hex(value, key_hint)
            if found is not None:
                return found
    return None


def _r264_nonce(summary: dict[str, Any]) -> int | None:
    raw = summary.get("cb_rebs", {}).get("status", {}).get("raw", "")
    match = re.search(r"nonce=([0-9a-fA-F]{16})", raw)
    return int(match.group(1), 16) if match else None


def build_report(fd_path: Path, r292_path: Path, archive: Path,
                 r264_path: Path) -> dict[str, Any]:
    r292 = load_json(r292_path)
    result_path = archive / "ondevice-r295b/r295b-ondevice-result.json"
    record_path = archive / "ondevice-r295b/r295b-record.bin"
    result = load_json(result_path)
    record_raw = record_path.read_bytes()
    record = usbdiag.parse_record(record_raw)
    r264 = load_json(r264_path)

    scan = scan_guid_in_a_main(fd_path)
    cb = record["callback"]
    phases = record["phases"]
    pre_slots = [phases[0]["event_ebs"], phases[0]["event_toggle"],
                 phases[0]["event_start"], phases[0]["event_timer"]]
    post_slots = [phases[1]["event_ebs"], phases[1]["event_toggle"],
                  phases[1]["event_start"], phases[1]["event_timer"]]
    callback_complete = bool(
        cb["state"] == usbdiag.CALLBACK_RETURNED and
        cb["enter_count"] == 1 and cb["return_count"] == 1 and
        (cb["flags"] & (usbdiag.CALLBACK_FLAG_IDENTITY_VERIFIED |
                        usbdiag.CALLBACK_FLAG_BEFORE_CAPTURED |
                        usbdiag.CALLBACK_FLAG_AFTER_CAPTURED)) ==
        (usbdiag.CALLBACK_FLAG_IDENTITY_VERIFIED |
         usbdiag.CALLBACK_FLAG_BEFORE_CAPTURED |
         usbdiag.CALLBACK_FLAG_AFTER_CAPTURED))
    r264_boot = int(r264.get("boot_id", 0))
    r295_boot = int(result.get("boot", {}).get("boot_id", 0))
    r295_nonce = int(record.get("boot_nonce", 0))
    r264_nonce = _r264_nonce(r264)
    usb_events = r292["usbconfig_binary"]["event_roles_from_exact_binary_disassembly"]
    ebs = r292["usbconfig_binary"]["ebs_callback_observed_code_facts"]

    report = {
        "schema": 1,
        "round": "R2.96",
        "scope": "offline audit of existing R2.92/R2.95b/R2.64 material; no device action",
        "inputs": {
            "a_main_fd": {"path": str(fd_path), "sha256": sha256(fd_path.read_bytes())},
            "r292_binary_audit": {"path": str(r292_path), "sha256": sha256(r292_path.read_bytes())},
            "r295b_result": {"path": str(result_path), "sha256": sha256(result_path.read_bytes())},
            "r295b_record": {"path": str(record_path), "sha256": sha256(record_raw)},
            "r264_observation": {"path": str(r264_path), "sha256": sha256(r264_path.read_bytes())},
        },
        "a_main_identity_scan": scan,
        "r295b_same_boot_record": {
            "boot_id": r295_boot,
            "boot_nonce": r295_nonce,
            "record_complete": bool(record.get("issues") == []),
            "callback_entered": cb["enter_count"] == 1,
            "callback_returned": cb["return_count"] == 1,
            "callback_complete": callback_complete,
            "event_slots_before": pre_slots,
            "event_slots_after": post_slots,
            "slots_cleared_bits": [pre_slots[i] != 0 and post_slots[i] == 0 for i in range(4)],
            "start_slot_before": pre_slots[2],
            "start_slot_after": post_slots[2],
        },
        "r292_static_disassembly": {
            "start_event": usb_events.get("0x114c0"),
            "ebs_callback_facts": ebs,
            "config_protocol_consumers_in_a_main_ffs": r292["usbconfig_binary"].get("config_protocol_consumers_in_a_main_ffs", []),
            "usb_npa_consumer_strings": r292["usbconfig_binary"].get("usb_npa_consumer_strings", []),
            "direct_verified_uefi_rpm_transport": r292["writer_attribution"].get("direct_verified_uefi_rpm_transport", []),
        },
        "cross_boot_check": {
            "r295b_boot_id": r295_boot,
            "r264_boot_id": r264_boot,
            "r295b_nonce": r295_nonce,
            "r264_nonce": r264_nonce,
            "same_boot": bool(r295_boot and r295_boot == r264_boot and
                              r295_nonce and r295_nonce == r264_nonce),
            "note": "R2.64 REBS/NPA/AP observations are not combined with R2.95b USB observations.",
        },
        "decisions": {
            "start_slot_nonzero_is_live_event": "unknown",
            "start_event_signaled_by_usbconfig_ebs": False,
            "known_start_event_producer_in_a_main_pe_set": "not_found_statically",
            "usb_software_state_observation": "present_in_R2.95b",
            "usb_driver_stack_detached": "unknown",
            "npa_pending_or_waiter_after_ebs_for_r295b": "unknown",
            "ap_fifo_unique_writer": "unknown",
            "remote_cleanup_complete": "unknown",
            "r3_or_production_authorized": False,
        },
        "interpretation": [
            "A non-zero UsbConfigDxe start-event field at post-EBS is a raw data observation, not proof that the event is still active or callable.",
            "The EBS callback returned once and zeroed three of four static slots; the start slot remained non-zero, matching the audited callback's lack of CloseEvent for that slot.",
            "No full start-GUID occurrence was found outside UsbConfigDxe among A-main PE modules. This is static evidence only and does not exclude dynamic or opaque event-group producers.",
            "R2.95b did not capture NPA/Glink event state; R2.64 has REBS/RAD data under a different boot_id and nonce, so it cannot prove NPA drain or AP-index state for the R2.95b boot.",
        ],
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fd", type=Path, default=DEFAULT_A_FD)
    parser.add_argument("--r292-audit", type=Path, default=DEFAULT_R292)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--r264-summary", type=Path, default=DEFAULT_R264)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = build_report(args.fd, args.r292_audit, args.archive, args.r264_summary)
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())