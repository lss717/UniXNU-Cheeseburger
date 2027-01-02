#!/usr/bin/env python3
"""R2.120 offline Cheeseburger local-quiescence design and validator.

This module is deliberately offline. It audits the sagit 64-byte stop and
40-byte cold handoff dependencies, defines a separate Cheeseburger A/B/C
evidence model, and validates candidates without authorizing VERSION, OPEN,
resources, R3, or any production RPM access.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import cheeseburger_rpm_r2113_tx_path as tx_path  # noqa: E402
import cheeseburger_rpm_r2117_local_handoff as local  # noqa: E402
import cheeseburger_rpm_r2119_decision as r2119  # noqa: E402

SCHEMA = 1
ROUND = "R2.120"
RECORD_FAMILY = "cheeseburger-local-quiescence-v1"
RECORD_MAGIC = 0x31514C43  # "CLQ1" little-endian
RECORD_BYTES = 640
RECORD_HEADER_BYTES = 0x60
MAX_RX_PREFIX_BYTES = 256

EXPECTED_GLINK_PE_SHA256 = tx_path.PE_SHA256
EXPECTED_NPA_PE_SHA256 = local.NPA_FIXED_PE_SHA256
EXPECTED_USB_PE_SHA256 = local.USB_FIXED_PE_SHA256
EXPECTED_AP_LAYOUT = {
    "tx_offset": 0x200,
    "tx_length": 0x6F8,
    "rx_offset": 0x900,
    "rx_length": 0x6F8,
}

DEFAULT_RUN = ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102"
DEFAULT_R2118 = ROOT / "tools/rpm-trace-probe/uefi-rpm-r2118-handoff-evidence-20270102.json"
DEFAULT_R2119 = ROOT / "tools/rpm-trace-probe/uefi-rpm-r2119-version-decision-20270102.json"
DEFAULT_SAGIT = ROOT.parent / "img/ab-runs/r283-ios-sagit-audit-20270101/ios_sagit"

DECISION_CLASSES = ("falsified", "insufficient_evidence", "ready_for_human_review")

# Design-only fixed binary field budget. It is not a 40-byte cold record, not
# a 64-byte USB FirmwareStop, and not a REBS event. Offsets are bytes.
RECORD_FIELDS: tuple[tuple[str, int, int], ...] = (
    ("magic", 0x000, 4), ("version", 0x004, 2),
    ("header_size", 0x006, 2), ("total_size", 0x008, 4),
    ("flags", 0x00C, 4), ("first_failure", 0x010, 4),
    ("source_mask", 0x014, 4), ("boot_nonce", 0x018, 8),
    ("boot_id", 0x020, 8), ("attempt", 0x028, 4),
    ("ebs_status", 0x02C, 4), ("a_tick", 0x030, 8),
    ("b_tick", 0x038, 8), ("c_tick", 0x040, 8),
    ("protocol_handle_count", 0x048, 2),
    ("unique_interface_count", 0x04A, 2),
    ("glink_image_size", 0x04C, 4), ("a_flags", 0x050, 4),
    ("b_flags", 0x054, 4), ("c_flags", 0x058, 4),
    ("reserved0", 0x05C, 4),
    ("glink_runtime_instance_sha256", 0x060, 32),
    ("glink_interface_sha256", 0x080, 32),
    ("npa_runtime_instance_sha256", 0x0A0, 32),
    ("usb_image_sha256", 0x0C0, 32),
    ("toc_sha256", 0x0E0, 32),
    ("toc_second_sha256", 0x100, 32),
    ("tx_offset", 0x120, 4), ("tx_length", 0x124, 4),
    ("rx_offset", 0x128, 4), ("rx_length", 0x12C, 4),
    ("tx_read_first", 0x130, 4), ("tx_write_first", 0x134, 4),
    ("rx_read_first", 0x138, 4), ("rx_write_first", 0x13C, 4),
    ("tx_read_second", 0x140, 4), ("tx_write_second", 0x144, 4),
    ("rx_read_second", 0x148, 4), ("rx_write_second", 0x14C, 4),
    ("local_write_ops", 0x150, 4), ("rx_prefix_length", 0x154, 4),
    ("rx_prefix_sha256", 0x158, 32), ("rx_prefix", 0x178, 256),
    ("crc32", 0x278, 4), ("reserved_tail", 0x27C, 4),
)

CAVEATS = (
    "A stable snapshot or zero indices do not prove global AP FIFO exclusivity.",
    "A/B boundaries and C values do not prove remote reset, peer completion, or ACK success.",
    "A normal remote VERSION request is not a VERSION_ACK and does not prove freshness.",
    "One protocol interface, even with multiple handles, is not one AP FIFO writer.",
    "Caller-provided predecessor/writer/stop booleans are ignored as evidence.",
    "The offline validator cannot prove that firmware stopped every producer.",
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_hex_digest(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        ch in "0123456789abcdefABCDEF" for ch in value)


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_u64(value: Any) -> bool:
    return _is_int(value) and 0 <= value <= 0xFFFFFFFFFFFFFFFF


def _valid_layout(layout: Any) -> bool:
    return isinstance(layout, dict) and all(
        _is_int(layout.get(key)) and layout.get(key) == expected
        for key, expected in EXPECTED_AP_LAYOUT.items())


def _valid_index(value: Any, length: int) -> bool:
    return _is_int(value) and 0 <= value < length and (value & 7) == 0


def record_capacity() -> dict[str, Any]:
    fields = [
        {"name": name, "offset": offset, "bytes": size}
        for name, offset, size in RECORD_FIELDS
    ]
    covered = bytearray(RECORD_BYTES)
    overlaps: list[str] = []
    for name, offset, size in RECORD_FIELDS:
        if offset < 0 or size < 0 or offset + size > RECORD_BYTES:
            overlaps.append(f"out_of_bounds:{name}")
            continue
        for cursor in range(offset, offset + size):
            if covered[cursor]:
                overlaps.append(f"overlap:{name}@0x{cursor:x}")
                break
            covered[cursor] = 1
    gaps = [i for i, value in enumerate(covered) if not value]
    return {
        "design_only": True,
        "property": "unixnu,rpm-local-quiescence-v1",
        "magic": "CLQ1",
        "bytes": RECORD_BYTES,
        "header_bytes": RECORD_HEADER_BYTES,
        "rx_prefix_capacity_bytes": MAX_RX_PREFIX_BYTES,
        "rx_prefix_frame_capacity": MAX_RX_PREFIX_BYTES // 8,
        "toc_digest_capacity": 2,
        "ap_index_words": 8,
        "fields": fields,
        "overlaps": overlaps,
        "gaps": gaps,
        "adt_property_overhead_estimate": 36 + len("unixnu,rpm-local-quiescence-v1") + 1,
        "adt_value_plus_property_header_and_name_bytes": 36 + len("unixnu,rpm-local-quiescence-v1") + 1 + RECORD_BYTES,
        "not_rebs_slot": True,
        "not_sagit_40b_or_64b": True,
        "requires_new_adt_placeholder": True,
        "boot_arg_plan": "require existing exact cb-rebs=1 + cb-rpm-desc=1; add no new boot token; cb-rebs=1 alone does not enter the C path",
    }


def builder_candidate_from_r2112(manifest: dict[str, Any]) -> dict[str, Any]:
    """Convert the real R2.112 manifest to a deliberately incomplete candidate."""
    b = manifest.get("binding") or {}
    source = manifest.get("source_integrity") or {}
    samples = (manifest.get("local_queue") or {}).get("samples") or []
    sample = next((s for s in samples if s.get("phase_name") == "prelocal"), samples[-1] if samples else {})
    indices = sample.get("indices") or {}
    second = sample.get("indices_second_read") or {}
    return {
        "schema": 1,
        "record_kind": RECORD_FAMILY,
        "source": {
            "kind": "captured_same_boot",
            "capture_id": "R2.112-return-w0",
            "raw_evidence_sha256": source.get("raw_sha256"),
            "raw_evidence_bytes": source.get("raw_bytes"),
            "capture_note": "actual R2.112 artifacts; no cross-boot fields added",
        },
        "binding": {
            "boot_id": b.get("boot_id"),
            "boot_nonce": b.get("boot_nonce"),
            "attempt": b.get("attempt"),
        },
        "points": {
            "a": {
                "present": False,
                "reason": "R2.112 has no pre-EBS protocol-interface identity record",
            },
            "b": {
                "present": False,
                "reason": "R2.112 has no post-EBS copy-only handoff boundary record",
            },
            "c": {
                "present": bool(sample),
                "boot_nonce": sample.get("nonce"),
                "attempt": b.get("attempt"),
                "tick": None,
                "tick_note": "per-phase boot tick was not captured",
                "local_write_ops": sample.get("local_ops"),
                "toc": {
                    "observed": sample.get("toc_rc") == 0,
                    "valid": sample.get("valid") is True,
                    "stable": None,
                    "digest_sha256": None,
                    "second_digest_sha256": None,
                    "layout": {
                        "tx_offset": sample.get("tx_offset"),
                        "tx_length": sample.get("tx_bytes"),
                        "rx_offset": sample.get("rx_offset"),
                        "rx_length": sample.get("rx_bytes"),
                    },
                },
                "indices": {
                    "tx_read": indices.get("tx_read"),
                    "tx_write": indices.get("tx_write"),
                    "rx_read": indices.get("rx_read"),
                    "rx_write": indices.get("rx_write"),
                    "tx_read2": second.get("tx_read"),
                    "tx_write2": second.get("tx_write"),
                    "rx_read2": second.get("rx_read"),
                    "rx_write2": second.get("rx_write"),
                },
                "rx_prefix": {
                    "observed": False,
                    "reason": "R2.112 contains indices only, not RX bytes",
                },
            },
        },
    }


def synthetic_positive_candidate() -> dict[str, Any]:
    toc_digest = sha256(b"R2.120 synthetic TOC fixture; not captured hardware data")
    return {
        "schema": 1,
        "record_kind": RECORD_FAMILY,
        "source": {
            "kind": "synthetic_only",
            "capture_id": "offline-synthetic-r2120",
            "raw_evidence_sha256": None,
        },
        "binding": {
            "boot_id": 0x12345678,
            "boot_nonce": 0x1122334455667788,
            "attempt": 1,
        },
        "points": {
            "a": {
                "present": True, "boot_nonce": 0x1122334455667788,
                "attempt": 1, "tick": 100,
                "glink_fixed_sha256": EXPECTED_GLINK_PE_SHA256,
                "glink_runtime_instance_sha256": sha256(b"synthetic-glink-instance"),
                "glink_interface_sha256": sha256(b"synthetic-glink-interface"),
                "npa_runtime_instance_sha256": sha256(b"synthetic-npa-instance"),
                "usb_image_sha256": EXPECTED_USB_PE_SHA256,
                "protocol_handle_count": 2,
                "unique_interface_count": 1,
                "glink_image_size": 0xC000,
                "ap_indices": "unavailable_no_verified_pre_ebs_mapping",
            },
            "b": {
                "present": True, "boot_nonce": 0x1122334455667788,
                "attempt": 1, "tick": 200,
                "ebs_return_status": 0,
                "boundary": "post_ebs_preallocated_copy",
                "boot_services_calls": 0,
                "freed_object_reads": 0,
                "ap_indices": "unavailable_no_pre_ebs_mapping_retained",
            },
            "c": {
                "present": True, "boot_nonce": 0x1122334455667788,
                "attempt": 1, "tick": 300,
                "local_write_ops": 0,
                "toc": {
                    "observed": True, "valid": True, "stable": True,
                    "digest_sha256": toc_digest,
                    "second_digest_sha256": toc_digest,
                    "layout": dict(EXPECTED_AP_LAYOUT),
                },
                "indices": {
                    "tx_read": 0, "tx_write": 0,
                    "rx_read": 0, "rx_write": 0,
                    "tx_read2": 0, "tx_write2": 0,
                    "rx_read2": 0, "rx_write2": 0,
                },
                "rx_prefix": {
                    "observed": True, "truncated": False,
                    "bytes_hex": "",
                    "sha256": sha256(b""),
                },
                "ap_indices_scope": "xnu_prelocal_verified_readonly_map",
            },
        },
        "claims": {
            "predecessor_exit_claim": False,
            "unique_writer_claim": False,
            "producer_stop_claim": False,
        },
    }


def audit_format_dependencies(sagit_root: Path | None = DEFAULT_SAGIT) -> dict[str, Any]:
    fw = ROOT / "drivers/CheeseburgerUsb/native/USBFirmware.h"
    usb_diag = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmUsbDiag.h"
    db = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
    ev = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidence.h"
    fw_text = fw.read_text(encoding="utf-8", errors="replace")
    diag_text = usb_diag.read_text(encoding="utf-8", errors="replace")
    db_text = db.read_text(encoding="utf-8", errors="replace")
    ev_text = ev.read_text(encoding="utf-8", errors="replace")

    property_refs: list[str] = []
    for path in (ROOT / "drivers").rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {".c", ".cc", ".cpp", ".h", ".hpp"}:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if "FirmwareStopProperty" in line and not stripped.startswith(("//", "*")):
                property_refs.append(f"{path.relative_to(ROOT).as_posix()}:{number}")
    production_writer_refs = [
        ref for ref in property_refs
        if not ref.startswith("drivers/CheeseburgerUsb/native/USBFirmware.h:")
    ]

    sagit: dict[str, Any] = {
        "root": str(sagit_root) if sagit_root else None,
        "available": False,
        "references": {},
        "required_tokens_found": {},
    }
    if sagit_root and sagit_root.is_dir():
        refs = {
            "usb_firmware_abi": sagit_root / "drivers/usb/QcomUSB/USBFirmware.h",
            "usb_stop_producer": sagit_root / "boot/bridge/handoff/usb_firmware_stop.h",
            "usb_rpm_bridge": sagit_root / "boot/bridge/handoff/usb_rpm.cpp",
            "rpm_cold": sagit_root / "boot/bridge/firmware/firmware_rpm_cold.h",
            "rpm_transport": sagit_root / "drivers/power/QcomRPM/RPMTransport.h",
        }
        tokens = {
            "usb_firmware_abi": ["FirmwareStopProperty", "struct FirmwareStop", "sizeof(FirmwareStop)==64", "Required=7"],
            "usb_stop_producer": ["USB::FirmwareStop", "CloseEvent", "DisconnectController", "stopController", "FirmwareStop::Required"],
            "usb_rpm_bridge": ["requests.finish()", "USB::FirmwareStopProperty", "cold.finish(stop)", "nextMessageID()"],
            "rpm_cold": ["RPMTransportCold", "nextMessageID", "tocUnchanged", "txLength", "finish(const USB::FirmwareStop"],
            "rpm_transport": ["initializeCold", "nextMessageID", "ProducerStopped", "VERSION"],
        }
        for key, path in refs.items():
            text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
            found = [token for token in tokens[key] if token in text]
            sagit["references"][key] = {
                "path": str(path),
                "present": path.is_file(),
                "bytes": path.stat().st_size if path.is_file() else None,
                "sha256": sha256(path.read_bytes()) if path.is_file() else None,
                "tokens": tokens[key],
                "found": found,
                "missing": [token for token in tokens[key] if token not in found],
            }
            sagit["required_tokens_found"][key] = len(found) == len(tokens[key])
        sagit["available"] = all(item["present"] for item in sagit["references"].values())

    return {
        "main": {
            "firmware_stop_abi_defined_size_64": (
                "struct FirmwareStop" in fw_text and
                "sizeof(FirmwareStop)==64" in fw_text),
            "firmware_stop_property_defined": "FirmwareStopProperty" in fw_text,
            "firmware_stop_property_reference_sites": property_refs,
            "firmware_stop_production_writer_sites": production_writer_refs,
            "local_firmware_stop_producer_exists": bool(production_writer_refs),
            "rpm_transport_cold_struct_in_drivers": any(
                "struct RPMTransportCold" in p.read_text(encoding="utf-8", errors="ignore")
                for p in (ROOT / "drivers").rglob("*.h")),
            "rpm_usb_diag_is_not_firmware_stop": "NOT USB::FirmwareStop" in diag_text,
            "darwinboot_forces_usbdiag_handoff_record_zero": (
                "Record->Trailer.HandoffRecordValid = 0u;" in db_text and
                "RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY" in db_text),
            "rpm_handoff_evidence_is_256b_not_40_or_64": (
                "RPM_HANDOFF_EVIDENCE_SIZE           256u" in ev_text and
                "not the 40-byte RPMTransportCold" in ev_text and
                "64-byte USB FirmwareStop" in ev_text),
            "rpm_handoff_evidence_unknown_mask": 0x7F,
        },
        "sagit_reference": sagit,
        "conclusion": {
            "sagit_64b_is_board_specific_stop_contract": True,
            "sagit_40b_is_cold_transport_contract": True,
            "main_has_local_64b_stop_producer": bool(production_writer_refs),
            "main_has_local_40b_cold_producer": False,
            "cannot_relabel_cbhev_or_usbdiag_as_stop": True,
        },
    }


def _parse_prefix(prefix: dict[str, Any], expected_bytes: int | None,
                  issues: list[dict[str, Any]], scope: str) -> dict[str, Any]:
    result = {
        "observed": False, "bytes": None, "frame_count": None,
        "normal_remote_version_requests": None,
        "prequeued_version_ack": None,
    }
    if not isinstance(prefix, dict) or prefix.get("observed") is not True:
        issues.append({
            "severity": "insufficient_evidence", "code": "rx_prefix_not_observed",
            "scope": scope, "detail": "missing prefix is not an observed empty prefix",
        })
        return result
    result["observed"] = True
    if prefix.get("truncated") is True:
        issues.append({
            "severity": "insufficient_evidence", "code": "rx_prefix_truncated",
            "scope": scope, "detail": "captured prefix was truncated",
        })
    raw_hex = prefix.get("bytes_hex")
    if not isinstance(raw_hex, str):
        issues.append({
            "severity": "insufficient_evidence", "code": "rx_prefix_bytes_missing",
            "scope": scope, "detail": "prefix bytes were not supplied",
        })
        return result
    try:
        data = bytes.fromhex(raw_hex)
    except ValueError:
        issues.append({
            "severity": "falsified", "code": "rx_prefix_malformed_hex",
            "scope": scope, "detail": "prefix is not valid hexadecimal",
        })
        return result
    result["bytes"] = len(data)
    result["frame_count"] = len(data) // 8
    digest = prefix.get("sha256")
    if not _is_hex_digest(digest):
        issues.append({
            "severity": "insufficient_evidence", "code": "rx_prefix_digest_missing",
            "scope": scope, "detail": "prefix digest not supplied",
        })
    elif digest.lower() != sha256(data):
        issues.append({
            "severity": "falsified", "code": "rx_prefix_digest_mismatch",
            "scope": scope, "detail": "prefix bytes do not match their digest",
        })
    if len(data) > MAX_RX_PREFIX_BYTES or (len(data) % 8) != 0:
        issues.append({
            "severity": "falsified", "code": "rx_prefix_invalid_size",
            "scope": scope,
            "detail": f"prefix length {len(data)} is not a valid <=256-byte frame multiple",
        })
    if expected_bytes is not None and len(data) != expected_bytes:
        issues.append({
            "severity": "insufficient_evidence", "code": "rx_prefix_length_mismatch",
            "scope": scope,
            "detail": f"prefix has {len(data)} bytes but RX indices say {expected_bytes}",
        })
    requests = 0
    acks = 0
    for offset in range(0, len(data) - 7, 8):
        word0, word1 = struct.unpack_from("<II", data, offset)
        version = word0 >> 16
        command = word0 & 0xFFFF
        if version != 1 or (command == 1 and word1 != 0):
            issues.append({
                "severity": "falsified", "code": "rx_prefix_invalid_version_frame",
                "scope": scope,
                "detail": f"offset {offset}: version={version} command={command} arg=0x{word1:x}",
            })
            continue
        if command == 0:
            requests += 1
        elif command == 1:
            acks += 1
            issues.append({
                "severity": "falsified", "code": "prequeued_version_ack",
                "scope": scope,
                "detail": f"offset {offset}: VERSION_ACK already queued before local VERSION",
            })
        else:
            issues.append({
                "severity": "falsified", "code": "rx_prefix_unexpected_frame",
                "scope": scope,
                "detail": f"offset {offset}: command {command} is not a VERSION request/ACK",
            })
    result["normal_remote_version_requests"] = requests
    result["prequeued_version_ack"] = acks > 0
    return result


def assess_candidate(candidate: dict[str, Any] | None) -> dict[str, Any]:
    """Classify an A/B/C candidate; never authorizes any RPM operation."""
    issues: list[dict[str, Any]] = []
    if not isinstance(candidate, dict):
        issues.append({"severity": "insufficient_evidence", "code": "candidate_missing",
                       "scope": "candidate", "detail": "no candidate supplied"})
        candidate = {}

    source = candidate.get("source") or {}
    source_kind = source.get("kind")
    captured = source_kind == "captured_same_boot"
    synthetic = source_kind == "synthetic_only"
    if not (captured or synthetic):
        issues.append({"severity": "insufficient_evidence", "code": "source_kind_unknown",
                       "scope": "source", "detail": str(source_kind)})
    if captured:
        if not isinstance(source.get("capture_id"), str) or not source.get("capture_id"):
            issues.append({"severity": "insufficient_evidence", "code": "capture_id_missing",
                           "scope": "source", "detail": "captured candidate lacks capture id"})
        if not _is_hex_digest(source.get("raw_evidence_sha256")):
            issues.append({"severity": "insufficient_evidence", "code": "raw_evidence_digest_missing",
                           "scope": "source", "detail": "captured candidate lacks SHA-256 of raw evidence"})

    binding = candidate.get("binding") or {}
    boot_nonce = binding.get("boot_nonce")
    attempt = binding.get("attempt")
    boot_id = binding.get("boot_id")
    if not _is_u64(boot_nonce) or boot_nonce == 0:
        issues.append({"severity": "insufficient_evidence", "code": "boot_nonce_missing",
                       "scope": "binding", "detail": "boot nonce must be nonzero u64"})
    if not _is_int(attempt) or attempt <= 0:
        issues.append({"severity": "insufficient_evidence", "code": "attempt_missing",
                       "scope": "binding", "detail": "attempt must be positive"})
    if boot_id is not None and (not _is_int(boot_id) or boot_id <= 0):
        issues.append({"severity": "insufficient_evidence", "code": "boot_id_invalid",
                       "scope": "binding", "detail": "boot_id must be absent or positive"})

    points = candidate.get("points") if isinstance(candidate.get("points"), dict) else {}
    p = {name: points.get(name) for name in ("a", "b", "c")}
    ticks: dict[str, int | None] = {}
    for name, point in p.items():
        if not isinstance(point, dict) or point.get("present") is not True:
            issues.append({"severity": "insufficient_evidence", "code": f"point_{name}_missing",
                           "scope": f"point_{name}", "detail": "boundary point was not captured"})
            ticks[name] = None
            continue
        if point.get("boot_nonce") != boot_nonce:
            issues.append({"severity": "falsified", "code": f"{name}_boot_nonce_mismatch",
                           "scope": f"point_{name}", "detail": "point is from another boot"})
        if point.get("attempt") != attempt:
            issues.append({"severity": "falsified", "code": f"{name}_attempt_mismatch",
                           "scope": f"point_{name}", "detail": "point is from another attempt"})
        tick = point.get("tick")
        ticks[name] = tick if _is_int(tick) and tick > 0 else None
        if ticks[name] is None:
            issues.append({"severity": "insufficient_evidence", "code": f"{name}_tick_missing",
                           "scope": f"point_{name}", "detail": "positive monotonic tick is required"})
    if all(ticks[name] is not None for name in ticks):
        if not (ticks["a"] < ticks["b"] < ticks["c"]):
            issues.append({"severity": "falsified", "code": "point_order_invalid",
                           "scope": "timeline", "detail": f"A={ticks['a']} B={ticks['b']} C={ticks['c']}"})

    a = p.get("a") if isinstance(p.get("a"), dict) else {}
    if a.get("present") is True:
        if a.get("glink_fixed_sha256") != EXPECTED_GLINK_PE_SHA256:
            issues.append({"severity": "falsified", "code": "glink_fixed_pe_mismatch",
                           "scope": "point_a", "detail": "not the reviewed fixed GlinkDxe PE"})
        if a.get("usb_image_sha256") != EXPECTED_USB_PE_SHA256:
            issues.append({"severity": "falsified", "code": "usb_image_identity_mismatch",
                           "scope": "point_a", "detail": "USBConfigDxe image hash mismatch"})
        for field in ("glink_runtime_instance_sha256", "glink_interface_sha256",
                      "npa_runtime_instance_sha256"):
            if not _is_hex_digest(a.get(field)):
                issues.append({"severity": "insufficient_evidence", "code": f"{field}_missing",
                               "scope": "point_a", "detail": "runtime identity digest missing"})
        handles = a.get("protocol_handle_count")
        unique = a.get("unique_interface_count")
        if not _is_int(handles) or handles <= 0:
            issues.append({"severity": "insufficient_evidence", "code": "protocol_handles_missing",
                           "scope": "point_a", "detail": "protocol handle count is not positive"})
        elif unique != 1:
            issues.append({"severity": "falsified", "code": "protocol_interface_not_unique",
                           "scope": "point_a", "detail": f"unique interface count={unique}"})
        if a.get("glink_image_size") != 0xC000:
            issues.append({"severity": "falsified" if a.get("glink_image_size") is not None
                           else "insufficient_evidence", "code": "glink_image_size_invalid",
                           "scope": "point_a", "detail": "expected loaded range size 0xc000"})

    b = p.get("b") if isinstance(p.get("b"), dict) else {}
    if b.get("present") is True:
        if b.get("ebs_return_status") != 0:
            issues.append({"severity": "falsified", "code": "ebs_success_not_observed",
                           "scope": "point_b", "detail": f"status={b.get('ebs_return_status')}"})
        boundary = b.get("boundary")
        if boundary is None:
            issues.append({"severity": "insufficient_evidence", "code": "post_ebs_boundary_missing",
                           "scope": "point_b", "detail": "copy-only boundary not declared"})
        elif boundary != "post_ebs_preallocated_copy":
            issues.append({"severity": "falsified", "code": "post_ebs_boundary_invalid",
                           "scope": "point_b", "detail": str(boundary)})
        for field in ("boot_services_calls", "freed_object_reads"):
            value = b.get(field)
            if value is None:
                issues.append({"severity": "insufficient_evidence", "code": f"{field}_missing",
                               "scope": "point_b", "detail": "post-EBS accesses were not bounded"})
            elif value != 0:
                issues.append({"severity": "falsified", "code": f"{field}_nonzero",
                               "scope": "point_b", "detail": f"{field}={value}"})

    prefix_view: dict[str, Any] = {}
    c = p.get("c") if isinstance(p.get("c"), dict) else {}
    if c.get("present") is True:
        local_ops = c.get("local_write_ops")
        if local_ops is None:
            issues.append({"severity": "insufficient_evidence", "code": "local_write_ops_missing",
                           "scope": "point_c", "detail": "C point must carry local operation count"})
        elif local_ops != 0:
            issues.append({"severity": "falsified", "code": "local_write_ops_nonzero",
                           "scope": "point_c", "detail": f"local_write_ops={local_ops} before gate"})

        toc = c.get("toc") if isinstance(c.get("toc"), dict) else {}
        if toc.get("observed") is not True:
            issues.append({"severity": "insufficient_evidence", "code": "toc_not_observed",
                           "scope": "point_c", "detail": "TOC observation missing"})
        else:
            if toc.get("valid") is not True:
                issues.append({"severity": "falsified", "code": "toc_invalid",
                               "scope": "point_c", "detail": "TOC layout validation failed"})
            if not _valid_layout(toc.get("layout")):
                issues.append({"severity": "falsified", "code": "toc_layout_mismatch_pvt1",
                               "scope": "point_c", "detail": "layout differs from verified PVT1"})
            digest1 = toc.get("digest_sha256")
            digest2 = toc.get("second_digest_sha256")
            if not _is_hex_digest(digest1) or not _is_hex_digest(digest2):
                issues.append({"severity": "insufficient_evidence", "code": "toc_digest_missing",
                               "scope": "point_c", "detail": "two TOC digests are required"})
            elif digest1.lower() != digest2.lower():
                issues.append({"severity": "falsified", "code": "toc_changed_during_sample",
                               "scope": "point_c", "detail": "TOC digests disagree"})
            if toc.get("stable") is not True:
                issues.append({"severity": "insufficient_evidence", "code": "toc_stability_missing",
                               "scope": "point_c", "detail": "TOC stability was not established"})

        indices = c.get("indices") if isinstance(c.get("indices"), dict) else {}
        keys = ("tx_read", "tx_write", "rx_read", "rx_write",
                "tx_read2", "tx_write2", "rx_read2", "rx_write2")
        missing = [key for key in keys if not _is_int(indices.get(key))]
        if missing:
            issues.append({"severity": "insufficient_evidence", "code": "ap_indices_missing",
                           "scope": "point_c", "detail": ",".join(missing)})
        else:
            tx_len = EXPECTED_AP_LAYOUT["tx_length"]
            rx_len = EXPECTED_AP_LAYOUT["rx_length"]
            invalid = [key for key in keys[:4] if not _valid_index(indices[key], tx_len if key.startswith("tx") else rx_len)]
            invalid += [key for key in keys[4:] if not _valid_index(indices[key], tx_len if key.startswith("tx") else rx_len)]
            if invalid:
                issues.append({"severity": "falsified", "code": "ap_index_out_of_bounds_or_unaligned",
                               "scope": "point_c", "detail": ",".join(invalid)})
            else:
                ap_changed = (indices["tx_write"] != indices["tx_write2"] or
                              indices["rx_read"] != indices["rx_read2"])
                peer_changed = (indices["tx_read"] != indices["tx_read2"] or
                                indices["rx_write"] != indices["rx_write2"])
                if ap_changed:
                    issues.append({"severity": "falsified", "code": "ap_owned_index_changed_without_local_ops",
                                   "scope": "point_c", "detail": "TX write or RX read changed during pre-write sample"})
                if peer_changed:
                    issues.append({"severity": "insufficient_evidence", "code": "peer_owned_index_changed_during_sample",
                                   "scope": "point_c", "detail": "remote-owned movement makes prefix snapshot non-atomic"})
                tx_pending = (indices["tx_write"] - indices["tx_read"]) % tx_len
                if tx_pending != 0:
                    issues.append({"severity": "falsified", "code": "preexisting_tx_pending",
                                   "scope": "point_c", "detail": f"{tx_pending} bytes queued before first local write"})
                rx_queued = (indices["rx_write"] - indices["rx_read"]) % rx_len
                if rx_queued > MAX_RX_PREFIX_BYTES:
                    issues.append({"severity": "insufficient_evidence", "code": "rx_queue_exceeds_capture_capacity",
                                   "scope": "point_c", "detail": f"{rx_queued} bytes > {MAX_RX_PREFIX_BYTES}"})
                else:
                    prefix_view = _parse_prefix(c.get("rx_prefix"), rx_queued, issues, "point_c")
                    prefix_view["expected_bytes_from_indices"] = rx_queued

    claims = candidate.get("claims")
    ignored_claims = copy.deepcopy(claims) if isinstance(claims, dict) else None
    for issue in issues:
        if issue["severity"] not in {"falsified", "insufficient_evidence"}:
            issue["severity"] = "insufficient_evidence"
    falsified = [i for i in issues if i["severity"] == "falsified"]
    insufficient = [i for i in issues if i["severity"] == "insufficient_evidence"]
    classification = ("falsified" if falsified else
                      "insufficient_evidence" if insufficient else
                      "ready_for_human_review")

    return {
        "schema": 1,
        "classification": classification,
        "decision_classes": list(DECISION_CLASSES),
        "evidence_origin": source_kind,
        "captured_same_boot": captured,
        "synthetic_only": synthetic,
        "captured_material_ready_for_human_review": bool(
            classification == "ready_for_human_review" and captured),
        "synthetic_prototype_only": bool(synthetic),
        "synthetic_prototype_ready_for_review": bool(
            classification == "ready_for_human_review" and synthetic),
        "send_authorized": False,
        "version_send_authorized": False,
        "production_gate_changed": False,
        "r3_authorized": False,
        "writer_exclusivity_proven": False,
        "remote_cleanup_proven": False,
        "peer_ack_proven": False,
        "normal_remote_version_requests": prefix_view.get("normal_remote_version_requests"),
        "prequeued_version_ack": prefix_view.get("prequeued_version_ack"),
        "issues": issues,
        "blockers": [i["code"] for i in issues],
        "falsifiers": [i["code"] for i in falsified],
        "insufficient": [i["code"] for i in insufficient],
        "ignored_caller_claims": ignored_claims,
        "caveats": list(CAVEATS),
    }


def _line_of(path: Path, needle: str) -> int | None:
    if not path.is_file():
        return None
    for number, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        if needle in line:
            return number
    return None


def responsibility_audit(manifest: dict[str, Any]) -> dict[str, Any]:
    native = ROOT / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp"
    shared = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h"
    owner = ROOT / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h"
    darwin = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
    b = manifest.get("binding") or {}
    timeline = manifest.get("timeline") or {}
    lq = manifest.get("local_queue") or {}
    return {
        "last_send": {
            "fixed_pe_sha256": EXPECTED_GLINK_PE_SHA256,
            "reviewed_r2113_r2114_local_publish_point": "0x4ec0 str w17,[x11,#4] TX write index",
            "scope": "normal fixed-PE control flow only; local index store, not peer receipt or remote cleanup",
            "r2112_return_w0": timeline.get("return_w0"),
            "r2112_callback_order": (timeline.get("order_diagnostics") or {}).get("ordered"),
        },
        "stop_new_requests": {
            "positive_main_mechanism_observed": False,
            "EBS_success_is_equivalent": False,
            "reason": "EBS stops UEFI Boot Services, but no local evidence gates Npa/Glink/Clock/Pmic/USB ingress or proves all callers stopped",
            "possible_writer_classes": ["NpaDxe", "GlinkDxe", "UsbConfigDxe", "ClockDxe", "PmicDxe"],
            "writer_class_caveat": "possible classes are not observed active writers and not a stop proof",
        },
        "drain": {
            "positive_proof_observed": False,
            "reason": "no local drain/finish record; NPA callback return, Glink W0=0, and later four-zero samples do not prove queue drain",
            "r2112_local_queue_fence": lq.get("handoff_fence"),
        },
        "efi_exit": {
            "observed_in_r2112": bool(b.get("valid")),
            "source": f"drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c:{_line_of(darwin, 'ExitBootServices (mImage, Key)')}",
            "meaning": "local ExitBootServices returned success; post-EBS copies avoid Boot Services; not a producer-stop or remote-reset proof",
        },
        "xnu_unique_write_entry": {
            "process_local_arbiter": "gRpmSessionArbiter / gRpmSessionSlot / gRpmSharedEntry",
            "references": {
                "arbiter": f"drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp:{_line_of(native, 'static rpmarbiter::RpmSessionArbiter gRpmSessionArbiter')}",
                "shared_entry": f"drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp:{_line_of(native, 'static rpmshared::RpmSharedEntry gRpmSharedEntry')}",
                "production_handshake": f"drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp:{_line_of(native, 'static void w1RpmA2b24HandshakeOnce')}",
                "production_send_guard": f"drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h:{_line_of(owner, 'bool resourceSubmitEnabled() const')}",
                "submit_guard": f"drivers/CheeseburgerInput/CheeseburgerRpmSharedEntryCore.h:{_line_of(shared, 'session_->resourceSubmitEnabled()')}",
            },
            "default_production_backend_enabled": False,
            "scope": "one XNU in-process arbiter; does not exclude firmware/TZ/other cores and does not itself prove AP FIFO exclusivity",
        },
        "stop_serialization_intervention_design": {
            "implemented": False,
            "hardware_intervention": False,
            "minimum_required_order": [
                "prove or install one common upstream ingress stop used by Npa/Clock/Pmic/USB",
                "drain or explicitly mark Npa pending work and Glink local TX queue; never clear indices",
                "close the local TX publication gate and wait for every already-started call to return",
                "write the CRC-protected local record only after the ingress gate is closed; preserve pending/unknown on failure",
            ],
            "current_blocker": "GlinkDxe's local publish and Npa's callers are in fixed vendor PEs; no supported ingress-stop protocol or exact source is available, so a passive record cannot honestly claim producer stop",
            "safety_rule": "if any queue/disposition is unknown, publish failure/unknown and do not authorize VERSION",
        },
    }


def local_semantics() -> dict[str, Any]:
    return {
        "record_family": RECORD_FAMILY,
        "sagit_gate_unchanged": True,
        "independent_local_abi": True,
        "point_policy": {
            "A_pre_ebs": {
                "safe": ["verified Glink/NPA/USBConfig image identity", "protocol handle/interface enumeration", "attempt marker", "pre-EBS tick"],
                "not_assumed_safe": ["AP FIFO/TOC reads without an already-verified mapping", "clearing or draining queues"],
                "required_for_review": "same nonce/attempt, fixed/runtime identity digests, positive handles, unique protocol interface",
            },
            "B_post_ebs_success": {
                "safe": ["copy preallocated A evidence", "record EBS status and attempt", "monotonic tick"],
                "not_assumed_safe": ["Boot Services calls", "dereference freed image/protocol objects", "new FIFO/TOC reads"],
                "required_for_review": "status=0, matching attempt, explicit preallocated-copy boundary, zero Boot Services/freed-object reads",
            },
            "C_xnu_pre_first_local_write": {
                "safe": ["existing w1RpmReadToc bounded 256 B read", "existing w1RpmReadApDescSample 8 B TX/RX descriptor reads", "existing verified read-only mapping for prefix only if separately approved"],
                "not_assumed_safe": ["new MMIO maps", "FIFO writes", "IRQ or resource votes"],
                "required_for_review": "local_ops=0, stable/valid TOC, eight stable indices, empty TX queue, exact bounded RX prefix with no prequeued ACK",
            },
        },
        "index_ownership": {
            "ap_owned": ["tx_write (TX offset+4)", "rx_read (RX offset+0)"],
            "peer_owned": ["tx_read (TX offset+0)", "rx_write (RX offset+4)"],
            "rules": [
                "AP-owned change with local_ops=0 falsifies the no-other-AP-writer hypothesis",
                "peer-owned change is normal peer activity but prevents an atomic prefix snapshot",
                "pre-existing TX pending at C falsifies a first-write boundary",
                "VERSION_ACK already queued at C is stale and falsifies freshness",
                "a VERSION request already queued at C is a normal remote request, not an ACK and not freshness proof",
            ],
        },
        "decision_classes": {
            "falsified": "same-boot contradiction, malformed/stale frame, or unattributed AP-side change",
            "insufficient_evidence": "missing/unknown field, unobserved prefix, non-atomic peer movement, or unavailable identity",
            "ready_for_human_review": "all required fields valid and no falsifier; still not authorization",
        },
        "forbidden_upgrades": [
            "zero/stability implies exclusivity",
            "unique protocol interface implies unique writer",
            "caller boolean implies stop/predecessor proof",
            "four-zero post-EBS sample implies drain or remote reset",
            "normal VERSION request implies ACK",
        ],
        "record_capacity": record_capacity(),
        "boot_arg_budget": {
            "source": "verified R2.118 candidate",
            "bytes_with_nul": 993,
            "limit": 1024,
            "free_bytes": 31,
            "recommended_change": "use existing exact cb-rebs=1 + cb-rpm-desc=1 gate; add no new boot token; do not treat cb-rebs=1 alone as C-path permission",
            "reason": "cb-rebs=1 alone returns before the descriptor path; full capture variants already reduce margin, and the CLQ1 record is carried in RAM/COM rather than boot args",
        },
    }


def _audit_r2119_traceability() -> dict[str, Any]:
    original = DEFAULT_R2119.read_bytes() if DEFAULT_R2119.is_file() else None
    report = json.loads(original.decode("utf-8")) if original else {}
    file_sha = sha256(original) if original is not None else None
    body = copy.deepcopy(report)
    body.pop("report_sha256", None)
    actual_body_sha = sha256(json.dumps(
        body, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")) if original is not None else None
    return {
        "path": str(DEFAULT_R2119),
        "original_file_sha256": file_sha,
        "declared_body_sha256": report.get("report_sha256"),
        "recomputed_body_sha256": actual_body_sha,
        "preserved": bool(
            file_sha == r2119.R2119_ORIGINAL_FILE_SHA256 and
            report.get("report_sha256") == r2119.R2119_ORIGINAL_REPORT_SHA256 and
            actual_body_sha == r2119.R2119_ORIGINAL_REPORT_SHA256),
        "meta_binding_fix": "R2.119 build_report now refuses any manifest not matching the pinned R2.112 binding",
    }


def build_report(run_dir: Path = DEFAULT_RUN, r2119_path: Path = DEFAULT_R2119,
                 sagit_root: Path | None = DEFAULT_SAGIT,
                 reparse_raw: bool = False) -> dict[str, Any]:
    del r2119_path  # kept in the signature for symmetry; traceability is pinned below
    manifest = local.build_manifest(run_dir, reparse_raw=reparse_raw)
    r2119.assert_reference_r2112_manifest(manifest)
    actual_candidate = builder_candidate_from_r2112(manifest)
    actual_assessment = assess_candidate(actual_candidate)
    synthetic = synthetic_positive_candidate()
    synthetic_assessment = assess_candidate(synthetic)
    report = {
        "schema": SCHEMA,
        "round": ROUND,
        "scope": "offline design, source audit, host validation, and evidence classification only; no device, no FIFO access, no RPM/SCM/SSR, R3/production closed",
        "inputs": {
            "run_dir": str(run_dir),
            "r2118_report": str(DEFAULT_R2118),
            "r2118_file_sha256": sha256(DEFAULT_R2118.read_bytes()) if DEFAULT_R2118.is_file() else None,
            "raw_reparse_enabled": bool(reparse_raw),
        },
        "r2119_traceability": _audit_r2119_traceability(),
        "format_dependency_audit": audit_format_dependencies(sagit_root),
        "responsibility_audit": responsibility_audit(manifest),
        "local_semantics": local_semantics(),
        "actual_r2112_candidate": actual_candidate,
        "actual_r2112_assessment": actual_assessment,
        "synthetic_positive_assessment": synthetic_assessment,
        "decision_matrix": {
            "falsified_examples": [
                "prequeued VERSION_ACK in C RX prefix",
                "AP-owned index changes with local_write_ops unchanged",
                "cross-boot nonce/attempt or timeline conflict",
                "multiple protocol interfaces or identity digest mismatch",
            ],
            "insufficient_examples": [
                "missing A/B/C point or tick",
                "RX prefix absent or truncated",
                "peer-owned index change makes snapshot non-atomic",
                "TOC digest/stability unavailable",
            ],
            "human_review_examples": [
                "complete same-boot A/B/C with no contradiction",
                "stable TOC/indices, empty TX queue, exact RX prefix with no ACK",
            ],
        },
        "next_action": {
            "id": "R2.121",
            "recommended": "implement the default-off 640-byte CLQ1 producer in an isolated diagnostic tree by reusing existing safe C-point TOC/AP-descriptor reads and the existing cb-rebs=1 gate; leave A identity, B copy, and bounded RX-prefix capture invalid until each is proven safe",
            "not_recommended": "do not send VERSION/OPEN or repackage the current R2.118 candidate for this gate",
            "acceptance": [
                "no new boot arg; reuse cb-rebs=1",
                "no REBS event-slot use and no 40/64-byte relabeling",
                "all missing/unsafe points remain invalid rather than zero",
                "complete C point is captured only after the first local write gate and with local_ops=0",
            ],
            "stop_conditions": [
                "no verified read-only RX-prefix access path",
                "no safe A identity binding before first UEFI producer access",
                "any requirement to modify USB lifecycle, clear FIFO, or send RPM traffic",
            ],
        },
        "decisions": {
            "version_send_authorized": False,
            "open_authorized": False,
            "resource_vote_authorized": False,
            "production_gate_changed": False,
            "r3_authorized": False,
            "hardware_handoff_ready": False,
        },
    }
    report["report_sha256"] = sha256(json.dumps(
        report, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8"))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN)
    parser.add_argument("--sagit-root", type=Path, default=DEFAULT_SAGIT)
    parser.add_argument("--reparse-raw", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = build_report(args.run_dir, sagit_root=args.sagit_root,
                          reparse_raw=args.reparse_raw)
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
