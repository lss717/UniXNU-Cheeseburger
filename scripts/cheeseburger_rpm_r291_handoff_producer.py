#!/usr/bin/env python3
"""R2.91 offline-only firmware handoff record producer/transfer prototype.

This is a host model, not a device writer.  Default policy is disabled; even
when enabled, a USB stop record is produced only from explicit event-close and
driver-detach observations.  The current OnePlus A-main has no such producer,
so the audit path reports missing evidence instead of fabricating a record.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r289_cold_evidence_chain as r289  # noqa: E402
from unixnu.devicetree import node as adt_node  # noqa: E402

SCHEMA = 1
POWER_NODE = "power-controller@778000"
VERSION_PROPERTY = "qcom,rpm-handoff-version"
COLD_PROPERTY = "qcom,rpm-transport-cold-handoff"
USB_STOP_PROPERTY = "qcom,usb-firmware-stop"
VERSION_3_LE = b"\x03\x00\x00\x00"
EXIT_BOOT_SERVICES_NEEDLE = "Status = gBS->ExitBootServices (mImage, Key);"
NPA_CALLBACK_NEEDLE = (
    "if (Callback == (mRpmEbsImages[1].ImageBase + "
    "RPM_EBS_NPA_CALLBACK_RVA))"
)
GLINK_CALLBACK_NEEDLE = (
    "if (Callback == (mRpmEbsImages[2].ImageBase + "
    "RPM_EBS_GLINK_ENTRY_RVA))"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_text(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def line_of(text: str, needle: str, *, last: bool = False) -> int | None:
    pos = text.rfind(needle) if last else text.find(needle)
    return None if pos < 0 else text.count("\n", 0, pos) + 1


def count_references(root: Path, needle: str, *, exclude: Path | None = None) -> list[str]:
    hits = []
    for base in (root / "drivers", root / "tools/rpm-trace-probe"):
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in (".c", ".h", ".cpp", ".py", ".md"):
                continue
            if exclude is not None and path.resolve() == exclude.resolve():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if needle in text:
                hits.append(path.relative_to(root).as_posix())
    return sorted(hits)


def strip_c_comments(text: str) -> str:
    """Remove comments while retaining string literals for exact property tokens."""
    out: list[str] = []
    i = 0
    state = "code"
    quote = ""
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block"
                i += 2
                continue
            if ch in ("'", '"'):
                quote = ch
                state = "string"
            out.append(ch)
            i += 1
            continue
        if state == "line":
            if ch == "\n":
                out.append(ch)
                state = "code"
            i += 1
            continue
        if state == "block":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
            else:
                if ch == "\n":
                    out.append(ch)
                i += 1
            continue
        # string / character literal
        out.append(ch)
        if ch == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
            continue
        if ch == quote:
            state = "code"
        i += 1
    return "".join(out)


def count_references(root: Path, needle: str, *, exclude: Path | None = None) -> list[str]:
    """Return code references only (documents/scripts are not executable evidence)."""
    hits = []
    for base in (root / "drivers", root / "package", root / "tools/rpm-trace-probe"):
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in (".c", ".cpp", ".h"):
                continue
            if exclude is not None and path.resolve() == exclude.resolve():
                continue
            try:
                text = strip_c_comments(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if needle in text:
                hits.append(path.relative_to(root).as_posix())
    return sorted(hits)


def scan_usb_stop_sources(root: Path) -> dict[str, Any]:
    """Classify declaration, reader, writer, close, detach and producer evidence.

    A property string or a ``FirmwareStop`` type mention is never treated as a
    producer.  A producer requires an executable code group that both obtains
    the destination and writes a validated 64-byte record, with explicit EFI
    event close and driver detach operations in the same source directory.
    """
    declaration = root / "drivers/CheeseburgerUsb/native/USBFirmware.h"
    declaration_text = strip_c_comments(file_text(declaration))
    abi_declared = (
        "struct FirmwareStop" in declaration_text
        and "FirmwareStopProperty" in declaration_text
        and "sizeof(FirmwareStop)==64" in declaration_text
    )

    files: list[dict[str, Any]] = []
    for base in (root / "drivers", root / "package", root / "tools/rpm-trace-probe"):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix not in (".c", ".cpp", ".h"):
                continue
            if path.resolve() == declaration.resolve():
                continue
            code = strip_c_comments(file_text(path))
            if not code:
                continue
            has_property = "FirmwareStopProperty" in code
            has_type = "FirmwareStop" in code
            writes_record = (
                has_type
                and "output[" in code
                and "record.valid()" in code
                and ("sizeof(record)" in code or "sizeof (record)" in code
                     or "sizeof(FirmwareStop)" in code)
            )
            closes_events = (
                "CloseEvent" in code
                and ("closedEvents" in code or "ClosedEvents" in code)
            )
            detaches_drivers = (
                ("DisconnectController" in code or "UninstallProtocolInterface" in code)
                and "removedInterfaces" in code
            )
            calls_stop = ("stopController" in code or "StopController" in code
                          or "Calls::stop" in code)
            if has_property or writes_record or closes_events or detaches_drivers:
                files.append({
                    "path": path.relative_to(root).as_posix(),
                    "directory": path.parent.relative_to(root).as_posix(),
                    "property": has_property,
                    "writer": writes_record,
                    "event_close": closes_events,
                    "driver_detach": detaches_drivers,
                    "stop_controller": calls_stop,
                })

    by_directory: dict[str, list[dict[str, Any]]] = {}
    for item in files:
        by_directory.setdefault(item["directory"], []).append(item)

    producer_groups: list[str] = []
    for directory, items in sorted(by_directory.items()):
        has_property_reader = any(item["property"] for item in items)
        has_writer = any(item["writer"] for item in items)
        has_close = any(item["event_close"] for item in items)
        has_detach = any(item["driver_detach"] for item in items)
        if has_property_reader and has_writer and has_close and has_detach:
            producer_groups.append(directory)

    producer_files = [
        item["path"] for item in files if item["directory"] in producer_groups
    ]
    property_files = [item["path"] for item in files if item["property"]]
    writer_files = [item["path"] for item in files if item["writer"]]
    close_files = [item["path"] for item in files if item["event_close"]]
    detach_files = [item["path"] for item in files if item["driver_detach"]]
    stop_files = [item["path"] for item in files if item["stop_controller"]]
    return {
        "abi_declaration": declaration.relative_to(root).as_posix(),
        "abi_declared": abi_declared,
        "property_readers_or_references": property_files,
        "record_writers": writer_files,
        "event_closers": close_files,
        "driver_detachers": detach_files,
        "stop_controller_references": stop_files,
        "producer_groups": producer_groups,
        "producer_files": sorted(producer_files),
        "producer_verified": bool(producer_groups),
        "event_close_verified": any(
            item["directory"] in producer_groups and item["event_close"]
            for item in files
        ),
        "driver_detach_verified": any(
            item["directory"] in producer_groups and item["driver_detach"]
            for item in files
        ),
        "stop_controller_verified": any(
            item["directory"] in producer_groups and item["stop_controller"]
            for item in files
        ),
    }


def validate_runtime_stop_evidence(evidence: dict[str, Any] | None) -> tuple[bool, list[str], bytes | None]:
    blockers: list[str] = []
    if not isinstance(evidence, dict):
        return False, ["usb_stop_runtime_evidence_missing"], None
    if evidence.get("synthetic") is not False:
        blockers.append("usb_stop_runtime_evidence_synthetic")
    if evidence.get("source") != "captured_same_boot":
        blockers.append("usb_stop_runtime_source_not_captured_same_boot")
    if evidence.get("capture_provenance_verified") is not True:
        blockers.append("usb_stop_runtime_capture_unverified")
    if not isinstance(evidence.get("boot_nonce"), str) or not evidence.get("boot_nonce"):
        blockers.append("usb_stop_runtime_boot_nonce_missing")
    raw_hex = evidence.get("record_hex")
    try:
        raw = bytes.fromhex(raw_hex) if isinstance(raw_hex, str) else None
    except ValueError:
        raw = None
    if raw is None:
        blockers.append("usb_stop_runtime_record_missing")
        return False, blockers, None
    parsed = r289.parse_usb_stop(raw)
    if not parsed["valid"]:
        blockers.extend("usb_stop_runtime_record_" + x for x in parsed["issues"])
    return not blockers, sorted(set(blockers)), raw


def audit_oneplus(root: Path, adt_path: Path | None = None,
                  runtime_evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    darwinboot = root / "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c"
    usbfirmware = root / "drivers/CheeseburgerUsb/native/USBFirmware.h"
    board = root / "devices/cheeseburger/board.toml"
    glue = root / "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h"
    patch = root / "tools/rpm-trace-probe/uefi-r272/patch_dxecore.py"
    text_db = strip_c_comments(file_text(darwinboot))
    text_usb = strip_c_comments(file_text(usbfirmware))
    text_board = file_text(board)
    text_glue = strip_c_comments(file_text(glue))
    text_patch = strip_c_comments(file_text(patch))

    adt_model = None
    adt_info = r289.file_info(adt_path)
    if adt_path and adt_path.is_file():
        try:
            adt_model = r289.analyze_adt(adt_path.read_bytes())
        except Exception as exc:
            adt_model = {"parse_error": str(exc)}

    rpm_nodes = [path for path, _ in (adt_model or {}).get("rpm_nodes", [])]
    chosen_nodes = [path for path, _ in (adt_model or {}).get("chosen", [])]
    occurrences = (adt_model or {}).get("occurrences", {})
    adt_props = {key: [path for path, _ in placements]
                 for key, placements in occurrences.items()}

    usb_source = scan_usb_stop_sources(root)
    usb_stop_refs = usb_source["property_readers_or_references"]
    runtime_ok, runtime_blockers, _runtime_raw = validate_runtime_stop_evidence(runtime_evidence)
    npa_callback = "RPM_EBS_NPA_CALLBACK_RVA" in text_glue and \
        "RpmEbsNpaBoundary" in text_glue
    glink_callback = "RPM_EBS_GLINK_ENTRY_RVA" in text_glue and \
        "RpmEbsR272GlinkEnterProbe" in text_glue
    ebs_wrapped = ("RpmEbsR239BeginEbs" in text_patch and
                   "CoreNotifySignalList (&gEfiEventExitBootServicesGuid)" in text_patch)
    default_passthrough = "NotifyFunction (Event, NotifyContext);" in text_glue
    usb_stop_abi = usb_source["abi_declared"]
    usb_stop_producer = usb_source["producer_verified"]
    usb_event_close_evidence = usb_source["event_close_verified"]
    usb_driver_detach_evidence = usb_source["driver_detach_verified"]
    project_stop_controller = usb_source["stop_controller_verified"]

    checks = {
        "darwinboot_exitbootservices_call": EXIT_BOOT_SERVICES_NEEDLE in text_db,
        "project_ebs_wrapper_present": ebs_wrapped,
        "npa_ebs_callback_observed": npa_callback,
        "glink_ebs_callback_observed": glink_callback,
        "other_ebs_callbacks_passed_through_unchanged": default_passthrough,
        "usb_stop_abi_defined": usb_stop_abi,
        "usb_stop_producer_present": usb_stop_producer,
        "usb_event_close_producer_present": usb_event_close_evidence,
        "usb_driver_detach_producer_present": usb_driver_detach_evidence,
        "project_stop_controller_call_present": project_stop_controller,
        "usb_stop_runtime_evidence_valid": runtime_ok,
        "board_has_usb_stop_slot": USB_STOP_PROPERTY in text_board,
        "board_has_cold_record_slot": COLD_PROPERTY in text_board,
        "board_has_rpm_handoff_version": VERSION_PROPERTY in text_board,
        "board_has_power_controller_node": POWER_NODE in text_board,
        "adt_has_one_rpm_node": len(rpm_nodes) == 1,
        "adt_has_one_chosen_node": len(chosen_nodes) == 1,
        "adt_has_version3_at_rpm_node": bool(adt_props.get(VERSION_PROPERTY)),
        "adt_has_cold_record_at_rpm_node": bool(adt_props.get(COLD_PROPERTY)),
        "adt_has_usb_stop_at_chosen": bool(adt_props.get(USB_STOP_PROPERTY)),
    }

    package_blockers: list[str] = []
    audit_blockers: list[str] = []
    if not checks["usb_stop_abi_defined"]:
        package_blockers.append("usb_stop_abi_missing")
    if not checks["usb_stop_producer_present"]:
        package_blockers.append("oneplus_usb_stop_producer_absent")
    if not checks["usb_event_close_producer_present"]:
        package_blockers.append("usb_event_close_producer_missing")
    if not checks["usb_driver_detach_producer_present"]:
        package_blockers.append("usb_driver_detach_producer_missing")
    if not checks["board_has_usb_stop_slot"]:
        package_blockers.append("oneplus_usb_stop_slot_missing")
    audit_blockers.extend(package_blockers)
    audit_blockers.extend(runtime_blockers)

    if not checks["adt_has_one_rpm_node"]:
        audit_blockers.append("oneplus_adt_rpm_node_missing")
    if not checks["board_has_cold_record_slot"]:
        audit_blockers.append("oneplus_cold_record_slot_missing")
    if not checks["adt_has_version3_at_rpm_node"]:
        audit_blockers.append("oneplus_adt_version3_missing")
    if not checks["adt_has_cold_record_at_rpm_node"]:
        audit_blockers.append("oneplus_adt_cold_record_missing")
    if not checks["adt_has_usb_stop_at_chosen"]:
        audit_blockers.append("oneplus_adt_usb_stop_missing")
    if usb_stop_refs and not checks["usb_stop_producer_present"]:
        audit_blockers.append("usb_stop_reference_without_verified_writer")
    if not checks["usb_event_close_producer_present"]:
        audit_blockers.append("usb_events_closed_unobserved")
    if not checks["usb_driver_detach_producer_present"]:
        audit_blockers.append("usb_drivers_detached_unobserved")

    producer_available = bool(
        checks["usb_stop_producer_present"]
        and checks["usb_event_close_producer_present"]
        and checks["usb_driver_detach_producer_present"]
    )
    package_ready = bool(
        producer_available
        and checks["usb_stop_abi_defined"]
        and checks["board_has_usb_stop_slot"]
    )
    hardware_evidence_ready = bool(package_ready and runtime_ok)
    if package_ready:
        reason_no_package = None
    else:
        reason_no_package = (
            "USB firmware-stop package is not proven ready: "
            + ",".join(sorted(set(package_blockers)))
        )

    return {
        "schema": SCHEMA,
        "round": "R2.92",
        "root": str(root),
        "adt": adt_info,
        "ebs_behavior": {
            "exit_boot_services_call_present": checks["darwinboot_exitbootservices_call"],
            "npa_callback_boundary_observed": checks["npa_ebs_callback_observed"],
            "glink_callback_boundary_observed": checks["glink_ebs_callback_observed"],
            "other_ebs_callbacks_passed_through_unchanged": checks["other_ebs_callbacks_passed_through_unchanged"],
            "project_side_stop_controller_call_present": checks["project_stop_controller_call_present"],
            "usb_event_close_producer_present": checks["usb_event_close_producer_present"],
            "usb_driver_detach_producer_present": checks["usb_driver_detach_producer_present"],
            "usb_stop_abi_defined": checks["usb_stop_abi_defined"],
            "usb_stop_producer_present": checks["usb_stop_producer_present"],
            "usb_stop_references_outside_header": usb_stop_refs,
            "usb_stop_runtime_evidence_valid": runtime_ok,
            "usb_callback_registration_observed": False,
            "usb_hardware_halt_observed": False,
        },
        "source_evidence": {
            "exit_boot_services": {
                "file": "drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c",
                "line": line_of(file_text(darwinboot), EXIT_BOOT_SERVICES_NEEDLE),
            },
            "dxecore_ebs_wrapper": {
                "file": "tools/rpm-trace-probe/uefi-r272/patch_dxecore.py",
                "line": line_of(file_text(patch), "CoreNotifySignalList (&gEfiEventExitBootServicesGuid)"),
            },
            "npa_callback_branch": {
                "file": "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h",
                "line": line_of(file_text(glue), NPA_CALLBACK_NEEDLE),
            },
            "glink_callback_branch": {
                "file": "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h",
                "line": line_of(file_text(glue), GLINK_CALLBACK_NEEDLE),
            },
            "other_callback_passthrough": {
                "file": "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h",
                "line": line_of(file_text(glue), "NotifyFunction (Event, NotifyContext);", last=True),
            },
            "usb_stop_abi": {
                "file": "drivers/CheeseburgerUsb/native/USBFirmware.h",
                "line": line_of(file_text(usbfirmware), "struct FirmwareStop"),
            },
            "board_rebs_slot_example": {
                "file": "devices/cheeseburger/board.toml",
                "line": line_of(text_board, "unixnu,rpm-ebs-capture-v1"),
            },
        },
        "usb_stop_source_classification": usb_source,
        "adt_layout": {
            "rpm_nodes": rpm_nodes,
            "chosen_nodes": chosen_nodes,
            "target_properties": adt_props,
            "supported_reference_placement": {
                VERSION_PROPERTY: POWER_NODE,
                COLD_PROPERTY: POWER_NODE,
                USB_STOP_PROPERTY: "chosen",
            },
            "node_names": (adt_model or {}).get("node_names", []),
        },
        "checks": checks,
        "blockers": sorted(set(audit_blockers)),
        "package_blockers": sorted(set(package_blockers)),
        "runtime_blockers": sorted(set(runtime_blockers)),
        "verdict": {
            "producer_available": producer_available,
            "safe_diagnostic_package_ready": package_ready,
            "reason_no_package": reason_no_package,
            "hardware_evidence_ready": hardware_evidence_ready,
        },
    }

def require_valid_cold_fields(obs: dict[str, Any], blockers: list[str]) -> dict[str, Any]:
    required_true = ("glink_toc_verified", "glink_local_fence_zero",
                     "npa_local_stop_observed")
    for key in required_true:
        if obs.get(key) is not True:
            blockers.append(key + "_unobserved")
    out = {}
    for key in ("tx_offset", "tx_length", "rx_offset", "rx_length",
                "next_message_id"):
        value = obs.get(key)
        if not isinstance(value, int) or value < 0 or value > 0xffffffff:
            blockers.append("cold_" + key + "_invalid")
        else:
            out[key] = value
    if not blockers:
        raw = struct.pack("<10I", 1, 40, 7, 0x7000,
                          out["tx_offset"], out["tx_length"],
                          out["rx_offset"], out["rx_length"],
                          out["next_message_id"], 0)
        parsed = r289.parse_cold_record(raw)
        if not parsed["valid"]:
            blockers.extend("cold_" + x for x in parsed["issues"])
        out["bytes"] = raw
    return out


def require_valid_usb_fields(obs: dict[str, Any], blockers: list[str]) -> dict[str, Any]:
    if obs.get("events_closed_observed") is not True:
        blockers.append("usb_events_closed_unobserved")
    if obs.get("drivers_detached_observed") is not True:
        blockers.append("usb_drivers_detached_unobserved")
    if obs.get("efi_exit_succeeded") is not True:
        blockers.append("efi_exit_not_observed")
    closed = obs.get("closed_events")
    removed = obs.get("removed_interfaces")
    if not isinstance(closed, int) or not 1 <= closed <= 4:
        blockers.append("usb_closed_events_count_missing_or_invalid")
    if not isinstance(removed, int) or not 1 <= removed <= 64:
        blockers.append("usb_removed_interfaces_count_missing_or_invalid")
    if obs.get("usb_grants") != 0:
        blockers.append("usb_grants_nonzero_or_unobserved")
    out = {}
    for key in ("usb_controller", "usb_length", "previous_mode"):
        value = obs.get(key)
        if not isinstance(value, int) or value < 0:
            blockers.append("usb_" + key + "_invalid")
        else:
            out[key] = value
    if not blockers:
        raw = struct.pack("<4I2Q4I2Q", 1, 64, 7, out["previous_mode"],
                          out["usb_controller"], out["usb_length"],
                          5, closed, removed, 0, 0, 0)
        parsed = r289.parse_usb_stop(raw)
        if not parsed["valid"]:
            blockers.extend("usb_" + x for x in parsed["issues"])
        out["bytes"] = raw
    return out


def produce_records(observations: dict[str, Any], *, enabled: bool = False,
                    source: str = "host_model") -> dict[str, Any]:
    """Pure host model.  Default disabled; no device or ADT write occurs."""
    if not enabled:
        return {"schema": SCHEMA, "status": "disabled", "blockers": ["producer_disabled"],
                "records": None, "simulation_only": True,
                "hardware_evidence_ready": False, "source": source}
    blockers: list[str] = []
    cold = require_valid_cold_fields(observations, blockers)
    usb = require_valid_usb_fields(observations, blockers)
    if blockers:
        return {"schema": SCHEMA, "status": "blocked", "blockers": sorted(set(blockers)),
                "records": None, "simulation_only": True,
                "hardware_evidence_ready": False, "source": source}
    return {
        "schema": SCHEMA,
        "status": "host_model_ready",
        "blockers": [],
        "records": {
            "cold": {"bytes": len(cold["bytes"]), "hex": cold["bytes"].hex(),
                     "sha256": sha256(cold["bytes"])},
            "usb_stop": {"bytes": len(usb["bytes"]), "hex": usb["bytes"].hex(),
                         "sha256": sha256(usb["bytes"])},
        },
        "simulation_only": True,
        "hardware_evidence_ready": False,
        "source": source,
    }


def transfer_plan(records: dict[str, Any], *, adt_path: Path | None = None) -> dict[str, Any]:
    plan = {
        "schema": SCHEMA,
        "read_only_host_plan": True,
        "writes_device": False,
        "placements": [
            {"node": POWER_NODE, "property": VERSION_PROPERTY,
             "bytes": 4, "value_hex": VERSION_3_LE.hex()},
            {"node": POWER_NODE, "property": COLD_PROPERTY,
             "bytes": 40, "sha256": (records.get("cold") or {}).get("sha256")},
            {"node": "chosen", "property": USB_STOP_PROPERTY,
             "bytes": 64, "sha256": (records.get("usb_stop") or {}).get("sha256")},
        ],
        "layout_compatible": False,
        "blockers": [],
    }
    if adt_path:
        try:
            model = r289.analyze_adt(adt_path.read_bytes())
        except Exception as exc:
            plan["blockers"].append("adt_parse_failed:" + str(exc))
            return plan
        plan["adt_rpm_nodes"] = [path for path, _ in model["rpm_nodes"]]
        plan["adt_chosen_nodes"] = [path for path, _ in model["chosen"]]
        if len(model["rpm_nodes"]) != 1:
            plan["blockers"].append("rpm_handoff_node_missing" if not model["rpm_nodes"]
                                    else "rpm_handoff_node_duplicate")
        if len(model["chosen"]) != 1:
            plan["blockers"].append("adt_chosen_missing_or_duplicate")
        for prop in (VERSION_PROPERTY, COLD_PROPERTY, USB_STOP_PROPERTY):
            placements = model["occurrences"].get(prop, [])
            if len(placements) > 1:
                plan["blockers"].append("property_duplicate_placement:" + prop)
    plan["layout_compatible"] = not plan["blockers"]
    return plan


def build_prototype_adt(cold: bytes, usb_stop: bytes) -> bytes:
    """Host-only fixture builder with the reference ADT layout."""
    rpm = adt_node(POWER_NODE, [
        (VERSION_PROPERTY, VERSION_3_LE),
        (COLD_PROPERTY, cold),
    ])
    chosen = adt_node("chosen", [(USB_STOP_PROPERTY, usb_stop)])
    return adt_node("root", [], [adt_node("soc", [], [rpm]), chosen])


def _sample(nonce: str) -> dict[str, Any]:
    return {
        "valid": True, "tx_valid": True, "rx_valid": True,
        "tx_stable": True, "rx_stable": True, "local_ops": 0,
        "tx_read": 0, "tx_write": 0, "rx_read": 0, "rx_write": 0,
        "tx_read2": 0, "tx_write2": 0, "rx_read2": 0, "rx_write2": 0,
        "nonce": nonce, "tx_offset": 0x200, "tx_bytes": 0x6f8,
        "rx_offset": 0x900, "rx_bytes": 0x6f8,
    }


def synthetic_complete_observations(boot_nonce: str = "0123456789abcdef") -> dict[str, Any]:
    return {
        "boot_nonce": boot_nonce,
        "glink_toc_verified": True,
        "glink_local_fence_zero": True,
        "npa_local_stop_observed": True,
        "tx_offset": 0x200, "tx_length": 0x6f8,
        "rx_offset": 0x900, "rx_length": 0x6f8,
        "next_message_id": 2,
        "events_closed_observed": True,
        "drivers_detached_observed": True,
        "efi_exit_succeeded": True,
        "usb_controller": 0x0a800000,
        "usb_length": 0xcd00,
        "previous_mode": 1,
        "closed_events": 4,
        "removed_interfaces": 3,
        "usb_grants": 0,
    }


def host_replay(observations: dict[str, Any]) -> dict[str, Any]:
    produced = produce_records(observations, enabled=True, source="host_model")
    if produced["status"] != "host_model_ready":
        return {"producer": produced, "r289": None}
    cold = bytes.fromhex(produced["records"]["cold"]["hex"])
    stop = bytes.fromhex(produced["records"]["usb_stop"]["hex"])
    adt = build_prototype_adt(cold, stop)
    boot_nonce = observations.get("boot_nonce")
    if not isinstance(boot_nonce, str) or len(boot_nonce) != 16:
        return {"producer": {"status": "blocked", "blockers": ["boot_nonce_invalid"]},
                "r289": None}
    com_boot_id = 34565293
    source_sha = "0" * 64
    capture_hashes = {
        "capture_jsonl_sha256": "1" * 64,
        "raw_frames_sha256": "2" * 64,
        "events_jsonl_sha256": "3" * 64,
    }
    rebs = {
        "synthetic_marker": True,
        "capture_integrity": {
            "boot_ids": [com_boot_id], "source_sha256": source_sha,
            "capture_source_ok": True, "capture_session_ok": True,
            "capture_lossless_during_capture": True,
            "dropped_bytes_initial": 0, "dropped_bytes_final": 0,
        },
        "strict_acceptance": {"ready": True, "reasons": []},
        "blocks": [{
            "status": {"decoded": 1, "nonce_hex": boot_nonce},
            "record_integrity_valid": True, "identity_valid": True,
            "capture_complete": True, "status_clean": True,
            "allocation_verified": True, "callback_order": "npa_before_glink",
            "npa_counts": {
                "observed": True, "pre_snapshot_valid": True,
                "post_snapshot_valid": True, "context_stable": True,
                "counts_comparable": True, "pre": [0, 0, 0, 50],
                "post": [0, 0, 0, 50], "waiter": 0,
            },
            "blockers": {"names": [
                "RPM_REMOTE_UNOBSERVED", "LAST_ACCESS_UNOBSERVED",
                "GLOBAL_EXCLUSION_UNOBSERVED"]},
        }],
    }
    desc = {
        "synthetic_marker": True, "diagnosis_complete": True,
        "outcome": "stable", "stationary_proves_exclusivity": False,
        "predecessor_exit_proven": False,
        "ap_fifo_global_exclusion_proven": False, "r3_authorized": False,
        "samples": {phase: _sample(boot_nonce) for phase in
                    ("postebs", "first", "prelocal")},
    }
    capture_verification = {
        "provided": True, "verified_from_files": False,
        "strict_ready": True, "raw_frames_verified": True,
        "events_sidecar_ok": True, "single_boot": True,
        "reconnect_observed": False, "capture_source_sha256": source_sha,
        "boot_ids": [com_boot_id],
        "files": {
            "capture_jsonl": {"present": True, "sha256": capture_hashes["capture_jsonl_sha256"]},
            "raw_frames": {"present": True, "sha256": capture_hashes["raw_frames_sha256"]},
            "events_jsonl": {"present": True, "sha256": capture_hashes["events_jsonl_sha256"]},
        },
    }
    envelope = {
        "schema": 1, "synthetic": True, "boot_nonce": boot_nonce,
        "com_boot_id": com_boot_id, "adt_sha256": sha256(adt),
        "cold_record_sha256": produced["records"]["cold"]["sha256"],
        "usb_stop_sha256": produced["records"]["usb_stop"]["sha256"],
        "firmware_sha256": dict(r289.EXPECTED_FIRMWARE),
        **capture_hashes,
    }
    audit = {"evidence": {"main_fd": {
        "glink_pe_sha256": r289.EXPECTED_FIRMWARE["glink_sha256"],
        "npa_pe_sha256": r289.EXPECTED_FIRMWARE["npa_sha256"],
        "usbconfig_pe_sha256": r289.EXPECTED_FIRMWARE["usbconfig_sha256"],
    }}}
    with tempfile.TemporaryDirectory(prefix="r291-replay-") as td:
        adt_path = Path(td) / "prototype.adt"
        adt_path.write_bytes(adt)
        report = r289.evaluate(
            rebs, desc, adt_path=adt_path, envelope=envelope,
            firmware_audit=audit, capture_verification=capture_verification)
    return {
        "producer": produced,
        "transfer": transfer_plan(produced["records"]),
        "r289": report,
        "simulation_only": True,
        "hardware_evidence_ready": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--adt", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--host-replay", action="store_true",
                        help="write a clearly synthetic host-only transfer replay")
    args = parser.parse_args(argv)
    if args.host_replay:
        report = host_replay(synthetic_complete_observations())
    else:
        report = audit_oneplus(args.root, args.adt)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
