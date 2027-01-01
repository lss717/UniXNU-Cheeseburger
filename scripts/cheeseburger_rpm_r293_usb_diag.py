#!/usr/bin/env python3
"""R2.93 offline-only USB firmware-state diagnostic record prototype.

This module defines a bounded 512-byte, read-only observation record and its
host replay/parser.  It does not inspect hardware, does not produce a USB
FirmwareStop handoff record, and is not wired into the shipped UEFI/XNU path.
A valid record always carries HandoffRecordValid=0 and HandoffKind=diagnostic
only.  Source flags are declarations by the producer and are never treated as
independent proof that hardware was observed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import zlib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_rpm_r291_handoff_producer as r291  # noqa: E402

SCHEMA = 1
PROPERTY = "unixnu,rpm-usb-diag-v1"
MAGIC = 0x44425355  # "USBD"
VERSION = 1
SIZE = 512
HEADER_SIZE = 64
PHASE_SIZE = 192
PHASE_OFFSETS = (0x040, 0x100)
TRAILER_OFFSET = 0x1C0
CRC_OFFSET = 0x1FC
EXPECTED_USB_CONFIG_SHA256 = "c81450d139adbb7bc1744a2dc21388e35dac7876913224d04b1c298c4f386d6f"
EXPECTED_USB_CONFIG_BYTES = 0x13000
PHASE_COUNT = 2

STATE_NOT_RUN = 0
STATE_OBSERVED = 1
STATE_IMAGE_ABSENT = 2
STATE_IDENTITY_MISMATCH = 3
STATE_STALE_OR_UNLOADED = 4
STATE_READ_FAILED = 5
STATE_PARTIAL = 6
STATE_UNOBSERVABLE = 7
VALID_STATES = set(range(8))

FLAG_READ_ONLY = 1 << 0
FLAG_NO_HANDOFF_RECORD = 1 << 1
FLAG_NO_POST_EBS_FW_SERVICES = 1 << 2
FLAG_SYNTHETIC = 1 << 3

SOURCE_UEFI_PRE_MAP = 1 << 0
SOURCE_UEFI_POST_EBS = 1 << 1
SOURCE_REBS_NONCE_LINK = 1 << 2
SOURCE_STATIC_AUDIT = 1 << 3
SOURCE_HOST_MODEL = 1 << 4
SOURCE_SYNTHETIC = 1 << 5

WRITER_NPA_GLINK_BOUNDARY_STATIC = 1 << 0
WRITER_USBCONFIG_NPA_STATIC = 1 << 1
WRITER_CLOCK_NPA_STATIC = 1 << 2
WRITER_PMIC_NPA_STATIC = 1 << 3
WRITER_USB_RPM_REQUEST_OBSERVED = 1 << 4
ALLOWED_STATIC_WRITER_MASK = (
    WRITER_NPA_GLINK_BOUNDARY_STATIC
    | WRITER_USBCONFIG_NPA_STATIC
    | WRITER_CLOCK_NPA_STATIC
    | WRITER_PMIC_NPA_STATIC
)

HANDOFF_NONE = 0
HANDOFF_DIAGNOSTIC_ONLY = 1


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _u64(value: int) -> int:
    if not isinstance(value, int) or value < 0 or value > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("invalid uint64 observation")
    return value


def _observed_phase_defaults(*, post: bool = False) -> dict[str, Any]:
    """Synthetic model values; explicitly not a hardware capture."""
    base = 0x70000000
    return {
        "state": STATE_OBSERVED,
        "flags": 0,
        "image_base": base,
        "image_size": EXPECTED_USB_CONFIG_BYTES,
        "root_interface": base + 0x112D8,
        "client_interface": base + 0x11208,
        "root_revision": 0x10003,
        "client_revision": 0x10003,
        "event_ebs": 0x10000001 if not post else 0,
        "event_toggle": 0x10000002 if not post else 0,
        "event_start": 0x10000003,
        "event_timer": 0x10000004 if not post else 0,
        "override": 0x0000000100000001,
        "host_owner": 0x20000001 if not post else 0x20000001,
        "device_owner": 0 if not post else 0,
        "root_core": 1,
        "root_mode": 0x10000,
        "client_core": 0,
        "client_mode": 0x10000,
        "read_count": 17,
    }


def _phase_from_dict(obs: dict[str, Any]) -> dict[str, Any]:
    state = obs.get("state", STATE_NOT_RUN)
    if isinstance(state, str):
        names = {
            "not_run": STATE_NOT_RUN, "observed": STATE_OBSERVED,
            "image_absent": STATE_IMAGE_ABSENT,
            "identity_mismatch": STATE_IDENTITY_MISMATCH,
            "stale_or_unloaded": STATE_STALE_OR_UNLOADED,
            "read_failed": STATE_READ_FAILED, "partial": STATE_PARTIAL,
            "unobservable": STATE_UNOBSERVABLE,
        }
        state = names.get(state, -1)
    if not isinstance(state, int) or state not in VALID_STATES:
        raise ValueError("invalid phase state")
    out: dict[str, Any] = {"state": state}
    for key in (
        "flags", "image_base", "image_size", "root_interface",
        "client_interface", "root_revision", "client_revision",
        "event_ebs", "event_toggle", "event_start", "event_timer",
        "override", "host_owner", "device_owner", "root_core",
        "root_mode", "client_core", "client_mode", "read_count",
    ):
        value = obs.get(key, 0)
        if not isinstance(value, int) or value < 0:
            raise ValueError("invalid phase field: " + key)
        out[key] = value
    return out


def pack_phase(obs: dict[str, Any]) -> bytes:
    p = _phase_from_dict(obs)
    if p["state"] == STATE_OBSERVED:
        if p["image_base"] == 0 or p["image_size"] == 0 or p["read_count"] == 0:
            raise ValueError("observed phase requires image base/size/read count")
    root_core_mode = (p["root_core"] << 32) | (p["root_mode"] & 0xFFFFFFFF)
    client_core_mode = (p["client_core"] << 32) | (p["client_mode"] & 0xFFFFFFFF)
    values = [
        p["state"], p["flags"], p["image_base"], p["image_size"],
        p["root_interface"], p["client_interface"], p["root_revision"],
        p["client_revision"], p["event_ebs"], p["event_toggle"],
        p["event_start"], p["event_timer"], p["override"], p["host_owner"],
        p["device_owner"], root_core_mode, client_core_mode, p["read_count"],
    ]
    out = bytearray(PHASE_SIZE)
    struct.pack_into("<II", out, 0, values[0], values[1])
    struct.pack_into("<16Q", out, 8, *[int(v) for v in values[2:]])
    struct.pack_into("<7Q", out, 136, 0, 0, 0, 0, 0, 0, 0)
    assert len(out) == PHASE_SIZE
    return bytes(out)


def unpack_phase(raw: bytes) -> dict[str, Any]:
    if len(raw) != PHASE_SIZE:
        raise ValueError("invalid phase length")
    state, flags = struct.unpack_from("<II", raw, 0)
    q = struct.unpack_from("<16Q", raw, 8)
    return {
        "state": state, "flags": flags, "image_base": q[0], "image_size": q[1],
        "root_interface": q[2], "client_interface": q[3],
        "root_revision": q[4], "client_revision": q[5],
        "event_ebs": q[6], "event_toggle": q[7], "event_start": q[8],
        "event_timer": q[9], "override": q[10], "host_owner": q[11],
        "device_owner": q[12],
        "root_core": q[13] >> 32, "root_mode": q[13] & 0xFFFFFFFF,
        "client_core": q[14] >> 32, "client_mode": q[14] & 0xFFFFFFFF,
        "read_count": q[15],
        "reserved": list(struct.unpack_from("<7Q", raw, 136)),
    }


def build_record(*, pre_map: dict[str, Any] | None = None,
                 post_ebs: dict[str, Any] | None = None,
                 boot_nonce: int = 0,
                 usb_sha256: str = EXPECTED_USB_CONFIG_SHA256,
                 source_mask: int = (SOURCE_STATIC_AUDIT | SOURCE_HOST_MODEL | SOURCE_SYNTHETIC),
                 writer_mask: int = 0,
                 enabled: bool = False,
                 runtime_writer_evidence: list[dict[str, Any]] | None = None,
                 handoff_record_valid: bool = False) -> dict[str, Any]:
    """Build a record only when explicitly enabled; otherwise return disabled.

    ``handoff_record_valid=True`` is always rejected: this format is strictly
    diagnostic and must never be used as the 40/64-byte handoff record.
    """
    if not enabled:
        return {"schema": SCHEMA, "status": "disabled", "record": None,
                "simulation_only": True, "hardware_evidence_ready": False}
    blockers: list[str] = []
    if handoff_record_valid:
        blockers.append("handoff_record_forbidden_for_usb_diag")
    if writer_mask & ~ALLOWED_STATIC_WRITER_MASK:
        if not runtime_writer_evidence:
            blockers.append("writer_mask_observed_request_without_evidence")
    try:
        sha = bytes.fromhex(usb_sha256)
        if len(sha) != 32:
            raise ValueError
    except ValueError:
        blockers.append("usb_image_sha256_invalid")
        sha = b""
    if not isinstance(boot_nonce, int) or boot_nonce <= 0 or boot_nonce > 0xFFFFFFFFFFFFFFFF:
        blockers.append("boot_nonce_invalid")
    try:
        phase0 = pack_phase(pre_map or {"state": STATE_NOT_RUN})
        phase1 = pack_phase(post_ebs or {"state": STATE_NOT_RUN})
    except ValueError as exc:
        blockers.append("phase_invalid:" + str(exc))
        phase0 = bytes(PHASE_SIZE)
        phase1 = bytes(PHASE_SIZE)
    if blockers:
        return {"schema": SCHEMA, "status": "blocked", "record": None,
                "blockers": sorted(set(blockers)),
                "simulation_only": True, "hardware_evidence_ready": False}

    flags = FLAG_READ_ONLY | FLAG_NO_HANDOFF_RECORD | FLAG_NO_POST_EBS_FW_SERVICES
    if source_mask & (SOURCE_HOST_MODEL | SOURCE_SYNTHETIC):
        flags |= FLAG_SYNTHETIC
    record = bytearray(SIZE)
    struct.pack_into("<IHHIIQ", record, 0, MAGIC, VERSION, HEADER_SIZE,
                     SIZE, flags, boot_nonce)
    record[24:56] = sha
    struct.pack_into("<II", record, 56, source_mask & 0xFFFFFFFF, 0)
    record[PHASE_OFFSETS[0]:PHASE_OFFSETS[0] + PHASE_SIZE] = phase0
    record[PHASE_OFFSETS[1]:PHASE_OFFSETS[1] + PHASE_SIZE] = phase1
    phase_mask = 0
    if unpack_phase(phase0)["state"] in (STATE_OBSERVED, STATE_PARTIAL):
        phase_mask |= 1
    if unpack_phase(phase1)["state"] in (STATE_OBSERVED, STATE_PARTIAL):
        phase_mask |= 2
    struct.pack_into("<IIII", record, TRAILER_OFFSET, 0,
                     HANDOFF_DIAGNOSTIC_ONLY, writer_mask & 0xFFFFFFFF,
                     phase_mask)
    struct.pack_into("<I", record, CRC_OFFSET, crc32(record[:CRC_OFFSET]))
    raw = bytes(record)
    report = assess_record(parse_record(raw), expected_sha256=EXPECTED_USB_CONFIG_SHA256)
    return {"schema": SCHEMA, "status": "host_model_ready",
            "record": {"bytes": len(raw), "hex": raw.hex(), "sha256": sha256(raw)},
            "simulation_only": bool(source_mask & (SOURCE_HOST_MODEL | SOURCE_SYNTHETIC)),
            "hardware_evidence_ready": False,
            "assessment": report, "blockers": []}


def parse_record(raw: bytes) -> dict[str, Any]:
    issues: list[str] = []
    if len(raw) != SIZE:
        issues.append("size")
    if len(raw) < SIZE:
        return {"issues": issues}
    magic, version, header_size, total_size, flags, nonce = struct.unpack_from(
        "<IHHIIQ", raw, 0)
    usb_sha = raw[24:56]
    source_mask, failure = struct.unpack_from("<II", raw, 56)
    phases = [unpack_phase(raw[o:o + PHASE_SIZE]) for o in PHASE_OFFSETS]
    handoff_valid, handoff_kind, writer_mask, phase_mask = struct.unpack_from(
        "<IIII", raw, TRAILER_OFFSET)
    stored_crc = struct.unpack_from("<I", raw, CRC_OFFSET)[0]
    actual_crc = crc32(raw[:CRC_OFFSET])
    trailer_reserved = raw[TRAILER_OFFSET + 16:CRC_OFFSET]
    if magic != MAGIC:
        issues.append("magic")
    if version != VERSION:
        issues.append("version")
    if header_size != HEADER_SIZE:
        issues.append("header_size")
    if total_size != SIZE:
        issues.append("total_size")
    if any(value for ph in phases for value in ph["reserved"]):
        issues.append("phase_reserved_nonzero")
    if any(trailer_reserved):
        issues.append("trailer_reserved_nonzero")
    if failure != 0:
        issues.append("header_failure_nonzero")
    if stored_crc != actual_crc:
        issues.append("crc")
    if handoff_valid != 0:
        issues.append("handoff_record_valid_must_be_zero")
    if handoff_kind != HANDOFF_DIAGNOSTIC_ONLY:
        issues.append("handoff_kind_not_diagnostic_only")
    for i, ph in enumerate(phases):
        if ph["state"] not in VALID_STATES:
            issues.append(f"phase{i}_state")
        if ph["state"] == STATE_OBSERVED and not (ph["image_base"] and ph["image_size"] and ph["read_count"]):
            issues.append(f"phase{i}_observed_incomplete")
    return {
        "issues": issues,
        "magic": magic, "version": version, "header_size": header_size,
        "total_size": total_size, "flags": flags, "boot_nonce": nonce,
        "usb_image_sha256": usb_sha.hex(), "source_mask": source_mask,
        "failure": failure, "phases": phases,
        "handoff_record_valid": handoff_valid, "handoff_kind": handoff_kind,
        "writer_mask": writer_mask, "phase_mask": phase_mask,
        "stored_crc32": stored_crc, "actual_crc32": actual_crc,
    }


def assess_record(parsed: dict[str, Any], *, expected_sha256: str = EXPECTED_USB_CONFIG_SHA256) -> dict[str, Any]:
    issues = list(parsed.get("issues", []))
    flags = parsed.get("flags", 0) if parsed else 0
    source_mask = parsed.get("source_mask", 0) if parsed else 0
    phases = parsed.get("phases") if parsed else None
    simulation = bool((flags & FLAG_SYNTHETIC) or
                      (source_mask & (SOURCE_HOST_MODEL | SOURCE_SYNTHETIC)))
    blockers: list[str] = []
    if not parsed or len(parsed.get("usb_image_sha256", "")) != 64:
        blockers.append("record_missing")
    if parsed and parsed.get("usb_image_sha256") != expected_sha256:
        blockers.append("usb_image_identity_mismatch")
    if parsed and (parsed.get("flags", 0) & FLAG_READ_ONLY) == 0:
        blockers.append("read_only_flag_missing")
    if parsed and (parsed.get("flags", 0) & FLAG_NO_HANDOFF_RECORD) == 0:
        blockers.append("no_handoff_record_flag_missing")
    if parsed and (parsed.get("flags", 0) & FLAG_NO_POST_EBS_FW_SERVICES) == 0:
        blockers.append("post_ebs_no_services_flag_missing")
    pre = phases[0] if phases else None
    post = phases[1] if phases else None
    pre_observed = bool(pre and pre["state"] == STATE_OBSERVED)
    post_observed = bool(post and post["state"] == STATE_OBSERVED)
    if not pre_observed:
        blockers.append("pre_map_not_observed")
    if not post_observed:
        blockers.append("post_ebs_not_observed")
    same_instance = bool(
        pre and post and pre_observed and post_observed
        and pre["image_base"] == post["image_base"]
        and pre["image_size"] == post["image_size"])
    if pre_observed and post_observed and not same_instance:
        blockers.append("image_instance_changed_between_phases")
    declared_runtime_source = bool(
        source_mask & SOURCE_UEFI_PRE_MAP
        and source_mask & SOURCE_UEFI_POST_EBS
        and source_mask & SOURCE_REBS_NONCE_LINK
        and source_mask & SOURCE_STATIC_AUDIT)
    if not declared_runtime_source and not simulation:
        blockers.append("runtime_source_bits_incomplete")
    if simulation:
        blockers.append("simulation_only")
    if not parsed:
        blockers.extend(issues)
    elif issues:
        blockers.extend("invalid:" + issue for issue in issues)

    pre_events = {name: (pre or {}).get(name, 0) for name in
                  ("event_ebs", "event_toggle", "event_start", "event_timer")}
    post_events = {name: (post or {}).get(name, 0) for name in
                   ("event_ebs", "event_toggle", "event_start", "event_timer")}
    observations = {
        "pre_event_present": {k: bool(v) for k, v in pre_events.items()},
        "post_event_present": {k: bool(v) for k, v in post_events.items()},
        "ebs_event_closed_post": bool(pre_events["event_ebs"] and not post_events["event_ebs"]),
        "toggle_event_closed_post": bool(pre_events["event_toggle"] and not post_events["event_toggle"]),
        "timer_event_closed_post": bool(pre_events["event_timer"] and not post_events["event_timer"]),
        "start_event_still_present_post": bool(post_events["event_start"]),
        "override_before": (pre or {}).get("override", 0),
        "override_after": (post or {}).get("override", 0),
        "host_owner_before": (pre or {}).get("host_owner", 0),
        "host_owner_after": (post or {}).get("host_owner", 0),
        "device_owner_before": (pre or {}).get("device_owner", 0),
        "device_owner_after": (post or {}).get("device_owner", 0),
    }
    handoff_record_valid = bool(parsed and parsed.get("handoff_record_valid") == 1)
    structurally_complete = bool(
        parsed and not issues and pre_observed and post_observed
        and same_instance and expected_sha256 == parsed.get("usb_image_sha256")
        and FLAG_READ_ONLY & parsed.get("flags", 0)
        and FLAG_NO_HANDOFF_RECORD & parsed.get("flags", 0)
        and FLAG_NO_POST_EBS_FW_SERVICES & parsed.get("flags", 0)
    )
    declared_hardware_observation = bool(
        structurally_complete and declared_runtime_source and not simulation)
    return {
        "format_valid": bool(parsed and not issues),
        "structurally_complete": structurally_complete,
        "declared_runtime_source": declared_runtime_source,
        "simulation_only": simulation,
        "caller_supplied_source_not_attested": True,
        "hardware_observation_record_valid": declared_hardware_observation,
        "handoff_record_valid": handoff_record_valid,
        "handoff_record_must_remain_absent": True,
        "handshake_admission_allowed": False,
        "remote_cleanup_proven": False,
        "global_exclusion_proven": False,
        "r3_authorized": False,
        "blockers": sorted(set(blockers)),
        "observations": observations,
        "boundaries": [
            "A diagnostic USB record is not qcom,usb-firmware-stop and cannot be promoted to the 40/64-byte handoff ABI.",
            "Source-mask bits and phase values are caller-supplied observations, not independently attested hardware evidence.",
            "Post-EBS sampling must not call firmware services or dereference unverified/unloaded image pointers.",
            "EBS event closure is software-state evidence only; it does not prove PHY off, DMA isolation, RPM cleanup or exclusive ownership.",
        ],
    }


def host_replay() -> dict[str, Any]:
    pre = _observed_phase_defaults(post=False)
    post = _observed_phase_defaults(post=True)
    built = build_record(
        pre_map=pre, post_ebs=post, boot_nonce=0x0123456789ABCDEF,
        source_mask=(SOURCE_STATIC_AUDIT | SOURCE_HOST_MODEL | SOURCE_SYNTHETIC),
        writer_mask=(WRITER_NPA_GLINK_BOUNDARY_STATIC
                     | WRITER_USBCONFIG_NPA_STATIC
                     | WRITER_CLOCK_NPA_STATIC
                     | WRITER_PMIC_NPA_STATIC),
        enabled=True)
    return {
        "schema": SCHEMA,
        "round": "R2.93",
        "simulation_only": True,
        "hardware_evidence_ready": False,
        "record": built["record"],
        "assessment": built["assessment"],
        "producer_state": "host_model_only_not_integrated",
    }


def _fvmain_headroom(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {"known": False, "bytes": None}
    text = path.read_text(encoding="utf-8", errors="replace")
    total = re.search(r"EFI_FV_TOTAL_SIZE\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
    taken = re.search(r"EFI_FV_TAKEN_SIZE\s*=\s*(0x[0-9a-fA-F]+|\d+)", text)
    if not total or not taken:
        return {"known": False, "bytes": None, "path": str(path)}
    t = int(total.group(1), 0)
    k = int(taken.group(1), 0)
    return {"known": True, "total": t, "taken": k, "bytes": t - k, "path": str(path)}


def audit_current(root: Path, *, adt_path: Path | None = None,
                  fvmain_txt: Path | None = None) -> dict[str, Any]:
    r292 = r291.audit_oneplus(root, adt_path)
    caller_files: list[str] = []
    for base in (root / "drivers", root / "package", root / "tools"):
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in (".c", ".h", ".cpp"):
                continue
            if path.name == "CheeseburgerRpmUsbDiag.h":
                continue
            txt = path.read_text(encoding="utf-8", errors="replace")
            if PROPERTY in txt or "CheeseburgerRpmUsbDiag.h" in txt:
                caller_files.append(path.relative_to(root).as_posix())
    board_text = (root / "devices/cheeseburger/board.toml").read_text(
        encoding="utf-8", errors="replace") if (root / "devices/cheeseburger/board.toml").is_file() else ""
    board_slot = PROPERTY in board_text
    headroom = _fvmain_headroom(fvmain_txt)
    blockers: list[str] = []
    if not caller_files:
        blockers.append("usb_diag_uefi_or_xnu_producer_not_integrated")
    if not board_slot:
        blockers.append("usb_diag_adt_slot_not_in_board")
    if not headroom.get("known"):
        blockers.append("fvmain_headroom_unknown")
    elif headroom.get("bytes", 0) < 64:
        blockers.append("fvmain_headroom_insufficient_for_new_producer")
    return {
        "schema": SCHEMA, "round": "R2.93", "property": PROPERTY,
        "record_bytes": SIZE, "usb_config_expected_sha256": EXPECTED_USB_CONFIG_SHA256,
        "caller_source_files": sorted(caller_files), "board_has_slot": board_slot,
        "fvmain": headroom,
        "r292_verdict": r292["verdict"],
        "usb_stop_source_classification": r292["usb_stop_source_classification"],
        "package_blockers": sorted(set(blockers)),
        "handoff_abi_blockers": sorted(set(r292["package_blockers"])),
        "handoff_abi_ready": bool(r292["verdict"]["safe_diagnostic_package_ready"]),
        "package_ready_for_build": not blockers,
        "hardware_handoff_admission": False,
        "r3_authorized": False,
        "recommended_status": (
            "host_record_only_no_package" if blockers else "isolated_build_review"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--adt", type=Path)
    parser.add_argument("--fvmain-txt", type=Path)
    parser.add_argument("--audit", action="store_true")
    parser.add_argument("--host-replay", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    if args.host_replay:
        report = host_replay()
    else:
        report = audit_current(args.root, adt_path=args.adt, fvmain_txt=args.fvmain_txt)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
