#!/usr/bin/env python3
"""R2.89 offline prototype: bind a v3 40-byte cold handoff to same-boot
REBS, ADT and COM evidence without granting RPM/SCM/SSR authority.

This script consumes already-collected local files only.  Synthetic fixtures
are accepted for parser tests, but they are always labelled simulation-only
and can never produce hardware evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import cheeseburger_cb_rebs_capture as rebs_capture  # noqa: E402

SCHEMA = 1
REQUIRED_PHASES = ("postebs", "first", "prelocal")
EXPECTED_FIRMWARE = {
    "npa_sha256": "c5b1549fc0430671bece73c5d4f0f2e061aa605f7c8b6b51dbdfe47e94c73ea5",
    "glink_sha256": "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba",
    "usbconfig_sha256": "c81450d139adbb7bc1744a2dc21388e35dac7876913224d04b1c298c4f386d6f",
}
RPM_NODE_NAME = "power-controller@778000"
RPM_HANDOFF_VERSION = 3
PERMANENT_BLOCKERS = {
    "RPM_REMOTE_UNOBSERVED", "LAST_ACCESS_UNOBSERVED",
    "GLOBAL_EXCLUSION_UNOBSERVED",
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_info(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {"present": False}
    if not path.is_file():
        return {"present": False, "path": str(path)}
    data = path.read_bytes()
    return {"present": True, "path": str(path), "bytes": len(data),
            "sha256": sha256(data)}


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_adt_strict(data: bytes, at: int = 0) -> tuple[dict[str, Any], int]:
    """Parse Apple DT nodes while preserving duplicate-property evidence."""
    if at + 8 > len(data):
        raise ValueError("truncated ADT node")
    prop_count, child_count = struct.unpack_from("<II", data, at)
    at += 8
    props: dict[str, bytes] = {}
    duplicate_props: list[str] = []
    for _ in range(prop_count):
        if at + 36 > len(data):
            raise ValueError("truncated ADT property")
        raw_name, length = struct.unpack_from("<32sI", data, at)
        at += 36
        if at + length > len(data):
            raise ValueError("truncated ADT property value")
        name = raw_name.split(b"\0", 1)[0].decode("ascii")
        if name in props:
            duplicate_props.append(name)
        props[name] = data[at:at + length]
        at = (at + length + 3) & ~3
    children = []
    for _ in range(child_count):
        child, at = parse_adt_strict(data, at)
        children.append(child)
    name = props.get("name", b"").split(b"\0", 1)[0].decode("ascii", "replace")
    return {"name": name, "props": props, "duplicate_props": duplicate_props,
            "children": children}, at


def walk_adt_nodes(node: dict[str, Any], path: str = "") -> list[tuple[str, dict[str, Any]]]:
    here = (path + "/" + node["name"]) if path else "/" + node["name"]
    out = [(here, node)]
    for child in node["children"]:
        out.extend(walk_adt_nodes(child, here))
    return out


def analyze_adt(blob: bytes) -> dict[str, Any]:
    root, end = parse_adt_strict(blob)
    if end != len(blob):
        raise ValueError("ADT has trailing bytes")
    nodes = walk_adt_nodes(root)
    by_name: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for path, node in nodes:
        by_name.setdefault(node["name"], []).append((path, node))
    occurrences: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    duplicate_props: list[dict[str, str]] = []
    for path, node in nodes:
        for prop in node["duplicate_props"]:
            duplicate_props.append({"path": path, "property": prop})
        for key in ("qcom,rpm-handoff-version",
                    "qcom,rpm-transport-cold-handoff",
                    "qcom,usb-firmware-stop"):
            if key in node["props"]:
                occurrences.setdefault(key, []).append((path, node))
    chosen = by_name.get("chosen", [])
    rpm = by_name.get(RPM_NODE_NAME, [])
    return {
        "nodes": nodes,
        "chosen": chosen,
        "rpm_nodes": rpm,
        "occurrences": occurrences,
        "duplicate_props": duplicate_props,
        "node_names": [node["name"] for _, node in nodes],
    }


def parse_cold_record(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"present": True, "bytes": len(data),
                           "sha256": sha256(data), "issues": []}
    if len(data) != 40:
        out["valid"] = False
        out["issues"].append("cold_record_length_not_40")
        return out
    values = struct.unpack("<10I", data)
    names = ("version", "bytes", "flags", "ram_bytes", "tx_offset",
             "tx_length", "rx_offset", "rx_length", "next_message_id",
             "reserved")
    fields = dict(zip(names, values))
    out["fields"] = fields
    issues = out["issues"]
    if fields["version"] != 1:
        issues.append("cold_record_version")
    if fields["bytes"] != 40:
        issues.append("cold_record_self_length")
    if fields["flags"] != 7:
        issues.append("cold_record_flags")
    if fields["ram_bytes"] != 0x7000:
        issues.append("cold_record_ram_bytes")
    if fields["next_message_id"] == 0:
        issues.append("cold_record_next_message_id_zero")
    if fields["reserved"] != 0:
        issues.append("cold_record_reserved")
    tx_offset, tx_length = fields["tx_offset"], fields["tx_length"]
    rx_offset, rx_length = fields["rx_offset"], fields["rx_length"]
    if (min(tx_length, rx_length) < 512 or
            max(tx_length, rx_length) > 0x6ef8 or
            ((tx_offset | tx_length | rx_offset | rx_length) & 7) != 0):
        issues.append("cold_record_layout_alignment_or_size")
    else:
        if tx_offset > 0x6ef8 - tx_length or rx_offset > 0x6ef8 - rx_length:
            issues.append("cold_record_layout_bounds")
        if not (tx_offset + tx_length + 8 <= rx_offset or
                rx_offset + rx_length + 8 <= tx_offset):
            issues.append("cold_record_layout_overlap")
    out["valid"] = not issues
    return out


def parse_usb_stop(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"present": True, "bytes": len(data),
                           "sha256": sha256(data), "issues": []}
    if len(data) != 64:
        out["valid"] = False
        out["issues"].append("usb_stop_length_not_64")
        return out
    version, size, flags, previous_mode = struct.unpack_from("<4I", data, 0)
    controller, length = struct.unpack_from("<2Q", data, 16)
    core_type, closed_events, removed_interfaces, reserved = \
        struct.unpack_from("<4I", data, 32)
    grants, padding = struct.unpack_from("<2Q", data, 48)
    fields = {
        "version": version, "bytes": size, "flags": flags,
        "previous_mode": previous_mode, "controller": controller,
        "length": length, "core_type": core_type,
        "closed_events": closed_events,
        "removed_interfaces": removed_interfaces, "reserved": reserved,
        "grants": grants, "padding": padding,
    }
    out["fields"] = fields
    issues = out["issues"]
    if version != 1:
        issues.append("usb_stop_version")
    if size != 64:
        issues.append("usb_stop_self_length")
    if flags != 7:
        issues.append("usb_stop_flags")
    if previous_mode not in (1, 4, 0x10000):
        issues.append("usb_stop_previous_mode")
    if controller == 0 or (controller & 4095) != 0:
        issues.append("usb_stop_controller")
    if length == 0 or length > 0x1000000 or controller > (1 << 64) - 1 - length:
        issues.append("usb_stop_length")
    if core_type != 5:
        issues.append("usb_stop_core_type")
    if closed_events > 4:
        issues.append("usb_stop_closed_events")
    if not 1 <= removed_interfaces <= 64:
        issues.append("usb_stop_removed_interfaces")
    if reserved != 0 or grants != 0 or padding != 0:
        issues.append("usb_stop_reserved_or_grants")
    out["valid"] = not issues
    return out


def _desc_summary(desc: dict[str, Any]) -> dict[str, Any]:
    samples = desc.get("samples") or {}
    phases = {}
    all_valid = True
    all_zero = True
    nonces = set()
    layouts = set()
    for phase in REQUIRED_PHASES:
        s = samples.get(phase)
        if not isinstance(s, dict):
            phases[phase] = {"present": False}
            all_valid = False
            all_zero = False
            continue
        indices = [s.get("tx_read"), s.get("tx_write"),
                   s.get("rx_read"), s.get("rx_write")]
        second = [s.get("tx_read2"), s.get("tx_write2"),
                  s.get("rx_read2"), s.get("rx_write2")]
        valid = bool(s.get("valid") and s.get("tx_valid") and
                     s.get("rx_valid") and s.get("tx_stable") and
                     s.get("rx_stable") and indices == second)
        zero = valid and all(v == 0 for v in indices)
        nonce = s.get("nonce")
        if isinstance(nonce, str):
            nonces.add(nonce.lower())
        layout = (s.get("tx_offset"), s.get("tx_bytes"),
                  s.get("rx_offset"), s.get("rx_bytes"))
        if None not in layout:
            layouts.add(layout)
        phases[phase] = {"present": True, "valid": valid,
                         "all_zero": zero, "indices": indices,
                         "second_reads": second,
                         "local_ops": s.get("local_ops"),
                         "nonce": nonce, "layout": list(layout)}
        all_valid = all_valid and valid
        all_zero = all_zero and zero
    return {
        "phases": phases,
        "required_phases_present": all(phases[p].get("present") for p in REQUIRED_PHASES),
        "all_valid": all_valid,
        "all_four_indices_zero": all_zero,
        "nonces": sorted(nonces),
        "layouts": [list(x) for x in sorted(layouts, key=str)],
        "layout_unique": len(layouts) == 1,
        "diagnosis_complete": bool(desc.get("diagnosis_complete")),
        "outcome": desc.get("outcome"),
        "stationary_proves_exclusivity": bool(desc.get("stationary_proves_exclusivity")),
        "predecessor_exit_proven": bool(desc.get("predecessor_exit_proven")),
        "ap_fifo_global_exclusion_proven": bool(desc.get("ap_fifo_global_exclusion_proven")),
        "r3_authorized": bool(desc.get("r3_authorized")),
    }


def evaluate(rebs: dict[str, Any], desc: dict[str, Any], *,
             adt_path: Path | None = None,
             envelope: dict[str, Any] | None = None,
             cold_bytes: bytes | None = None,
             usb_stop_bytes: bytes | None = None,
             firmware_audit: dict[str, Any] | None = None,
             capture_verification: dict[str, Any] | None = None) -> dict[str, Any]:
    blockers: list[str] = []
    contradictions: list[str] = []
    cv = capture_verification or {}
    cv_files = cv.get("files") or {}
    capture = rebs.get("capture_integrity") or {}
    boot_ids = capture.get("boot_ids") or []
    single_boot_id = len(boot_ids) == 1
    com_boot_id = boot_ids[0] if single_boot_id else None
    strict = rebs.get("strict_acceptance") or {}
    strict_ready = bool(strict.get("ready"))
    capture_source_ok = bool(capture.get("capture_source_ok"))
    capture_session_ok = bool(capture.get("capture_session_ok"))
    capture_provenance_verified = bool(
        cv.get("provided") and cv.get("verified_from_files") and
        cv.get("strict_ready") and cv.get("raw_frames_verified") and
        cv.get("events_sidecar_ok") and cv.get("single_boot") and
        cv.get("capture_source_sha256") == capture.get("source_sha256") and
        cv.get("boot_ids") == boot_ids and
        not cv.get("reconnect_observed"))
    if not capture_provenance_verified:
        blockers.append("raw_capture_verification_missing")
    blocks = rebs.get("blocks") or []
    block = blocks[0] if len(blocks) == 1 else {}
    if not strict_ready:
        blockers.append("strict_capture_not_ready")
    if len(blocks) != 1:
        blockers.append("single_rebs_block_required")
    if not single_boot_id:
        blockers.append("single_com_boot_not_proven")
    if not capture_source_ok or not capture_session_ok:
        blockers.append("capture_source_not_strictly_consistent")

    status = block.get("status") or {}
    rebs_nonce = status.get("nonce_hex")
    rebs_ok = bool(block.get("record_integrity_valid") and
                   block.get("identity_valid") and
                   block.get("capture_complete") and
                   block.get("status_clean") and
                   block.get("allocation_verified"))
    callback_order = block.get("callback_order")
    if not rebs_ok:
        blockers.append("rebs_record_or_identity_not_clean")
    if callback_order != "npa_before_glink":
        blockers.append("rebs_callback_order_not_observed")
    if not (isinstance(rebs_nonce, str) and int(rebs_nonce, 16) != 0):
        blockers.append("rebs_nonce_missing_or_zero")
        rebs_nonce = None

    desc_summary = _desc_summary(desc)
    desc_nonce_match = (rebs_nonce is not None and
                        desc_summary["nonces"] == [rebs_nonce.lower()])
    if not desc_nonce_match:
        blockers.append("rebs_desc_nonce_mismatch")
    if not desc_summary["diagnosis_complete"]:
        blockers.append("xnu_desc_diagnosis_incomplete")
    if not desc_summary["all_valid"]:
        blockers.append("xnu_desc_sample_invalid")
    if not desc_summary["all_four_indices_zero"]:
        blockers.append("xnu_desc_indices_not_all_zero")
    if not desc_summary["layout_unique"]:
        blockers.append("xnu_desc_layout_not_unique")
    if desc_summary["r3_authorized"]:
        contradictions.append("historical_desc_claims_r3_authorized")
    if desc_summary["stationary_proves_exclusivity"]:
        contradictions.append("stationary_samples_claimed_exclusive")
    if desc_summary["predecessor_exit_proven"]:
        contradictions.append("desc_claimed_predecessor_exit_without_source")
    if desc_summary["ap_fifo_global_exclusion_proven"]:
        contradictions.append("desc_claimed_global_exclusion_without_source")

    npa = block.get("npa_counts") or {}
    pre = npa.get("pre") or []
    post = npa.get("post") or []
    npa_valid = bool(npa.get("observed") and npa.get("pre_snapshot_valid") and
                     npa.get("post_snapshot_valid") and
                     npa.get("context_stable") and
                     npa.get("counts_comparable"))
    npa_local_empty = (npa_valid and len(pre) == 4 and len(post) == 4 and
                       pre == post and all(v == 0 for v in pre[:3]) and
                       npa.get("waiter") == 0)
    blockers_names = sorted(set((block.get("blockers") or {}).get("names") or []))
    if not npa_valid:
        blockers.append("npa_counts_not_comparable")
    if not npa_local_empty:
        blockers.append("npa_local_queue_not_empty_observed")
    adt_info = file_info(adt_path)
    adt_model: dict[str, Any] | None = None
    adt_parsed = False
    if adt_path and adt_path.is_file():
        try:
            adt_model = analyze_adt(adt_path.read_bytes())
            adt_parsed = True
        except Exception as exc:
            blockers.append("adt_parse_failed")
            contradictions.append(f"adt_parse_failed:{exc}")
    else:
        blockers.append("adt_missing")

    rpm_nodes = adt_model["rpm_nodes"] if adt_model else []
    chosen_nodes = adt_model["chosen"] if adt_model else []
    occurrences = adt_model["occurrences"] if adt_model else {}
    duplicate_props = adt_model["duplicate_props"] if adt_model else []
    if adt_parsed:
        if len(chosen_nodes) != 1:
            blockers.append("adt_chosen_missing" if not chosen_nodes
                            else "adt_chosen_duplicate")
        if len(rpm_nodes) != 1:
            blockers.append("rpm_handoff_node_missing" if not rpm_nodes
                            else "rpm_handoff_node_duplicate")
        for item in duplicate_props:
            if item["property"] in {
                "qcom,rpm-handoff-version",
                "qcom,rpm-transport-cold-handoff",
                "qcom,usb-firmware-stop",
            }:
                blockers.append("adt_duplicate_target_property")
                contradictions.append(
                    "adt_duplicate_property:" + item["property"])
        for key, placements in occurrences.items():
            if len(placements) != 1:
                blockers.append("adt_property_duplicate_placement:" + key)
                contradictions.append("adt_property_placement_count:" + key)
    expected_nodes = {
        "qcom,rpm-handoff-version": rpm_nodes[0] if len(rpm_nodes) == 1 else None,
        "qcom,rpm-transport-cold-handoff": rpm_nodes[0] if len(rpm_nodes) == 1 else None,
        "qcom,usb-firmware-stop": chosen_nodes[0] if len(chosen_nodes) == 1 else None,
    }
    wrong_node: dict[str, bool] = {}
    for key, expected in expected_nodes.items():
        placements = occurrences.get(key, [])
        wrong_node[key] = bool(
            placements and (expected is None or
                            any(path != expected[0] for path, _ in placements)))
        if wrong_node[key]:
            blockers.append("property_wrong_node:" + key)

    rpm_props = expected_nodes["qcom,rpm-handoff-version"][1]["props"]         if expected_nodes["qcom,rpm-handoff-version"] else {}
    chosen_props = expected_nodes["qcom,usb-firmware-stop"][1]["props"]         if expected_nodes["qcom,usb-firmware-stop"] else {}
    version_raw = rpm_props.get("qcom,rpm-handoff-version")
    cold_prop = rpm_props.get("qcom,rpm-transport-cold-handoff")
    usb_prop = chosen_props.get("qcom,usb-firmware-stop")

    version_info: dict[str, Any] = {"present": version_raw is not None,
                                    "valid": False, "value": None}
    if version_raw is None:
        blockers.append("rpm_handoff_version_missing")
    elif len(version_raw) != 4:
        blockers.append("rpm_handoff_version_invalid_length")
    else:
        version_info["little_endian"] = int.from_bytes(version_raw, "little")
        version_info["big_endian"] = int.from_bytes(version_raw, "big")
        version_info["sha256"] = sha256(version_raw)
        version_info["empty_slot"] = version_raw == b"\0" * 4
        if version_info["little_endian"] != RPM_HANDOFF_VERSION:
            blockers.append("rpm_handoff_version_not_3")
            if version_info["big_endian"] == RPM_HANDOFF_VERSION:
                contradictions.append("rpm_handoff_version_wrong_endian")
        else:
            version_info["valid"] = True

    def select_payload(prop_bytes: bytes | None, external: bytes | None,
                       label: str) -> tuple[bytes | None, dict[str, Any]]:
        sources = []
        if prop_bytes is not None:
            sources.append(("adt", prop_bytes))
        if external is not None:
            sources.append(("external", external))
        info: dict[str, Any] = {"sources": [s for s, _ in sources],
                                "conflict": False, "empty_slot": False}
        if not sources:
            return None, info
        if len(sources) > 1 and any(data != sources[0][1] for _, data in sources[1:]):
            info["conflict"] = True
            blockers.append(label + "_external_conflict")
            contradictions.append(label + "_source_conflict")
            return None, info
        data = sources[0][1]
        info["source"] = "+".join(info["sources"])
        info["empty_slot"] = all(byte == 0 for byte in data)
        return data, info

    cold_bytes, cold_source = select_payload(cold_prop, cold_bytes, "cold_record")
    usb_stop_bytes, usb_source = select_payload(usb_prop, usb_stop_bytes,
                                                "usb_firmware_stop")
    cold = (parse_cold_record(cold_bytes) if cold_bytes is not None
            else {"present": False, "valid": False})
    cold.update({"source": cold_source, "empty_slot": cold_source.get("empty_slot")})
    usb_stop = (parse_usb_stop(usb_stop_bytes) if usb_stop_bytes is not None
                else {"present": False, "valid": False})
    usb_stop.update({"source": usb_source, "empty_slot": usb_source.get("empty_slot")})
    if not cold.get("present"):
        blockers.append("cold_record_missing")
    elif not cold.get("valid"):
        blockers.append("cold_record_invalid")
        contradictions.extend(f"cold:{x}" for x in cold.get("issues", []))
    if not usb_stop.get("present"):
        blockers.append("usb_firmware_stop_missing")
    elif not usb_stop.get("valid"):
        blockers.append("usb_firmware_stop_invalid")
        contradictions.extend(f"usb:{x}" for x in usb_stop.get("issues", []))

    # The cold record layout must equal the AP descriptor layout observed in
    # the same-boot CB-RAD samples.
    if cold.get("valid") and desc_summary["layout_unique"]:
        sample_layout = desc_summary["layouts"][0]
        record_layout = [cold["fields"]["tx_offset"], cold["fields"]["tx_length"],
                         cold["fields"]["rx_offset"], cold["fields"]["rx_length"]]
        cold["layout_matches_desc"] = record_layout == sample_layout
        if record_layout != sample_layout:
            blockers.append("cold_record_layout_not_observed_ap_layout")
            contradictions.append("cold_record_layout_differs_from_desc")
    else:
        cold["layout_matches_desc"] = False

    envelope_info = envelope or {}
    envelope_present = bool(envelope_info)
    binding: dict[str, Any] = {
        "envelope_present": envelope_present,
        "caller_supplied_not_attested": True,
    }
    if not envelope_present:
        blockers.append("cold_boot_binding_envelope_missing")
    else:
        if envelope_info.get("schema") != 1:
            blockers.append("binding_envelope_schema")
        env_nonce = envelope_info.get("boot_nonce")
        binding["boot_nonce_matches_rebs"] = (
            isinstance(env_nonce, str) and rebs_nonce is not None and
            env_nonce.lower() == rebs_nonce.lower())
        binding["boot_nonce_matches_desc"] = (
            isinstance(env_nonce, str) and
            desc_summary["nonces"] == [env_nonce.lower()])
        if not (binding["boot_nonce_matches_rebs"] and
                binding["boot_nonce_matches_desc"]):
            blockers.append("binding_boot_nonce_mismatch")
        binding["com_boot_id_matches_capture"] = (
            com_boot_id is not None and
            envelope_info.get("com_boot_id") == com_boot_id)
        if not binding["com_boot_id_matches_capture"]:
            blockers.append("binding_com_boot_id_mismatch")
        if adt_info.get("present"):
            binding["adt_sha256_matches"] = (
                envelope_info.get("adt_sha256") == adt_info.get("sha256"))
            if not binding["adt_sha256_matches"]:
                blockers.append("binding_adt_sha256_mismatch")
        else:
            binding["adt_sha256_matches"] = False
        if cold.get("present"):
            binding["cold_record_sha256_matches"] = (
                envelope_info.get("cold_record_sha256") == cold.get("sha256"))
            if not binding["cold_record_sha256_matches"]:
                blockers.append("binding_cold_record_sha256_mismatch")
        if usb_stop.get("present"):
            binding["usb_stop_sha256_matches"] = (
                envelope_info.get("usb_stop_sha256") == usb_stop.get("sha256"))
            if not binding["usb_stop_sha256_matches"]:
                blockers.append("binding_usb_stop_sha256_mismatch")
        for field, name in (
            ("capture_jsonl_sha256", "capture_jsonl"),
            ("raw_frames_sha256", "raw_frames"),
            ("events_jsonl_sha256", "events_jsonl"),
        ):
            actual = (cv_files.get(name) or {}).get("sha256")
            binding[field + "_matches"] = bool(actual and
                                                envelope_info.get(field) == actual)
            if not binding[field + "_matches"]:
                blockers.append("binding_" + field + "_mismatch")

    firmware = {
        "expected": EXPECTED_FIRMWARE,
        "rebs_identity_assessed": bool(block.get("identity_valid")),
        "usbconfig_identity_not_in_rebs": True,
    }
    if firmware_audit:
        fd = ((firmware_audit.get("evidence") or {}).get("main_fd") or {})
        firmware["audited_main_fd"] = {
            "glink_sha256": fd.get("glink_pe_sha256"),
            "npa_sha256": fd.get("npa_pe_sha256"),
            "usbconfig_sha256": fd.get("usbconfig_pe_sha256"),
        }
        firmware["audit_matches_expected"] = all(
            firmware["audited_main_fd"].get(k) == v
            for k, v in EXPECTED_FIRMWARE.items())
        if not firmware["audit_matches_expected"]:
            blockers.append("firmware_audit_mismatch")
    else:
        firmware["audit_matches_expected"] = False
        blockers.append("firmware_audit_missing")
    if envelope_present:
        env_fw = envelope_info.get("firmware_sha256") or {}
        firmware["binding_matches_expected"] = all(
            env_fw.get(k) == v for k, v in EXPECTED_FIRMWARE.items())
        if not firmware["binding_matches_expected"]:
            blockers.append("binding_firmware_sha256_mismatch")

    synthetic = bool((envelope or {}).get("synthetic") or
                     rebs.get("synthetic_marker") or
                     desc.get("synthetic_marker"))
    # Always remain false: none of these formats contain remote/global proof.
    remote_cleanup_proven = False
    global_exclusion_proven = False
    predecessor_exit_proven = False

    # Same-boot local chain completeness requires strict capture source,
    # nonce match, valid descriptors, v3 cold record, USB stop record, firmware
    # audit/binding and no contradictions. It deliberately does NOT require
    # remote cleanup or global exclusivity, which remain separate unknowns.
    local_chain_complete = (
        strict_ready and capture_source_ok and capture_session_ok and
        single_boot_id and rebs_ok and
        callback_order == "npa_before_glink" and desc_nonce_match and
        desc_summary["diagnosis_complete"] and desc_summary["all_valid"] and
        desc_summary["all_four_indices_zero"] and desc_summary["layout_unique"] and
        npa_valid and npa_local_empty and adt_parsed and
        version_info.get("valid", False) and
        cold.get("valid", False) and cold.get("layout_matches_desc", False) and
        usb_stop.get("valid", False) and
        binding.get("boot_nonce_matches_rebs", False) and
        binding.get("boot_nonce_matches_desc", False) and
        binding.get("com_boot_id_matches_capture", False) and
        binding.get("adt_sha256_matches", False) and
        binding.get("cold_record_sha256_matches", False) and
        binding.get("usb_stop_sha256_matches", False) and
        binding.get("capture_jsonl_sha256_matches", False) and
        binding.get("raw_frames_sha256_matches", False) and
        binding.get("events_jsonl_sha256_matches", False) and
        firmware.get("audit_matches_expected", False) and
        firmware.get("binding_matches_expected", False) and
        not contradictions
    )
    hardware_evidence_ready = bool(
        local_chain_complete and capture_provenance_verified and not synthetic)

    return {
        "schema": SCHEMA,
        "round": "R2.89",
        "inputs": {
            "rebs": file_info(Path(rebs.get("_path"))) if rebs.get("_path") else None,
            "desc": file_info(Path(desc.get("_path"))) if desc.get("_path") else None,
            "adt": adt_info,
            "adt_layout": {
                "supported_reference_node": RPM_NODE_NAME,
                "rpm_nodes": [path for path, _ in rpm_nodes],
                "chosen_nodes": [path for path, _ in chosen_nodes],
                "wrong_node": wrong_node,
                "duplicate_props": duplicate_props,
            },
            "rpm_handoff_version": version_info,
            "raw_capture_verification": cv,
            "cold_record": cold,
            "usb_firmware_stop": usb_stop,
            "firmware_audit": firmware_audit is not None,
        },
        "boot_identity": {
            "com_boot_id": com_boot_id,
            "single_com_boot": single_boot_id,
            "rebs_nonce": rebs_nonce,
            "desc_nonces": desc_summary["nonces"],
            "rebs_desc_nonce_match": desc_nonce_match,
            "com_boot_id_equals_rebs_nonce": False,
            "namespaces_are_distinct": True,
            "independent_boot_attestation": False,
        },
        "capture_integrity": {
            "raw_capture_provenance_verified": capture_provenance_verified,
            "strict_acceptance_ready": strict_ready,
            "capture_source_ok": capture_source_ok,
            "capture_session_ok": capture_session_ok,
            "capture_lossless_during_capture": bool(
                capture.get("capture_lossless_during_capture")),
            "dropped_bytes_initial": capture.get("dropped_bytes_initial"),
            "dropped_bytes_final": capture.get("dropped_bytes_final"),
            "strict_reasons": strict.get("reasons", []),
        },
        "firmware_identity": firmware,
        "npa_evidence": {
            "valid": npa_valid,
            "local_empty_observed": npa_local_empty,
            "pre_counts": pre,
            "post_counts": post,
            "waiter": npa.get("waiter"),
            "permanent_blockers": blockers_names,
            "npa_local_stop_observed": npa_local_empty,
            "npa_global_stop_proven": False,
        },
        "cold_record": cold,
        "usb_firmware_stop": usb_stop,
        "binding": binding,
        "xnu_review": {
            **{k: desc_summary[k] for k in (
                "required_phases_present", "all_valid",
                "all_four_indices_zero", "diagnosis_complete", "outcome",
                "stationary_proves_exclusivity", "predecessor_exit_proven",
                "ap_fifo_global_exclusion_proven", "r3_authorized")},
            "phases": desc_summary["phases"],
        },
        "verdict": {
            "simulation_only": synthetic,
            "raw_capture_provenance_verified": capture_provenance_verified,
            "local_chain_logic_complete": local_chain_complete,
            "hardware_evidence_ready": hardware_evidence_ready,
            "local_fence_observed": bool(
                desc_summary["all_four_indices_zero"] and npa_local_empty),
            "remote_cleanup_proven": remote_cleanup_proven,
            "global_exclusion_proven": global_exclusion_proven,
            "predecessor_exit_proven": predecessor_exit_proven,
            "r3_authorized": False,
            "blockers": sorted(set(blockers)),
            "contradictions": sorted(set(contradictions)),
            "boundaries": [
                "REBS BootNonce and COM boot_id are distinct correlation namespaces",
                "The offline binding envelope is caller-supplied, not attested",
                "Hardware evidence requires raw COM/JSONL/events verification from the same capture; a synthetic flag alone cannot promote a chain",
                "Local four-index zero and NPA empty observations do not prove remote cleanup or AP FIFO exclusivity",
                "Synthetic fixtures never count as hardware evidence",
            ],
        },
    }


def _capture_verification_from_files(jsonl: Path, raw: Path | None,
                                     events: Path | None) -> tuple[dict[str, Any], dict[str, Any]]:
    report = rebs_capture.interpret_capture_file(
        jsonl, raw_path=raw, events_path=events,
        use_auto_events=True)
    report["_path"] = str(jsonl.resolve())
    integrity = report.get("capture_integrity") or {}
    raw_info = integrity.get("raw_frames") or {}
    events_info = integrity.get("events_sidecar") or {}
    cv = {
        "provided": True,
        "verified_from_files": bool(raw and events and raw.is_file() and events.is_file() and
                                   raw_info.get("verified") is True and events_info.get("ok") is True),
        "strict_ready": bool((report.get("strict_acceptance") or {}).get("ready")),
        "raw_frames_verified": raw_info.get("verified") is True,
        "events_sidecar_ok": events_info.get("ok") is True,
        "events_sidecar_present": bool(events_info.get("provided")),
        "single_boot": bool(integrity.get("single_boot")),
        "reconnect_observed": bool(events_info.get("reconnect_observed")),
        "capture_source_sha256": integrity.get("source_sha256"),
        "boot_ids": list(integrity.get("boot_ids") or []),
        "files": {
            "capture_jsonl": file_info(jsonl),
            "raw_frames": file_info(raw),
            "events_jsonl": file_info(events),
        },
    }
    return report, cv


def load_inputs(args: argparse.Namespace) -> dict[str, Any]:
    capture_verification = None
    if args.capture_jsonl:
        rebs, capture_verification = _capture_verification_from_files(
            args.capture_jsonl, args.raw_frames, args.events_jsonl)
        if args.rebs:
            supplied = load_json(args.rebs)
            if (supplied.get("capture_integrity") or {}).get("source_sha256") !=                     (rebs.get("capture_integrity") or {}).get("source_sha256"):
                raise ValueError("--rebs source_sha256 differs from raw capture rebuild")
            if supplied.get("blocks") != rebs.get("blocks"):
                raise ValueError("--rebs blocks differ from raw capture rebuild")
    else:
        rebs = load_json(args.rebs)
        rebs["_path"] = str(args.rebs.resolve())
    desc = load_json(args.desc)
    desc["_path"] = str(args.desc.resolve())
    envelope = load_json(args.envelope) if args.envelope else None
    audit = load_json(args.firmware_audit) if args.firmware_audit else None
    cold = args.cold_record.read_bytes() if args.cold_record else None
    usb = args.usb_stop.read_bytes() if args.usb_stop else None
    return evaluate(rebs, desc, adt_path=args.adt, envelope=envelope,
                    cold_bytes=cold, usb_stop_bytes=usb,
                    firmware_audit=audit,
                    capture_verification=capture_verification)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebs", type=Path,
                        help="capture interpreter JSON for one same-boot CB-REBS block")
    parser.add_argument("--capture-jsonl", type=Path,
                        help="same-boot COM JSONL; rebuilds REBS and raw-capture provenance")
    parser.add_argument("--raw-frames", type=Path,
                        help="original raw UXNL1 stream for independent capture verification")
    parser.add_argument("--events-jsonl", type=Path,
                        help="capture event sidecar for independent capture verification")
    parser.add_argument("--desc", required=True, type=Path,
                        help="CB-RAD descriptor parser JSON from the same boot")
    parser.add_argument("--adt", type=Path,
                        help="captured ADT; reference RPM node power-controller@778000 holds version/cold and chosen holds usb stop")
    parser.add_argument("--envelope", type=Path,
                        help="caller-supplied same-boot binding envelope JSON")
    parser.add_argument("--cold-record", type=Path,
                        help="explicit 40-byte v3 cold record binary")
    parser.add_argument("--usb-stop", type=Path,
                        help="explicit 64-byte USB firmware stop binary")
    parser.add_argument("--firmware-audit", type=Path,
                        help="R2.83 firmware audit JSON")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args(argv)
    if not args.rebs and not args.capture_jsonl:
        parser.error("one of --rebs or --capture-jsonl is required")
    report = load_inputs(args)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    ready = report["verdict"]["hardware_evidence_ready"]
    return 1 if args.require_complete and not ready else 0


if __name__ == "__main__":
    raise SystemExit(main())
