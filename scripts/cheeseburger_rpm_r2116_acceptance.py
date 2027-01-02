#!/usr/bin/env python3
"""R2.115/R2.116 offline acceptance view for v3 cold handoff evidence.

This tool consumes already-collected R2.112 files and optional candidate data.
It reuses the existing UXNL1 bundle parser, the R2.89 cold-record parsers, and
the R2.113 fixed-PE send/wait replay.  It never accesses hardware, never clears
an index and never publishes a VERSION request.  Offline model acceptance is
kept separate from hardware evidence and production admission.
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

import cheeseburger_rpm_r2113_tx_path as tx_path  # noqa: E402
import cheeseburger_rpm_r289_cold_evidence_chain as chain  # noqa: E402
import cheeseburger_rpm_r297_bundle as bundle_parser  # noqa: E402

SCHEMA = 1
EXPECTED_GLINK_PE_SHA256 = tx_path.PE_SHA256
EXPECTED_AP_LAYOUT = {
    "tx_offset": 0x200,
    "tx_bytes": 0x6F8,
    "rx_offset": 0x900,
    "rx_bytes": 0x6F8,
}
PERMANENT_BLOCKER_MASK = 0x700000
PERMANENT_BLOCKER_NAMES = (
    "RPM_REMOTE_UNOBSERVED",
    "LAST_ACCESS_UNOBSERVED",
    "GLOBAL_EXCLUSION_UNOBSERVED",
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _bytes_from(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, list):
        try:
            return bytes(int(x) for x in value)
        except (TypeError, ValueError):
            return None
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return None
    return None


def _payload(candidate: dict[str, Any], name: str) -> bytes | None:
    value = candidate.get(name)
    if value is not None:
        return _bytes_from(value)
    return _bytes_from(candidate.get(name + "_hex"))


def sagit_contract_table() -> dict[str, dict[str, str]]:
    """Map the reference writer/reader contract to this board's evidence.

    The table is descriptive and hash-pinned by the reviewed R2.83 source.
    It is not proof that an external record exists for the current boot.
    """
    return {
        "ProducerStopped": {
            "reference_source": (
                "ios_sagit boot/bridge/handoff/usb_rpm.cpp:51-75; "
                "usb_firmware_stop.h; RPMTransportCold::Required=7"
            ),
            "write_time": (
                "bridge_usb_rpm_finish calls requests.finish(), copies the "
                "chosen USB FirmwareStop record, then calls cold.finish(stop)"
            ),
            "meaning": (
                "software stop/unbind/interface removal evidence for the "
                "USB/NPA side; not a clock/PHY reset or DMA-isolation proof"
            ),
            "r2112_status": "UNKNOWN: no 64-byte USB stop record or producer stop record",
            "gap": "same-boot producer-stop record and its origin must be captured",
        },
        "ResetFenced": {
            "reference_source": "firmware_rpm_cold.h:90-98; RPMTransport.h:251-258",
            "write_time": (
                "cold.finish checks tx/rx local descriptor words are zero, "
                "then publishes flags=7; initializeCold requires TX tail/head "
                "and RX tail zero and does not clear cursors"
            ),
            "meaning": (
                "local descriptor fence only; it is not remote RPM reset, "
                "peer cleanup acknowledgement, or global AP FIFO exclusion"
            ),
            "r2112_status": (
                "PARTIAL: three later AP samples are all zero, but they are not "
                "a producer fence at cold.finish time and are non-atomic"
            ),
            "gap": "captured cold.finish fence and same-transition index evidence",
        },
        "EFIExited": {
            "reference_source": "usb_rpm.cpp:69-75; QcomRPM.cpp:83-96",
            "write_time": "cold record is published in the UEFI exit/finish path",
            "meaning": (
                "local UEFI exit observation; it does not prove that firmware "
                "or an earlier owner stopped touching the RPM FIFO"
            ),
            "r2112_status": "DIRECT: type-5 EBS success event, stage 6, attempt 1",
            "gap": "no sagit 40-byte cold record binding this event to nextMessageID",
        },
        "TOCAndInstanceUnchanged": {
            "reference_source": (
                "firmware_rpm_cold.h:31-48,65-87; firmware_image.h code pin"
            ),
            "write_time": "prepare pins loaded image/TOC; finish re-reads selected TOC words and immutable fields",
            "meaning": "same loaded object and descriptor table across the stop window",
            "r2112_status": (
                "PARTIAL: AP layout is identical in three later samples; no "
                "GlinkDxe loaded-instance identity or full TOC digest is present"
            ),
            "gap": "same-boot instance identity, load range, and before/after TOC digest",
        },
        "NextMessageID": {
            "reference_source": (
                "usb_rpm.cpp:61-65 passes requests.nextMessageID(); "
                "RPMTransport.h:251-258 sets messageID=h.nextMessageID-1 and "
                "sends VERSION(0,1,0); RPMTransport.h:318-340 increments it "
                "only when a later resource write(9,...) is built"
            ),
            "write_time": "before exit, from the USB request producer; stored in cold record",
            "meaning": (
                "strict v3 record field. VERSION and OPEN do not consume it; "
                "it becomes the first resource-write wire id after the successful "
                "VERSION/OPEN handshake. It is not the resource id in the packet"
            ),
            "r2112_status": (
                "UNKNOWN: R2.112 has REBS message_id=3, which is a different "
                "namespace and is not the cold record nextMessageID"
            ),
            "gap": (
                "no local requests.nextMessageID source; NPA boundary counts and "
                "REBS message_id cannot substitute"
            ),
        },
        "SingleConsumer": {
            "reference_source": (
                "firmware_rpm_cold.h:73-81 enumerates Glink protocol handles "
                "and rejects only distinct protocol pointers; multiple handles "
                "may point at the same interface instance"
            ),
            "write_time": "during prepare, before cold record publication",
            "meaning": (
                "multiple handles are acceptable if their returned protocol "
                "pointer is the same. This does not identify a consumer name, "
                "prove predecessor exit, or prove there is one successor writer"
            ),
            "r2112_status": "UNKNOWN: no local handle enumeration or protocol-instance trace",
            "gap": (
                "same-boot handle count plus returned protocol-instance identity; "
                "unique successor writer is a separate stronger claim"
            ),
        },
        "InitialVERSIONPrefix": {
            "reference_source": (
                "RPMTransport.h:206-259 accepts only channel-1 VERSION/VERSION_ACK "
                "prefix; main CheeseburgerRpmColdHandshakeAdapter additionally "
                "rejects any prequeued VERSION_ACK"
            ),
            "write_time": "read before fresh VERSION publication; never treated as the new ACK",
            "meaning": "prefix bytes must be preserved and freshness must be explicit",
            "r2112_status": "UNKNOWN: type-5 AP block carries indices only, not RX prefix bytes",
            "gap": "captured RX prefix with command/version/arrival binding to this consumer",
        },
        "V2LiveAdopt": {
            "reference_source": "QcomRPM.cpp:83-92; RPMTransport.h:261-272",
            "write_time": "separate v2 live-channel path; requires 48-byte record and drains TX tail",
            "meaning": "not the v3 40-byte cold path and must not be mixed with it",
            "r2112_status": "NOT APPLICABLE/UNKNOWN: no 48-byte live record in R2.112",
            "gap": "a separately identified v2 capture if that route is ever chosen",
        },
        "ResourceIDDomain": {
            "reference_source": (
                "RPMTransport.h:318-340 write(type,id,set,..) puts id in packet+20 "
                "and calls send(9,1,0,...); send(0,1,0) is VERSION and "
                "send(2,1,...) opens rpm_requests"
            ),
            "write_time": "resource id exists only in later resource-write packets",
            "meaning": (
                "resource id is not a consumer id, handle id, message id, or "
                "field of the 40-byte cold record; VERSION/OPEN do not use it"
            ),
            "r2112_status": "NOT APPLICABLE to cold handoff record",
            "gap": "no resource request is authorized in this round",
        },
    }


def _ap_summary(bundle: dict[str, Any]) -> dict[str, Any]:
    inner = bundle.get("bundle") or {}
    header = inner.get("header") or {}
    rows = inner.get("ap") or []
    layouts = {
        (row.get("tx_offset"), row.get("tx_bytes"),
         row.get("rx_offset"), row.get("rx_bytes"))
        for row in rows if isinstance(row, dict)
    }
    phases = [row.get("phase") for row in rows if isinstance(row, dict)]
    nonces = {row.get("nonce") for row in rows if isinstance(row, dict)}
    all_zero = bool(rows) and all(
        row.get("status") == 1 and row.get("validity_flags") == 31 and
        row.get("toc_rc") == 0 and row.get("gate") == 1 and
        row.get("reads") == 8 and row.get("local_ops") == 0 and
        row.get("tx_read") == 0 and row.get("tx_write") == 0 and
        row.get("rx_read") == 0 and row.get("rx_write") == 0 and
        row.get("tx_read2") == 0 and row.get("tx_write2") == 0 and
        row.get("rx_read2") == 0 and row.get("rx_write2") == 0
        for row in rows if isinstance(row, dict)
    ) and len(rows) == 3
    layout_ok = layouts == {(
        EXPECTED_AP_LAYOUT["tx_offset"], EXPECTED_AP_LAYOUT["tx_bytes"],
        EXPECTED_AP_LAYOUT["rx_offset"], EXPECTED_AP_LAYOUT["rx_bytes"],
    )}
    return {
        "phase_count": len(rows),
        "phases": phases,
        "nonces": sorted(str(x) for x in nonces),
        "header_boot_nonce": header.get("boot_nonce"),
        "layout_unique_and_pvt1": layout_ok,
        "all_samples_valid": bool(rows) and all(
            isinstance(row, dict) and row.get("status") == 1 and
            row.get("validity_flags") == 31 for row in rows),
        "all_four_indices_zero": all_zero,
        "local_ops_zero": bool(rows) and all(
            isinstance(row, dict) and row.get("local_ops") == 0 for row in rows),
        "toc_rc_zero": bool(rows) and all(
            isinstance(row, dict) and row.get("toc_rc") == 0 for row in rows),
    }


def classify_r2112(parsed: dict[str, Any], *,
                   acceptance: dict[str, Any] | None = None,
                   observation: dict[str, Any] | None = None) -> dict[str, Any]:
    """Classify the R2.112 same-boot evidence without promoting it to handoff."""
    inner = parsed.get("bundle") or {}
    header = inner.get("header") or {}
    ebs = inner.get("ebs") or {}
    w0 = inner.get("return_w0") or {}
    raw = parsed.get("raw") or {}
    ap = _ap_summary(parsed)
    boot_ids = parsed.get("boot_ids") or []
    boot_id = parsed.get("boot_id")
    single_boot = isinstance(boot_ids, list) and len(boot_ids) == 1 and boot_ids[0] == boot_id
    raw_exact = bool(raw.get("provided") and raw.get("verified") and
                     raw.get("exact_consumption") and raw.get("matches_jsonl"))
    base_valid = bool(
        not parsed.get("synthetic") and
        parsed.get("diagnostic_complete") and
        parsed.get("transport_accept") and
        parsed.get("raw_verified") and
        raw_exact and
        single_boot and
        parsed.get("capture_window_lossless") and
        parsed.get("raw_capture_lossless") and
        parsed.get("window_contiguous") and
        parsed.get("arrival_monotonic") and
        not parsed.get("conflicting_duplicates") and
        not parsed.get("sequence_gaps") and
        not parsed.get("out_of_order") and
        parsed.get("bundle_count", 0) >= 1 and
        parsed.get("unique_bundle_count") == 1 and
        inner.get("crc_actual") == inner.get("crc_stored") and
        header.get("boot_id") == boot_id and
        header.get("boot_nonce") not in (None, 0)
    )
    w0_direct = bool(
        w0.get("present") and w0.get("valid") and w0.get("value") == 0 and
        w0.get("status") == "valid_zero" and
        w0.get("attempt") == ebs.get("success_attempt")
    )
    ebs_success = bool(
        ebs.get("success_attempt") and
        ebs.get("attempts_used") == 1 and
        ebs.get("success_attempt") == 1
    )
    blockers_mask = int(ebs.get("blockers") or 0)
    permanent_preserved = (blockers_mask & PERMANENT_BLOCKER_MASK) == PERMANENT_BLOCKER_MASK
    contradictions: list[str] = []
    if not permanent_preserved:
        contradictions.append("rpm_observation_blockers_missing")
    if ap["nonces"] and ap["nonces"] != [str(header.get("boot_nonce"))]:
        contradictions.append("ap_nonce_differs_from_bundle_header")
    if inner.get("blockers"):
        contradictions.append("type5_inner_blockers_nonempty")
    if inner.get("contradictions"):
        contradictions.append("type5_inner_contradictions_nonempty")
    direct_checks = {
        "same_boot_raw_and_bundle_valid": base_valid,
        "return_w0_zero_direct": w0_direct,
        "ebs_success_attempt_one": ebs_success,
        "ap_three_phases_present": ap["phase_count"] == 3,
        "ap_samples_valid": ap["all_samples_valid"],
        "ap_layout_unique_and_pvt1": ap["layout_unique_and_pvt1"],
        "ap_four_indices_zero_in_all_samples": ap["all_four_indices_zero"],
        "ap_local_ops_zero_and_toc_rc_zero": ap["local_ops_zero"] and ap["toc_rc_zero"],
        "permanent_rpm_observation_blockers_preserved": permanent_preserved,
    }
    if acceptance is not None:
        direct_checks["acceptance_binary_ready"] = bool(
            ((acceptance.get("binary") or {}).get("ready")))
        direct_checks["acceptance_dual_path_confirmed"] = bool(
            ((acceptance.get("dual_path") or {}).get("confirmed")))
    if observation is not None:
        direct_checks["observation_window_300s_ready"] = bool(
            observation.get("health_window_300s_ready"))

    direct_valid = all(direct_checks.values()) and not contradictions
    proof = tx_path.ring_send_wait_proof()
    conditional = [
        {
            "claim": "R2.112 W0=0 on the fixed GlinkDxe path implies at least one local 0x4ec0 TX write-index store",
            "basis": [
                "R2.112 return_w0 is valid_zero for stage 0x106",
                "R2.113/R2.114 fixed PE path proof and Unicorn replay",
            ],
            "conditions": [
                "exact GlinkDxe SHA-256 7937a8bb...",
                "0x4d20 call with x3=0x30 and x4=0",
                "verified 0x50c8/0x4da8 transport path and initialized callback",
            ],
            "limit": "not proof of peer receipt, remote cleanup, or exclusivity",
        },
        {
            "claim": "Under single-writer/no-reset preconditions, the same-memory send cannot be followed by a genuine all-zero wait",
            "basis": proof["interpretation"],
            "conditions": proof["preconditions"],
            "limit": (
                "R2.112 has no same-boot pre-send index sample, so the required "
                "intervening state change cannot be attributed to peer versus reset/local clear"
            ),
        },
    ]
    unknown = [
        "producer_stopped_record_absent",
        "remote_rpm_cleanup_unobserved",
        "ap_fifo_global_exclusion_unobserved",
        "glink_loaded_instance_identity_unobserved",
        "same_boot_full_toc_digest_unobserved",
        "next_message_id_unobserved",
        "single_consumer_handle_enumeration_unobserved",
        "rx_initial_prefix_bytes_unobserved",
        "pre_send_index_state_unobserved",
        "watchdog_or_predecessor_exit_unobserved",
    ]
    blockers = [
        "cold_handoff_record_missing",
        "usb_firmware_stop_record_missing",
        "producer_stopped_unobserved",
        "toc_and_instance_immutability_unobserved",
        "next_message_id_unobserved",
        "single_consumer_unobserved",
        "rx_initial_prefix_freshness_unobserved",
    ]
    return {
        "schema": SCHEMA,
        "round": "R2.115/R2.116",
        "direct_checks": direct_checks,
        "direct_evidence_valid": direct_valid,
        "direct_evidence": {
            "boot_id": boot_id,
            "boot_nonce": header.get("boot_nonce"),
            "return_w0": w0,
            "ebs": {k: ebs.get(k) for k in (
                "success_attempt", "attempts_used", "stage", "status",
                "message_id_before", "message_id_after", "waiter_before",
                "waiter_after", "count_before", "count_after", "blockers")},
            "ap": ap,
            "capture": {
                "raw_exact": raw_exact,
                "window_contiguous": parsed.get("window_contiguous"),
                "raw_capture_lossless": parsed.get("raw_capture_lossless"),
                "capture_window_lossless": parsed.get("capture_window_lossless"),
                "first_sequence": parsed.get("first_sequence"),
                "last_sequence": parsed.get("last_sequence"),
                "full_boot_capture_from_sequence_1": parsed.get(
                    "full_boot_capture_from_sequence_1"),
            },
            "blockers_mask": f"0x{blockers_mask:x}",
            "permanent_observation_blockers": list(PERMANENT_BLOCKER_NAMES),
        },
        "conditional_inference": conditional,
        "r2114_same_memory_proof": proof,
        "unknown": unknown,
        "contradictions": sorted(set(contradictions)),
        "blockers": blockers,
        "cold_handoff_ready": False,
        "hardware_evidence_ready": False,
        "version_only_negotiation_review_ready": False,
        "resources_allowed": False,
        "r3_authorized": False,
        "production_gate_unchanged": True,
    }


def _prefix_summary(data: bytes) -> dict[str, Any]:
    issues: list[str] = []
    commands: list[int] = []
    if len(data) > 256 or (len(data) & 7) != 0:
        issues.append("initial_prefix_size_or_alignment")
    for at in range(0, len(data) - 7, 8):
        word0, word1 = struct.unpack_from("<II", data, at)
        command = word0 & 0xFFFF
        version = word0 >> 16
        commands.append(command)
        if version != 1 or command not in (0, 1) or (command == 1 and word1 != 0):
            issues.append("initial_version_invalid_frame")
        if command == 1:
            issues.append("prequeued_version_ack")
    return {
        "bytes": len(data),
        "frame_count": len(data) // 8,
        "commands": commands,
        "version_requests": commands.count(0),
        "version_acks": commands.count(1),
        "issues": sorted(set(issues)),
    }


def evaluate_candidate(parsed: dict[str, Any],
                       candidate: dict[str, Any] | None) -> dict[str, Any]:
    """Evaluate a candidate v3 record as a model, never as hardware evidence."""
    if candidate is None:
        return {
            "present": False,
            "logic_contract_satisfied": False,
            "model_acceptance_ready": False,
            "hardware_evidence_ready": False,
            "blockers": ["candidate_missing"],
            "contradictions": [],
        }
    inner = parsed.get("bundle") or {}
    header = inner.get("header") or {}
    blockers: list[str] = []
    contradictions: list[str] = []
    cold_bytes = _payload(candidate, "cold_record")
    cold = chain.parse_cold_record(cold_bytes) if cold_bytes is not None else {
        "present": False, "valid": False, "issues": ["cold_record_missing"],
    }
    if not cold.get("valid"):
        blockers.append("cold_record_invalid_or_missing")
        if cold_bytes is not None:
            contradictions.extend(f"cold:{x}" for x in cold.get("issues", []))
    usb_bytes = _payload(candidate, "usb_stop_record")
    usb = chain.parse_usb_stop(usb_bytes) if usb_bytes is not None else {
        "present": False, "valid": False, "issues": ["usb_stop_missing"],
    }
    if not usb.get("valid"):
        blockers.append("usb_stop_record_invalid_or_missing")
        if usb_bytes is not None:
            contradictions.extend(f"usb_stop:{x}" for x in usb.get("issues", []))
    cold_fields = cold.get("fields") or {}
    expected_nonce = header.get("boot_nonce")
    checks: dict[str, bool] = {}
    checks["cold_record_valid"] = bool(cold.get("valid"))
    checks["handoff_mode_cold_v3"] = candidate.get("handoff_mode", "cold_v3") == "cold_v3"
    checks["boot_nonce_matches"] = (
        expected_nonce is not None and candidate.get("boot_nonce") == expected_nonce)
    checks["record_layout_matches_actual_ap"] = (
        cold.get("valid") and
        cold_fields.get("tx_offset") == EXPECTED_AP_LAYOUT["tx_offset"] and
        cold_fields.get("tx_length") == EXPECTED_AP_LAYOUT["tx_bytes"] and
        cold_fields.get("rx_offset") == EXPECTED_AP_LAYOUT["rx_offset"] and
        cold_fields.get("rx_length") == EXPECTED_AP_LAYOUT["rx_bytes"])
    checks["glink_pe_identity"] = (
        candidate.get("glink_pe_sha256") == EXPECTED_GLINK_PE_SHA256)
    identity_before = candidate.get("glink_runtime_identity_before")
    identity_after = candidate.get("glink_runtime_identity_after")
    identity_reference = candidate.get("glink_runtime_identity_reference")
    checks["glink_runtime_instance_bound"] = bool(
        identity_before and identity_before == identity_after == identity_reference)
    toc_before = candidate.get("toc_sha256_before")
    toc_after = candidate.get("toc_sha256_after")
    toc_reference = candidate.get("toc_reference_sha256")
    checks["toc_unchanged_and_bound"] = bool(
        toc_before and toc_before == toc_after == toc_reference)
    handles = candidate.get("protocol_handle_instances")
    handle_count = candidate.get("protocol_handle_count")
    handles_well_typed = (
        isinstance(handles, list) and len(handles) > 0 and
        all(isinstance(x, str) and bool(x) for x in handles))
    checks["sagit_protocol_handles_observed"] = (
        handles_well_typed and isinstance(handle_count, int) and
        not isinstance(handle_count, bool) and handle_count == len(handles))
    checks["sagit_unique_protocol_instance"] = (
        handles_well_typed and len(set(handles)) == 1)
    next_id_source = candidate.get("next_message_id_source")
    checks["producer_next_message_id_bound"] = bool(
        cold.get("valid") and candidate.get("producer_next_message_id") and
        candidate.get("producer_next_message_id") == cold_fields.get("next_message_id") and
        next_id_source == "requests_nextMessageID")
    indices = candidate.get("indices")
    observed_four_words_zero = (
        isinstance(indices, dict) and all(
            indices.get(k) == 0 for k in
            ("tx_read", "tx_write", "rx_read", "rx_write")))
    checks["local_fence_at_cold_finish_observed"] = (
        observed_four_words_zero and
        candidate.get("fence_observed") is True and
        candidate.get("fence_capture_point") == "cold_finish")
    # The caller cannot promote producer-stop evidence with an extra boolean.
    # In the sagit contract a valid 64-byte USB::FirmwareStop record is the
    # only model object that represents ProducerStopped after requests.finish().
    checks["producer_stopped_record_valid"] = bool(
        usb.get("valid") and
        (usb.get("fields") or {}).get("flags") == 7)
    return_w0 = inner.get("return_w0") or {}
    checks["return_w0_valid_zero"] = bool(
        return_w0.get("present") is True and
        return_w0.get("valid") is True and
        return_w0.get("value") == 0 and
        return_w0.get("status") == "valid_zero")
    ebs = inner.get("ebs") or {}
    checks["efi_exit_bound"] = bool(
        candidate.get("efi_exit_stage") == "ebs_success" and
        return_w0.get("valid") is True and
        return_w0.get("attempt") == ebs.get("success_attempt") and
        candidate.get("ebs_attempt") == return_w0.get("attempt"))
    late_version = candidate.get("late_version_after_bind")
    checks["late_version_after_bind_known"] = isinstance(late_version, bool)
    checks["no_late_version_after_bind"] = late_version is False
    post_rx = candidate.get("post_handoff_rx_version")
    checks["post_handoff_rx_version_known"] = post_rx in (
        "none", "version_request", "version_ack")
    checks["post_handoff_rx_version_not_ack"] = post_rx in (
        "none", "version_request")
    rx_prefix_present = (
        "rx_prefix" in candidate or "rx_prefix_hex" in candidate)
    prefix_bytes = _payload(candidate, "rx_prefix") if rx_prefix_present else None
    prefix = (_prefix_summary(prefix_bytes) if prefix_bytes is not None else None)
    checks["rx_prefix_observed"] = prefix is not None
    rx_head = candidate.get("rx_head")
    checks["initial_version_prefix_well_formed"] = bool(
        prefix is not None and not prefix["issues"] and
        isinstance(rx_head, int) and not isinstance(rx_head, bool) and
        rx_head == prefix["bytes"])
    checks["no_prequeued_version_ack"] = bool(
        prefix is not None and prefix["version_acks"] == 0)
    checks["source_label_valid"] = candidate.get("source") in (
        "simulation_only", "captured_same_boot", "observed_local_only")

    for name, ok in checks.items():
        if not ok:
            blockers.append(name)
    if not checks["producer_stopped_record_valid"]:
        # Backward-compatible blocker label used by R2.117 manifests.  The
        # value is derived only from the parsed 64-byte stop record above; the
        # candidate's old boolean fields are never consulted.
        blockers.append("producer_stopped_observed")
    if not checks["handoff_mode_cold_v3"]:
        contradictions.append("v2_live_adopt_mixed_with_v3_cold")
    if prefix is not None and "prequeued_version_ack" in prefix["issues"]:
        contradictions.append("prequeued_version_ack_not_fresh")
    if prefix is not None and "initial_version_invalid_frame" in prefix["issues"]:
        contradictions.append("initial_version_prefix_invalid")
    if late_version is True:
        contradictions.append("late_version_after_bind_without_fresh_binding")
    if post_rx == "version_ack":
        contradictions.append("post_handoff_rx_version_ack_claim")
    if (post_rx == "version_request" and prefix is not None and
            prefix["version_requests"] == 0):
        contradictions.append("post_handoff_version_not_present_in_observed_prefix")

    # A caller-supplied "captured_same_boot" label cannot create hardware
    # evidence.  A final hardware result needs a raw same-boot capture and an
    # independently checked binding outside this offline classifier.
    source = candidate.get("source")
    simulation_only = source != "captured_same_boot"
    logic_ok = all(checks.values()) and not contradictions
    version_only_required = {
        "strict_cold_record_schema": checks["cold_record_valid"],
        "handoff_mode_cold_v3": checks["handoff_mode_cold_v3"],
        "boot_nonce_matches": checks["boot_nonce_matches"],
        "record_layout_matches_actual_ap": checks[
            "record_layout_matches_actual_ap"],
        "glink_pe_identity": checks["glink_pe_identity"],
        "glink_runtime_instance_bound": checks[
            "glink_runtime_instance_bound"],
        "toc_unchanged_and_bound": checks["toc_unchanged_and_bound"],
        "producer_stopped_record_valid": checks[
            "producer_stopped_record_valid"],
        "efi_exit_bound": checks["efi_exit_bound"],
        "return_w0_valid_zero": checks["return_w0_valid_zero"],
        "local_fence_at_cold_finish": checks[
            "local_fence_at_cold_finish_observed"],
        "sagit_protocol_handles_observed": checks[
            "sagit_protocol_handles_observed"],
        "sagit_protocol_instance_unique": checks[
            "sagit_unique_protocol_instance"],
        "predecessor_exit_proven": candidate.get(
            "predecessor_exit_proven") is True,
        "unique_successor_writer_proven": candidate.get(
            "unique_successor_writer_proven") is True,
        "rx_prefix_observed": checks["rx_prefix_observed"],
        "rx_prefix_well_formed": checks[
            "initial_version_prefix_well_formed"],
        "no_prequeued_version_ack": checks[
            "no_prequeued_version_ack"],
        "late_version_after_bind_known_false": (
            checks["late_version_after_bind_known"] and
            checks["no_late_version_after_bind"]),
        "post_handoff_rx_version_known": checks[
            "post_handoff_rx_version_known"],
        "post_handoff_rx_version_not_ack": checks[
            "post_handoff_rx_version_not_ack"],
        "source_label_valid": checks["source_label_valid"],
    }
    version_only_ok = (
        all(version_only_required.values()) and not contradictions)
    return {
        "present": True,
        "source": source,
        "simulation_only": simulation_only,
        "checks": checks,
        "cold_record": cold,
        "usb_stop_record": usb,
        "prefix": prefix,
        "protocol_handle_count": handle_count,
        "protocol_handle_instances": handles,
        "next_message_id_source": next_id_source,
        "blockers": sorted(set(blockers)),
        "contradictions": sorted(set(contradictions)),
        "producer_stopped_from_stop_record": checks[
            "producer_stopped_record_valid"],
        "producer_stop_caller_boolean_ignored": True,
        "observed_four_words_zero_at_any_point": observed_four_words_zero,
        "reset_fenced_is_local_only": checks[
            "local_fence_at_cold_finish_observed"],
        "efi_exited_direct_from_r2112": checks["efi_exit_bound"],
        "toc_instance_unchanged_model": checks["toc_unchanged_and_bound"] and
                                        checks["glink_runtime_instance_bound"],
        "next_message_id_model": checks["producer_next_message_id_bound"],
        "sagit_protocol_handles_observed_model": checks[
            "sagit_protocol_handles_observed"],
        "unique_protocol_instance_model": checks[
            "sagit_unique_protocol_instance"],
        "unique_successor_writer_proven": candidate.get(
            "unique_successor_writer_proven") is True,
        "unique_consumer_proven": False,
        "resource_id_required_for_version": False,
        "next_message_id_required_by_strict_v3_struct": True,
        "next_message_id_consumed_by_version_open": False,
        "next_message_id_excluded_from_version_only_conditions": True,
        "version_only_required_evidence": version_only_required,
        "version_only_contract_satisfied": version_only_ok,
        "logic_contract_satisfied": logic_ok,
        "model_acceptance_ready": logic_ok,
        "hardware_evidence_ready": False,
        "version_only_negotiation_review_ready": False,
        "resources_allowed": False,
        "reason": (
            "offline model only; no independently verified same-boot cold record, "
            "instance/consumer binding, or production gate approval"
        ),
    }


def evaluate_evidence(parsed: dict[str, Any], *,
                      acceptance: dict[str, Any] | None = None,
                      observation: dict[str, Any] | None = None,
                      candidate: dict[str, Any] | None = None) -> dict[str, Any]:
    report = classify_r2112(
        parsed, acceptance=acceptance, observation=observation)
    candidate_report = evaluate_candidate(parsed, candidate)
    report["candidate"] = candidate_report
    report["r2115_sagit_contract"] = sagit_contract_table()
    if not candidate_report.get("logic_contract_satisfied"):
        report["blockers"] = sorted(set(
            report["blockers"] + candidate_report.get("blockers", [])))
    report["version_only_negotiation_review_ready"] = False
    report["version_only_negotiation_decision"] = (
        "BLOCKED: R2.112 supplies local EBS/W0/AP evidence only; no same-boot "
        "v3 cold producer record, instance/TOC immutability, unique successor "
        "writer, producer-sourced nextMessageID, or RX-prefix freshness proof. "
        "Do not publish VERSION."
    )
    return report


def load_run(run_dir: Path, *, reparse_raw: bool = True) -> dict[str, Any]:
    bundle_path = run_dir / "r2112-bundle.json"
    jsonl = run_dir / "com.txt.jsonl"
    raw = run_dir / "com.raw"
    if reparse_raw and jsonl.is_file() and raw.is_file():
        parsed = bundle_parser.parse_jsonl(jsonl, raw)
        # Keep a short, reproducible digest of the actual inputs in the
        # report; full paths/raw logs are not embedded in committed JSON.
        parsed["_input_digests"] = {
            "jsonl_sha256": _sha256(jsonl.read_bytes()),
            "raw_sha256": _sha256(raw.read_bytes()),
            "raw_bytes": raw.stat().st_size,
        }
        if bundle_path.is_file():
            cached = json.loads(bundle_path.read_text(encoding="utf-8"))
            parsed["_cached_bundle_sha256"] = _sha256(bundle_path.read_bytes())
            parsed["_cached_bundle_matches_reparse"] = (
                cached.get("bundle") == parsed.get("bundle") and
                cached.get("boot_id") == parsed.get("boot_id") and
                cached.get("bundle_count") == parsed.get("bundle_count") and
                cached.get("unique_bundle_count") == parsed.get("unique_bundle_count"))
    elif bundle_path.is_file():
        parsed = json.loads(bundle_path.read_text(encoding="utf-8"))
        parsed["_reparse_raw"] = False
    else:
        raise FileNotFoundError("r2112-bundle.json or raw/jsonl pair not found")
    acceptance = None
    acceptance_path = run_dir / "r2112-acceptance.json"
    if acceptance_path.is_file():
        acceptance = json.loads(acceptance_path.read_text(encoding="utf-8"))
    observation = None
    observation_path = run_dir / "r2112-observation.json"
    if observation_path.is_file():
        observation = json.loads(observation_path.read_text(encoding="utf-8"))
    return {"parsed": parsed, "acceptance": acceptance, "observation": observation}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path,
                        default=ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102")
    parser.add_argument("--candidate", type=Path,
                        help="optional JSON candidate; simulation_only must be explicit")
    parser.add_argument("--reuse-bundle-json", action="store_true",
                        help="offline shortcut; default reparses raw and JSONL")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    loaded = load_run(args.run_dir, reparse_raw=not args.reuse_bundle_json)
    candidate = (json.loads(args.candidate.read_text(encoding="utf-8"))
                 if args.candidate else None)
    report = evaluate_evidence(
        loaded["parsed"], acceptance=loaded["acceptance"],
        observation=loaded["observation"], candidate=candidate)
    text = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0 if report["direct_evidence_valid"] and report["candidate"].get(
        "logic_contract_satisfied") else 2


if __name__ == "__main__":
    raise SystemExit(main())
