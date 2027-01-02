#!/usr/bin/env python3
"""R2.117 offline local-handoff evidence manifest.

This is deliberately not the 40-byte RPMTransportCold record and not the
64-byte USB FirmwareStop record. It is a versioned, canonical-JSON evidence
manifest assembled only from already-collected, same-boot read-only data.
Missing and timing-unknown fields remain unknown; this tool never grants RPM,
VERSION, OPEN, or production admission.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import cheeseburger_rpm_r2113_tx_path as tx_path  # noqa: E402
import cheeseburger_rpm_r2116_acceptance as acceptance  # noqa: E402
import cheeseburger_rpm_r289_cold_evidence_chain as chain  # noqa: E402
import cheeseburger_rpm_r297_bundle as bundle_parser  # noqa: E402

SCHEMA = 1
RECORD_KIND = "unixnu.rpm.local-handoff-evidence"
RECORD_ENCODING = "canonical-json"

NPA_CALLBACK_RVA = 0x1548
GLINK_CALLBACK_RVA = 0x1464
NPA_FIXED_PE_SHA256 = chain.EXPECTED_FIRMWARE["npa_sha256"]
GLINK_FIXED_PE_SHA256 = tx_path.PE_SHA256
USB_FIXED_PE_SHA256 = chain.EXPECTED_FIRMWARE["usbconfig_sha256"]

STAGE_NAMES = {
    1: "attempt_begin", 2: "npa_before", 3: "npa_after",
    4: "glink_before", 5: "glink_after", 6: "ebs_success",
    7: "ebs_failed", 0x100: "wrapper_probe_enter",
    0x106: "glink_return_w0",
}
AP_PHASE_NAMES = {1: "postebs", 2: "first", 3: "prelocal"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def seal_record(record: dict[str, Any]) -> dict[str, Any]:
    sealed = copy.deepcopy(record)
    sealed.pop("integrity", None)
    sealed["integrity"] = {
        "algorithm": "sha256",
        "domain": "canonical-json-without-integrity",
        "payload_sha256": sha256(canonical_bytes(sealed)),
    }
    return sealed


def encode_record(record: dict[str, Any]) -> bytes:
    return canonical_bytes(record) + b"\n"


def _extract_type5_payload(jsonl: Path) -> tuple[bytes, list[dict[str, Any]]]:
    rows = bundle_parser.decode_jsonl_rows(jsonl)
    bundle_rows = [
        row for row in rows
        if int(row.get("type", 0)) == bundle_parser.uxlog.FRAME_TYPE_RPM_BUNDLE
    ]
    if not bundle_rows:
        raise ValueError("no type5 RPM bundle frame in JSONL")
    payloads = {bytes(row.get("_payload", b"")) for row in bundle_rows}
    if len(payloads) != 1:
        raise ValueError("conflicting type5 bundle payloads in one capture")
    return next(iter(payloads)), bundle_rows


def _event_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for event in events:
        stage = int(event.get("stage", 0))
        callback = int(event.get("callback_address", 0))
        flags = int(event.get("flags", 0))
        result.append({
            "sequence": int(event.get("sequence", 0)),
            "attempt": int(event.get("attempt", 0)),
            "stage": stage,
            "stage_name": STAGE_NAMES.get(stage, f"unknown_0x{stage:x}"),
            "flags": flags,
            "failure_reason": int(event.get("failure_reason", 0)),
            "tick": int(event.get("tick", 0)),
            "callback_address": f"0x{callback:x}",
            "callback_address_u64": callback,
            "image_identity_ok": bool(flags & 0x4),
            "callback_returned": bool(flags & 0x2),
        })
    return result


def _event_at_stage(events: list[dict[str, Any]], stage: int) -> dict[str, Any] | None:
    for event in events:
        if int(event.get("stage", 0)) == stage:
            return event
    return None


def _derive_image_identity(
        name: str, events: list[dict[str, Any]], stages: tuple[int, ...],
        callback_rva: int, expected_size: int, fixed_sha256: str) -> dict[str, Any]:
    callbacks = sorted({
        int(event.get("callback_address", 0)) for event in events
        if int(event.get("stage", 0)) in stages and
        int(event.get("callback_address", 0)) != 0
    })
    identity_flags = [
        int(event.get("sequence", 0)) for event in events
        if int(event.get("stage", 0)) in stages and
        (int(event.get("flags", 0)) & 0x4)
    ]
    common = {
        "name": name,
        "callback_rva": f"0x{callback_rva:x}",
        "expected_size": f"0x{expected_size:x}",
        "fixed_asset_sha256": fixed_sha256,
        "runtime_sha256": None,
        "runtime_hash_observed": False,
        "identity_flag_sequences": identity_flags,
        "identity_flags_present": bool(identity_flags),
    }
    if not callbacks:
        return {**common, "status": "unknown",
                "reason": "no callback address in selected REBS stages",
                "loaded_base": None, "callback_addresses": [], "observed_size": None}
    if len(callbacks) != 1:
        return {**common, "status": "contradiction",
                "reason": "callback addresses differ across selected stages",
                "loaded_base": None,
                "callback_addresses": [f"0x{x:x}" for x in callbacks],
                "observed_size": None}
    callback = callbacks[0]
    if callback < callback_rva:
        return {**common, "status": "contradiction",
                "reason": "callback below fixed RVA", "loaded_base": None,
                "callback_addresses": [f"0x{callback:x}"], "observed_size": None}
    base = callback - callback_rva
    return {
        **common,
        "status": "derived_address_only",
        "reason": (
            "same-boot REBS callback address minus fixed asset RVA; binds a "
            "runtime address/callback relation, not a runtime memory SHA-256"
        ),
        "callback_address": f"0x{callback:x}",
        "loaded_base": f"0x{base:x}",
        "observed_size": None,
    }


def _usb_diag_summary(record: dict[str, Any], expected_nonce: int) -> dict[str, Any]:
    phases = record.get("phases") or []
    callback = record.get("callback") or {}
    issues = list(record.get("issues") or [])
    if record.get("boot_nonce") != expected_nonce:
        issues.append("usb_diag_nonce_mismatch")
    if record.get("stored_crc32") != record.get("actual_crc32"):
        issues.append("usb_diag_crc_mismatch")
    pre = phases[0] if len(phases) > 0 else {}
    post = phases[1] if len(phases) > 1 else {}
    stable_base = bool(
        pre.get("image_base") and pre.get("image_base") == post.get("image_base") and
        pre.get("image_size") == post.get("image_size"))
    return {
        "status": "valid" if not issues else "invalid",
        "issues": sorted(set(issues)),
        "nonce": record.get("boot_nonce"),
        "flags": record.get("flags"),
        "source_mask": record.get("source_mask"),
        "failure": record.get("failure"),
        "usb_image_sha256": record.get("usb_image_sha256"),
        "expected_usb_image_sha256": USB_FIXED_PE_SHA256,
        "image_sha_matches_fixed": record.get("usb_image_sha256") == USB_FIXED_PE_SHA256,
        "image_base": pre.get("image_base"),
        "image_size": pre.get("image_size"),
        "image_instance_stable_across_phases": stable_base,
        "pre_phase": pre,
        "post_phase": post,
        "callback": callback,
        "callback_returned_once": bool(
            callback.get("state") == 2 and callback.get("failure") == 0 and
            callback.get("enter_count") == 1 and callback.get("return_count") == 1),
        "handoff_record_valid": record.get("handoff_record_valid"),
        "handoff_kind": record.get("handoff_kind"),
        "sagit_40b_or_64b_record_claimed": bool(record.get("handoff_record_valid")),
    }


def _ap_queue_samples(inner_bundle: dict[str, Any], boot_nonce: int) -> list[dict[str, Any]]:
    samples = []
    for row in inner_bundle.get("ap") or []:
        phase = int(row.get("phase", 0))
        status = int(row.get("status", 0))
        flags = int(row.get("validity_flags", 0))
        indices = {
            "tx_read": int(row.get("tx_read", -1)),
            "tx_write": int(row.get("tx_write", -1)),
            "rx_read": int(row.get("rx_read", -1)),
            "rx_write": int(row.get("rx_write", -1)),
        }
        valid = bool(
            status == 1 and flags == 31 and
            int(row.get("nonce", 0)) == boot_nonce and
            int(row.get("toc_rc", -1)) == 0)
        samples.append({
            "phase": phase,
            "phase_name": AP_PHASE_NAMES.get(phase, f"unknown_{phase}"),
            "status": status,
            "validity_flags": flags,
            "valid": valid,
            "toc_rc": row.get("toc_rc"),
            "gate": row.get("gate"),
            "reads": row.get("reads"),
            "change_class": row.get("change_class"),
            "delta_mask": row.get("delta_mask"),
            "local_ops": row.get("local_ops"),
            "local_ops_delta": row.get("local_ops_delta"),
            "tx_offset": row.get("tx_offset"),
            "tx_bytes": row.get("tx_bytes"),
            "rx_offset": row.get("rx_offset"),
            "rx_bytes": row.get("rx_bytes"),
            "indices": indices,
            "indices_second_read": {
                "tx_read": row.get("tx_read2"),
                "tx_write": row.get("tx_write2"),
                "rx_read": row.get("rx_read2"),
                "rx_write": row.get("rx_write2"),
            },
            "observed_four_words_zero": all(v == 0 for v in indices.values()),
            "nonce": row.get("nonce"),
        })
    return samples


def _optional_full_toc(toc_parse_path: Path | None,
                       expected_nonce: int) -> dict[str, Any]:
    if toc_parse_path is None or not toc_parse_path.is_file():
        return {"status": "unknown",
                "reason": "no same-boot full TOC parse supplied",
                "rows": [], "digest_sha256": None}
    raw = toc_parse_path.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    nonces = []
    for item in doc.get("cb_rebs_nonces") or []:
        try:
            nonces.append(int(str(item), 16))
        except ValueError:
            nonces.append(0)
    if nonces != [expected_nonce]:
        return {
            "status": "rejected_nonce_mismatch",
            "reason": "full TOC parse belongs to another boot or has ambiguous nonce",
            "toc_nonces": [f"0x{x:x}" for x in nonces],
            "expected_nonce": f"0x{expected_nonce:x}",
            "rows": [], "digest_sha256": None,
            "source_sha256": sha256(raw),
        }
    blocks = [b for b in doc.get("blocks") or [] if b.get("acceptance_ready")]
    if (len(blocks) != 1 or not doc.get("diagnosis_complete") or
            not doc.get("layout_clean")):
        return {"status": "invalid",
                "reason": "TOC parse is not a unique complete clean block",
                "rows": [], "digest_sha256": None,
                "source_sha256": sha256(raw)}
    analysis = blocks[0].get("analysis") or {}
    rows = analysis.get("rows") or []
    body = {
        "magic": analysis.get("magic"),
        "count": analysis.get("count"),
        "rows": [
            {"id": r.get("id"), "offset": r.get("offset"), "size": r.get("size")}
            for r in rows
        ],
    }
    return {
        "status": "observed",
        "reason": "complete TOC block with matching same-boot nonce",
        "rows": body["rows"],
        "digest_sha256": sha256(canonical_bytes(body)),
        "source_sha256": sha256(raw),
    }


def _pair(events: list[dict[str, Any]], before_stage: int,
          after_stage: int) -> dict[str, Any]:
    before = _event_at_stage(events, before_stage)
    after = _event_at_stage(events, after_stage)
    if before is None or after is None:
        return {"status": "missing", "before": None, "after": None}
    return {
        "status": "observed", "before": before, "after": after,
        "delta_ticks": int(after.get("tick", 0)) - int(before.get("tick", 0)),
        "attempts_match": before.get("attempt") == after.get("attempt"),
    }


def _local_contract_gaps(record: dict[str, Any]) -> dict[str, Any]:
    gaps = [
        {
            "field": "ProducerStopped",
            "sagit_reference": "boot/bridge/handoff/usb_rpm.cpp:69-75; usb_firmware_stop.h; RPMTransportCold::Required",
            "local_equivalent": None,
            "local_relevant_functions": [
                "RpmEbsCapture.h:1473 RpmEbsCaptureFinishAttempt()",
                "RpmEbsCapture.h:1506 RpmEbsCaptureSeal()",
                "NativeCheeseburgerInput.cpp:1437 w1RpmSessionEnd()",
                "NativeCheeseburgerInput.cpp:4778 w1RpmA2b24SessionEnd()",
            ],
            "why_not_equivalent": (
                "those functions release local XNU owner/lease state; they are "
                "not the UEFI USB/NPA requests.finish() implementation and do "
                "not create a USB::FirmwareStop record"
            ),
            "status": "unknown",
        },
        {
            "field": "nextMessageID",
            "sagit_reference": "boot/bridge/handoff/usb_rpm.cpp:61-65; RPMTransport.h:251-258,318-340",
            "local_equivalent": None,
            "local_relevant_functions": [
                "CheeseburgerRpmV0Core.h:337 RpmV0WireIdAllocator::take() is a separate XNU wire-id allocator",
                "CheeseburgerRpmV0Core.h:306 judgeRpmV0Reply() is reply correlation, not a v3 cold-record producer",
                "RpmEbsCapture.h ebs.message_id_before/after is geometry/REBS diagnostic state, not requests.nextMessageID()",
            ],
            "why_not_equivalent": (
                "no local requests.nextMessageID() producer exists. REBS "
                "message_id, NPA queue counts, and W1 legacy wire IDs are "
                "different namespaces; nextMessageID is not used by VERSION/OPEN "
                "but remains required by the v3 40-byte record ABI"
            ),
            "status": "unknown",
        },
        {
            "field": "GlinkDxe runtime identity",
            "sagit_reference": "firmware_rpm_cold.h:31-43,65-87; firmware_image.h",
            "local_equivalent": "derived base/callback from same-boot REBS plus fixed PE SHA",
            "local_relevant_functions": [
                "RpmEbsCapture.h:872 RpmEbsCaptureReadHeader()",
                "RpmEbsCapture.h:916 RpmEbsCaptureReadEvent()",
                "CheeseburgerRpmEbs.h:270/278 CB-REBS event text output",
            ],
            "why_not_equivalent": (
                "RpmEbsCaptureReadHeader can carry image base/size/SHA, but the "
                "type5 bundle consumed here exposes callback addresses, not a "
                "runtime memory hash or a verified load range"
            ),
            "status": "partial_address_only",
        },
        {
            "field": "same-boot full TOC digest",
            "sagit_reference": "firmware_rpm_cold.h:45-63,65-87",
            "local_equivalent": "w1RpmReadToc() / cb_smem::rpmDirectory()",
            "local_relevant_functions": [
                "NativeCheeseburgerInput.cpp:1738 w1RpmReadToc()",
                "NativeCheeseburgerInput.cpp:1760 w1RpmTocDiagnosticOnce()",
                "CheeseburgerSmemProbe.h::rpmDirectory()",
            ],
            "why_not_equivalent": (
                "the existing same-boot type5 bundle proves only the PVT1 layout; "
                "no same-boot full TOC rows/digest are in this run"
            ),
            "status": record["toc"]["full_toc"]["status"],
        },
        {
            "field": "cold.finish local fence",
            "sagit_reference": "firmware_rpm_cold.h:90-98",
            "local_equivalent": "post-EBS RAD samples only",
            "local_relevant_functions": [
                "NativeCheeseburgerInput.cpp:1818 w1RpmReadApDescSample()",
                "NativeCheeseburgerInput.cpp:1760 w1RpmTocDiagnosticOnce()",
                "RpmEbsCapture.h:1506 RpmEbsCaptureSeal()",
            ],
            "why_not_equivalent": (
                "the three AP samples are postebs/first/prelocal observations, "
                "not a capture at cold.finish; later RX VERSION traffic must not "
                "be mistaken for the handoff-time state"
            ),
            "status": "unknown_at_required_time",
        },
        {
            "field": "Glink protocol handle enumeration",
            "sagit_reference": "firmware_rpm_cold.h:73-81",
            "local_equivalent": None,
            "local_relevant_functions": [
                "no local equivalent of firmware_rpm_cold.h:73-81 handle enumeration",
                "NativeCheeseburgerInput.cpp:1108 w1RpmOwnerSession (post-XNU, not UEFI handle enumeration)",
            ],
            "why_not_equivalent": (
                "no local diagnostic enumerates handles and returned protocol "
                "pointers. Multiple handles are valid in sagit if all resolve to "
                "the same protocol instance; that still does not prove a unique "
                "successor writer or global FIFO exclusion"
            ),
            "status": "unknown",
        },
        {
            "field": "unique successor writer / predecessor exit",
            "sagit_reference": "outside the sagit cold-record fields; separate platform/ownership requirement",
            "local_equivalent": None,
            "local_relevant_functions": [
                "CheeseburgerRpmHandoffReadOnlyCore.h::verifyColdHandoff()",
                "CheeseburgerRpmColdHandshakeAdapter.h::preflight()",
                "CheeseburgerRpmHandoffReadOnlyCore.h::verifyColdHandoff() reports exclusive_proven=false",
            ],
            "why_not_equivalent": (
                "RpmHandoffReadOnlyCore and local queue samples prove only a "
                "local descriptor fence; no same-boot predecessor-exit or "
                "successor-writer exclusion record exists"
            ),
            "status": "unknown",
        },
        {
            "field": "RX initial VERSION prefix",
            "sagit_reference": "RPMTransport.h:206-214,251-258; main ColdHandshakeAdapter stricter prequeue-ACK rule",
            "local_equivalent": "AP descriptor indices only",
            "local_relevant_functions": [
                "cb_smem::rpmPvt1() / cb_smem::rpmGate() only inspect descriptors",
                "CheeseburgerRpmColdHandshakeAdapter.h::preflight() consumes a separately captured prefix",
            ],
            "why_not_equivalent": (
                "the type5 AP block has indices but no RX prefix bytes or their "
                "arrival order. A handoff-time zero queue and a later RX VERSION "
                "request must be represented as separate facts"
            ),
            "status": "unknown",
        },
        {
            "field": "40-byte RPMTransportCold record",
            "sagit_reference": "firmware_rpm_cold.h:90-98; RPMTransport.h:12-17",
            "local_equivalent": None,
            "local_relevant_functions": [
                "CheeseburgerRpmHandoffReadOnlyCore.h ColdHandoffRecord",
                "RPMTransport.h:12 RPMTransportCold is an external sagit/QUIC ABI, not compiled into main",
            ],
            "why_not_equivalent": (
                "no local producer emits this ABI. This manifest explicitly "
                "forbids relabelling itself or synthetic host data as that record"
            ),
            "status": "absent",
        },
    ]
    return {
        "gaps": gaps,
        "first_decision_blocker": {
            "id": "independent_local_record_producer",
            "decision": (
                "whether to add a default-off independent UEFI diagnostic record "
                "producer (not the 40/64-byte ABIs and not a ninth REBS event) "
                "at an existing verified boundary and preserve it through "
                "DarwinBoot/UXNL1 to XNU"
            ),
            "why": (
                "without a new producer at a verified lifecycle boundary, the "
                "existing type5 bundle cannot provide cold.finish-time queue "
                "sampling, protocol-handle enumeration, producer stop, or "
                "producer-sourced nextMessageID"
            ),
            "what_can_be_done_now": (
                "host-only manifest generation/validation from existing same-boot "
                "REBS/USB/PVT1 observations, with unknowns preserved"
            ),
            "existing_boundary_functions": [
                "RpmEbsCapture.h:1473 RpmEbsCaptureFinishAttempt()",
                "RpmEbsCapture.h:1506 RpmEbsCaptureSeal()",
                "DarwinBoot.c:914 WriteRpmUsbDiagHandoff()",
                "NativeCheeseburgerInput.cpp:1738 w1RpmReadToc()",
                "NativeCheeseburgerInput.cpp:1818 w1RpmReadApDescSample()",
            ],
        },
    }


def _partial_r2116_candidate(record: dict[str, Any]) -> dict[str, Any]:
    glink = record["images"]["glink"]
    first_ap = (record["local_queue"]["samples"][0]
                if record["local_queue"]["samples"] else {})
    identity = None
    if glink.get("loaded_base") and glink.get("callback_address"):
        identity = (
            f"base={glink['loaded_base']};callback={glink['callback_address']};"
            f"fixed_pe={GLINK_FIXED_PE_SHA256}"
        )
    ebs_ok = record["timeline"]["pairs"]["ebs_success"]["status"] == "observed"
    return {
        "source": "observed_local_only",
        "handoff_mode": "cold_v3",
        "boot_nonce": record["binding"]["boot_nonce"],
        "cold_record": None, "usb_stop_record": None,
        "glink_pe_sha256": GLINK_FIXED_PE_SHA256 if glink.get("loaded_base") else None,
        "glink_runtime_identity_before": identity,
        "glink_runtime_identity_after": identity,
        "glink_runtime_identity_reference": identity,
        "toc_sha256_before": record["toc"]["full_toc"].get("digest_sha256"),
        "toc_sha256_after": record["toc"]["full_toc"].get("digest_sha256"),
        "toc_reference_sha256": record["toc"]["full_toc"].get("digest_sha256"),
        "protocol_handle_instances": record["contract"]["protocol_handle_instances"],
        "protocol_handle_count": None,
        "producer_next_message_id": None,
        "next_message_id_source": None,
        "indices": first_ap.get("indices") or {
            "tx_read": None, "tx_write": None, "rx_read": None, "rx_write": None},
        "fence_observed": bool(first_ap),
        "fence_capture_point": "post_ebs" if first_ap else None,
        "producer_stopped_observed": False,
        "producer_stopped_source": None,
        "requests_finish_observed": False,
        "efi_exit_stage": "ebs_success" if ebs_ok else None,
        "ebs_attempt": record["binding"]["attempt"],
        "late_version_after_bind": None,
        "post_handoff_rx_version": "unknown",
        "rx_prefix": None, "rx_head": None,
        "predecessor_exit_proven": False,
        "unique_successor_writer_proven": False,
    }


def build_manifest(run_dir: Path, *, toc_parse_path: Path | None = None,
                   reparse_raw: bool = True) -> dict[str, Any]:
    loaded = acceptance.load_run(run_dir, reparse_raw=reparse_raw)
    parsed = loaded["parsed"]
    inner = parsed.get("bundle") or {}
    header = inner.get("header") or {}
    ebs = inner.get("ebs") or {}
    jsonl = run_dir / "com.txt.jsonl"
    payload, bundle_rows = _extract_type5_payload(jsonl)
    outer = {k: bundle_rows[0].get(k) for k in (
        "boot_id", "sequence", "dropped_bytes", "flags", "type")}
    reparsed_payload = bundle_parser.parse_bundle(payload, outer)
    usb = bundle_parser.usbdiag.parse_record(payload[64:704])
    boot_id = int(parsed.get("boot_id") or 0)
    boot_nonce = int(header.get("boot_nonce") or 0)
    attempt = int(ebs.get("success_attempt") or 0)
    events_raw = ebs.get("events") or []
    events = _event_rows(events_raw)
    usb_summary = _usb_diag_summary(usb, boot_nonce)
    ap_samples = _ap_queue_samples(inner, boot_nonce)
    glink_image = _derive_image_identity(
        "GlinkDxe", events_raw, (4, 5, 0x100, 0x106),
        GLINK_CALLBACK_RVA, 0xC000, GLINK_FIXED_PE_SHA256)
    npa_image = _derive_image_identity(
        "NpaDxe", events_raw, (2, 3),
        NPA_CALLBACK_RVA, 0x1B000, NPA_FIXED_PE_SHA256)
    toc_full = _optional_full_toc(toc_parse_path, boot_nonce)
    layouts = sorted({
        (int(row.get("tx_offset", -1)), int(row.get("tx_bytes", -1)),
         int(row.get("rx_offset", -1)), int(row.get("rx_bytes", -1)))
        for row in ap_samples
    })
    layout_unique = len(layouts) == 1
    layout = layouts[0] if layout_unique else None
    expected_layout = (
        acceptance.EXPECTED_AP_LAYOUT["tx_offset"],
        acceptance.EXPECTED_AP_LAYOUT["tx_bytes"],
        acceptance.EXPECTED_AP_LAYOUT["rx_offset"],
        acceptance.EXPECTED_AP_LAYOUT["rx_bytes"],
    )
    pairs = {
        "npa_before_after": _pair(events, 2, 3),
        "glink_before_after": _pair(events, 4, 5),
        "ebs_success": {
            "status": "observed" if _event_at_stage(events, 6) else "missing",
            "event": _event_at_stage(events, 6),
        },
    }
    input_digests = parsed.get("_input_digests") or {}
    payload_sha = sha256(payload)
    usb_raw = payload[64:704]
    source_checks = {
        "raw_capture_verified": bool(
            (parsed.get("raw") or {}).get("verified") and
            (parsed.get("raw") or {}).get("exact_consumption") and
            (parsed.get("raw") or {}).get("matches_jsonl")),
        "cached_bundle_matches_reparse": bool(
            parsed.get("_cached_bundle_matches_reparse", not reparse_raw)),
        "unique_type5_payload": len({bytes(r["_payload"]) for r in bundle_rows}) == 1,
        "payload_reparse_valid": bool(reparsed_payload.get("valid")),
        "payload_matches_summary": bool(
            (reparsed_payload.get("ebs") or {}).get("boot_nonce") == boot_nonce and
            (reparsed_payload.get("usb") or {}).get("nonce") == boot_nonce),
        "usb_diag_valid": usb_summary["status"] == "valid",
        "usb_diag_nonce_matches": usb.get("boot_nonce") == boot_nonce,
        "usb_diag_crc_matches": usb.get("stored_crc32") == usb.get("actual_crc32"),
        "usb_image_sha_matches": bool(usb_summary["image_sha_matches_fixed"]),
        "ebs_nonce_matches": int(ebs.get("boot_nonce") or 0) == boot_nonce,
        "all_ap_nonces_match": bool(ap_samples) and all(
            sample["nonce"] == boot_nonce for sample in ap_samples),
        "single_boot_id": parsed.get("boot_ids") == [boot_id] and boot_id != 0,
        "single_attempt": bool(attempt) and all(
            int(event.get("attempt", 0)) == attempt for event in events),
        "layout_unique_and_pvt1": bool(layout_unique and layout == expected_layout),
        "event_sequences_monotonic": all(
            sample["sequence"] == index + 1
            for index, sample in enumerate(events)),
    }
    record: dict[str, Any] = {
        "schema": SCHEMA,
        "record_kind": RECORD_KIND,
        "encoding": RECORD_ENCODING,
        "diagnostic_only": True,
        "compatibility": {
            "is_rpmtransportcold_40b": False,
            "is_usb_firmware_stop_64b": False,
            "is_rebs_event_slot": False,
            "hardware_handoff_granted": False,
            "version_only_admission_granted": False,
            "production_gate_changed": False,
        },
        "binding": {
            "boot_id": boot_id,
            "boot_nonce": boot_nonce,
            "boot_nonce_hex": f"0x{boot_nonce:016x}",
            "attempt": attempt,
            "sample_timer_tick": int(header.get("sample_timer") or 0),
            "bundle_copy_sequences": list(parsed.get("bundle_copy_sequences") or []),
            "type5_payload_sha256": payload_sha,
            "type5_payload_bytes": len(payload),
            "usb_diag_record_sha256": sha256(usb_raw),
            "checks": source_checks,
            "valid": all(source_checks.values()),
        },
        "source_integrity": {
            "raw_sha256": input_digests.get("raw_sha256"),
            "jsonl_sha256": input_digests.get("jsonl_sha256"),
            "raw_bytes": input_digests.get("raw_bytes"),
            "bundle_json_sha256": parsed.get("_cached_bundle_sha256"),
            "reparse_raw_requested": reparse_raw,
            "raw_reparsed_this_run": reparse_raw,
        },
        "images": {
            "glink": glink_image,
            "npa": npa_image,
            "usbconfig": {
                "status": "observed_in_usb_diag" if usb_summary["status"] == "valid" else "invalid",
                "loaded_base": usb_summary.get("image_base"),
                "loaded_size": usb_summary.get("image_size"),
                "runtime_sha256": usb_summary.get("usb_image_sha256"),
                "expected_sha256": USB_FIXED_PE_SHA256,
                "runtime_sha256_matches_fixed": usb_summary.get("image_sha_matches_fixed"),
                "instance_stable_across_phases": usb_summary.get(
                    "image_instance_stable_across_phases"),
            },
        },
        "timeline": {
            "events": events,
            "pairs": pairs,
            "order_diagnostics": {
                k: (inner.get("order_diagnostics") or {}).get(k)
                for k in (
                    "valid", "flags", "attempt", "next_sequence", "ordered",
                    "relations", "scope", "proves_remote_cleanup",
                    "proves_ap_fifo_exclusion", "proves_request_ownership")
            },
            "return_w0": inner.get("return_w0"),
        },
        "toc": {
            "layout": {
                "observed": layout_unique,
                "tx_offset": layout[0] if layout else None,
                "tx_length": layout[1] if layout else None,
                "rx_offset": layout[2] if layout else None,
                "rx_length": layout[3] if layout else None,
                "matches_pvt1": layout == expected_layout,
                "source": "same-boot type5 AP samples",
            },
            "full_toc": toc_full,
            "global_exclusion_proven": False,
        },
        "local_queue": {
            "samples": ap_samples,
            "all_samples_valid": bool(ap_samples) and all(x["valid"] for x in ap_samples),
            "all_samples_four_words_zero": bool(ap_samples) and all(
                x["observed_four_words_zero"] for x in ap_samples),
            "sample_timing": "postebs, first, prelocal after EBS; not cold.finish",
            "handoff_fence": {
                "status": "unknown",
                "reason": (
                    "no capture at cold.finish; post-EBS zero samples cannot be "
                    "promoted to the handoff-time fence"
                ),
                "observed_later_zero_does_not_substitute": True,
            },
        },
        "usb_diagnostic": {
            **usb_summary,
            "producer_stopped_equivalent": {
                "status": "unknown",
                "reason": "no local USB::FirmwareStop or requests.finish record",
            },
            "requests_finish_equivalent": {
                "status": "unknown",
                "reason": "no local bridge_usb_rpm_finish implementation",
            },
        },
        "contract": {
            "sagit_v3_cold_record_present": False,
            "producer_stopped_observed": False,
            "requests_finish_observed": False,
            "next_message_id": None,
            "next_message_id_source": "unknown",
            "protocol_handle_instances": [],
            "protocol_instance_unique": None,
            "unique_successor_writer_proven": False,
            "predecessor_exit_proven": False,
            "rx_initial_prefix_observable": False,
            "rx_initial_prefix": None,
            "handoff_time_queue_observable": False,
            "resource_id_is_in_cold_record": False,
            "next_message_id_used_by_version_open": False,
            "next_message_id_required_by_v3_struct": True,
            "version_only_review_ready": False,
            "hardware_admission_allowed": False,
        },
    }
    record["version_only_required_evidence"] = {
        "producer_stopped": {"status": "unknown", "value": False},
        "efi_exit_local": {
            "status": "observed" if pairs["ebs_success"]["status"] == "observed" else "missing",
            "value": pairs["ebs_success"]["status"] == "observed",
        },
        "local_fence_at_cold_finish": {"status": "unknown", "value": False},
        "single_protocol_instance": {"status": "unknown", "value": None},
        "predecessor_exit_proven": {"status": "unknown", "value": False},
        "unique_successor_writer_proven": {"status": "unknown", "value": False},
        "rx_initial_prefix_freshness": {"status": "unknown", "value": False},
        "next_message_id": {
            "status": "unknown", "required_by_v3_struct": True,
            "consumed_by_version_open": False,
        },
        "resource_id": {
            "required_for_version_open": False,
            "note": "resource id belongs to a later RPM write(9,...) packet",
        },
        "conclusion": "blocked_missing_same_boot_producer_record_and_ownership_evidence",
    }
    record["gap_analysis"] = _local_contract_gaps(record)
    partial = _partial_r2116_candidate(record)
    result = acceptance.evaluate_candidate(parsed, partial)
    record["r2116_partial_acceptance"] = {
        "candidate": partial,
        "checks": result.get("checks"),
        "blockers": result.get("blockers"),
        "contradictions": result.get("contradictions"),
        "logic_contract_satisfied": result.get("logic_contract_satisfied"),
        "version_only_contract_satisfied": result.get("version_only_contract_satisfied"),
        "hardware_evidence_ready": False,
        "version_only_negotiation_review_ready": False,
    }
    record["created_from_existing_read_only_observations"] = True
    record["device_access"] = False
    return seal_record(record)


def parse_record(value: dict[str, Any] | bytes | str, *,
                 expected_boot_nonce: int | None = None) -> dict[str, Any]:
    issues: list[str] = []
    if isinstance(value, bytes):
        try:
            record = json.loads(value.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"valid": False, "issues": ["record_json_invalid"]}
    elif isinstance(value, str):
        try:
            record = json.loads(value)
        except json.JSONDecodeError:
            return {"valid": False, "issues": ["record_json_invalid"]}
    elif isinstance(value, dict):
        record = copy.deepcopy(value)
    else:
        return {"valid": False, "issues": ["record_type_invalid"]}

    if record.get("schema") != SCHEMA:
        issues.append("schema_not_1")
    if record.get("record_kind") != RECORD_KIND:
        issues.append("record_kind_invalid")
    if record.get("encoding") != RECORD_ENCODING:
        issues.append("record_encoding_invalid")
    if record.get("diagnostic_only") is not True:
        issues.append("diagnostic_only_not_true")
    compat = record.get("compatibility") or {}
    for key in (
            "is_rpmtransportcold_40b", "is_usb_firmware_stop_64b",
            "is_rebs_event_slot", "hardware_handoff_granted",
            "version_only_admission_granted", "production_gate_changed"):
        if compat.get(key) is not False:
            issues.append(f"compatibility_{key}_must_be_false")
    integrity = record.get("integrity") or {}
    body = copy.deepcopy(record)
    body.pop("integrity", None)
    actual_digest = sha256(canonical_bytes(body))
    if integrity.get("algorithm") != "sha256":
        issues.append("integrity_algorithm_invalid")
    if integrity.get("payload_sha256") != actual_digest:
        issues.append("integrity_payload_sha256_mismatch")

    binding = record.get("binding") or {}
    boot_nonce = binding.get("boot_nonce")
    if not isinstance(boot_nonce, int) or boot_nonce == 0:
        issues.append("boot_nonce_missing_or_zero")
    if expected_boot_nonce is not None and boot_nonce != expected_boot_nonce:
        issues.append("expected_boot_nonce_mismatch")
    if isinstance(boot_nonce, int) and binding.get("boot_nonce_hex") != f"0x{boot_nonce:016x}":
        issues.append("boot_nonce_hex_mismatch")
    if binding.get("valid") is not True:
        issues.append("binding_checks_not_valid")
    contract = record.get("contract") or {}
    if contract.get("hardware_admission_allowed") is not False:
        issues.append("contract_hardware_admission_must_be_false")
    if contract.get("version_only_review_ready") is not False:
        issues.append("contract_version_only_review_must_be_false")
    version_only = record.get("version_only_required_evidence") or {}
    if version_only.get("conclusion") != (
            "blocked_missing_same_boot_producer_record_and_ownership_evidence"):
        issues.append("version_only_conclusion_must_remain_blocked")
    partial = record.get("r2116_partial_acceptance") or {}
    if partial.get("hardware_evidence_ready") is not False:
        issues.append("partial_acceptance_hardware_must_be_false")
    if partial.get("version_only_negotiation_review_ready") is not False:
        issues.append("partial_acceptance_version_only_must_be_false")
    images = record.get("images") or {}
    if (images.get("glink") or {}).get("fixed_asset_sha256") != GLINK_FIXED_PE_SHA256:
        issues.append("glink_fixed_asset_sha_mismatch")
    if (images.get("npa") or {}).get("fixed_asset_sha256") != NPA_FIXED_PE_SHA256:
        issues.append("npa_fixed_asset_sha_mismatch")
    samples = (record.get("local_queue") or {}).get("samples") or []
    if not isinstance(samples, list) or any(not isinstance(x, dict) for x in samples):
        issues.append("local_queue_sample_malformed")
    elif any(sample.get("nonce") != boot_nonce for sample in samples):
        issues.append("ap_sample_nonce_mismatch")
    timeline_events = (record.get("timeline") or {}).get("events") or []
    attempt = binding.get("attempt")
    if not isinstance(attempt, int) or attempt <= 0:
        issues.append("attempt_missing_or_invalid")
    elif any(int(event.get("attempt", 0)) != attempt for event in timeline_events):
        issues.append("timeline_attempt_mismatch")
    pairs = (record.get("timeline") or {}).get("pairs") or {}
    for name in ("npa_before_after", "glink_before_after"):
        pair = pairs.get(name) or {}
        if pair.get("status") == "observed":
            before = pair.get("before") or {}
            after = pair.get("after") or {}
            if (before.get("attempt") != attempt or
                    after.get("attempt") != attempt):
                issues.append(f"{name}_attempt_mismatch")
    if (record.get("usb_diagnostic") or {}).get("nonce") != boot_nonce:
        issues.append("usb_diagnostic_nonce_mismatch")
    binding_checks = binding.get("checks") or {}
    if binding.get("valid") is True and (
            not binding_checks or not all(binding_checks.values())):
        issues.append("binding_valid_without_all_checks")
    for image_name in ("glink", "npa"):
        image = (record.get("images") or {}).get(image_name) or {}
        if image.get("status") == "derived_address_only":
            try:
                callback = int(str(image["callback_address"]), 16)
                base = int(str(image["loaded_base"]), 16)
                rva = int(str(image["callback_rva"]), 16)
            except (KeyError, TypeError, ValueError):
                issues.append(f"{image_name}_address_malformed")
            else:
                if callback - rva != base:
                    issues.append(f"{image_name}_base_callback_inconsistent")
    return {
        "valid": not issues,
        "issues": sorted(set(issues)),
        "record_kind": record.get("record_kind"),
        "schema": record.get("schema"),
        "boot_id": binding.get("boot_id"),
        "boot_nonce": boot_nonce,
        "attempt": binding.get("attempt"),
        "binding_valid": binding.get("valid") is True,
        "local_queue_samples": len(samples),
        "handoff_fence_status": (
            (record.get("local_queue") or {}).get("handoff_fence") or {}
        ).get("status"),
        "version_only_review_ready": bool(contract.get("version_only_review_ready")),
        "hardware_admission_allowed": bool(contract.get("hardware_admission_allowed")),
        "integrity_payload_sha256": integrity.get("payload_sha256"),
        "actual_payload_sha256": actual_digest,
        "integrity_covers_record_only": True,
        "record_claims_raw_capture_verified": bool(
            binding_checks.get("raw_capture_verified")),
        "external_raw_reverified_by_parser": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run-dir", type=Path,
        default=ROOT.parent / "img/ab-runs/r2112-return-w0-ondevice-20270102")
    parser.add_argument("--toc-parse", type=Path,
                        help="optional full TOC parse JSON; nonce must match")
    parser.add_argument("--reuse-bundle-json", action="store_true",
                        help="skip raw reparse for a fast diagnostic; binding stays partial")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify", action="store_true",
                        help="parse back the generated record and print verification")
    args = parser.parse_args(argv)
    record = build_manifest(
        args.run_dir, toc_parse_path=args.toc_parse,
        reparse_raw=not args.reuse_bundle_json)
    raw = encode_record(record)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(raw)
    parsed = parse_record(
        raw, expected_boot_nonce=record["binding"]["boot_nonce"])
    print(json.dumps(record if not args.verify else parsed,
                     indent=2, ensure_ascii=False, sort_keys=True))
    return 0 if parsed["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
