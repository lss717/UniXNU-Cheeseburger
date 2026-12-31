#!/usr/bin/env python3
"""R2.68 offline audit of R2.64 GlinkDxe identity, callback evidence, and limits.

The audit is intentionally host-only.  It extracts the GlinkDxe FFS/PE from
the exact R2.64 firmware input, compares it with the public hash-matched PE,
and reads the already captured R2.64 observation summary.  It does not open a
device or add any hardware operation.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

from cheeseburger_rpm_r238_audit import extract_inner, pe_from_file

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT.parent
R264 = Path("img/ab-runs/r264-session-lease-20261231")
R264_FD = Path("img/ab-runs/r253-npa-tracker-20261231/firmware/MSM8998PKG_UEFI.fd")
R264_PACKAGE = R264 / "r264-package-audit.json"
R264_OBS = R264 / "r264-observation-summary.json"
PUBLIC_GLINK = Path("img/ab-runs/r233-uefi-rpm-handoff-audit-20261230/binaries/GlinkDxe.efi")
ANDROID_METADATA = ROOT / "tools/rpm-trace-probe/android-metadata-20261229.json"
OFFLINE_BUILD = ROOT / "tools/rpm-trace-probe/offline-kernel-build-audit-20261229.json"

GLINK_GUID_LE = "eba74279d5b72e4eb908831e4de55b58"
GLINK_SHA256 = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
R264_FD_SHA256 = "6dee81f5714a869c490e2e25e481b5df93fd6f12991df7ca4f3fed3644dc03f0"
R264_BOOT_SHA256 = "e597d26202373a2a69f1d8aec9e3bfd01559e85d1511f028338fd1524ab2d1d9"
GLINK_ENTRY_RVA = 0x1464
GLINK_BODY_RVA = 0x4C18
GLINK_TRAMPOLINE_WORD = 0x14000DED
GLINK_SIZE = 0x0000C000


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def build_report() -> dict[str, Any]:
    fd_path = WORKSPACE / R264_FD
    public_path = WORKSPACE / PUBLIC_GLINK
    package = read_json(WORKSPACE / R264_PACKAGE)
    obs = read_json(WORKSPACE / R264_OBS)

    fd = fd_path.read_bytes()
    fd_sha = sha256_bytes(fd)
    public_sha = sha256_file(public_path)
    inner = extract_inner(fd)
    ffs = next((f for f in inner["files"] if f["guid"] == GLINK_GUID_LE), None)
    if ffs is None:
        raise RuntimeError("GlinkDxe FFS GUID not found in R2.64 firmware")
    pe = pe_from_file(inner["inner"], ffs)
    if pe is None:
        raise RuntimeError("GlinkDxe PE body not found in R2.64 firmware")
    pe_body = pe["body"]
    pe_sha = sha256_bytes(pe_body)
    entry_word = struct.unpack_from("<I", pe_body, GLINK_ENTRY_RVA)[0]
    body_word = struct.unpack_from("<I", pe_body, GLINK_BODY_RVA)[0]

    cb = obs.get("cb_rebs", {})
    cb_events = cb.get("events", [])
    event_by_stage = {e.get("stage_name"): e for e in cb_events}
    glink_before = event_by_stage.get("GLINK_BEFORE", {})
    glink_after = event_by_stage.get("GLINK_AFTER", {})
    custom_stages = [
        e.get("stage") for e in cb_events
        if isinstance(e.get("stage"), int) and e["stage"] >= 0x100
    ]
    assess = cb.get("assess", {})
    status = cb.get("status", {})
    strict = obs.get("strict_acceptance", {})

    image_contains_pe = (pe_sha == GLINK_SHA256 and len(pe_body) == GLINK_SIZE and
                         ffs["guid"] == GLINK_GUID_LE)
    public_pe_match = public_sha == GLINK_SHA256 and public_path.stat().st_size == GLINK_SIZE
    callback_entry_bytes_match = entry_word == GLINK_TRAMPOLINE_WORD
    loaded_instance_observed = (
        status.get("nonce_hex") == "9f329ae61a37580b" and
        assess.get("identity") == 1 and
        assess.get("sealed") == 1 and
        glink_before.get("flags", 0) & 0x4 != 0 and
        glink_after.get("flags", 0) & 0x2 != 0 and
        glink_after.get("flags", 0) & 0x4 != 0
    )
    path_execution_observed = bool(loaded_instance_observed and glink_before and glink_after)
    internal_path_observed = bool(custom_stages)

    metadata = read_json(ANDROID_METADATA)
    build = read_json(OFFLINE_BUILD)
    android = {
        "fingerprint": metadata.get("device_build", {}).get("fingerprint"),
        "running_kernel": metadata.get("running_kernel", {}).get("proc_version"),
        "running_kernel_release": metadata.get("running_kernel", {}).get("kernel_release"),
        "running_kernel_matches_201203_ota": metadata.get("running_kernel", {}).get("matches_201203_ota_boot_linux_version"),
        "config_raw_sha256": metadata.get("running_kernel", {}).get("config_raw_sha256"),
        "live_boot_partition": metadata.get("judgments", {}).get("current_boot_partition"),
        "q10_source_commit": build.get("official_q10_source", {}).get("commit") or build.get("source", {}).get("commit"),
        "q10_source_reference": "img/OnePlusOSS-kernel-Q10-21038043",
    }

    return {
        "round": "R2.68",
        "schema": 1,
        "scope": "offline; no device, firmware modification, packaging, or RPM/SCM/SSR access",
        "r264_inputs": {
            "boot_sha256": package.get("boot_sha256"),
            "package_firmware_sha256": package.get("firmware_sha256"),
            "actual_r264_fd_sha256": fd_sha,
            "package_firmware_matches": package.get("firmware_sha256") == fd_sha,
            "boot_matches_expected": package.get("boot_sha256") == R264_BOOT_SHA256,
            "fd_path": str(fd_path),
            "fd_bytes": len(fd),
        },
        "a_identity_levels": {
            "public_pe_match": public_pe_match,
            "public_pe_sha256": public_sha,
            "image_contains_pe": image_contains_pe,
            "r264_fd_glink_ffs_guid_le": ffs["guid"],
            "r264_fd_glink_pe_sha256": pe_sha,
            "r264_fd_glink_pe_size": len(pe_body),
            "r264_fd_glink_entry_rva": f"0x{GLINK_ENTRY_RVA:x}",
            "r264_fd_glink_entry_word": f"0x{entry_word:08x}",
            "callback_entry_bytes_match": callback_entry_bytes_match,
            "r264_fd_glink_body_rva": f"0x{GLINK_BODY_RVA:x}",
            "r264_fd_glink_body_first_word": f"0x{body_word:08x}",
        },
        "actual_loaded_instance": {
            "loaded_instance_observed": loaded_instance_observed,
            "boot_nonce": status.get("nonce_hex"),
            "attempt": assess.get("attempt"),
            "callback_order": cb.get("callback_order"),
            "glink_before": glink_before,
            "glink_after": glink_after,
            "assessment": {
                "identity": assess.get("identity"),
                "sealed": assess.get("sealed"),
                "complete": assess.get("complete"),
                "format": assess.get("format"),
                "crc": assess.get("crc"),
            },
            "scope": "R2.64 DxeCore hook verified the loaded GlinkDxe instance and the registered callback entry/return. It did not observe glink_open, TX publication, wait predicate, or a peer reply.",
        },
        "callback_path_execution": {
            "entry_and_return_observed": path_execution_observed,
            "internal_glink_path_observed": internal_path_observed,
            "custom_stage_values": custom_stages,
            "r264_cb_rebs_status": status.get("raw"),
            "r264_cb_rebs_assess": assess.get("raw"),
            "strict_capture_ready": strict.get("ready"),
            "strict_capture_reasons": strict.get("reasons", []),
            "cannot_prove": [
                "glink_open was called or returned",
                "APSS cleanup frame was published to TX FIFO",
                "wait loop observed four zero indices",
                "an earlier session existed or did not exist",
                "remote RPM reset or FIFO global exclusion",
            ],
        },
        "same_boot_record_limits": {
            "existing_container": "REBS 4608 B, 256 B header, 128 B event, 32 events, 4 attempts, trailing CRC32",
            "r264_existing_events": [e.get("stage_name") for e in cb_events],
            "missing_internal_evidence": [
                "probe enter/exit coverage",
                "whole-boot Glink open/close history",
                "open result",
                "TX publish and four-index snapshot",
                "wait predicate result/timeout",
                "post-cleanup local access",
            ],
            "strict_capture_limit": "R2.64 strict capture is not lossless; semantic CB-REBS values remain separately classified.",
        },
        "android_comparison_evidence": android,
        "conclusions": {
            "predecessor_session_established": "unknown",
            "predecessor_cleanup_completed": "unknown",
            "ap_fifo_global_exclusion": "unknown",
            "r2_68_record_prototype_required_internal_events": True,
            "production_enabled": False,
            "r3_authorized": False,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    report = build_report()
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {args.output} sha256={sha256_bytes(text.encode())}")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
