#!/usr/bin/env python3
"""GPU-A2b.11 audit for the single shared RPM owner hand-off core.

This checks the pure owner core and its host replay regression.  It is an
offline source/evidence audit: no RPM, MMIO, SPMI, device or image path exists.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

REVIEW_BASE_COMMIT = "debd167d7dd6b84116ec14c2e909ae684621894b"

PINNED_FILES = {
    "drivers/CheeseburgerInput/CheeseburgerSharedRpmOwnerCore.h":
        "ff0b0490831ab211319c94dcce8b06d11d3b5e2bede084abca4f7345999ede63",
    "drivers/CheeseburgerInput/CheeseburgerRpmOwnerCore.h":
        "ff357391949f1b098e11960bd37df12d605106612bc7a5a0ab6a0504a78ea50c",
    "drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h":
        "ea476d0819e396789a064d54b4c7e411486436deab891d64c946b0e5fdf87c95",
    "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h":
        "59c53c90eb5f1eece88739a1c7931d7a809339599df7b2d98b1cbebe3c74e9e6",
    "tests/macos/cheeseburger_shared_rpm_owner_core.cpp":
        "bdecc1dd85cc3b75e6fce6f809c993145eb6926f1ee25e703211ebec09c8357a",
}

OWNER_TOKENS = (
    "class SharedRpmOwner",
    "RpmSingleReaderChannel channel_;",
    "bool installProduction(const RpmOwnerEvidence &evidence)",
    "bool selectW1RawDiagnostic()",
    "bool noteW1RawRingTouched()",
    "RpmSingleReaderChannel *acquireMxChannel()",
    "if (state_ != OwnerState::ProductionArmed || mx_channel_acquired_) return nullptr;",
    "state_ = OwnerState::Quarantined;",
    "mx_channel_acquired_ = true;",
)
OWNER_FORBIDDEN = (
    "IODeviceMemory", "writeMmio(", "readMmio(", "spmiWrite", "buildMxRequest(",
    "subprocess", "fastboot", "rawTransport", "releaseTransport",
)
REPLAY_TOKENS = (
    "struct ReplayTransport : RpmTransport",
    "std::array<std::array<uint32_t, kRpmRequestWordCount>, 4> expected",
    "PASS: GPU-A2b.11 shared RPM owner hand-off/replay regressions",
    "separately constructed RpmSingleReaderChannel objects can still claim",
    "next_index == 4u",
    "writes[0][13] == 128u && t.writes[1][13] == 1u",
    "writes[2][13] == 64u && t.writes[3][13] == 0u",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def build_report(root: Path) -> dict:
    hashes = {}
    for rel, expected in PINNED_FILES.items():
        path = root / rel
        require(path.is_file(), f"missing pinned source: {rel}")
        actual = sha256_bytes(path.read_bytes())
        require(actual == expected, f"pinned source hash mismatch: {rel}")
        hashes[rel] = actual

    owner = (root / "drivers/CheeseburgerInput/CheeseburgerSharedRpmOwnerCore.h").read_text(
        encoding="utf-8")
    replay = (root / "tests/macos/cheeseburger_shared_rpm_owner_core.cpp").read_text(
        encoding="utf-8")
    for token in OWNER_TOKENS:
        require(token in owner, f"owner core missing token: {token!r}")
    for token in OWNER_FORBIDDEN:
        require(token not in owner, f"owner core contains hardware/transport escape: {token!r}")
    replay_flat = " ".join(replay.split())
    for token in REPLAY_TOKENS:
        require(token in replay_flat, f"replay regression missing token: {token!r}")
    require(replay.count("0x00010009u") == 4,
            "expected fixed replay frame count is not four")

    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-owner-handoff-and-replay-only",
        "hardware_access": False,
        "runtime_write_permit": False,
        "production_owner_ready": False,
        "pinned_files": hashes,
        "owner_core": {
            "owns_one_rpm_single_reader_channel": True,
            "raw_transport_not_exposed": True,
            "production_install_is_one_shot": True,
            "mx_channel_acquire_is_one_shot": True,
            "w1_selection_blocks_and_quarantines": True,
            "w1_ring_touch_is_retained": True,
            "second_reader_or_writer_quarantines": True,
            "missing_global_evidence_blocks": True,
            "null_transport_blocks": True,
            "hardware_paths_absent": True,
        },
        "offline_replay": {
            "transport_implementation": "host-test ReplayTransport only",
            "fixed_expected_request_frames": 4,
            "request_values": [128, 1, 64, 0],
            "baseline_active_level": 64,
            "baseline_active_enable": 0,
            "order": [
                "active/vlvl 128 apply",
                "active/swen 1 apply",
                "active/vlvl 64 withdraw",
                "active/swen 0 withdraw",
            ],
            "uses_independent_fixed_vectors": True,
            "does_not_prove_real_rpm_or_voltage": True,
        },
        "limitations": [
            "RpmSingleReaderChannel::claim() is object-local; a second separately constructed channel can still claim the same raw transport",
            "the host test explicitly records that limitation; global exclusivity remains an explicit RpmOwnerEvidence proof",
            "the production XNU RPM owner and transport implementation are still absent",
            "the core is not instantiated in NativeCheeseburgerInput.cpp and opens no hardware path",
        ],
        "next_gate": (
            "replace the replay transport with the sole production owner's transport adapter, "
            "without exposing the raw transport or adding a second reader; then provide PM8005 S1, "
            "CPR4 calibration, mem-acc and GPU clock/GDSC owners before any hardware write"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = build_report(args.root.resolve())
    except (OSError, ValueError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.11 shared RPM owner audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
