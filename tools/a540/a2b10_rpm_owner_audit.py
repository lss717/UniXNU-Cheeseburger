#!/usr/bin/env python3
"""GPU-A2b.10 offline audit of main W1 RPM probes versus the A2b.9 lease.

The audit pins the merged GPU-branch sources, verifies the exact W1 raw-ring
and vote/mss-clock facts, and emits a quarantine report.  It performs no
hardware access and produces no runtime write permit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

REVIEW_BASE_COMMIT = "448032d1b9d30ca9f726df9bfc3c19dc50931ff2"

PINNED_FILES = {
    "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp":
        "3c3938c6cfd2269184dbba8849ff1febb2c44d4b02ef6a4e64f8f0311ab7efb8",
    "drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h":
        "d494fea6711e444ae15d800fcc47ca58d094510c2334926f2cfde5deaeb774d7",
    "drivers/CheeseburgerInput/CheeseburgerRpmOwnerSessionCore.h":
        "2d9380ab96a6b6e26ab533e0d36f4501e27f423fc07ea618419fed570d9c35a8",
    "drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h":
        "ea476d0819e396789a064d54b4c7e411486436deab891d64c946b0e5fdf87c95",
    "drivers/CheeseburgerInput/CheeseburgerRpmOwnerCore.h":
        "96ffb3e85dbdfb92a8c960fdc7b3c476952ef4a7988ba2c3fd1b4913f0d09988",
    "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h":
        "59c53c90eb5f1eece88739a1c7931d7a809339599df7b2d98b1cbebe3c74e9e6",
    "drivers/CheeseburgerInput/CheeseburgerSmemProbe.h":
        "063d8371528161ad6b4dab7755dfe17c246ff098ce43956b4836b6708f6ade23",
}

# Exact source-line facts for the unmodified main W1 code and MX boundary.
SOURCE_FACTS = (
    ('drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h', 299,
     'ringWrite32(ops, r.tx + 4u, out.new_head);'),
    ('drivers/CheeseburgerInput/CheeseburgerRpmRingCore.h', 369,
     'ringWrite32(ops, r.rx, out.new_tail);'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 1876,
     'static void w1RpmOpen(unsigned sample)'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2001,
     'static void w1RpmParseAnswer(unsigned sample, const uint32_t *payload,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2006,
     'gW1RpmRequestCorrelator.observeReplyExpected('),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2025,
     'w1RpmRequestAnswered = 1u;'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2086,
     'if (w1RpmRequestAnswered) return 1u;'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2178,
     'static unsigned w1RpmKvpRequest(unsigned sample, uintptr_t reg, uintptr_t irq,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2235,
     'static void w1RpmVote(unsigned sample)'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2282,
     'w1RpmVoteRequest(sample, io.reg, irq, r, 1, 0x78637772u, 384u,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2309,
     'w1RpmVoteRequest(sample, io.reg, irq, r, 2, 0x786d7772u, 384u,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2381,
     'static void w1MssClockEnable(unsigned sample)'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2432,
     'w1RpmVoteRequestKey(sample, reg, irq, r, 3, 0x78637772u, 0x0000616du, 100u,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2453,
     'w1RpmVoteRequestKey(sample, reg, irq, r, 4, 0x78637772u, 0x6e657773u, 1u,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2474,
     'w1RpmVoteRequestKey(sample, reg, irq, r, 5, 0x786d7772u, 0x6e657773u, 1u,'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2518,
     'bool ifaceOk = w1MssBranchEnable(gcc, kIface, iface0, iface);'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2566,
     'static void w1MssProxyClockVotes(unsigned sample)'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 4726,
     'if (probe == 20 && sample >= 2) w1RpmOpen(sample);'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 4737,
     'if (mbaStartMode && sample == 4) w1RpmVote(sample);'),
    ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 4738,
     'if (mbaStartMode && sample == 4) w1MssClockEnable(sample);'),
    ('drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h', 7,
     'RpmSingleReaderChannel::claim() proves exclusivity only inside this object;'),
    ('drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h', 320,
     'explicit MxVoteManager(RpmSingleReaderChannel &channel,'),
    ('drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h', 432,
     'const RpmOwnerAssessment rpm_owner = assessRpmOwner(baseline_.rpm_owner);'),
    ('drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h', 433,
     'if (!rpmOwnerReady(rpm_owner)) {'),
)

FUNCTION_RANGES = {
    'w1RpmOpen': ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 1876, 1995),
    'w1RpmVote': ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2235, 2321),
    'w1MssClockEnable': ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2381, 2564),
    'w1MssProxyClockVotes': ('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp', 2566, 2637),
}





OWNER_CORE_TOKENS = (
    "production_owner_ready",
    "global_single_reader_proven",
    "global_single_writer_proven",
    "transport_bound_to_owner",
    "rx_dispatch_owner_ready",
    "queues_quiescent",
    "w1_raw_diagnostic_selected",
    "w1_raw_ring_touched",
    "other_reader_or_writer_present",
    "rpm-w1-raw-diagnostic-selected",
)
OWNER_CORE_FORBIDDEN = (
    "RpmTransport", "RpmSingleReaderChannel", "IODeviceMemory", "writeMmio(",
    "readMmio(", "spmiWrite", "buildMxRequest(", "subprocess", "fastboot",
)
POWER_LEASE_REQUIRED = (
    '#include "CheeseburgerRpmOwnerCore.h"',
    "RpmOwnerEvidence rpm_owner;",
    "baseline_.rpm_owner",
    "rpmOwnerBlockerName(rpm_owner.first_blocker)",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_repo_file(path: Path) -> str:
    # Git's canonical text form is LF; normalize worktree CRLF so Windows and
    # Mac audits produce the same pinned source digest.
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def function_text(root: Path, name: str) -> str:
    rel, first, last = FUNCTION_RANGES[name]
    lines = (root / rel).read_text(encoding="utf-8").splitlines()
    require(1 <= first <= last <= len(lines), f"invalid function range: {name}")
    return "\n".join(lines[first - 1:last])


def build_report(root: Path) -> dict:
    hashes = {}
    for rel, expected in PINNED_FILES.items():
        path = root / rel
        require(path.is_file(), f"missing pinned source: {rel}")
        actual = sha256_repo_file(path)
        require(actual == expected, f"pinned source hash mismatch: {rel}")
        hashes[rel] = actual

    for rel, line_number, token in SOURCE_FACTS:
        lines = (root / rel).read_text(encoding="utf-8").splitlines()
        require(1 <= line_number <= len(lines), f"invalid line: {rel}:{line_number}")
        require(token in lines[line_number - 1],
                f"source fact mismatch: {rel}:{line_number}: {token!r}")

    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    owner = (root / "drivers/CheeseburgerInput/CheeseburgerRpmOwnerCore.h").read_text(
        encoding="utf-8")
    lease = (root / "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h").read_text(
        encoding="utf-8")

    require("MxVoteManager" not in native,
            "NativeCheeseburgerInput.cpp unexpectedly references MxVoteManager")
    require("RpmSingleReaderChannel" not in native,
            "NativeCheeseburgerInput.cpp unexpectedly references RpmSingleReaderChannel")
    for token in OWNER_CORE_TOKENS:
        require(token in owner, f"owner core missing token: {token!r}")
    for token in OWNER_CORE_FORBIDDEN:
        require(token not in owner, f"owner core contains hardware/path token: {token!r}")
    for token in POWER_LEASE_REQUIRED:
        require(token in lease, f"power lease missing owner gate: {token!r}")

    vote = function_text(root, "w1RpmVote")
    mss = function_text(root, "w1MssClockEnable")
    proxy = function_text(root, "w1MssProxyClockVotes")
    require(vote.count("w1RpmVoteRequest(") == 2,
            "w1RpmVote request count changed")
    require("0x78637772u, 384u" in vote and "0x786d7772u, 384u" in vote,
            "W1 rwcx/rwmx 384 requests missing")
    require("withdraw" not in vote.lower() and "clear" not in vote.lower(),
            "w1RpmVote unexpectedly gained a withdrawal path")
    require("restore" not in vote.lower() and "baseline" not in vote.lower(),
            "w1RpmVote unexpectedly gained baseline/restore semantics")
    require("0x0000616du, 100u" in mss,
            "MSS rwcx ma=100 request missing")
    require(mss.count("0x6e657773u, 1u") == 2,
            "MSS rwcx/rwmx swen=1 request count changed")
    require("w1MssBranchEnable" in mss and "w1MssVoteClockEnable" in mss and
            "w1MssGateEnable" in mss,
            "MSS GCC enable sequence missing")
    require("& ~" not in mss and "restore" not in mss.lower() and
            "withdraw" not in mss.lower(),
            "MSS clock function unexpectedly gained reverse/restore semantics")
    require("gfx3d" not in mss.lower() and "gpucc" not in mss.lower(),
            "MSS clock function unexpectedly targets the GPU path")
    require("0x306b6c63u" in proxy,
            "MSS proxy clock vote path missing")

    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-review-complete-runtime-blocked",
        "hardware_access": False,
        "runtime_write_permit": False,
        "pinned_files": hashes,
        "source_facts_verified": len(SOURCE_FACTS),
        "main_w1_diagnostic": {
            "role": "boot-arg diagnostic only; not a production shared RPM owner",
            "direct_ring_mapping": True,
            "manual_tx_head_write": True,
            "manual_rx_tail_write": True,
            "ring_irq_write": True,
            "uses_mx_vote_manager": False,
            "uses_single_reader_channel": False,
            "sends_rwcx_vlvl_384": True,
            "sends_rwmx_vlvl_384": True,
            "sends_rwcx_ma_100": True,
            "sends_rwcx_swen_1": True,
            "sends_rwmx_swen_1": True,
            "reply_parser_uses_shared_judge": True,
            "reply_parser_lenient_for_shared_owner": False,
            "reply_parser_requires_exact_frame_length": True,
            "reply_parser_sets_answered_before_message_match": False,
            "vote_requires_matched_and_no_error": True,
            "has_authoritative_baseline": False,
            "has_withdrawal_or_restore": False,
            "mss_clock_scope": "GCC MSS branch/gate requests, not GPU gfx3d_clk_src",
        },
        "a2b9_boundary": {
            "uses_mx_vote_manager": True,
            "requires_authoritative_mx_baseline": True,
            "requires_reverse_mx_and_supply_rollback": True,
            "owner_gate_header": "CheeseburgerRpmOwnerCore.h",
            "owner_gate_integrated": True,
            "zero_initialized_owner_evidence_blocks": True,
            "w1_raw_diagnostic_blocks_lease": True,
            "local_object_claim_is_insufficient": True,
        },
        "compatibility": {
            "wire_packet_layout_matches": True,
            "same_transport_owner": False,
            "same_baseline_semantics": False,
            "same_rollback_semantics": False,
            "same_clock_target": False,
            "safe_to_reuse_w1_vote": False,
            "safe_to_run_w1_and_mx_together": False,
        },
        "unknowns": [
            "no production XNU RPM owner with global single-reader/single-writer proof",
            "no authoritative boot/reconciled rwmx active/sleep baseline",
            "no production PM8005 S1 provider bound to the existing PmicButtons SPMI owner",
            "no production CPR4 calibration, mem-acc, gfx3d root-clock or GX GDSC owner",
        ],
        "numeric_boundaries": {
            "w1_384_is_current_baseline": False,
            "w1_384_is_gpu_target": False,
            "model_257mhz_660mv_is_measurement_or_permit": False,
        },
        "next_gate": (
            "bind exactly one production RPM owner to one transport and MxVoteManager; "
            "run W1 raw diagnostics only under an explicit mutually-exclusive mode; "
            "do not start a GPU supply lease until owner evidence is complete"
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
    print("PASS: A2b.10 RPM owner audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
