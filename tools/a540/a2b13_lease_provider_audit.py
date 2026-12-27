#!/usr/bin/env python3
"""GPU-A2b.13 offline audit for typed lease/provider integration and the
PM8005 S1 two-byte SPMI command core.  No hardware path is executed."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

REVIEW_BASE_COMMIT = "faa24617d7befb3ca23ed807971f1157c7e94a4d"
LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
LINEAGE_FILE = "drivers/spmi/spmi-pmic-arb.c"
LINEAGE_HASH = "f815416387a74b3311af6af9bdbc06d2fb63df03ba95668ddbecdb6791a2c9b5"
LINEAGE_FACTS = (
    (40, "#define PMIC_ARB_WDATA0"),
    (419, "static int pmic_arb_write_cmd(struct spmi_controller *ctrl, u8 opc, u8 sid,"),
    (458, "opc = PMIC_ARB_OP_EXT_WRITEL;"),
    (468, "pa_write_data(pa, buf, offset + PMIC_ARB_WDATA0, min_t(u8, bc, 3));"),
    (473, "pmic_arb_base_write(pa, offset + PMIC_ARB_CMD, cmd);"),
    (506, "if (pmic_arb_write_cmd(pa->spmic, SPMI_CMD_EXT_WRITEL, sid,"),
    (1103, "return (opc << 27) | ((addr & 0xff) << 4) | (bc & 0x7);"),
)

REPO_FILES = {
    "drivers/CheeseburgerInput/CheeseburgerGpuProviderResult.h":
        "88c6ddc6eceb236de4580ad5ee8d9350a5bccfe5145d148fce134322cc5eee7a",
    "drivers/CheeseburgerInput/CheeseburgerGpuPmic8005LeaseAdapter.h":
        "7f5813fc01df86d764e5dfa8ee2c6d2291de9b86e4904e516c9ad0c024858b3f",
    "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h":
        "59c53c90eb5f1eece88739a1c7931d7a809339599df7b2d98b1cbebe3c74e9e6",
    "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h":
        "6735c21bc5f5d677d136636e2171cb95ea23ae189cc6daca3e81320c3ab85a9b",
    "drivers/CheeseburgerInput/CheeseburgerPmic8005SpmiWriteCore.h":
        "3e7b4d5f901c3e307e9940745d03a648ee3d0a16c58dff6e78d9625511febb3a",
    "tests/macos/cheeseburger_gpu_a2b13_lease_provider.cpp":
        "5baf94fcbe8a269de2887d74b7b6fff0b5774c257166adfb0efaeaeb495fa876",
    "tests/macos/cheeseburger_pmic8005_spmi_write_core.cpp":
        "d7c5b721b0df16d7787ad8cf2596107d4615d56c20c3b294701afefd136b5bb0",
    "tests/macos/cheeseburger_gpu_power_lease_core.cpp":
        "ed7fc06c981fd6e152dfb0e409975ccb040b8b701d346a7ec288f46e711d38e0",
}

TOKENS = {
    "drivers/CheeseburgerInput/CheeseburgerGpuProviderResult.h": (
        "enum class ProviderWriteEffect", "enum class ProviderVerification",
        "bool held_by_us;", "bool rollback_safe;",
    ),
    "drivers/CheeseburgerInput/CheeseburgerGpuPmic8005LeaseAdapter.h": (
        "adaptPm8005Result", "ProviderWriteEffect::Unknown",
        "ProviderVerification::TimingFailed", "pm8005SetEnabledCallback",
        "pm8005SetVoltageCallback",
    ),
    "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h": (
        "kLeasePm8005EnableBit", "kLeasePm8005VoltageBit",
        "acceptAcquireResult", "acceptReleaseResult", "last_provider_result",
        "providerMayAffectResource", "retainAll(providerOutcomeName(result.outcome))",
    ),
    "drivers/CheeseburgerInput/CheeseburgerPmic8005SpmiWriteCore.h": (
        "encodePm8005S1VoltageWrite", "spmiExtWriteLCommand(offset, length)",
        "offset != kPm8005S1VoltageLsb", "length != kPm8005S1VoltageLength",
        "assessRpmOwner(gate.rpm_owner)", "spmiLaneBegin(lane)",
        "emit(context, &command)", "spmiLaneTimeout(lane, result.generation)",
    ),
    "tests/macos/cheeseburger_gpu_a2b13_lease_provider.cpp": (
        "Baseline already enabled", "target equals baseline",
        "Pm8005WriteOutcome::NotApplied", "Pm8005WriteOutcome::Unknown",
        "fail_enable_readback", "fail_voltage_readback", "fail_wait_call",
        "PASS: GPU-A2b.13 lease/provider typed integration regressions",
    ),
    "tests/macos/cheeseburger_pmic8005_spmi_write_core.cpp": (
        "c.command == 0x401u", "c.data == 0x02bcu",
        "0x40u, 1u", "0x41u, 1u", "w1_raw_diagnostic_selected",
        "other_reader_or_writer_present", "lane.poisoned",
        "PASS: GPU-A2b.13 PM8005 SPMI two-byte command regressions",
    ),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_repo_sources(root: Path) -> dict:
    hashes = {}
    for rel, expected in REPO_FILES.items():
        path = root / rel
        require(path.is_file(), f"missing A2b.13 source: {rel}")
        actual = sha256_bytes(path.read_bytes())
        require(actual == expected, f"A2b.13 source hash mismatch: {rel}")
        hashes[rel] = actual
    for rel, tokens in TOKENS.items():
        text = (root / rel).read_text(encoding="utf-8")
        flat = " ".join(text.split())
        for token in tokens:
            require(token in flat, f"missing token in {rel}: {token!r}")
    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    for token in ("CheeseburgerGpuPmic8005LeaseAdapter.h",
                  "CheeseburgerPmic8005SpmiWriteCore.h", "Pm8005S1ProviderCore"):
        require(token not in native, f"unexpected kernel wiring: {token}")
    pmic = (root / "drivers/CheeseburgerInput/CheeseburgerPmic.h").read_text(
        encoding="utf-8")
    for token in ("Pmic8005SpmiWriteCore", "encodePm8005S1VoltageWrite"):
        require(token not in pmic, f"unexpected production PMIC write entry: {token}")
    return hashes


def verify_lineage_sources(lineage_root: Path) -> dict:
    path = lineage_root / LINEAGE_FILE
    require(path.is_file(), f"missing Lineage source: {LINEAGE_FILE}")
    actual = sha256_bytes(path.read_bytes())
    require(actual == LINEAGE_HASH, f"Lineage source hash mismatch: {LINEAGE_FILE}")
    lines = path.read_text(encoding="utf-8").splitlines()
    for line_number, token in LINEAGE_FACTS:
        require(1 <= line_number <= len(lines),
                f"Lineage line invalid: {LINEAGE_FILE}:{line_number}")
        require(token in lines[line_number - 1],
                f"Lineage fact mismatch: {LINEAGE_FILE}:{line_number}: {token!r}")
    return {
        "commit": LINEAGE_COMMIT,
        "file": LINEAGE_FILE,
        "sha256": actual,
        "status": "verified",
        "facts_verified": len(LINEAGE_FACTS),
    }


def build_report(repo_root: Path, lineage_root: Path) -> dict:
    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-typed-integration-and-command-model",
        "hardware_access": False,
        "runtime_write_permit": False,
        "kernel_wired": False,
        "production_pmic_write_entry": False,
        "repo_files": verify_repo_sources(repo_root),
        "source_audit": verify_lineage_sources(lineage_root),
        "typed_result_contract": {
            "write_effect_values": ["none", "applied", "unknown"],
            "verification_values": ["not-required", "verified", "failed", "conflict", "timing-failed"],
            "ownership_field": "held_by_us",
            "rollback_permission_field": "rollback_safe",
            "pm8005_typed_integration": True,
            "unknown_and_verify_failures_block_automatic_rollback": True,
        },
        "lease_semantics": {
            "separate_pm8005_enable_and_voltage_bits": True,
            "baseline_enabled_is_not_owned_or_disabled": True,
            "same_value_voltage_noop_leaves_no_voltage_obligation": True,
            "not_applied_provider_fault_does_not_assume_rollback": True,
            "restore_failure_retains_enable_and_voltage_and_skips_disable": True,
            "downstream_steps_stop_after_unsafe_result": True,
        },
        "spmi_command_model": {
            "sid": 5,
            "ppid": "0x0514",
            "ee": 0,
            "offset": "0x40",
            "length": 2,
            "extension_opcode": "EXT_WRITEL",
            "command_word": "0x0401",
            "data_layout": "lsb | (msb << 8)",
            "one_emit_per_transaction": True,
            "split_one_byte_writes_rejected": True,
            "single_shared_owner_lock_lane_gate": True,
            "rpm_owner_and_w1_mutex_reused": True,
        },
        "remaining_blockers": [
            "the two-byte command is only connected to a host fake bus; no PmicButtons production write primitive or kernel caller exists",
            "no calibrated PM8005 target is authorized; 660 mV remains a model prediction",
            "no production XNU RPM owner/transport is present",
            "CPR4 calibration, mem-acc, gfx3d root-clock and GX GDSC owners remain absent",
        ],
        "next_gate": (
            "keep the command path host-only until the PmicButtons owner adapter can hold the shared lock and dedicated lane, "
            "and real hardware evidence closes the target/owner/rollback conditions"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--lineage-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = build_report(args.root.resolve(), args.lineage_root.resolve())
    except (OSError, ValueError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.13 lease/provider and SPMI command audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
