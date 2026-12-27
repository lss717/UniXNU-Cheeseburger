#!/usr/bin/env python3
"""GPU-A2b.12 offline audit for the PM8005 S1 provider core.

Pins the LineageOS QPNP COMMON2 arithmetic and the callback-only provider
implementation.  It reads source files only and produces an offline evidence
report; no SPMI, MMIO, RPM or device operation is performed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

REVIEW_BASE_COMMIT = "cfae676e811c79ec00ed511c98a471d55597128d"
LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
LINEAGE_FILE = "drivers/regulator/qpnp-regulator.c"
LINEAGE_HASH = "a046f9bda937c5ff71171e107a5fb22601de7e2da7727d2b3a9d4e60cecdf3e7"

REPO_FILES = {
    "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h":
        "1f29c52fb0fa9059786a5c25e3618a9f724d436975d9bb8484c8ea3ef77f569e",
    "tests/macos/cheeseburger_pmic8005_provider_core.cpp":
        "435523ead0b1c41f5376b1db4df263b9c4d9d7e8814bd125ef407094e379d921",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B4Core.h":
        "3b73c9b21567a24e340a742e48daf920b81479adf64e1d6d99a2b25a7b28709e",
}

LINEAGE_FACTS = (
    (1099, "static int qpnp_regulator_common2_set_voltage(struct regulator_dev *rdev,"),
    (1125, "buf[0] = voltage_mV & 0xFF;"),
    (1128, "if (vreg->ctrl_reg[QPNP_COMMON2_IDX_VOLTAGE_LSB] != buf[0]"),
    (1130, "/* MSB must always be written even if it is unchanged. */"),
    (1131, "rc = qpnp_vreg_write(vreg, QPNP_COMMON2_REG_VOLTAGE_LSB,"),
    (1155, "return (((int)vreg->ctrl_reg[QPNP_COMMON2_IDX_VOLTAGE_MSB] << 8)"),
    (690, "static int qpnp_regulator_common_enable(struct regulator_dev *rdev)"),
    (695, "rc = qpnp_vreg_masked_write(vreg, QPNP_COMMON_REG_ENABLE,"),
    (724, "rc = qpnp_vreg_masked_write(vreg, QPNP_COMMON_REG_ENABLE,"),
    (1897, "rc = qpnp_vreg_read(vreg, QPNP_COMMON2_REG_STEP_CTRL, &reg, 1);"),
    (1919, "delay = (reg & QPNP_FTSMPS2_STEP_CTRL_DELAY_MASK)"),
    (1923, "vreg->slew_rate = QPNP_FTSMPS2_CLOCK_RATE * range->step_uV;"),
    (1925, "vreg->slew_rate = vreg->slew_rate * QPNP_FTSMPS2_STEP_MARGIN_NUM"),
)

PROVIDER_TOKENS = (
    "kPm8005EnableTimeUs = 500U",
    "struct Pm8005OwnerBinding",
    "Pm8005ProviderIo",
    "Pm8005ProviderOutcome capture(Pm8005ConfigObservation *observation)",
    "Pm8005ProviderOutcome arm(const Pm8005OwnerBinding &binding,",
    "Pm8005ProviderOutcome setEnabled(bool enabled)",
    "Pm8005ProviderOutcome setVoltage(uint32_t target_uv)",
    "providerSlewDelayUs",
    "writeVoltage(uint8_t lsb, uint8_t msb)",
    "writeEnable(uint8_t raw)",
    "faulted_ = true;",
    "Pm8005WriteOutcome::Unknown",
)
PROVIDER_FORBIDDEN = (
    "IODeviceMemory", "writeMmio(", "readMmio(", "spmiWrite", "IOLockLock",
    "buildMxRequest(", "subprocess", "fastboot",
)
TEST_TOKENS = (
    "PASS: GPU-A2b.12 PM8005 S1 provider core regressions",
    "fake.writes[0].kind == 2u && fake.writes[0].first == 0x80u",
    "fake.writes[1].first == 0xbcu",
    "fake.writes[2].first == 0xf0u",
    "fake.writes[3].first == 0x00u",
    "fake.waits[0] == 500u && fake.waits[1] == 6u && fake.waits[2] == 6u",
    "Pm8005ProviderOutcome::WriteUnknown",
    "Pm8005ProviderOutcome::ReadbackTimeout",
    "Pm8005ProviderOutcome::TimingFailed",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_lineage_sources(lineage_root: Path) -> dict:
    path = lineage_root / LINEAGE_FILE
    require(path.is_file(), f"missing Lineage source: {LINEAGE_FILE}")
    actual = sha256_bytes(path.read_bytes())
    require(actual == LINEAGE_HASH, f"Lineage source hash mismatch: {LINEAGE_FILE}")
    lines = path.read_text(encoding="utf-8").splitlines()
    for line_number, token in LINEAGE_FACTS:
        require(1 <= line_number <= len(lines),
                f"Lineage assertion line invalid: {LINEAGE_FILE}:{line_number}")
        require(token in lines[line_number - 1],
                f"Lineage assertion mismatch: {LINEAGE_FILE}:{line_number}: {token!r}")
    return {
        "commit": LINEAGE_COMMIT,
        "file": LINEAGE_FILE,
        "sha256": actual,
        "status": "verified",
        "facts_verified": len(LINEAGE_FACTS),
    }


def verify_repo_sources(root: Path) -> dict:
    hashes = {}
    for rel, expected in REPO_FILES.items():
        path = root / rel
        require(path.is_file(), f"missing provider file: {rel}")
        actual = sha256_bytes(path.read_bytes())
        require(actual == expected, f"provider file hash mismatch: {rel}")
        hashes[rel] = actual
    provider = (root / "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h").read_text(
        encoding="utf-8")
    test = (root / "tests/macos/cheeseburger_pmic8005_provider_core.cpp").read_text(
        encoding="utf-8")
    for token in PROVIDER_TOKENS:
        require(token in provider, f"provider core missing token: {token!r}")
    for token in PROVIDER_FORBIDDEN:
        require(token not in provider,
                f"provider core contains hardware/escape token: {token!r}")
    test_flat = " ".join(test.split())
    for token in TEST_TOKENS:
        require(token in test_flat, f"provider regression missing token: {token!r}")
    return hashes


def build_report(repo_root: Path, lineage_root: Path) -> dict:
    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-provider-core-only",
        "hardware_access": False,
        "runtime_write_permit": False,
        "kernel_wired": False,
        "repo_files": verify_repo_sources(repo_root),
        "source_audit": verify_lineage_sources(lineage_root),
        "provider_model": {
            "owner_binding_required": True,
            "snapshot_decode_reuses_a2b4": True,
            "voltage_write_is_two_byte_le_mv_pair": True,
            "enable_write_preserves_low_bits_and_toggles_bit7": True,
            "prewrite_read_checks_expected_state": True,
            "readback_verifies_applied_state": True,
            "enable_time_us": 500,
            "slew_delay_uses_pinned_step_and_6mv_per_us_floor": True,
            "external_enabled_baseline_is_not_disabled": True,
            "runtime_failure_latches_fault_no_retry": True,
            "write_unknown_preserves_conservative_own_flags": True,
        },
        "monitored_only_not_written": ["mode 0x45", "upper_limit 0x68/0x69", "step 0x61"],
        "remaining_integration_gaps": [
            "no kernel multi-byte SPMI write primitive is bound to PmicButtons yet",
            "no kernel adapter instantiates Pm8005S1ProviderCore",
            "A2b.9 PowerLeaseProvider returns bool; it must be extended for typed WriteUnknown/TimingFailed outcomes before real wiring",
            "no calibrated PM8005 target is authorized; 660 mV remains a model prediction",
            "PM8005 S1 provider is not a permit to touch RPM/Wi-Fi/Data or any PMIC register",
        ],
        "next_gate": (
            "add a strictly scoped two-byte SPMI write callback behind the existing PmicButtons owner, "
            "then adapt A2b.9 to typed provider outcomes and replay the complete enable/target/restore/disable "
            "sequence before any hardware experiment"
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
    print("PASS: A2b.12 PM8005 S1 provider audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
