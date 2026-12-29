#!/usr/bin/env python3
"""GPU-A2b.14 offline audit for the read-only PM8005 S1 preflight.

Pins the callback-only provider change, the kernel adapter, Native wiring,
the SPMI v3 ownership/mapping contract, and deterministic COM parser checks.
It performs no hardware access and emits no write permit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

REVIEW_BASE_COMMIT = "401da8b6b97023ca5a6bb35047837bf691c64d36"
LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
LINEAGE_FILE = "drivers/spmi/spmi-pmic-arb.c"
LINEAGE_HASH = "f815416387a74b3311af6af9bdbc06d2fb63df03ba95668ddbecdb6791a2c9b5"

REPO_FILES = {
    "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h":
        "1f29c52fb0fa9059786a5c25e3618a9f724d436975d9bb8484c8ea3ef77f569e",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B14Core.h":
        "e4b1a74f90290c240b7b267246ef0fa5fe78a655498894e4571afa2d316f30f0",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h":
        "21ba090feb3e3ca301fe79486a5557a92084ee7e76e82d16959b1992552916c9",
    "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp":
        "e0b7aa6bc3e34fa1c532bf6a67f5570a3de1e5200c77e258c0ddf3d5573945d0",
    "tests/macos/cheeseburger_gpu_a2b14_core.cpp":
        "b31e5abeca350646f194a7b0b04332ed8095b5437ed38f3d1a5e1a5a7dbf8865",
}

# Exact LineageOS facts for SPMI PMIC arbiter v2/v3.  The observer path
# writes the SPMI command word in the observer register window; that is
# distinct from a PMIC peripheral write.
LINEAGE_FACTS = (
    (60, "#define SPMI_OWNERSHIP_TABLE_REG(N)"),
    (61, "((X) & 0x7)"),
    (361, "u8 bc = len - 1;"),
    (367, "PMIC_ARB_CHANNEL_OBS"),
    (402, "pmic_arb_set_rd_cmd(pa, offset + PMIC_ARB_CMD, cmd)"),
    (913, "SPMI_OWNERSHIP_TABLE_REG(apid)"),
    (914, "pa->apid_data[apid].irq_owner"),
    (915, "SPMI_OWNERSHIP_PERIPH2OWNER(regval)"),
    (916, "pa->apid_data[apid].write_owner = pa->apid_data[apid].irq_owner;"),
    (922, "regval = readl_relaxed(pa->core + offset);"),
    (884, "*mode = 0600;"),
    (926, "id = (regval >> 8) & PMIC_ARB_PPID_MASK;"),
    (1052, "*mode |= 0400;"),
    (1054, "if (pa->ee == pa->apid_data[apid].write_owner)"),
    (1055, "*mode |= 0200;"),
    (1173, "return 0x800 + 0x4 * n;"),
    (1211, "pmic_arb_ppid_to_apid_v2"),
    (1212, "pmic_arb_mode_v1_v3"),
    (1214, "pmic_arb_offset_v2"),
    (1220, "pmic_arb_channel_map_offset_v2"),
    (1067, "pmic_arb_ppid_to_apid_v2(pa, sid, addr, &apid)"),
    (1071, "0x1000 * pa->ee + 0x8000 * apid"),
)

PROVIDER_TOKENS = (
    "bool readsReady() const",
    "bool ioReady() const",
    "return readsReady() && io_.write_voltage_pair != nullptr &&",
    "if (observation == nullptr || !readsReady())",
    "Pm8005ProviderOutcome capture(Pm8005ConfigObservation *observation)",
    "Pm8005ProviderOutcome arm(const Pm8005OwnerBinding &binding,",
)
ADAPTER_TOKENS = (
    "static Pm8005ProviderIo makeReadOnlyIo(ReadOnlyContext<Pmic> *context)",
    "io.read_voltage_pair = readPairCallback<Pmic, kPm8005VoltageLsb>;",
    "io.read_mode = readByteCallback<Pmic, kPm8005Mode>;",
    "io.read_enable = readByteCallback<Pmic, kPm8005Enable>;",
    "io.read_upper_limit_pair = readPairCallback<Pmic, kPm8005UpperLimitLsb>;",
    "io.read_step = readByteCallback<Pmic, kPm8005StepCtrl>;",
    "io.write_voltage_pair = nullptr;",
    "io.write_enable = nullptr;",
    "io.wait_us = nullptr;",
    "provider.capture(&config);",
    "provider.stats()",
)
ADAPTER_FORBIDDEN = (
    "provider.arm(", "provider.setEnabled(", "provider.setVoltage(",
    "restoreVoltage", "spmiWriteAt", "spmiWriteAtRaw", "spmiWriteAtLocked",
    "writeMmio(", "buildMxRequest(", "MxVoteManager", "RpmSingleReaderChannel",
    "RpmOwner", "RpmTransport", "fastboot",
)
CORE_TOKENS = (
    "GateDecision::ConflictW1",
    "GateDecision::ConflictPriorGpu",
    "ProbeOutcome::BaselineDrift",
    "kA2b4VoltageLsb = 0xf0U",
    "kA2b4ModeRaw = 0x06U",
    "kA2b4EnableRaw = 0x00U",
    "kA2b4StepRaw = 0x81U",
    "provider_write_transactions",
    "read_owner_separate_observable = false;",
    "global_exclusive_owner_proven = false;",
    "actual_rail_observable = false;",
    "write_acceptance_observable = false;",
)
NATIVE_TOKENS = (
    "#include \"CheeseburgerGpuA2B14.h\"",
    "uint32_t a2b14_requested = 0U;",
    "a2b14_requested == 1U;",
    "if (a2b14_selected) {",
    "cheeseburger_gpu_a2b14_io::runGpuA2B14Once(pmic_);",
    "a2b14_guard_selected",
    "if (!a2b14_guard_selected &&",
    "if (!a2b14_selected)",
)
HOST_TOKENS = (
    "PASS: GPU-A2b.14 read-only preflight/replay regressions",
    "assert(!provider.ioReady());",
    "assert(provider.readsReady());",
    "Pm8005ProviderOutcome::MissingIo",
    "Pm8005ProviderOutcome::ReadTimeout",
    "GateDecision::ConflictW1",
    "GateDecision::ConflictPriorGpu",
    "KnownConsumerCollision",
    "KnownLanePoisoned",
    "PmicPeripheralWriteObserved",
    "provider_write_transactions == 0U",
    "BaselineDrift",
)

SUCCESS_SAMPLE = """\
CB-GA2B14 stage=gate source=bootarg arg=1 mode=readonly-preflight result=open
CB-GA2B14 board ok=1 result=pass
CB-GA2B14 isolation w1=0 prior_gpu=0 new_rpm_reader=0 rpm_global=unknown
CB-GA2B14 map result=ok matches=1 apid=1 own=0 raw=00051400
CB-GA2B14 ownership apid=1 ppid=514 sid=5 per=14 own=0 raw=00000000 wr_ee=0 irq_ee=0 read_owner=unknown
CB-GA2B14 consumer-apids a0=4 a1=218 a2=219 r=-1 o=-1 active=3 scan=11
CB-GA2B14 consumer-owners a0=0 a1=0 a2=0 r=0 o=0
CB-GA2B14 consumer-lanes h=2/0/0 t=1/0/0 c=1/0/0
CB-GA2B14 probe-lane before g=0 a=0 p=0
CB-GA2B14 identity result=ok type=1c subtype=0a reads=2
CB-GA2B14 capture result=success reads=5 wr_txn=0 wr_cb=0
CB-GA2B14 probe-lane after g=7 a=0 p=0
CB-GA2B14 cfg set=02f0/752000 rd=ok mode=06/auto rd=ok en=00/0 rd=ok
CB-GA2B14 cfg uls=0460/1120000 rd=ok step=81/4363 rd=ok summary=disabled
CB-GA2B14 baseline internal=1 reference=1 drift=0 compat=1
CB-GA2B14 evidence obs=map,owner,type,cfg,lane,known unknown=global-owner,separate-read-owner,rail,write-accept
CB-GA2B14 writes obsreads=7 obs_cmd=7 pmicwr=0 provider_wr=0 wr_cb=0 err=0
CB-GA2B14 stage=done result=ok obsreads=7 obs_cmd=7 pmicwr=0 provider_wr=0 wr_cb=0 err=0
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_repo_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def line_tokens(line: str) -> dict[str, str]:
    return {match.group(1): match.group(2) for match in
            re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)", line)}


def verify_a2b14_com(text: str) -> dict:
    """Parse compact CB-GA2B14 lines without accepting a PMIC write."""
    records = [line.strip() for line in text.splitlines()
               if re.search(r"CB-GA2B14\s+", line)]
    require(records, "no CB-GA2B14 records")
    parsed = []
    for line in records:
        tail = line.split("CB-GA2B14", 1)[1].strip()
        parsed.append((tail, line_tokens(tail)))
    done = [tokens for tail, tokens in parsed if tail.startswith("stage=done")]
    require(len(done) == 1, "expected exactly one CB-GA2B14 stage=done")
    done = done[0]
    for key in ("result", "obsreads", "obs_cmd", "pmicwr", "provider_wr", "wr_cb", "err"):
        require(key in done, f"done missing {key}")
    require(int(done["pmicwr"], 16) == 0, "PMIC peripheral write observed")
    require(int(done["provider_wr"], 16) == 0, "provider write transaction observed")
    require(int(done["wr_cb"], 16) == 0, "write callback bound")
    result = done["result"]
    if result != "ok":
        return {"result": result, "records": len(records), "zero_pmic_write": True}

    def one(prefix: str) -> dict[str, str]:
        found = [tokens for tail, tokens in parsed if tail.startswith(prefix)]
        require(len(found) == 1, f"expected one {prefix.strip()} line")
        return found[0]

    gate = one("stage=gate")
    require(gate.get("result") == "open", "gate not open")
    mapping = one("map ")
    require(mapping.get("result") == "ok" and mapping.get("matches") == "1",
            "mapping not unique")
    own = one("ownership ")
    require(own.get("own") == "0" and own.get("wr_ee") == "0" and
            own.get("irq_ee") == "0" and own.get("read_owner") == "unknown",
            "ownership evidence incomplete")
    ident = one("identity ")
    require(ident.get("result") == "ok" and ident.get("type") == "1c" and
            ident.get("subtype") == "0a" and ident.get("reads") == "2",
            "identity mismatch")
    cap = one("capture ")
    require(cap.get("result") == "success" and cap.get("reads") == "5" and
            cap.get("wr_txn") == "0" and cap.get("wr_cb") == "0",
            "capture did not complete read-only")
    before = one("probe-lane before ")
    require(before.get("g") == "0" and before.get("a") == "0" and
            before.get("p") == "0", "probe lane was not clean before")
    after = one("probe-lane after ")
    require(after.get("g") == "7" and after.get("a") == "0" and
            after.get("p") == "0", "probe lane count/state mismatch")
    baseline = one("baseline ")
    require(baseline.get("internal") == "1" and baseline.get("reference") == "1" and
            baseline.get("drift") == "0" and baseline.get("compat") == "1",
            "baseline mismatch")
    writes = one("writes ")
    require(writes.get("obsreads") == "7" and writes.get("obs_cmd") == "7" and
            writes.get("pmicwr") == "0" and writes.get("provider_wr") == "0" and
            writes.get("wr_cb") == "0", "observer/PMIC write counters mismatch")
    require(done["obsreads"] == "7" and done["obs_cmd"] == "7",
            "done observer counters mismatch")
    return {"result": "ok", "records": len(records), "zero_pmic_write": True}


def verify_repo_sources(root: Path) -> dict:
    hashes = {}
    for rel, expected in REPO_FILES.items():
        path = root / rel
        require(path.is_file(), f"missing A2b.14 source: {rel}")
        actual = sha256_repo_file(path)
        require(actual == expected, f"A2b.14 source hash mismatch: {rel}")
        hashes[rel] = actual

    provider = (root / "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h").read_text(
        encoding="utf-8")
    adapter = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h").read_text(
        encoding="utf-8")
    core = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B14Core.h").read_text(
        encoding="utf-8")
    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    host = (root / "tests/macos/cheeseburger_gpu_a2b14_core.cpp").read_text(
        encoding="utf-8")

    for token in PROVIDER_TOKENS:
        require(token in provider, f"provider missing token: {token!r}")
    for token in ADAPTER_TOKENS:
        require(token in adapter, f"A2b.14 adapter missing token: {token!r}")
    for token in ADAPTER_FORBIDDEN:
        require(token not in adapter, f"A2b.14 adapter has forbidden token: {token!r}")
    for token in CORE_TOKENS:
        require(token in core, f"A2b.14 core missing token: {token!r}")
    for token in NATIVE_TOKENS:
        require(token in native, f"Native wiring missing token: {token!r}")
    host_flat = " ".join(host.split())
    for token in HOST_TOKENS:
        require(token in host_flat or token in host,
                f"A2b.14 host regression missing token: {token!r}")

    # The read-only adapter must bind all five read callbacks and zero write
    # callbacks, and must never reach arm/set/restore.
    require(adapter.count("io.write_voltage_pair = nullptr;") == 1 and
            adapter.count("io.write_enable = nullptr;") == 1 and
            adapter.count("io.wait_us = nullptr;") == 1,
            "write callback nulling is not unique")
    require("Pm8005S1ProviderCore provider(makeReadOnlyIo(&read_context));" in adapter,
            "provider is not constructed from read-only callbacks")
    require("const Pm8005ProviderOutcome capture = provider.capture(&config);" in adapter,
            "capture call is not the sole provider entry")
    require("provider.arm(" not in adapter and "provider.setEnabled(" not in adapter and
            "provider.setVoltage(" not in adapter and "restoreVoltage" not in adapter,
            "write-capable provider API appears in adapter")
    for rpm_token in ("RpmSingleReader", "RpmTransport", "RpmOwner",
                      "MxVoteManager", "buildMxRequest(", "w1Rpm"):
        require(rpm_token not in adapter,
                f"unexpected RPM API in A2b.14 adapter: {rpm_token}")

    return hashes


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


def com_contract_self_test() -> dict:
    success = verify_a2b14_com(SUCCESS_SAMPLE)
    bad_write = SUCCESS_SAMPLE.replace("pmicwr=0", "pmicwr=1")
    bad_obs = SUCCESS_SAMPLE.replace("obs_cmd=7", "obs_cmd=6")
    bad_owner = SUCCESS_SAMPLE.replace("read_owner=unknown", "read_owner=0")
    bad_result = SUCCESS_SAMPLE.replace("result=ok", "result=baseline-drift", 1)
    rejected = {}
    for name, sample in (("pmic_write", bad_write), ("observer_count", bad_obs),
                         ("read_owner_overclaim", bad_owner)):
        try:
            verify_a2b14_com(sample)
        except ValueError:
            rejected[name] = True
        else:
            rejected[name] = False
    try:
        verify_a2b14_com(bad_result)
    except ValueError:
        rejected["result_mismatch"] = True
    else:
        rejected["result_mismatch"] = False
    return {
        "accepts_synthetic_success": success["result"] == "ok",
        **rejected,
    }


def build_report(repo_root: Path, lineage_root: Path) -> dict:
    com_contract = com_contract_self_test()
    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "read-only-kernel-preflight-and-host-replay",
        "hardware_access": False,
        "device_run": False,
        "kernel_wired": True,
        "runtime_write_permit": False,
        "repo_files": verify_repo_sources(repo_root),
        "source_audit": verify_lineage_sources(lineage_root),
        "a2b14_contract": {
            "boot_arg": "cb-gpu-a2b14=1",
            "default_off": True,
            "explicit_once": True,
            "w1_mutually_exclusive": True,
            "prior_gpu_probes_mutually_exclusive": True,
            "shared_pmic_lock_used_for_snapshot": True,
            "dedicated_probe_lane": True,
            "provider_read_callbacks": 5,
            "provider_write_callbacks": 0,
            "provider_arm_reachable": False,
            "provider_write_transactions": 0,
            "identity_reads": 2,
            "capture_reads": 5,
            "observer_commands": 7,
            "pmic_peripheral_writes": 0,
            "rpm_transport_opened": False,
            "rpm_queue_consumed": False,
            "rpm_vote_sent": False,
            "baseline_reference": {
                "voltage_raw": "0x02f0",
                "voltage_uv": 752000,
                "mode_raw": "0x06",
                "enable_raw": "0x00",
                "upper_limit_raw": "0x0460",
                "upper_limit_uv": 1120000,
                "step_raw": "0x81",
                "slew_uv_per_us": 4363,
            },
            "observable_vs_unknown": {
                "observable": [
                    "unique APID/PPID mapping from the 512-entry table",
                    "ownership field low three bits and reserved bits",
                    "TYPE/SUBTYPE identity before configuration reads",
                    "five whitelisted COMMON2/step reads via provider.capture",
                    "known PmicButtons consumer APIDs and dedicated lane state",
                    "observer command count and zero PMIC peripheral writes",
                    "new-boot configuration equality with the A2b.4 baseline",
                ],
                "unknown": [
                    "global exclusive RPM/SPMI owner identity across all XNU consumers",
                    "separate read-owner field (v3 exposes no independent one)",
                    "actual PM8005 rail voltage or load state",
                    "hardware write acceptance and reversible write behavior",
                ],
            },
        },
        "linux_spmi_contract": {
            "v3_mapping_offset": "0x0800 + 4 * apid",
            "v3_ownership_offset": "0x0700 + 4 * apid",
            "owner_mask": "0x7",
            "v3_find_apid_aliases_write_owner_and_irq_owner": True,
            "v3_mode_v1_v3_sets_read_and_write_permission_bits": True,
            "v3_mode_v1_v3_does_not_check_owner": True,
            "v2_mode_checks_write_owner_but_is_not_v3": True,
            "observer_read_command_is_mmio_not_pmic_write": True,
            "hardware_acceptance_not_proven_by_source": True,
        },
        "com_parser_self_test": com_contract,
        "v1_com_acceptance": {
            "required_prefix": "CB-GA2B14",
            "done_line_required": True,
            "success_requires": [
                "map result=ok matches=1",
                "ownership own=0 wr_ee=0 irq_ee=0 read_owner=unknown",
                "identity result=ok type=1c subtype=0a reads=2",
                "capture result=success reads=5 wr_txn=0 wr_cb=0",
                "probe-lane before g=0 a=0 p=0 and after g=7 a=0 p=0",
                "baseline internal=1 reference=1 drift=0 compat=1",
                "obsreads=7 obs_cmd=7 pmicwr=0 provider_wr=0 wr_cb=0",
            ],
            "stop_on": [
                "w1 or another GPU probe conflict",
                "mapping/owner mismatch or ambiguity",
                "known consumer APID collision or lane busy/poisoned",
                "identity mismatch, capture read failure/timeout, or observer count mismatch",
                "baseline drift or invalid configuration",
                "any nonzero pmicwr/provider_wr/wr_cb",
            ],
        },
        "remaining_blockers": [
            "no on-device A2b.14 run has been authorized yet",
            "global exclusive owner remains unproven; absence of a visible conflict is not proof",
            "no production RPM owner/transport or calibrated PM8005 target is present",
            "no CPR4 calibration, mem-acc, gfx3d root-clock or GX GDSC write owner is present",
        ],
        "next_gate": (
            "with explicit on-device authorization, boot this read-only image once and "
            "verify the CB-GA2B14 gate, mapping, identity, five captures, lane count, "
            "baseline comparison and zero PMIC writes; do not proceed to any write path"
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
        if not all(report["com_parser_self_test"].values()):
            raise ValueError("COM parser self-test failed")
    except (OSError, ValueError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.14 read-only preflight audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())