#!/usr/bin/env python3
"""GPU-A2b.17 offline rail-read-path and W1/RPM transport-design audit."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

REVIEW_BASE_COMMIT = "5f6488af5c19e5b412260d67727c3b948bb946c7"
MAIN_REVIEW_COMMIT = "c8a3e460d1e597248ed979ad2a245fc8bd37c021"
LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
VENDOR_DTB_SHA256 = "29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1"
MAIN_NATIVE_SHA256 = "88f9581b167653bf2f0f0df841c446a115d4927a1a9ce3df6ab00c93d1fd8686"

REPO_FILES = (
    "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h",
    "drivers/CheeseburgerInput/CheeseburgerPmicCore.h",
    "drivers/CheeseburgerInput/CheeseburgerPmic.h",
    "drivers/CheeseburgerInput/CheeseburgerBattery.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuPmic8005LeaseAdapter.h",
    "drivers/CheeseburgerInput/CheeseburgerRpmMxCore.h",
    "drivers/CheeseburgerInput/CheeseburgerSharedRpmOwnerCore.h",
    "drivers/CheeseburgerInput/CheeseburgerRpmOwnerCore.h",
    "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
    "tests/macos/cheeseburger_pmic8005_provider_core.cpp",
    "tests/macos/cheeseburger_gpu_a2b13_lease_provider.cpp",
    "tests/macos/cheeseburger_gpu_a2b17_core.cpp",
    "package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.c",
)

LINEAGE_FILES = {
    "drivers/regulator/qpnp-regulator.c": "a046f9bda937c5ff71171e107a5fb22601de7e2da7727d2b3a9d4e60cecdf3e7",
    "drivers/iio/adc/qcom-spmi-vadc.c": "ec506a23d21e90f993ac1c6992f0138c768a30913d976bd5f6a2911b3d120ca4",
    "drivers/iio/adc/qcom-rradc.c": "3a7203c9b71c83c7e21b0df1259d288932633f009601b0a92917febad775dbb2",
    "arch/arm/boot/dts/qcom/msm-pm8005.dtsi": "986fe78c5260098ff2483cd83c8b518cc4b831f5786a506efe77996667c404ac",
    "arch/arm/boot/dts/qcom/msm8998-regulator.dtsi": "d8145ca113292e4e815ac3b1e308c0dd6390d0ad8c89bfac5c3932b370fcca2d",
    "arch/arm/boot/dts/qcom/msm-pm8998.dtsi": "5eb52c452dd5f0da082348d269ff2efe70057814b7ee8dca6b154475c915c71a",
    "arch/arm/boot/dts/qcom/msm-pmi8998.dtsi": "a13db6dd6a8126c0a84a4f9eefafd54bdd9717f23a7611ab7f63c86d5c453f8c",
    "include/dt-bindings/iio/qcom,spmi-vadc.h": "d7f4b2d90f8eef198e4ca459a9fd45601eed8a849b6a80cf3b855ee2e0941c91",
}

LINEAGE_FACTS = (
    ("drivers/regulator/qpnp-regulator.c", 111, "QPNP_REGULATOR_SUBTYPE_FTS426"),
    ("drivers/regulator/qpnp-regulator.c", 140, "enum qpnp_common2_regulator_registers"),
    ("drivers/regulator/qpnp-regulator.c", 141, "QPNP_COMMON2_REG_VOLTAGE_LSB"),
    ("drivers/regulator/qpnp-regulator.c", 1151, "qpnp_regulator_common2_get_voltage"),
    ("drivers/regulator/qpnp-regulator.c", 1155, "vreg->ctrl_reg[QPNP_COMMON2_IDX_VOLTAGE_MSB]"),
    ("drivers/regulator/qpnp-regulator.c", 1156, "vreg->ctrl_reg[QPNP_COMMON2_IDX_VOLTAGE_LSB]) * 1000"),
    ("drivers/regulator/qpnp-regulator.c", 1627, "qpnp_ftsmps426_ops"),
    ("drivers/regulator/qpnp-regulator.c", 1632, "qpnp_regulator_common2_get_voltage"),
    ("drivers/regulator/qpnp-regulator.c", 1701, "FTS426"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 41, "VADC_STATUS1"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 44, "VADC_STATUS1_EOC"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 63, "VADC_CONV_REQ"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 271, "static int vadc_configure"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 280, "vadc_write(vadc, VADC_MODE_CTL, mode_ctrl)"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 383, "vadc_write(vadc, VADC_CONV_REQ, VADC_CONV_REQ_SET)"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 415, "static int vadc_measure_ref_points"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 471, "static s32 vadc_calibrate"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 555, "vadc_calibrate(vadc, prop, adc_code)"),
    ("drivers/iio/adc/qcom-spmi-vadc.c", 628, "static const struct vadc_channels vadc_chans"),
    ("drivers/iio/adc/qcom-rradc.c", 210, "enum rradc_channel_id"),
    ("drivers/iio/adc/qcom-rradc.c", 215, "RR_ADC_USBIN_V"),
    ("drivers/iio/adc/qcom-rradc.c", 355, "static int rradc_post_process_volt"),
    ("drivers/iio/adc/qcom-rradc.c", 636, "static const struct rradc_channels rradc_chans"),
    ("drivers/iio/adc/qcom-rradc.c", 711, "rradc_enable_continuous_mode"),
    ("drivers/iio/adc/qcom-rradc.c", 732, "FG_ADC_RR_RR_ADC_CTL"),
    ("drivers/iio/adc/qcom-rradc.c", 950, "rradc_do_conversion"),
    ("drivers/iio/adc/qcom-rradc.c", 970, "FG_ADC_RR_USB_IN_V_TRIGGER"),
    ("drivers/iio/adc/qcom-rradc.c", 1103, "rradc_do_conversion(chip, prop, &adc_code)"),
    ("arch/arm/boot/dts/qcom/msm-pm8005.dtsi", 69, "qcom,pm8005@5"),
    ("arch/arm/boot/dts/qcom/msm-pm8005.dtsi", 75, "regulator@1400"),
    ("arch/arm/boot/dts/qcom/msm8998-regulator.dtsi", 544, "PM8005 S1 + S4 = 2 phase VDD_GFX supply"),
    ("arch/arm/boot/dts/qcom/msm8998-regulator.dtsi", 545, "pm8005_s1"),
    ("arch/arm/boot/dts/qcom/msm8998-regulator.dtsi", 550, "qcom,enable-time"),
    ("arch/arm/boot/dts/qcom/msm-pm8998.dtsi", 264, "pm8998_vadc: vadc@3100"),
    ("arch/arm/boot/dts/qcom/msm-pm8998.dtsi", 270, "eoc-int-en-set"),
    ("arch/arm/boot/dts/qcom/msm-pm8998.dtsi", 272, "qcom,adc-vdd-reference"),
    ("arch/arm/boot/dts/qcom/msm-pmi8998.dtsi", 323, "pmi8998_rradc: rradc@4500"),
)

RRADC_CHANNELS = (
    "batt_id", "batt_therm", "skin_temp", "usbin_i", "usbin_v", "dcin_i",
    "dcin_v", "die_temp", "chg_temp", "gpio", "chg_temp_hot",
    "chg_temp_too_hot", "skin_temp_hot", "skin_temp_too_hot",
)
W1_FUNCTIONS = (
    "w1RpmIrqMap", "w1RpmSendFrame", "w1RpmScan", "w1RpmVersion",
    "w1RpmReadToc", "w1RpmTxAppend", "w1RpmOpenPoll", "w1RpmOpen",
    "w1RpmParseAnswer", "w1RpmRequestPoll", "w1RpmRequest",
    "w1RpmKvpRequest", "w1RpmVoteRequestKey", "w1RpmVoteRequest",
    "w1RpmVote", "w1MssClockEnable", "w1MssProxyClockVotes", "w1MssMbaStart",
)

def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_repo_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes().replace(b"\r\n", b"\n"))

def verify_repo_sources(root: Path) -> dict[str, str]:
    hashes = {}
    for rel in REPO_FILES:
        path = root / rel
        require(path.is_file(), f"A2b.17 source missing: {rel}")
        hashes[rel] = sha256_repo_file(path)

    provider = (root / "drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h").read_text(encoding="utf-8")
    require(provider.index("if (target_uv == baseline_voltage_uv_)") <
            provider.index("return acquireVoltage(target_uv);"),
            "same-value branch does not precede acquireVoltage")
    require("return Pm8005ProviderOutcome::NoChange;" in provider,
            "same-value branch is not NoChange")
    require("++write_transactions_;" in provider, "provider write counter missing")

    provider_test = (root / "tests/macos/cheeseburger_gpu_a2b17_core.cpp").read_text(encoding="utf-8")
    for token in (
            "provider.setVoltage(752000u) == Pm8005ProviderOutcome::NoChange",
            "assert(fake.writes.empty());",
            "assert(stats.write_transactions == 0u);",
            "assert(stats.write_bytes_attempted == 0u);",
            "assert(!stats.own_voltage);",
            "result.outcome == ProviderOutcome::NoChange",
            "result.effect == ProviderWriteEffect::None",
            "!result.held_by_us && callback_fake.writes.empty()"):
        require(token in provider_test, f"A2b17 provider same-value assertion missing: {token}")

    lease_test = (root / "tests/macos/cheeseburger_gpu_a2b13_lease_provider.cpp").read_text(encoding="utf-8")
    for token in (
            "Scenario s(false, 752000u, 752000u);",
            "assert(s.pm.stats().own_enable && !s.pm.stats().own_voltage);",
            "assert(s.bus.writes.size() == 1u && s.bus.writes[0].kind == 2u);",
            "assert(s.bus.writes.size() == 2u && s.bus.writes[1].first == 0x00u);"):
        require(token in lease_test, f"A2b13 lease same-value assertion missing: {token}")

    pmic_core = (root / "drivers/CheeseburgerInput/CheeseburgerPmicCore.h").read_text(encoding="utf-8")
    for token in ("kPmicRradcPpid = 0x245U", "kRradcUsbInVTrigger = 0x91U",
                  "kRradcUsbInVLsb = 0x94U", "kRradcVoltScaleNum = 20000U"):
        require(token in pmic_core, f"XNU RRADC constant missing: {token}")

    pmic = (root / "drivers/CheeseburgerInput/CheeseburgerPmic.h").read_text(encoding="utf-8")
    for token in (
            "bool readUsbInVoltage()",
            "rradcUpdate(kRradcUsbInVTrigger, kRradcUsbInVEveryCycle,",
            "rradcUpdate(kRradcRrAdcCtl, kRradcAdcCtlContinuous,",
            "spmiWriteAtRaw(rradcRw_, offset, next, &chargerLane_)"):
        require(token in pmic, f"XNU RRADC runtime fact missing: {token}")
    for forbidden in ("kPm8005S1Ppid", "vph_pwr", "VADC_", "PGOOD", "VREG_OK"):
        require(forbidden not in pmic, f"unexpected GPU rail read primitive in PmicButtons: {forbidden}")

    a2b14 = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h").read_text(encoding="utf-8")
    for token in ("io.write_voltage_pair = nullptr;", "io.write_enable = nullptr;", "io.wait_us = nullptr;"):
        require(token in a2b14, f"A2b.14 read-only fact missing: {token}")
    for forbidden in ("writePm8005S1VoltagePair", "spmiWriteAtRaw(", "spmiWriteAtLocked("):
        require(forbidden not in a2b14, f"A2b.14 unexpectedly writes PMIC: {forbidden}")

    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(encoding="utf-8")
    for forbidden in ("CheeseburgerRpmMxCore.h", "CheeseburgerSharedRpmOwnerCore.h",
                      "RpmSingleReaderChannel", "MxVoteManager", "SharedRpmOwner"):
        require(forbidden not in native, f"offline RPM owner core was wired into Native: {forbidden}")

    for base_name in ("drivers", "package"):
        base = root / base_name
        for path in sorted(base.rglob("*")):
            if path.suffix not in (".c", ".h", ".cpp", ".inf"):
                continue
            if path.name.endswith("Core.h"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            for token in ("pgood", "vreg_ok", "vph_pwr", "vadc@"):
                require(token not in text, f"unexpected runtime VADC/PGOOD token {token} in {path}")

    uefi = (root / "package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.c").read_text(encoding="utf-8")
    require('"/pmic/client/touch_screen"' in uefi and
            "Npa->ScalarRequest (Client, UNIXNU_TOUCH_POWER_ACTIVE)" in uefi,
            "UniXNU UEFI touch-power NPA fact changed")
    return hashes


def verify_lineage_sources(lineage_root: Path) -> dict[str, Any]:
    files = []
    texts = {}
    lines_by_file = {}
    for rel, expected in sorted(LINEAGE_FILES.items()):
        path = lineage_root / rel
        require(path.is_file(), f"missing Lineage source: {rel}")
        actual = sha256_file(path)
        require(actual == expected, f"Lineage source hash mismatch: {rel}")
        text = path.read_text(encoding="utf-8")
        texts[rel] = text
        lines_by_file[rel] = text.splitlines()
        files.append({"path": rel, "sha256": actual})
    for rel, line_number, token in LINEAGE_FACTS:
        lines = lines_by_file[rel]
        require(1 <= line_number <= len(lines), f"Lineage line invalid: {rel}:{line_number}")
        require(token in lines[line_number - 1],
                f"Lineage assertion mismatch: {rel}:{line_number}: {token!r}")

    qpnp = texts["drivers/regulator/qpnp-regulator.c"].lower()
    for token in ("vreg_ok", "pgood", "power_good", "pwr_ok", "get_status", "adc"):
        require(token not in qpnp, f"qpnp-regulator unexpectedly exposes {token}")
    vadc = texts["drivers/iio/adc/qcom-spmi-vadc.c"].lower()
    for token in ("pm8005", "pgood", "vreg_ok", "gfx_corner", "vdd-gfx"):
        require(token not in vadc, f"VADC unexpectedly exposes {token}")
    rradc = texts["drivers/iio/adc/qcom-rradc.c"].lower()
    for token in ("pm8005", "pgood", "vreg_ok", "gfx_corner", "vdd-gfx"):
        require(token not in rradc, f"RRADC unexpectedly exposes {token}")
    pm8005_dts = texts["arch/arm/boot/dts/qcom/msm-pm8005.dtsi"].lower()
    for token in ("vadc", "rradc", "pgood", "vreg-ok"):
        require(token not in pm8005_dts, f"PM8005 DTS unexpectedly contains {token}")
    rradc_text = texts["drivers/iio/adc/qcom-rradc.c"]
    for name in RRADC_CHANNELS:
        require(f'"{name}"' in rradc_text, f"RRADC channel name missing: {name}")
    return {
        "commit": LINEAGE_COMMIT,
        "files": files,
        "facts_verified": len(LINEAGE_FACTS),
        "status": "verified",
        "absence_checks": {
            "qpnp_ftsmps426_ops_vreg_ok_or_pgood": False,
            "pm8005_dts_vadc_or_rradc": False,
            "vadc_or_rradc_pm8005_channel": False,
        },
    }

def _direct_children(fdt: Any, path: str) -> list[tuple[str, dict[str, bytes]]]:
    prefix = path.rstrip("/") + "/"
    return [(child, fdt.nodes[child]) for child in sorted(fdt.nodes)
            if child.startswith(prefix) and "/" not in child[len(prefix):]]


def verify_board(board_dtb: Path) -> dict[str, Any]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import board_inventory as bi

    spec = json.loads((Path(__file__).resolve().parent / "target_20g81.json").read_text(
        encoding="utf-8"))["board"]["dtb"]
    raw = board_dtb.read_bytes()
    require(len(raw) == spec["bytes"], "vendor DTB size mismatch")
    require(sha256_bytes(raw) == VENDOR_DTB_SHA256, "vendor DTB hash mismatch")
    fdt = bi.select_board(bi.parse_container(raw, spec["fdt_count"]), spec["board_id"])
    require(fdt.index == 3, "PVT1 FDT index mismatch")

    pm_node = "/soc/qcom,spmi@800f000/qcom,pm8005@5"
    require(pm_node in fdt.nodes, "PM8005 SID 5 node missing")
    pm_children = _direct_children(fdt, pm_node)
    regulators = {}
    for child, props in pm_children:
        compat = bi._decode(props.get("compatible"))
        if "regulator" not in child and "qpnp-regulator" not in compat:
            continue
        regulators[child] = {
            "name": bi._decode(props.get("regulator-name")),
            "compatible": compat,
            "status": bi._decode(props.get("status")),
            "reg": bi.u32_values(props.get("reg"), child + " reg") if "reg" in props else None,
        }
    s1 = pm_node + "/regulator@1400"
    s4 = pm_node + "/regulator@1d00"
    require(regulators.get(s1, {}).get("name") == "pm8005_s1", "PM8005 S1 missing")
    require(regulators[s1]["compatible"] == "qcom,qpnp-regulator", "PM8005 S1 compatible changed")
    require(regulators[s1]["status"] == "okay", "PM8005 S1 not okay")
    require(regulators.get(s4, {}).get("status") == "disabled", "PVT1 PM8005 S4 is no longer disabled")
    require(not any("vadc" in child.lower() or "rradc" in child.lower()
                    for child, _ in pm_children), "PM8005 unexpectedly has VADC/RRADC child")
    require("interrupts" not in fdt.nodes[s1] and "interrupt-names" not in fdt.nodes[s1],
            "PM8005 S1 unexpectedly has an interrupt/PGOOD binding")

    vadc_node = "/soc/qcom,spmi@800f000/qcom,pm8998@0/vadc@3100"
    require(vadc_node in fdt.nodes, "PM8998 VADC node missing")
    vadc_channels = []
    for child, props in _direct_children(fdt, vadc_node):
        vadc_channels.append({
            "path": child,
            "label": bi._decode(props.get("label")),
            "reg": bi.u32_values(props.get("reg"), child + " reg")[0],
            "calibration_type": bi._decode(props.get("qcom,calibration-type")),
            "pre_div_scaling": (bi.u32_values(props.get("qcom,pre-div-channel-scaling"),
                                               child + " scaling")[0]
                                if "qcom,pre-div-channel-scaling" in props else None),
        })
    labels = {item["label"] for item in vadc_channels}
    for required_label in ("ref_gnd", "ref_1250v", "die_temp", "xo_therm",
                           "msm_therm", "ufs_therm", "pa_therm0", "pa_therm1",
                           "quiet_therm", "vph_pwr", "vcoin"):
        require(required_label in labels, f"expected PM8998 VADC channel missing: {required_label}")
    require(not any(token in item["label"].lower()
                    for item in vadc_channels
                    for token in ("gpu", "gfx", "s1", "vreg", "pgood")),
            "VADC channel label unexpectedly names GPU/S1/PGOOD")

    rradc_node = "/soc/qcom,spmi@800f000/qcom,pmi8998@2/rradc@4500"
    require(rradc_node in fdt.nodes, "PMI8998 RRADC node missing")
    require(bi._decode(fdt.nodes[rradc_node].get("compatible")) == "qcom,rradc",
            "RRADC compatible changed")
    require(not _direct_children(fdt, rradc_node), "PVT1 RRADC unexpectedly exposes child channels")

    return {
        "dtb_sha256": VENDOR_DTB_SHA256,
        "pvt1_index": fdt.index,
        "pm8005": {
            "node": pm_node,
            "s1": regulators[s1],
            "s4": regulators.get(s4),
            "children": [child for child, _ in pm_children],
            "has_vadc_or_rradc": False,
            "s1_has_interrupt_or_pgood_binding": False,
        },
        "pm8998_vadc": {
            "node": vadc_node,
            "channels": vadc_channels,
            "s1_channel_found": False,
            "gpu_rail_channel_found": False,
            "vph_pwr": next((item for item in vadc_channels if item["label"] == "vph_pwr"), None),
            "notes": [
                "VPH_PWR is a PM8998 VADC system-supply channel, not a PM8005 S1 voltage measurement.",
                "PVT1 uses qcom,calibration-type/qcom,pre-div-channel-scaling property names; the pinned Lineage driver reads qcom,ratiometric/qcom,pre-scaling.",
            ],
        },
        "pmi8998_rradc": {
            "node": rradc_node,
            "children": [],
            "static_driver_channels": list(RRADC_CHANNELS),
            "s1_channel_found": False,
            "gpu_rail_channel_found": False,
        },
    }


def verify_main_w1_source(main_native: Path) -> dict[str, Any]:
    raw = main_native.read_bytes()
    actual = sha256_bytes(raw)
    require(actual == MAIN_NATIVE_SHA256, f"main Native hash mismatch: {actual}")
    lines = raw.decode("utf-8").splitlines()
    function_lines = {}
    for name in W1_FUNCTIONS:
        matches = [i + 1 for i, line in enumerate(lines)
                   if re.search(r"\b" + re.escape(name) + r"\s*\(", line)
                   and line.lstrip().startswith("static ")]
        require(len(matches) == 1, f"W1 function definition count mismatch: {name}: {matches}")
        function_lines[name] = matches[0]
    write_rx = [i + 1 for i, line in enumerate(lines) if "writeMmio(reg, r.rx, newTail)" in line]
    write_tx = [i + 1 for i, line in enumerate(lines) if "writeMmio(reg, r.tx + 4," in line]
    write_irq = [i + 1 for i, line in enumerate(lines)
                 if "writeMmio(irq, 0, cb_smem::rpmIrqMask)" in line]
    ring_maps = [i + 1 for i, line in enumerate(lines)
                 if "IODeviceMemory::withRange(cb_smem::rpmRamBase, 0x1000)" in line]
    require(len(write_rx) >= 3 and len(write_tx) >= 2 and len(write_irq) >= 2 and
            len(ring_maps) >= 5, "main W1 direct-ring call-site shape changed")
    text = "\n".join(lines)
    for forbidden in ("CheeseburgerRpmMxCore", "RpmSingleReaderChannel", "MxVoteManager",
                      "SharedRpmOwner", "OwnerBoot", "OwnerReconciled"):
        require(forbidden not in text, f"main already contains shared owner token: {forbidden}")
    for required in (
            "w1RpmVoteRequest(sample, reg, irq, r, 1, 0x78637772u, 384u,",
            "w1RpmVoteRequest(sample, reg, irq, r, 2, 0x786d7772u, 384u,",
            "0x6c766c76u", "0x6e657773u"):
        require(required in text, f"main RPM wire fact missing: {required}")
    entry_calls = []
    for i, line in enumerate(lines, 1):
        if any(call in line for call in ("w1RpmOpen(sample)",
                                         "w1RpmVote(sample)",
                                         "w1RpmRequest(sample)")):
            entry_calls.append({"line": i, "text": line.strip()})
    return {
        "commit": MAIN_REVIEW_COMMIT,
        "path": "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
        "sha256": actual,
        "function_lines": function_lines,
        "direct_rx_tail_writes": write_rx,
        "direct_tx_head_writes": write_tx,
        "direct_irq_writes": write_irq,
        "direct_ring_maps": ring_maps,
        "entry_calls": entry_calls,
        "shared_owner_wired": False,
        "authoritative_mx_baseline_present": False,
    }

def build_report(root: Path, lineage_root: Path, board_dtb: Path,
                 main_native: Path | None = None) -> dict[str, Any]:
    repo_hashes = verify_repo_sources(root)
    lineage = verify_lineage_sources(lineage_root)
    board = verify_board(board_dtb)
    main_w1 = verify_main_w1_source(main_native) if main_native is not None else {"status": "not-supplied"}

    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-no-safe-rail-read-and-rpm-transport-design",
        "hardware_access": False,
        "runtime_write_permit": False,
        "new_diagnostic_image": False,
        "repo_files": repo_hashes,
        "lineage_sources": lineage,
        "board": board,
        "same_value_noop": {
            "provider_branch": "setVoltage(baseline) returns NoChange before acquireVoltage",
            "provider_bus_writes": 0,
            "provider_write_bytes_attempted": 0,
            "provider_own_voltage": False,
            "lease_ready_bus_writes": 1,
            "lease_ready_write_kind": "enable-only",
            "lease_release_total_bus_writes": 2,
            "lease_release_write_kinds": ["enable", "disable"],
            "voltage_pair_writes": 0,
            "interpretation": {
                "bus_completion": "no bus transaction occurs in the same-value provider/lease path",
                "register_state_change": "not observable because the same-value path is suppressed before write",
                "actual_rail_state": "not measured and cannot be inferred from this no-op",
            },
            "cancelled_as_write_acceptance_test": True,
        },
        "rail_read_paths": {
            "pm8005_s1_fts426": {
                "type_subtype": "0x1c/0x0a",
                "driver": "qpnp-regulator.c qpnp_ftsmps426_ops",
                "driver_ops": ["enable", "disable", "is_enabled", "set_voltage", "get_voltage",
                               "list_voltage", "set_mode", "get_mode", "get_optimum_mode", "enable_time"],
                "vreg_ok_or_pgood_in_driver": False,
                "vreg_ok_or_pgood_in_pvt1_dtb": False,
                "silicon_hidden_status_bit_absence_proven": False,
                "usable_read_only_source": False,
            },
            "vadc": {
                "controller": board["pm8998_vadc"]["node"],
                "pm8005_has_vadc": False,
                "s1_channel_found": False,
                "gpu_rail_channel_found": False,
                "vph_pwr_system_channel": board["pm8998_vadc"]["vph_pwr"],
                "calibration": ("absolute uses 1.25V/0.625V reference conversions; ratiometric uses "
                                "VDD_VADC/GND reference conversions; vadc_measure_ref_points builds runtime dx/dy/gnd graph"),
                "read_requires_config_or_conversion": True,
                "writes_during_read": ["VADC_MODE_CTL", "VADC_ADC_CH_SEL_CTL", "VADC_ADC_DIG_PARAM",
                                       "VADC_HW_SETTLE_DELAY", "VADC_FAST_AVG_CTL", "VADC_EN_CTL1",
                                       "VADC_CONV_REQ", "VADC_EN_CTL1 clear"],
                "usable_read_only_source": False,
            },
            "rradc": {
                "controller": board["pmi8998_rradc"]["node"],
                "static_channels": list(RRADC_CHANNELS),
                "s1_channel_found": False,
                "gpu_rail_channel_found": False,
                "scaling": "rradc_post_process_volt uses 8x attenuation / 2.5V ADC full scale; no S1 calibration exists",
                "read_requires_config_or_conversion": "channel-dependent",
                "notes": [
                    "Most channels read STATUS and data after continuous conversion is configured.",
                    "USBIN_V explicitly writes FG_ADC_RR_USB_IN_V_TRIGGER and continuous mode before reading.",
                    "No PM8005 S1 or GPU rail RRADC channel exists in the driver or PVT1 DTB.",
                ],
                "usable_read_only_source": False,
            },
            "xnu_existing_adc_path": {
                "runtime": "PmicButtons::readUsbInVoltage()",
                "scope": "PMI8998 RRADC USBIN_V only, gated by cheeseburger-battery-usbin-adc and battery mode",
                "writes": ["rradcUpdate(kRradcUsbInVTrigger,...)",
                           "rradcUpdate(kRradcRrAdcCtl,...continuous...)",
                           "restore trigger/continuous to 0"],
                "shares": "PmicButtons chargerLane_ and shared SPMI lock",
                "s1_or_gpu_channel": False,
            },
            "pgood_semantics": {
                "could_prove_if_available": "rail-valid/within-window state for its associated rail",
                "cannot_prove": "millivolt value, load, or that PM8005 S1 output is the measured rail",
                "available_for_s1": False,
            },
            "conclusion": "No platform-proven, side-effect-free mV or PGOOD source exists for PM8005 S1 on PVT1.",
        },
        "xnu_and_firmware": {
            "xnu_runtime": {
                "pm8005_s1": "A2b.14 default-off observer read only; no production write callback",
                "pm8005_s1_write_core": "offline only, not included in Native",
                "rradc": "existing USBIN_V-only path in PmicButtons; not S1",
                "vadc": "no XNU VADC implementation found",
                "pgood_vreg_ok": "no XNU PGOOD/VREG_OK implementation found",
                "gpu_supply_runtime_consumers": [],
            },
            "uefi_handoff": {
                "unixnu_dxe": "NPA /pmic/client/touch_screen only",
                "vendor_uefi_source_available": False,
                "handoff_state": "unknown",
            },
            "external_consumer_state": "unknown",
        },
        "w1_rpm_transport_design": {
            "main_review": main_w1,
            "design_only": True,
            "applied_in_gpu_branch": False,
            "hardware_access": False,
            "single_owner_rules": [
                "Only the mainline RPM owner may map RPM RAM 0x778000, write TX/RX indices, or acknowledge the RPM IRQ.",
                "GPU and Wi-Fi are clients of the same RpmTransport/MxVoteManager; neither creates a second reader.",
                "RpmSingleReaderChannel::claim is local serialization only and is not global exclusivity proof.",
                "W1 raw diagnostic selection or any raw ring touch permanently quarantines this boot; no production handoff on that boot.",
            ],
            "rx_dispatch": [
                {"frame": "cmd=0 VERSION", "handler": "owner handshake", "effect": "validate p1/version then enqueue cmd=1 ACK; never deliver to GPU"},
                {"frame": "cmd=1 VERSION_ACK", "handler": "owner handshake", "effect": "record peer versioned state"},
                {"frame": "cmd=2 OPEN rpm_requests", "handler": "owner handshake", "effect": "validate exact name length/name, record rcid, enqueue cmd=4 ACK"},
                {"frame": "cmd=4 OPEN_ACK", "handler": "owner handshake", "effect": "mark local open; only with all handshake state becomes ready"},
                {"frame": "cmd=9/12 data chunk", "handler": "owner reassembly", "effect": "accumulate bounded per-request chunks; cmd=12 or left>0 is never success"},
                {"frame": "cmd=9 final chunk", "handler": "owner reply demux", "effect": "strict parseRpmReply, match one pending msg#; err/item/malformed/stale/duplicate never mutates MX state"},
                {"frame": "unknown/truncated/unaligned/partial", "handler": "owner fail-closed", "effect": "quarantine transport; do not expose partial bytes or auto-ACK"},
            ],
            "tail_commit_rule": ("The owner commits the RX tail only after one validated frame is consumed; "
                                 "malformed or ambiguous state stops without client completion or blind rewind."),
            "baseline_plan": [
                "Owner captures both Active and Sleep rwmx/id0 vlvl and swen before any GPU demand.",
                "Baseline source must be OwnerBoot or OwnerReconciled; historical 384 ACK, reg cache and voltage readback are rejected.",
                "Wi-Fi and GPU remain separate MxClient entries; manager aggregates by max and submits only changed values.",
                "Any baseline unknown or concurrent change blocks before submit; no assumed 384 baseline.",
            ],
            "handoff_sequence": [
                "boot owner opens one transport and completes version/open handshake",
                "owner proves identity, single reader/writer, transport binding, RX dispatch ownership, quiescent queues and clean W1 state",
                "owner supplies authoritative MX Active/Sleep baselines",
                "SharedRpmOwner.installProduction passes and acquireMxChannel is called exactly once by MxVoteManager",
                "GPU registers only MxClient::Gpu demands; Wi-Fi remains MxClient::Wifi on the same manager",
                "release clears only GPU demand; baseline/Wi-Fi remain; ambiguity goes to Unknown and stops",
            ],
            "existing_call_site_migration": [
                "w1RpmIrqMap/SendFrame/TxAppend become private to the one RpmTransport implementation.",
                "w1RpmReadToc is owner initialization only; clients receive no MMIO pointers.",
                "w1RpmScan/OpenPoll/RequestPoll move into owner RX dispatcher; their direct tail writes are removed from probe/client code.",
                "w1RpmParseAnswer is replaced by strict parseRpmReply and never sets answered before msg# match.",
                "w1RpmRequest/w1RpmVote/w1RpmKvpRequest become owner-only diagnostic clients or are disabled when production owner is active.",
                "w1MssClockEnable/w1MssProxyClockVotes are separate MSS clock operations and must not be repurposed as MX transport.",
            ],
            "mainline_file_changes_needed_later": [
                "mainline RPM owner: introduce one RpmTransport adapter around existing ring/IRQ and owner handshake",
                "mainline W1 diagnostics: route through that owner or quarantine the boot; no direct map/write",
                "mainline boot policy: collect and export authoritative Active/Sleep baselines before GPU handoff",
                "GPU branch: only consume SharedRpmOwner/MxVoteManager after mainline supplies the handoff evidence",
            ],
            "not_done_here": [
                "did not modify Wi-Fi/mainline",
                "did not wire SharedRpmOwner into NativeCheeseburgerInput.cpp",
                "did not send RPM requests",
            ],
        },
        "next_minimal_experiment": {
            "pm8005_write_ready": False,
            "why": "No safe actual-rail/PGOOD source and external/firmware/RPM owner evidence remains incomplete.",
            "do_not_repeat": "PM8005 snapshot/zero-write image or 752mV same-value write",
            "next_independent_work": "mainline W1/RPM unique transport adapter and RX dispatcher design implementation, with host replay; no GPU hardware action",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--lineage-root", type=Path, required=True)
    parser.add_argument("--board-dtb", type=Path, required=True)
    parser.add_argument("--main-native", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = build_report(args.root.resolve(), args.lineage_root.resolve(),
                              args.board_dtb.resolve(),
                              args.main_native.resolve() if args.main_native else None)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.17 rail-read-path and W1/RPM transport design audit; no write/image")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
