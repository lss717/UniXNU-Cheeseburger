#!/usr/bin/env python3
"""GPU-A2b.16 offline interface and external-consumer audit.

This consumes the pinned PVT1 DTB, the pinned LineageOS sources, the existing
A2b.14 masked evidence, and current XNU source.  It produces evidence only: no
MMIO, SPMI, RPM, firmware load, device access or production write path exists.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

REVIEW_BASE_COMMIT = "f6e3e8dd8009f3e4f006fc3730e713834bc0ff4e"
LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
VENDOR_DTB_SHA256 = "29a50c3ecf2edc92e3108d8fbf33f184779766d87b0796768729c39f532255e1"
ANDROID_DMESG_SHA256 = "e9a1651fef88ce220d297c07c2b674149305ddb79469ba2041511c14396681c1"
VENDOR_UEFI_SHA256 = "0e2a5d3e3a1fd402b37dccb84e6e7bce3d9a15ff426c139b39cfddc3b0220f86"

REPO_FILES = (
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h",
    "drivers/CheeseburgerInput/CheeseburgerPmic8005SpmiWriteCore.h",
    "drivers/CheeseburgerInput/CheeseburgerPmic.h",
    "drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h",
    "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp",
    "tests/macos/cheeseburger_gpu_a2b16_core.cpp",
    "tools/a540/evidence/20g81-a2b14-on-device.json",
    "package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.c",
)

LINEAGE_FILES = {
    "drivers/regulator/qpnp-regulator.c":
        "a046f9bda937c5ff71171e107a5fb22601de7e2da7727d2b3a9d4e60cecdf3e7",
    "drivers/regulator/cpr3-regulator.c":
        "400d076b21ed2e273b0cc5875a54b299b54724d18236b115c7d786c2acd551d2",
    "drivers/clk/msm/clock-gpu-8998.c":
        "290c17618f9543fd7140ce0ff993595bd38ef0bdbf4ec7a74a5c8f7fe43fd3c2",
    "drivers/clk/msm/gdsc.c":
        "50f845f2df5ba5854b7082c30062bcccf458b57895158c3dd91b3ff681629241",
    "drivers/thermal/msm_thermal.c":
        "02551ec9ec8e132bb8f8503c947aeb51727a24955c05abe8d422e0fe1847d525",
}

LINEAGE_FACTS = (
    ("drivers/regulator/qpnp-regulator.c", 141, "QPNP_COMMON2_REG_VOLTAGE_LSB"),
    ("drivers/regulator/qpnp-regulator.c", 142, "QPNP_COMMON2_REG_VOLTAGE_MSB"),
    ("drivers/regulator/qpnp-regulator.c", 1099,
     "qpnp_regulator_common2_set_voltage"),
    ("drivers/regulator/qpnp-regulator.c", 1131,
     "qpnp_vreg_write(vreg, QPNP_COMMON2_REG_VOLTAGE_LSB"),
    ("drivers/regulator/qpnp-regulator.c", 1151,
     "qpnp_regulator_common2_get_voltage"),
    ("drivers/regulator/qpnp-regulator.c", 1155,
     "vreg->ctrl_reg[QPNP_COMMON2_IDX_VOLTAGE_MSB]"),
    ("drivers/regulator/qpnp-regulator.c", 1156,
     "vreg->ctrl_reg[QPNP_COMMON2_IDX_VOLTAGE_LSB]) * 1000"),
    ("drivers/regulator/qpnp-regulator.c", 1627, "qpnp_ftsmps426_ops"),
    ("drivers/regulator/qpnp-regulator.c", 1632,
     "qpnp_regulator_common2_get_voltage"),
    ("drivers/regulator/cpr3-regulator.c", 4267,
     "static int cpr3_regulator_get_voltage"),
    ("drivers/regulator/cpr3-regulator.c", 4274,
     "return vreg->current_corner + CPR3_CORNER_OFFSET"),
    ("drivers/regulator/cpr3-regulator.c", 4368,
     "regulator_enable(ctrl->vdd_regulator)"),
    ("drivers/regulator/cpr3-regulator.c", 4384,
     "cpr3_regulator_update_ctrl_state"),
    ("drivers/regulator/cpr3-regulator.c", 4445,
     "regulator_disable(ctrl->vdd_regulator)"),
    ("drivers/regulator/cpr3-regulator.c", 6027,
     "Read the initial vdd voltage from hardware"),
    ("drivers/regulator/cpr3-regulator.c", 6029,
     "regulator_get_voltage(ctrl->vdd_regulator)"),
    ("drivers/clk/msm/clock-gpu-8998.c", 417,
     "regulator_enable(vdd_gpucc.regulator[0])"),
    ("drivers/clk/msm/clock-gpu-8998.c", 469,
     "regulator_disable(vdd_gpucc.regulator[0])"),
    ("drivers/clk/msm/clock-gpu-8998.c", 641,
     'devm_regulator_get(&pdev->dev'),
    ("drivers/clk/msm/clock-gpu-8998.c", 642, '"vdd_gpucc"'),
    ("drivers/clk/msm/gdsc.c", 474, 'of_get_property(pdev->dev.of_node, "parent-supply"'),
    ("drivers/clk/msm/gdsc.c", 475, 'init_data->supply_regulator = "parent"'),
    ("drivers/thermal/msm_thermal.c", 1974,
     "ret = regulator_set_voltage(r->reg, r->min_level,"),
    ("drivers/thermal/msm_thermal.c", 1981,
     "ret = regulator_set_voltage(r->reg, r->levels[level],"),
    ("drivers/thermal/msm_thermal.c", 5462,
     "rails[i].reg = devm_regulator_get(&pdev->dev,"),
)

SUPPLY_CHAIN_FACTS = (
    ("/soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1400", "/soc/cpr4-ctrl@5061000",
     "vdd-supply", "pm8005_s1 -> CPR4 controller vdd"),
    ("/soc/cpr4-ctrl@5061000/thread@0/regulator", "/soc/qcom,gdsc@5066094",
     "parent-supply", "gfx_corner -> gdsc_gpu_gx"),
    ("/soc/cpr4-ctrl@5061000/thread@0/regulator", "/soc/qcom,gfxcc@5065000",
     "vdd_gpucc-supply", "gfx_corner -> gfxcc"),
    ("/soc/cpr4-ctrl@5061000/thread@0/regulator", "/soc/qcom,msm-thermal",
     "vdd-gfx-supply", "gfx_corner -> msm-thermal vdd-gfx"),
    ("/soc/qcom,gdsc@5066094", "/soc/qcom,kgsl-3d0@5000000",
     "vdd-supply", "gdsc_gpu_gx -> kgsl"),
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
        require(path.is_file(), f"A2b.16 source missing: {rel}")
        hashes[rel] = sha256_repo_file(path)

    a2b15 = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h").read_text(
        encoding="utf-8")
    for token in (
            "out.s1_blocker_mask = common;",
            "out.gx_blocker_mask = out.s1_blocker_mask;",
            "if (!out.rpm_global_owner_proven)",
            "out.gx_blocker_mask |= kPrewriteBlockerRpmOwner;",
            "out.s1_preconditions_met = out.s1_blocker_mask == kPrewriteBlockerNone;"):
        require(token in a2b15, f"A2b.15 interface fact missing: {token}")

    a2b13 = (root / "drivers/CheeseburgerInput/CheeseburgerPmic8005SpmiWriteCore.h").read_text(
        encoding="utf-8")
    for token in (
            "add(!rpmOwnerReady(rpm), Pm8005SpmiBlocker::RpmOwnerBlocked, 1U << 6U);",
            "writePm8005S1VoltagePair", "spmiLaneBegin(lane)",
            "spmiExtWriteLCommand"):
        require(token in a2b13, f"A2b.13 interface fact missing: {token}")

    a2b16 = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h").read_text(
        encoding="utf-8")
    for token in (
            "s1_hardware_requires_rpm_owner = false;",
            "s1_current_impl_requires_rpm_owner = true;",
            "s1_injected_emit_gate_ready",
            "attemptA2b16InjectedEmit",
            "authorizes_write = false;",
            "runtime_write_permit = false;"):
        require(token in a2b16, f"A2b.16 core fact missing: {token}")

    native = (root / "drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp").read_text(
        encoding="utf-8")
    require("PmicButtons pmic_;" in native, "Native PmicButtons single instance missing")
    init_pos = native.index("hardwareReady = pmic_.init(")
    probe_pos = native.index("runGpuA2B14Once(pmic_)")
    require(init_pos < probe_pos,
            "A2b.14 probe is not ordered after PmicButtons pmic_.init")
    for forbidden in (
            "CheeseburgerGpuA2B16Core.h",
            "CheeseburgerPmic8005SpmiWriteCore.h",
            "writePm8005S1VoltagePair"):
        require(forbidden not in native,
                f"offline A2b.16/13 write core was wired into Native: {forbidden}")

    pmic = (root / "drivers/CheeseburgerInput/CheeseburgerPmic.h").read_text(
        encoding="utf-8")
    for token in (
            "IOLock *lock_ = nullptr;",
            "bool spmiReadAt(uintptr_t base, uint8_t offset, SpmiLane *lane, uint8_t *value)",
            "bool spmiReadPairAt(uintptr_t base, uint8_t offset, SpmiLane *lane,",
            "bool spmiWriteAtLocked(uintptr_t base, uint8_t offset, uint8_t value,",
            "writeMmio(base, kSpmiCmdOffset, spmiExtReadLCommand(offset));"):
        require(token in pmic, f"XNU PMIC runtime fact missing: {token}")
    for forbidden in (
            "writePm8005S1VoltagePair", "kPm8005S1Voltage", "05061000", "05065000"):
        require(forbidden not in pmic,
                f"unexpected PM8005/GPU writing primitive in PmicButtons: {forbidden}")

    a2b14 = (root / "drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h").read_text(
        encoding="utf-8")
    for token in (
            "io.write_voltage_pair = nullptr;",
            "io.write_enable = nullptr;",
            "io.wait_us = nullptr;",
            "c->pmic->spmiReadPairAt(",
            "c->pmic->spmiReadAt("):
        require(token in a2b14, f"A2b.14 read-only runtime fact missing: {token}")
    for forbidden in ("writePm8005S1VoltagePair", "spmiWriteAtRaw(", "spmiWriteAtLocked("):
        require(forbidden not in a2b14,
                f"A2b.14 unexpectedly contains PMIC write primitive: {forbidden}")

    # Runtime .cpp/.h files have no second CPR4/GFXCC/GDSC/thermal consumer.
    # Pure policy headers ending in Core.h are offline models and are excluded.
    runtime_hits = []
    for base in (root / "drivers", root / "package"):
        for path in sorted(base.rglob("*")):
            if path.suffix not in (".c", ".h", ".cpp", ".inf"):
                continue
            if path.name.endswith("Core.h"):
                continue
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            if any(token in text for token in (
                    "cpr4-ctrl@5061000", "qcom,gfxcc", "qcom,gdsc",
                    "gfx_corner", "05061000", "05065000", "msm-thermal",
                    "vdd-gpucc-supply")):
                    # "parent-supply" is a generic regulator property and is
                    # also named descriptively by mainline Bluetooth B3i docs
                    # ("no parent-supply in DT"); the GPU-specific nodes above
                    # still catch any real GPU supply consumer.
                runtime_hits.append(str(path.relative_to(root)).replace("\\", "/"))
    require(not runtime_hits,
            "runtime source unexpectedly maps a GPU supply consumer: "
            + ", ".join(runtime_hits))

    uefi_dxe = (root / "package/UniXNUPkg/Driver/UniXNUDxe/UniXNUDxe.c").read_text(
        encoding="utf-8")
    for token in ('#define UNIXNU_TOUCH_POWER_RESOURCE  "/pmic/client/touch_screen"',
                  "Npa->ScalarRequest (Client, UNIXNU_TOUCH_POWER_ACTIVE)"):
        require(token in uefi_dxe, f"UniXNU UEFI NPA touch fact missing: {token}")
    for token in ("pm8005", "gfx_corner", "cpr4", "gfxcc", "spmi", "vdd-gpu"):
        require(token not in uefi_dxe.lower(),
                f"UniXNU UEFI unexpectedly references GPU supply token: {token}")

    return hashes


def verify_lineage_sources(lineage_root: Path) -> dict[str, Any]:
    files = []
    lines_by_file = {}
    for rel, expected_hash in sorted(LINEAGE_FILES.items()):
        path = lineage_root / rel
        require(path.is_file(), f"missing Lineage source: {rel}")
        actual = sha256_file(path)
        require(actual == expected_hash,
                f"Lineage source hash mismatch: {rel}: {actual} != {expected_hash}")
        lines_by_file[rel] = path.read_text(encoding="utf-8").splitlines()
        files.append({"path": rel, "sha256": actual})
    for rel, line_number, token in LINEAGE_FACTS:
        lines = lines_by_file[rel]
        require(1 <= line_number <= len(lines),
                f"Lineage assertion line invalid: {rel}:{line_number}")
        require(token in lines[line_number - 1],
                f"Lineage assertion mismatch: {rel}:{line_number}: {token!r}")
    return {
        "commit": LINEAGE_COMMIT,
        "files": files,
        "facts_verified": len(LINEAGE_FACTS),
        "status": "verified",
    }


def _consumer_signature(consumers: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(item["path"], item["property"]) for item in consumers]


def verify_board(board_dtb: Path) -> dict[str, Any]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import board_inventory as bi

    spec = json.loads((Path(__file__).resolve().parent / "target_20g81.json").read_text(
        encoding="utf-8"))["board"]["dtb"]
    raw = board_dtb.read_bytes()
    require(len(raw) == spec["bytes"], "vendor DTB size mismatch")
    require(sha256_bytes(raw) == VENDOR_DTB_SHA256, "vendor DTB SHA-256 mismatch")
    fdts = bi.parse_container(raw, spec["fdt_count"])
    fdt = bi.select_board(fdts, spec["board_id"])
    require(fdt.index == 3 and fdt.offset == spec["pvt1_offset"] and
            fdt.total == spec["pvt1_bytes"], "PVT1 FDT selection mismatch")
    phandles = bi._phandles(fdt)

    pm8005_path = "/soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1400"
    cpr4_path = "/soc/cpr4-ctrl@5061000"
    gfx_corner_path = cpr4_path + "/thread@0/regulator"
    gdsc_path = "/soc/qcom,gdsc@5066094"
    pm_phandle = bi.u32_values(fdt.nodes[pm8005_path]["phandle"], "pm8005 phandle")[0]
    corner_phandle = bi.u32_values(fdt.nodes[gfx_corner_path]["phandle"], "gfx corner phandle")[0]
    gdsc_phandle = bi.u32_values(fdt.nodes[gdsc_path]["phandle"], "gdsc phandle")[0]
    mem_path = "/soc/regulator@1fcf004"
    mem_phandle = bi.u32_values(fdt.nodes[mem_path]["phandle"], "mem phandle")[0]

    pm_consumers = bi._reverse_supply_consumers(fdt, phandles, pm_phandle)
    require(_consumer_signature(pm_consumers["consumers"]) ==
            [(cpr4_path, "vdd-supply")],
            f"unexpected PM8005 S1 supply consumers: {pm_consumers['consumers']}")
    corner_consumers = bi._reverse_supply_consumers(fdt, phandles, corner_phandle)
    corner_sig = _consumer_signature(corner_consumers["consumers"])
    require(corner_sig == [
        (gdsc_path, "parent-supply"),
        ("/soc/qcom,gfxcc@5065000", "vdd_gpucc-supply"),
        ("/soc/qcom,msm-thermal", "vdd-gfx-supply"),
    ], f"unexpected gfx_corner consumers: {corner_sig}")
    gdsc_consumers = bi._reverse_supply_consumers(fdt, phandles, gdsc_phandle)
    require(_consumer_signature(gdsc_consumers["consumers"]) ==
            [("/soc/qcom,kgsl-3d0@5000000", "vdd-supply")],
            f"unexpected gdsc consumers: {gdsc_consumers['consumers']}")
    mem_consumers = bi._reverse_supply_consumers(fdt, phandles, mem_phandle)
    require(_consumer_signature(mem_consumers["consumers"]) ==
            [(cpr4_path, "mem-acc-supply")],
            f"unexpected mem-acc consumers: {mem_consumers['consumers']}")

    # Record every asserted edge, including the explicit controller-child bridge
    # that is a parent/child design fact rather than a *-supply lookup.
    edges = []
    for supplier, consumer, prop, description in SUPPLY_CHAIN_FACTS:
        edges.append({"from": supplier, "to": consumer, "property": prop,
                      "meaning": description})
    return {
        "dtb_sha256": VENDOR_DTB_SHA256,
        "pvt1_index": fdt.index,
        "pm8005_s1": {
            "path": pm8005_path,
            "phandle": bi.hex_value(pm_phandle),
            "regulator_name": pm_consumers["supplier"]["regulator_name"],
            "direct_supply_consumers": pm_consumers["consumers"],
        },
        "cpr4_gfx_corner": {
            "path": gfx_corner_path,
            "phandle": bi.hex_value(corner_phandle),
            "parent_controller": cpr4_path,
            "direct_supply_consumers": corner_consumers["consumers"],
            "controller_output_bridge": {
                "from": cpr4_path,
                "to": gfx_corner_path,
                "basis": "PM8005 S1 feeds CPR4 controller; its thread/regulator is gfx_corner",
                "not_a_star_supply_lookup": True,
            },
        },
        "gdsc_gpu_gx": {
            "path": gdsc_path,
            "phandle": bi.hex_value(gdsc_phandle),
            "direct_supply_consumers": gdsc_consumers["consumers"],
        },
        "mem_acc": {
            "path": mem_path,
            "phandle": bi.hex_value(mem_phandle),
            "direct_supply_consumers": mem_consumers["consumers"],
            "note": "mem-acc-supply is a separate CPR4 input, not a PM8005 S1 consumer",
        },
        "chain_edges": edges,
        "classification": {
            "static_possible": [
                "CPR4 vdd-supply",
                "gdsc_gpu_gx parent-supply",
                "gfxcc vdd_gpucc-supply",
                "msm-thermal vdd-gfx-supply",
                "kgsl vdd-supply (through gdsc_gpu_gx)",
            ],
            "xnu_current_tree_known": (
                "No runtime CPR4/GFXCC/GDSC/msm-thermal/GPU supply consumer is "
                "present in drivers/ or package/ outside offline *Core.h models; "
                "PmicButtons plus the default-off A2b.14 observer are the only "
                "XNU SPMI path found."
            ),
            "firmware_handoff": "unknown",
        },
    }


def verify_android_dmesg(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    digest = sha256_bytes(raw)
    require(digest == ANDROID_DMESG_SHA256,
            f"Android dmesg hash mismatch: {digest}")
    lines = raw.decode("utf-8", "replace").splitlines()
    patterns = {
        "pmic_arbiter_v3": "PMIC arbiter version v3",
        "gfx_corner_fusing_rev": "gfx_corner: CPR fusing revision = 2",
        "gfx_corner_limitation": "gfx_corner: CPR limitation = none",
        "gfx_corner_open_loop_586": "gfx_corner: fuse_corner[0] open-loop= 586000 uV",
        "gfx_corner_open_loop_668": "gfx_corner: fuse_corner[1] open-loop= 668000 uV",
        "gfx_corner_open_loop_802": "gfx_corner: fuse_corner[2] open-loop= 802000 uV",
        "gfx_corner_open_loop_964": "gfx_corner: fuse_corner[3] open-loop= 964000 uV",
        "gfx_corner_closed_loop": "cpr3_regulator_init_ctrl: gfx: Default CPR mode = closed-loop",
        "gfxcc_registered": "qcom,gfxcc-8998",
        "gdsc_gpu_gx_supplied": "gdsc_gpu_gx: supplied by gfx_corner",
        "msm_thermal_vdd_gfx_defer": "Defer regulator vdd-gfx probe",
        "pm8005_identified": "PM8005 v2.0",
    }
    found = {}
    for name, needle in patterns.items():
        hits = [index + 1 for index, line in enumerate(lines) if needle in line]
        found[name] = {"lines": hits[:8], "count": len(hits)}
    require(found["gfx_corner_fusing_rev"]["count"] >= 1,
            "Android dmesg lacks gfx_corner fusing evidence")
    require(found["gfxcc_registered"]["count"] >= 1,
            "Android dmesg lacks gfxcc registration evidence")
    require(found["gdsc_gpu_gx_supplied"]["count"] >= 1,
            "Android dmesg lacks gdsc_gpu_gx supply evidence")
    return {
        "sha256": digest,
        "source": "Android ramoops dmesg (historical reference boot, not current XNU)",
        "matches": found,
        "interpretation": {
            "proves": [
                "Linux/Android reference stack instantiated CPR4 gfx_corner, GFXCC and gdsc_gpu_gx consumers",
                "msm_thermal attempted to obtain vdd-gfx regulator and deferred at the observed line",
                "CPR4 logs report fusing rev 2, limitation none and modeled open-loop/closed-loop mode",
            ],
            "does_not_prove": [
                "current XNU boot state",
                "present rail voltage or load",
                "global ownership or quiescence",
                "that msm_thermal eventually bound after defer",
            ],
        },
    }


def inspect_vendor_uefi(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    digest = sha256_bytes(data)
    require(digest == VENDOR_UEFI_SHA256,
            f"vendor UEFI image hash mismatch: {digest}")
    markers = {}
    for term in ("pm8005", "gfx_corner", "cpr4", "vdd-gfx", "vdd_gpucc",
                 "qpnp-regulator", "spmi"):
        markers[term] = data.count(term.encode("ascii"))
    return {
        "sha256": digest,
        "bytes": len(data),
        "source_available": False,
        "ascii_marker_counts": markers,
        "ascii_scan_is_not_proof": True,
        "handoff_state": "unknown",
    }


def build_report(root: Path, lineage_root: Path, board_dtb: Path,
                 android_dmesg: Path | None = None,
                 vendor_uefi: Path | None = None) -> dict[str, Any]:
    repo_hashes = verify_repo_sources(root)
    lineage = verify_lineage_sources(lineage_root)
    board = verify_board(board_dtb)
    android = (verify_android_dmesg(android_dmesg) if android_dmesg is not None
               else {"status": "not-supplied"})
    uefi = (inspect_vendor_uefi(vendor_uefi) if vendor_uefi is not None
            else {"handoff_state": "not-inspected"})

    compact = json.loads((root / "tools/a540/evidence/20g81-a2b14-on-device.json").read_text(
        encoding="utf-8"))
    a2b14 = compact["a2b14"]
    require(a2b14["config"]["set_uv"] == 752000 and
            a2b14["config"]["software_enabled"] == 0 and
            a2b14["config"]["enable_raw"] == "00" and
            a2b14["config"]["mode_raw"] == "06" and
            a2b14["config"]["uls_uv"] == 1120000 and
            a2b14["config"]["step_raw"] == "81",
            "A2b.14 compact config differs from the read-only snapshot")
    require(a2b14["writes"]["pmicwr"] == 0 and
            a2b14["writes"]["provider_wr"] == 0 and
            a2b14["writes"]["wr_cb"] == 0 and
            a2b14["capture"]["write_transactions"] == 0 and
            a2b14["capture"]["write_callbacks"] == 0,
            "A2b.14 compact evidence contains a PMIC/provider write")

    return {
        "schema": 1,
        "review_base_commit": REVIEW_BASE_COMMIT,
        "status": "offline-interface-correction-and-external-consumer-audit",
        "hardware_access": False,
        "runtime_write_permit": False,
        "production_write_path": False,
        "repo_files": repo_hashes,
        "lineage_sources": lineage,
        "board_chain": board,
        "system_audit": {
            "linux_android": {
                "static_sources": lineage,
                "historical_dmesg": android,
                "runtime_classification": {
                    "cpr4_gfx_corner": "observed-in-historical-Android-dmesg",
                    "gfxcc": "observed-in-historical-Android-dmesg",
                    "gdsc_gpu_gx": "observed-in-historical-Android-dmesg",
                    "msm_thermal_vdd_gfx": "attempted-and-deferred-in-historical-dmesg; final-bind-unknown",
                    "kgsl": "static-DT-consumer-of-gdsc_gpu_gx",
                },
            },
            "uefi_handoff": {
                "unixnu_dxe": {
                    "pmic_access": 'NPA "/pmic/client/touch_screen" ScalarRequest only',
                    "gpu_or_pm8005_consumer_found": False,
                },
                "vendor_uefi": uefi,
                "firmware_handoff_state": "unknown",
            },
            "xnu_current": {
                "spmi_owner": "CheeseburgerInput single PmicButtons instance in NativeCheeseburgerInput.cpp",
                "shared_lock_scope": "PmicButtons::lock_ IOLock serializes its own SPMI helper calls; single-instance discipline is not a global SPMI/RPM exclusion proof",
                "mapping": [
                    "CheeseburgerPmic::mapCore maps SPMI core and cnfg windows",
                    "A2b.14 default-off observer maps the matched APID channel window and issues read commands only",
                ],
                "production_pm8005_write_callback": False,
                "pm8005_write_path": "absent; CheeseburgerPmic8005SpmiWriteCore.h is pure and not included by NativeCheeseburgerInput.cpp",
                "runtime_gpu_supply_consumers_found": [],
                "this_is_static": True,
            },
        },
        "interface_correction": {
            "a2b15_s1_preconditions_include_rpm_owner": False,
            "a2b15_gx_preconditions_include_rpm_owner": True,
            "a2b13_s1_emit_gate_includes_rpm_owner": True,
            "s1_hardware_rpm_dependency_proven": False,
            "s1_current_impl_additional_interlock": "rpm-owner-or-w1-conflict",
            "actual_a2b14_reaches_a2b13_emitter": False,
            "synthetic_local_s1_ready_rpm_missing": {
                "a2b15_non_rpm_gate_ready": True,
                "a2b13_bottom_gate": "Blocked/RpmOwnerBlocked",
                "emit_calls": 0,
                "authorizes_write": False,
            },
            "synthetic_all_gates_complete": {
                "host_injected_callback_only": True,
                "a2b13_emits_one_two_byte_transaction": True,
                "production_write_permit": False,
            },
            "conclusion": (
                "PM8005 S1 is an SPMI resource and the pinned qpnp-regulator "
                "path has no RPM vote dependency. The current A2b.13 write "
                "contract still requires complete RPM single-transport/W1 "
                "ownership, so an S1 emit is not executable under the current "
                "interfaces without proving that owner and satisfying the "
                "separate pre-write gates."
            ),
        },
        "rail_observability": {
            "a2b14_compact": {
                "set_uv": a2b14["config"]["set_uv"],
                "enable_raw": a2b14["config"]["enable_raw"],
                "software_enabled": a2b14["config"]["software_enabled"],
                "mode_raw": a2b14["config"]["mode_raw"],
                "uls_uv": a2b14["config"]["uls_uv"],
                "step_raw": a2b14["config"]["step_raw"],
                "pmic_writes": a2b14["writes"]["pmicwr"],
                "provider_writes": a2b14["writes"]["provider_wr"],
                "write_callbacks": a2b14["writes"]["wr_cb"],
                "still_unknown": compact["interpretation"]["still_unknown"],
            },
            "software_setpoint_observed": True,
            "software_enable_bit_observed": True,
            "actual_rail_voltage_measured": False,
            "rail_power_good_feedback_available": False,
            "why": [
                "A2b.14 read COMMON2 setpoint/enable/ULS/step through SPMI observer reads; it did not measure a rail.",
                "Lineage qpnp_regulator_common2_get_voltage returns cached COMMON2 setpoint * 1000, not an ADC or power-good read.",
                "Lineage cpr3_regulator_get_voltage returns a corner selector; cpr3 init_ctrl_data's regulator_get_voltage call therefore resolves to a setpoint/cache on this PMIC path.",
                "The current XNU tree maps only SPMI and existing RRADC/USBIN-related helpers; no PM8005 S1 rail-measurement channel is implemented.",
                "Historical Android dmesg contains configuration/model values, not an independent S1 rail measurement.",
            ],
            "new_observable_information_found": False,
            "new_diagnostic_image_justified": False,
            "acquisition_options": [
                "Approved calibrated bench measurement at the PM8005 S1 / CPR4 gfx_corner rail under a separately authorized controlled boot.",
                "Vendor-supported PMIC/secure-firmware telemetry or handoff report that exposes actual rail/power-good state without a second SPMI reader.",
                "An explicit bootloader/TrustZone handoff statement for S1, CPR4 and GPU supply state.",
            ],
            "not_evidence": [
                "enable bit 0",
                "A2b.4/A2b.14 setpoint equality",
                "w1=0",
                "Linux cached regulator_get_voltage",
                "model-predicted 660 mV",
            ],
        },
        "first_missing_evidence": {
            "external_consumer_state": "unknown",
            "actual_rail_state": "unknown",
            "firmware_handoff": "unknown",
            "rpm_global_owner": "unknown (and strict interlock in current A2b.13 gate)",
            "next_step": "Do not build another PMIC snapshot image or write S1. Obtain an independent actual-rail observation and an authorized handoff/ownership statement first.",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--lineage-root", type=Path, required=True)
    parser.add_argument("--board-dtb", type=Path, required=True)
    parser.add_argument("--android-dmesg", type=Path)
    parser.add_argument("--vendor-uefi", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = build_report(
            args.root.resolve(), args.lineage_root.resolve(),
            args.board_dtb.resolve(), args.android_dmesg.resolve() if args.android_dmesg else None,
            args.vendor_uefi.resolve() if args.vendor_uefi else None)
    except (OSError, ValueError, KeyError) as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.16 interface/external-consumer audit; runtime_write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
