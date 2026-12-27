#!/usr/bin/env python3
"""A2b.9 offline offset experiment for the pinned PVT1 CPR4 model.

This tool consumes the blocked A2b.7 COM bridge result, explicitly marks it as
an unverified runtime observation, and compares four synthetic interpretations
of the four offset-voltage fuse fields:

* missing offset fields (never defaulted to zero)
* the observed all-zero fields
* a +10 mV perturbation on fuse-corner 1
* a -70 mV perturbation on fuse-corner 4

It reproduces the pinned PVT1/LinageOS CPR4-v2 arithmetic so the effects on
open-loop voltage, target quotients and closed-loop enable can be reviewed per
GFX corner.  Its output is experimental only and is never an access proof,
model-input qualification, calibration result or hardware write permit.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import cpr4_com_bridge as bridge

LINEAGE_COMMIT = "9932c9e387c8e9a82f3ce57b2104216c3ae958bb"
LINEAGE_FILES = {
    "drivers/regulator/cpr3-mmss-regulator.c":
        "c799cd7cf4cc8c6af50a16e775a1d2ccd5bd85f004a43689fb566f3b99095294",
    "drivers/regulator/cpr3-util.c":
        "8c2be0494cb5e23af8744b9b113d45b6302345f0ebf3973c671e792a95ef5c69",
    "drivers/regulator/cpr3-regulator.c":
        "400d076b21ed2e273b0cc5875a54b299b54724d18236b115c7d786c2acd551d2",
    "drivers/clk/msm/gdsc.c":
        "50f845f2df5ba5854b7082c30062bcccf458b57895158c3dd91b3ff681629241",
    "drivers/clk/msm/clock-gpu-8998.c":
        "290c17618f9543fd7140ce0ff993595bd38ef0bdbf4ec7a74a5c8f7fe43fd3c2",
    "drivers/clk/msm/clock.c":
        "662f8754f9e10aa168b7ec10938a87efa7ba364cad545b2479f9e27b1ee96fa1",
    "drivers/gpu/msm/kgsl_pwrctrl.c":
        "7c02c9fef9f41a1591d1700904c464f14cc5d2a90b5b9fe57082ec131bcb7e70",
    "drivers/gpu/msm/adreno.c":
        "83795ccbe4c528e563901efbfd03a97fd161fabd7e90e9270fcb05b576f64576",
    "drivers/regulator/core.c":
        "5dc46e30431e81a7b79c41b505e77e6493e4754d2ab56f2c441a481a779acbab",
}

LINEAGE_FACTS = (
    ("drivers/regulator/cpr3-mmss-regulator.c", 485,
     "cpr3_convert_open_loop_voltage_fuse("),
    ("drivers/regulator/cpr3-mmss-regulator.c", 493,
     "cpr3_adjust_target_quotients(vreg, volt_offset);"),
    ("drivers/regulator/cpr3-mmss-regulator.c", 571,
     "fuse_volt[i] = cpr3_convert_open_loop_voltage_fuse("),
    ("drivers/regulator/cpr3-mmss-regulator.c", 578,
     "cpr3_adjust_fused_open_loop_voltages(vreg, fuse_volt);"),
    ("drivers/regulator/cpr3-mmss-regulator.c", 878,
     "thread->ctrl->cpr_allowed_hw = false;"),
    ("drivers/regulator/cpr3-mmss-regulator.c", 1160,
     "ctrl->cpr_allowed_hw = true;"),
    ("drivers/regulator/cpr3-util.c", 1436,
     "cpr3_adjust_fused_open_loop_voltages"),
    ("drivers/regulator/cpr3-util.c", 1454,
     "qcom,cpr-open-loop-voltage-fuse-adjustment"),
    ("drivers/regulator/cpr3-util.c", 2160,
     "cpr3_apply_closed_loop_offset_voltages"),
    ("drivers/regulator/cpr3-util.c", 2205,
     "volt_adjust[i] += fuse_volt_adjust[corner_map[i] - 1];"),
    ("drivers/regulator/cpr3-util.c", 2290,
     "_cpr3_adjust_target_quotients"),
    ("drivers/regulator/cpr3-util.c", 2384,
     "_cpr3_adjust_target_quotients(vreg, volt_adjust, ro_scale,"),
    ("drivers/regulator/cpr3-util.c", 2393,
     "cpr3_apply_closed_loop_offset_voltages(vreg, volt_adjust,"),
    ("drivers/regulator/cpr3-util.c", 2401,
     "is_increasing = _cpr3_adjust_target_quotients(vreg, volt_adjust,"),
    ("drivers/regulator/cpr3-util.c", 2403,
     "if (is_increasing)"),
    ("drivers/regulator/cpr3-util.c", 2406,
     "cpr3_enforce_dec_quotient_monotonicity(vreg);"),
    ("drivers/regulator/cpr3-util.c", 1161,
     "ctrl->cpr_allowed_sw = of_property_read_bool("),
    ("drivers/regulator/cpr3-regulator.c", 1584,
     "if (!ctrl->cpr_allowed_sw || !ctrl->cpr_allowed_hw)"),
    ("drivers/regulator/cpr3-regulator.c", 1597,
     'cpr3_info(ctrl, "Default CPR mode = %s", mode);'),
    ("drivers/regulator/cpr3-regulator.c", 4348,
     "cpr3_regulator_enable"),
    ("drivers/regulator/cpr3-regulator.c", 4368,
     "regulator_enable(ctrl->vdd_regulator);"),
    ("drivers/regulator/cpr3-regulator.c", 4384,
     "cpr3_regulator_update_ctrl_state(ctrl);"),
    ("drivers/regulator/cpr3-regulator.c", 2734,
     "regulator_set_voltage(vdd, new_volt"),
    ("drivers/regulator/cpr3-regulator.c", 2769,
     "cpr3_regulator_config_mem_acc(ctrl, aggr_corner);"),
    ("drivers/regulator/cpr3-regulator.c", 4445,
     "regulator_disable(ctrl->vdd_regulator);"),
    ("drivers/clk/msm/gdsc.c", 475,
     'init_data->supply_regulator = "parent";'),
    ("drivers/clk/msm/gdsc.c", 152,
     "if (sc->root_en || sc->force_root_en)"),
    ("drivers/clk/msm/gdsc.c", 153,
     "clk_prepare_enable(sc->clocks[sc->root_clk_idx]);"),
    ("drivers/regulator/core.c", 2159,
     "if (rdev->supply)"),
    ("drivers/regulator/core.c", 2160,
     "ret = regulator_enable(rdev->supply);"),
    ("drivers/regulator/core.c", 2286,
     "if (ret == 0 && rdev->supply)"),
    ("drivers/regulator/core.c", 2287,
     "regulator_disable(rdev->supply);"),
    ("drivers/clk/msm/clock-gpu-8998.c", 81,
     "DEFINE_VDD_REGS_INIT(vdd_gpucc, 2);"),
    ("drivers/clk/msm/clock-gpu-8998.c", 202,
     ".vdd_class = &vdd_gpucc,"),
    ("drivers/clk/msm/clock-gpu-8998.c", 642,
     '"vdd_gpucc");'),
    ("drivers/clk/msm/clock-gpu-8998.c", 649,
     'devm_regulator_get(&pdev->dev, "vdd_mx");'),
    ("drivers/clk/msm/clock-gpu-8998.c", 657,
     '"vdd_gpu_mx");'),
    ("drivers/clk/msm/clock.c", 200,
     "return vote_vdd_level(clk->vdd_class, level);"),
    ("drivers/clk/msm/clock.c", 337,
     "ret = vote_rate_vdd(clk, clk->rate);"),
    ("drivers/clk/msm/clock.c", 92,
     "for (i = 0; i < vdd_class->num_regulators; i++) {"),
    ("drivers/clk/msm/clock.c", 93,
     "regulator_set_voltage(r[i], uv[new_base + i],"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2516,
     "kgsl_pwrctrl_pwrrail(device, KGSL_PWRFLAGS_ON);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2519,
     "kgsl_pwrctrl_clk(device, KGSL_PWRFLAGS_ON, KGSL_STATE_ACTIVE);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2520,
     "kgsl_pwrctrl_axi(device, KGSL_PWRFLAGS_ON);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2527,
     "device->ftbl->regulator_disable(device);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2528,
     "kgsl_pwrctrl_axi(device, KGSL_PWRFLAGS_OFF);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2529,
     "kgsl_pwrctrl_clk(device, KGSL_PWRFLAGS_OFF, KGSL_STATE_SLUMBER);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 2530,
     "kgsl_pwrctrl_pwrrail(device, KGSL_PWRFLAGS_OFF);"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 1805,
     "for (i = 0; i < KGSL_MAX_REGULATORS; i++)"),
    ("drivers/gpu/msm/kgsl_pwrctrl.c", 1835,
     "device->ftbl->regulator_disable_poll(device);"),
    ("drivers/gpu/msm/adreno.c", 2782,
     "for (i = KGSL_MAX_REGULATORS - 1; i >= 0; i--)"),
)

CPR_V2_REV0_REF_UV = (616000, 740000, 828000, 1024000)
CPR_V2_REF_UV = (516000, 628000, 752000, 924000)
CPR_FUSE_STEP_UV = 10000
CPR_FUSE_MAX = 31
OFFSET_FUSE_BITS = 4
OFFSET_FUSE_STEP_UV = 10000


class ExperimentError(ValueError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ExperimentError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def round_up(value: int, step: int) -> int:
    if step == 0:
        return value
    return ((value + step - 1) // step) * step


def trunc_div(numerator: int, denominator: int) -> int:
    require(denominator > 0, "denominator must be positive")
    return numerator // denominator if numerator >= 0 else -((-numerator) // denominator)


def cpr3_quot_adjustment(ro_scale: int, volt_adjust: int) -> int:
    magnitude = (abs(ro_scale) * abs(volt_adjust)) // 1_000_000
    return -magnitude if (ro_scale < 0) != (volt_adjust < 0) else magnitude


def cpr3_interpolate(x1: int, y1: int, x2: int, y2: int, x: int) -> int:
    if x1 >= x2 or y1 > y2 or x1 > x or x > x2:
        return y2
    temp = ((x2 - x) * (y2 - y1)) // (x2 - x1)
    return y2 - temp


def signed_magnitude(raw: int, bit_length: int, step: int) -> int:
    require(0 <= raw < (1 << bit_length), f"raw value {raw} does not fit {bit_length} bits")
    sign_bit = 1 << (bit_length - 1)
    magnitude = raw & (sign_bit - 1)
    return (-magnitude if raw & sign_bit else magnitude) * step


def convert_open_loop_fuse(ref_uv: int, fuse: int, bit_length: int = 5,
                           step_uv: int = CPR_FUSE_STEP_UV) -> int:
    require(0 <= fuse < (1 << bit_length), f"fuse {fuse} out of range")
    sign_bit = 1 << (bit_length - 1)
    magnitude = fuse & (sign_bit - 1)
    return ref_uv + (-magnitude if fuse & sign_bit else magnitude) * step_uv


def _add_quotient_adjustment(row: list[int], ro_scale: list[int], adjustment: int) -> None:
    for index, value in enumerate(row):
        if value:
            row[index] += cpr3_quot_adjustment(ro_scale[index], adjustment)


def _enforce_increasing(table: list[list[int]]) -> None:
    for corner in range(1, len(table)):
        for ro in range(len(table[corner])):
            if (table[corner][ro] and
                    table[corner][ro] < table[corner - 1][ro]):
                table[corner][ro] = table[corner - 1][ro]


def _enforce_decreasing(table: list[list[int]]) -> None:
    for corner in range(len(table) - 2, -1, -1):
        for ro in range(len(table[corner])):
            if (table[corner + 1][ro] and
                    table[corner][ro] > table[corner + 1][ro]):
                table[corner][ro] = table[corner + 1][ro]


def simulate_cpr4_observed_path(cpr: dict, fuses: dict) -> dict:
    """Model the observed PVT1/LinageOS CPR4-v2 path for this experiment.

    The caller supplies already-decoded fields.  Offset presence is explicit;
    a missing set remains missing and can never be silently treated as zero.
    This implementation intentionally supports only the observed non-partial,
    non-force-highest field set and rejects unsupported inputs.
    """
    require(fuses["fusing_rev"] in range(8), "fusing revision outside DTB combos")
    require(fuses["limitation"] in (0, 1, 2, 3), "invalid limitation")
    require(fuses["force_highest_corner"] in (0, 1), "invalid force-highest")
    require(len(fuses["init_voltage_raw"]) == 4, "expected four init fields")
    require(all(value not in (0x0e, 0x0f) for value in fuses["init_voltage_raw"]),
            "partial-binning sentinel experiment is outside A2b.9 scope")
    require(fuses["force_highest_corner"] == 0, "force-highest path not in this experiment")
    if fuses["limitation"] == 2:
        return {"status": "unsupported-chip", "closed_loop": {
            "cpr_allowed_hw": False, "interpolation_allowed": False,
            "cpr_allowed_sw": bool(cpr["cpr_enable_present"]),
            "linux_default_mode": "unsupported-chip",
        }}

    combo = fuses["fusing_rev"]
    refs = CPR_V2_REV0_REF_UV if combo == 0 else CPR_V2_REF_UV
    raw_fuse_uv = []
    for index in range(4):
        init = fuses["init_voltage_raw"][index]
        require(0 <= init <= CPR_FUSE_MAX, "init fuse outside five-bit range")
        raw_fuse_uv.append(convert_open_loop_fuse(refs[index], init))
    require(raw_fuse_uv == [586000, 668000, 802000, 964000],
            f"observed fuse-corner points differ: {raw_fuse_uv}")

    fuse_adjust = cpr["open_loop_voltage_fuse_adjustment_by_combo_uv"][combo]
    fuse_volt = [raw_fuse_uv[i] + fuse_adjust[i] for i in range(4)]
    for i in range(1, 4):
        fuse_volt[i] = max(fuse_volt[i], fuse_volt[i - 1])

    frequencies = cpr["corner_frequencies_hz"]
    fmax = [value - 1 for value in cpr["corner_fmax_map"]]
    interpolation = bool(cpr["allow_voltage_interpolation"]) and fuses["limitation"] != 3
    open_loop = [0] * 8
    if not interpolation:
        for level in range(8):
            fuse_corner = next(i for i, maximum in enumerate(fmax) if level <= maximum)
            open_loop[level] = fuse_volt[fuse_corner]
    else:
        for level in range(fmax[0] + 1):
            open_loop[level] = fuse_volt[0]
        for fuse_corner in range(1, 4):
            low = fmax[fuse_corner - 1]
            high = fmax[fuse_corner]
            for level in range(low + 1, high + 1):
                open_loop[level] = cpr3_interpolate(
                    frequencies[low], fuse_volt[fuse_corner - 1],
                    frequencies[high], fuse_volt[fuse_corner],
                    frequencies[level])

    step = cpr["voltage_step_uv"]
    floor = [round_up(value, step) for value in cpr["voltage_floor_uv"]]
    ceiling = [round_up(value, step)
               for value in cpr["voltage_ceiling_by_combo_uv"][combo]]
    for i in range(8):
        value = round_up(open_loop[i], step)
        value = max(value, floor[i])
        value = min(value, ceiling[i])
        open_loop[i] = value
    if cpr["scaled_open_loop_voltage_as_ceiling"]:
        ceiling = list(open_loop)
    for i in range(8):
        span = cpr["floor_to_ceiling_max_range_uv"][i]
        floor_new = round_up(ceiling[i] - span, step) if ceiling[i] > span else 0
        floor[i] = max(floor[i], floor_new)
        open_loop[i] = max(open_loop[i], floor[i])
    for i in range(1, 8):
        if floor[i] < floor[i - 1]:
            floor[i] = floor[i - 1]
            open_loop[i] = max(open_loop[i], floor[i])
            ceiling[i] = max(ceiling[i], floor[i])

    initial = list(cpr["target_quotients_by_corner"])
    ro_scale = cpr["ro_scaling_factors_by_corner"]
    dt_adjust = cpr["closed_loop_voltage_adjustment_by_combo_uv"][combo]
    dt_adjusted = [list(row) for row in initial]
    for level in range(8):
        _add_quotient_adjustment(dt_adjusted[level], ro_scale[level], dt_adjust[level])
    _enforce_increasing(dt_adjusted)

    offset_present = fuses["offset_voltage_present"]
    target = [list(row) for row in dt_adjusted]
    offset_uv = None
    fused_adjustment = [0] * 8
    monotonic_direction = "not-applied-missing-offset"
    if offset_present:
        raw_offsets = fuses["offset_voltage_raw"]
        require(len(raw_offsets) == 4, "expected four offset fields")
        offset_uv = [signed_magnitude(value, OFFSET_FUSE_BITS, OFFSET_FUSE_STEP_UV)
                     for value in raw_offsets]
        fused_map = cpr["fused_closed_loop_voltage_adjustment_map"]
        require(fused_map == [0, 0, 0, 0, 1, 2, 3, 4], "fused map differs")
        for level in range(8):
            mapped = fused_map[level]
            fused_adjustment[level] = offset_uv[mapped - 1] if mapped else 0
            _add_quotient_adjustment(target[level], ro_scale[level],
                                     fused_adjustment[level])
        if any(value > 0 for value in fused_adjustment):
            monotonic_direction = "increasing"
            _enforce_increasing(target)
        else:
            monotonic_direction = "decreasing"
            _enforce_decreasing(target)

    aging_allowed = bool(cpr["aging_allow_voltage_adjustment"])
    aging_covered = not aging_allowed
    target_covered = bool(offset_present and aging_covered)
    cpr_allowed_hw = fuses["limitation"] != 3
    cpr_allowed_sw = bool(cpr["cpr_enable_present"])
    if fuses["limitation"] == 3 or not cpr_allowed_sw:
        linux_mode = "open-loop"
    else:
        linux_mode = "closed-loop"
    return {
        "status": "ok",
        "fuse_combo": combo,
        "fuse_corner_reported_uv": raw_fuse_uv,
        "fuse_corner_after_dtb_adjustment_uv": fuse_volt,
        "levels": [{
            "gfx_corner": level + 1,
            "frequency_hz": frequencies[level],
            "open_loop_uv": open_loop[level],
            "floor_uv": floor[level],
            "ceiling_uv": ceiling[level],
            "mem_acc_selector": cpr["mem_acc_voltage"][level],
            "mem_acc_encoded_mask": cpr["mem_acc_voltage"][level] == 1 and 1 or 0,
            "target_quotients_dt_adjusted": dt_adjusted[level],
            "target_quotients_final": target[level],
        } for level in range(8)],
        "initial": {
            "gfx_corner": 2,
            "frequency_hz": 257000000,
            "open_loop_uv": open_loop[1],
            "mem_acc_selector": cpr["mem_acc_voltage"][1],
        },
        "offset_voltage_present": offset_present,
        "offset_voltage_raw": list(fuses["offset_voltage_raw"]) if offset_present else None,
        "offset_voltage_uv": offset_uv,
        "fused_closed_loop_adjustment_by_corner_uv": fused_adjustment,
        "fused_monotonic_direction": monotonic_direction,
        "target_quotients_covered": target_covered,
        "target_quotients_status": "covered-by-offset-and-disabled-aging-policy" if target_covered
                                  else "not-covered-missing-offset",
        "aging_allowed": aging_allowed,
        "aging_covered": aging_covered,
        "aging_adjustment_uv": 0,
        "coverage": "open-loop-and-target-quotients" if target_covered else "open-loop-voltage-only",
        "calibration_complete": False,
        "write_permit": False,
        "closed_loop": {
            "cpr_allowed_hw": cpr_allowed_hw,
            "cpr_allowed_sw": cpr_allowed_sw,
            "interpolation_allowed": interpolation,
            "linux_driver_default_mode": linux_mode,
            "offset_affects_enable": False,
        },
    }


def verify_lineage_sources(lineage_root: Path) -> dict:
    checked = []
    for rel, expected in LINEAGE_FILES.items():
        path = lineage_root / rel
        require(path.is_file(), f"missing Lineage source: {rel}")
        actual = sha256_bytes(path.read_bytes())
        require(actual == expected, f"Lineage source hash mismatch: {rel}")
        checked.append({"path": rel, "sha256": actual})
    for rel, line, token in LINEAGE_FACTS:
        lines = (lineage_root / rel).read_text(encoding="utf-8").splitlines()
        require(1 <= line <= len(lines), f"Lineage assertion line invalid: {rel}:{line}")
        require(token in lines[line - 1],
                f"Lineage assertion mismatch: {rel}:{line} missing {token!r}")
    return {
        "commit": LINEAGE_COMMIT,
        "files": checked,
        "facts_verified": len(LINEAGE_FACTS),
        "status": "verified",
    }


def _bridge_observed_fields(evidence: dict, android_observation: dict) -> tuple[dict, dict]:
    require(evidence.get("schema") == 1, "A2b7 evidence schema mismatch")
    require(evidence.get("probe", {}).get("reads") == 5, "A2b7 evidence read count")
    require(evidence.get("probe", {}).get("writes") == 0, "A2b7 evidence write count")
    lines = evidence["probe"]["lines"]
    report = bridge.bridge_com("\n".join(lines) + "\n", android_observation)
    require(report.get("status") == "blocked", "A2b7 bridge must remain blocked")
    require(report.get("model_input") is None, "A2b7 bridge produced model_input")
    fields = report.get("fields")
    require(isinstance(fields, dict), "A2b7 bridge did not decode fields")
    require(fields["fusing_rev"] == 2 and fields["limitation"] == 0,
            "A2b7 bridge decoded unexpected revision/limitation")
    require(fields["init_voltage_raw"] == [7, 4, 5, 4], "A2b7 init decode changed")
    require(fields["offset_voltage_raw"] == [0, 0, 0, 0],
            "A2b7 observed offsets are not all zero")
    return report, fields


def build_experiment(evidence: dict, android_observation: dict, board_inventory: dict,
                     source_audit: dict) -> dict:
    report, fields = _bridge_observed_fields(evidence, android_observation)
    cpr = board_inventory["board"]["gfx_power"]["cpr4"]
    require(cpr.get("cpr_enable_present") is True, "PVT1 qcom,cpr-enable changed")
    require(cpr.get("aging_allow_voltage_adjustment") == 0,
            "PVT1 aging policy is not disabled")
    scenarios_spec = [
        ("missing_offset", False, None),
        ("observed_zero", True, [0, 0, 0, 0]),
        ("perturb_plus", True, [1, 0, 0, 0]),
        ("perturb_negative", True, [0, 0, 0, 15]),
    ]
    results = {}
    for name, present, offsets in scenarios_spec:
        fuses = {
            "fusing_rev": fields["fusing_rev"],
            "limitation": fields["limitation"],
            "init_voltage_raw": list(fields["init_voltage_raw"]),
            "force_highest_corner": fields["force_highest_corner"],
            "offset_voltage_present": present,
            "offset_voltage_raw": list(offsets) if offsets is not None else [],
        }
        results[name] = simulate_cpr4_observed_path(cpr, fuses)

    baseline = results["observed_zero"]
    for name, result in results.items():
        if result["status"] != "ok":
            continue
        differences = []
        for index, level in enumerate(result["levels"]):
            base = baseline["levels"][index]
            quotient_deltas = {
                str(ro): level["target_quotients_final"][ro] - base["target_quotients_final"][ro]
                for ro in range(16)
                if level["target_quotients_final"][ro] != base["target_quotients_final"][ro]
            }
            differences.append({
                "gfx_corner": level["gfx_corner"],
                "frequency_hz": level["frequency_hz"],
                "open_loop_delta_uv": level["open_loop_uv"] - base["open_loop_uv"],
                "floor_delta_uv": level["floor_uv"] - base["floor_uv"],
                "ceiling_delta_uv": level["ceiling_uv"] - base["ceiling_uv"],
                "mem_acc_selector_delta": level["mem_acc_selector"] - base["mem_acc_selector"],
                "target_quotient_deltas": quotient_deltas,
                "target_quotients_covered": result["target_quotients_covered"],
                "base_target_quotients_covered": baseline["target_quotients_covered"],
            })
        result["level_differences_vs_observed_zero"] = differences

    observed = android_observation["observed"]
    open_loop_points = results["observed_zero"]["fuse_corner_reported_uv"]
    android_points = observed["fuse_corner_generator_voltage_uv"]
    require(open_loop_points == android_points == [586000, 668000, 802000, 964000],
            "four Android fuse-corner open-loop points are not reproduced")
    opp = observed["opp_pairs_uv"]
    require(results["observed_zero"]["levels"][0]["open_loop_uv"] == opp["180000000"] == 648000,
            "180 MHz open-loop cross-check failed")
    require(results["observed_zero"]["levels"][7]["open_loop_uv"] == opp["710000000"] == 964000,
            "710 MHz open-loop cross-check failed")

    return {
        "schema": 1,
        "experimental_only": True,
        "authorization_effect": "none",
        "hardware_access": False,
        "write_permit": False,
        "model_input_authorized": False,
        "source_a2b7": {
            "bridge_status": report["status"],
            "bridge_blockers": report["blockers"],
            "bridge_model_input": report["model_input"],
            "observed_fields": fields,
            "row65_note": (
                "row 65 carries both nonzero init fields and the four zero offset fields; "
                "the nonzero init bits corroborate that the row was not returned as an "
                "all-zero word, but they do not prove that each zero offset field is valid "
                "or that the row was read under a proven access policy"
            ),
            "partial_readback_note": (
                "partial readback corroboration only; not all-zero proof and not an access proof"
            ),
        },
        "aging_policy": {
            "allow_aging_voltage_adjustment": cpr["aging_allow_voltage_adjustment"],
            "allow_aging_open_loop_voltage_adjustment":
                cpr["aging_allow_open_loop_voltage_adjustment"],
            "aging_allowed": bool(cpr["aging_allow_voltage_adjustment"]),
            "aging_covered": True,
            "aging_adjustment_uv": 0,
            "note": "PVT1 explicitly disables aging; this does not claim an aging fuse value",
        },
        "android_cross_check": {
            "fuse_corner_generator_voltage_uv": android_points,
            "reproduced_fuse_corner_generator_voltage_uv": open_loop_points,
            "opp_180mhz_uv": opp["180000000"],
            "opp_710mhz_uv": opp["710000000"],
            "matches": True,
        },
        "initial_prediction": {
            "gfx_corner": 2,
            "frequency_hz": 257000000,
            "open_loop_uv": 660000,
            "mem_acc_selector": 1,
            "status": "model-prediction-only",
            "measured_rail_voltage": False,
            "pm8005_target_authorized": False,
            "note": "660 mV at 257 MHz is an offline model prediction from fused inputs, not a PM8005 measurement or target",
        },
        "scenarios": results,
        "source_audit": source_audit,
        "offset_effects": {
            "open_loop_voltage": "none",
            "target_quotients": "direct adjustment on mapped corners, then monotonic enforcement",
            "closed_loop_enable": "none; enable depends on limitation and qcom,cpr-enable",
            "actual_runtime_mode": "unknown-not-observed",
            "linux_driver_default_mode": "closed-loop",
        },
        "next_hardware_gate": {
            "status": "blocked",
            "calibration_complete": False,
            "minimum_level_unknown": [
                "actual bootloader/TrustZone CPR4 mode and register state",
                "PM8005 S1 real rail state and calibrated target for the selected corner",
                "CPR4 programming/calibration owner and shared MX baseline/owner",
                "mem-acc and GX root-clock/GDSC ownership and wait-bit verification",
            ],
            "first_minimal_experiment": (
                "not authorized here: first close the ownership/baseline evidence; "
                "a read-only preflight of the existing owner state is the minimum "
                "next experiment, not a voltage/clock write"
            ),
            "stop_conditions": [
                "missing or conflicting owner/baseline",
                "PM8005 or CPR4 provider absent",
                "unknown or time-out MX state",
                "GX GDSCR wait bits or power feedback not verified",
                "any fault, reset, or loss of the CPU baseline",
            ],
        },
    }


def _load_json(path: Path, what: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ExperimentError(f"{what}: {exc}") from exc
    require(isinstance(value, dict), f"{what}: top level must be an object")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--a2b7-evidence", required=True, type=Path)
    parser.add_argument("--android-observation", required=True, type=Path)
    parser.add_argument("--board-inventory", required=True, type=Path)
    parser.add_argument("--lineage-root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = build_experiment(
            _load_json(args.a2b7_evidence, "A2b7 evidence"),
            _load_json(args.android_observation, "Android observation"),
            _load_json(args.board_inventory, "board inventory"),
            verify_lineage_sources(args.lineage_root))
    except ExperimentError as exc:
        parser.exit(2, f"FAIL: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    print("PASS: A2b.9 offset experiment; experimental_only=true write_permit=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
