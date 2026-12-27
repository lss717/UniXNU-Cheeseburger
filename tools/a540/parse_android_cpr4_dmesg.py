#!/usr/bin/env python3
"""Import non-sensitive CPR4 gfx_corner fields from an existing Android dmesg.

This is an offline parser/reference check.  It does not access hardware, fuses,
RPM, PMIC or GPU registers, and it never claims that target quotients or aging
were calibrated.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

REF_REV0_UV = (616000, 740000, 828000, 1024000)
REF_V2_UV = (516000, 628000, 752000, 924000)
LIMITATION_VALUES = {
    "none": (0, "driver prints the same message for raw values 0 and 1; both behave as none"),
    "unsupported chip": (2, "limitation value 2 disables CPR"),
    "CPR disabled and no interpolation": (3, "limitation value 3 disables CPR and interpolation"),
}


class ObservationError(ValueError):
    pass


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ObservationError(message)


def one(pattern: str, text: str, what: str):
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    require(len(matches) == 1, f"{what}: expected one match, got {len(matches)}")
    return matches[0]


def round_up(value: int, step: int) -> int:
    return ((value + step - 1) // step) * step


def cpr3_quot_adjustment(ro_scale: int, volt_adjust: int) -> int:
    sign = -1 if (ro_scale < 0) != (volt_adjust < 0) else 1
    return sign * (abs(ro_scale) * abs(volt_adjust) // 1_000_000)


def reference_target_quotients(observation: dict, cpr: dict,
                               voltage_plan: dict) -> dict:
    """Return the DT-only target-quotient plan and explicit incompleteness.

    The explicit closed-loop adjustment is fully present in the pinned DTB and
    can be reproduced.  The four 4-bit offset-voltage fuse fields are not in
    the Android dmesg, so the fused adjustment and its monotonicity direction
    cannot be finalized.  No missing fuse is replaced with zero.
    """
    if observation["limitation_value"] == 2:
        return {
            "status": "blocked",
            "coverage": "unsupported-chip",
            "target_quotients_covered": False,
            "target_quotients_final_verified": False,
            "reason": "CPR limitation value 2 is unsupported by the driver",
        }

    combo = observation["fusing_revision"]
    initial = cpr["target_quotients_by_corner"]
    ro_scale = cpr["ro_scaling_factors_by_corner"]
    adjustments_all = cpr["closed_loop_voltage_adjustment_by_combo_uv"]
    fused_map = cpr["fused_closed_loop_voltage_adjustment_map"]
    require(len(initial) == 8 and all(len(row) == 16 for row in initial),
            "target quotient table must be 8 corners x 16 ROs")
    require(len(ro_scale) == 8 and all(len(row) == 16 for row in ro_scale),
            "RO scaling table must be 8 corners x 16 ROs")
    require(len(adjustments_all) == 8 and
            all(len(row) == 8 for row in adjustments_all),
            "closed-loop adjustment table must be 8 combos x 8 corners")
    require(fused_map == [0, 0, 0, 0, 1, 2, 3, 4],
            "fused closed-loop map differs from the pinned DTB table")
    require(0 <= combo < 8, "fusing revision is outside the DTB combo table")
    adjustments = adjustments_all[combo]
    require(all(0 <= value <= 0x7fffffff for row in initial for value in row) and
            all(0 <= value <= 0x7fffffff for row in ro_scale for value in row) and
            all(0 <= value <= 0x7fffffff for value in adjustments),
            "DT target/RO/adjustment value exceeds the signed source domain")

    adjusted = [list(row) for row in initial]
    for corner in range(8):
        for ro in range(16):
            if adjusted[corner][ro]:
                adjusted[corner][ro] += cpr3_quot_adjustment(
                    ro_scale[corner][ro], adjustments[corner])
    for corner in range(1, 8):
        for ro in range(16):
            if (adjusted[corner][ro] and
                    adjusted[corner][ro] < adjusted[corner - 1][ro]):
                adjusted[corner][ro] = adjusted[corner - 1][ro]

    # cpr3_msm8998_partial_binning_override() copies the already-adjusted
    # target_quot array from the selected quotient source level.
    levels = voltage_plan.get("levels") if isinstance(voltage_plan, dict) else None
    if isinstance(levels, list) and len(levels) == 8:
        mapped = [list(adjusted[levels[i]["quotient_source_level"]])
                  for i in range(8)]
    else:
        mapped = [list(row) for row in adjusted]

    aging_allowed = bool(cpr["aging_allow_voltage_adjustment"])
    aging_open_loop_allowed = bool(cpr["aging_allow_open_loop_voltage_adjustment"])
    return {
        "status": "partial",
        "coverage": "explicit-dt-adjustment-only",
        "fuse_combo": combo,
        "explicit_adjustment_uv": adjustments,
        "ro_scaling_factors_by_corner": [list(row) for row in ro_scale],
        "target_quotients_initial": [list(row) for row in initial],
        "target_quotients_after_explicit_adjustment": mapped,
        "target_quotients_final": None,
        "target_quotients_final_verified": False,
        "target_quotients_covered": False,
        "fused_closed_loop_map": fused_map,
        "offset_voltage_fuses_present": False,
        "offset_voltage_fuse_fields": [
            {"row": 65, "bits": [56, 59], "fuse_corner": 0},
            {"row": 65, "bits": [52, 55], "fuse_corner": 1},
            {"row": 65, "bits": [48, 51], "fuse_corner": 2},
            {"row": 65, "bits": [44, 47], "fuse_corner": 3},
        ],
        "aging_policy": {
            "allow_aging_voltage_adjustment": aging_allowed,
            "allow_aging_open_loop_voltage_adjustment": aging_open_loop_allowed,
            "aging_ro_scaling_factor": cpr["aging_ro_scaling_factor"],
            "aging_max_adjustment_uv": cpr["aging_max_voltage_adjustment_uv"],
            "effective_aging_required": aging_allowed,
            "aging_adjustment_applied": False,
            "aging_init_quot_diff_observed": False,
            "aging_measurement_observed": False,
            "reason": (
                "DT explicitly disables aging; no aging adjustment is applied"
                if not aging_allowed else
                "aging is enabled but init-quotient-difference fuse and "
                "measured quotient difference are absent"
            ),
        },
        "reason": (
            "four 4-bit offset-voltage fuse values are absent; final fused "
            "adjustment and its monotonic-direction selection remain unverified"
        ),
    }


def reference_voltage_plan(observation: dict, cpr: dict) -> dict:
    if observation["limitation_value"] == 2:
        return {
            "status": "blocked",
            "coverage": "unsupported-chip",
            "calibration_complete": False,
            "reason": "CPR limitation value 2 is unsupported by the driver",
        }
    combo = observation["fusing_revision"]
    ceilings_all = cpr["voltage_ceiling_by_combo_uv"]
    adjustments = cpr["open_loop_voltage_fuse_adjustment_by_combo_uv"]
    require(0 <= combo < len(ceilings_all) and combo < len(adjustments),
            "fusing revision is outside the DTB combo tables")
    frequencies = cpr["corner_frequencies_hz"]
    floors_base = cpr["voltage_floor_uv"]
    ceilings = ceilings_all[combo]
    max_ranges = cpr["floor_to_ceiling_max_range_uv"]
    fmax_map = cpr["corner_fmax_map"]
    step = cpr["voltage_step_uv"]
    require(len(frequencies) == 8 and len(floors_base) == 8 and
            len(ceilings) == 8 and len(max_ranges) == 8 and fmax_map == [1, 3, 5, 8],
            "DTB corner tables do not match the pinned 8-corner layout")

    reported = observation["fuse_corner_generator_voltage_uv"]
    adjusted = [reported[i] + adjustments[combo][i] for i in range(4)]
    for i in range(1, 4):
        adjusted[i] = max(adjusted[i], adjusted[i - 1])

    limitation = observation["limitation_value"]
    interpolation = bool(cpr["allow_voltage_interpolation"]) and limitation != 3
    cpr_allowed_hw = limitation != 3
    if observation["force_highest_corner_present"]:
        force_highest = observation["force_highest_corner"]
    else:
        force_highest = None

    if interpolation:
        fmax_index = [value - 1 for value in fmax_map]
        open_loop = [0] * 8
        for i in range(fmax_index[0] + 1):
            open_loop[i] = adjusted[0]
        for f in range(1, 4):
            low = fmax_index[f - 1]
            high = fmax_index[f]
            x1, y1 = frequencies[low], adjusted[f - 1]
            x2, y2 = frequencies[high], adjusted[f]
            for i in range(low + 1, high + 1):
                temp = ((x2 - frequencies[i]) * (y2 - y1)) // (x2 - x1)
                open_loop[i] = y2 - temp
    else:
        fuse_index = [0, 1, 1, 2, 2, 3, 3, 3]
        open_loop = [adjusted[fuse_index[i]] for i in range(8)]

    floors = [round_up(value, step) for value in floors_base]
    ceiling = [round_up(value, step) for value in ceilings]
    for i in range(8):
        require(floors[i] <= ceiling[i], f"floor exceeds ceiling at corner {i}")
        value = round_up(open_loop[i], step)
        open_loop[i] = min(max(value, floors[i]), ceiling[i])
    if cpr["scaled_open_loop_voltage_as_ceiling"]:
        ceiling = list(open_loop)
    for i in range(8):
        floor_new = round_up(ceiling[i] - max_ranges[i], step)
        floors[i] = max(floors[i], floor_new)
        open_loop[i] = max(open_loop[i], floors[i])
    for i in range(1, 8):
        if floors[i] < floors[i - 1]:
            floors[i] = floors[i - 1]
            open_loop[i] = max(open_loop[i], floors[i])
            ceiling[i] = max(ceiling[i], floors[i])

    voltage_source = list(range(8))
    quotient_source = list(range(8))
    partial = [False] * 8
    if force_highest is None:
        raise ObservationError("force_highest_corner is not proven; refusing final plan")
    if force_highest:
        for i in range(7):
            floors[i], open_loop[i], ceiling[i] = floors[7], open_loop[7], ceiling[7]
            voltage_source[i] = quotient_source[i] = 7
    else:
        original = observation["reconstructed_init_voltage_raw"]
        fmax_index = [value - 1 for value in fmax_map]
        for i in range(2):
            if original[i] not in (0x0E, 0x0F):
                continue
            safe = i + 1
            while safe <= 1 and original[safe] in (0x0E, 0x0F):
                safe += 1
            target_fuse = i + 1 if original[i] == 0x0F else safe
            low = 0 if i == 0 else fmax_index[i]
            high = fmax_index[i + 1] - 1
            voltage_level = fmax_index[safe]
            quotient_level = fmax_index[target_fuse]
            for k in range(low, high + 1):
                floors[k], open_loop[k], ceiling[k] = (
                    floors[voltage_level], open_loop[voltage_level], ceiling[voltage_level])
                voltage_source[k], quotient_source[k] = voltage_level, quotient_level
                partial[k] = True

    selectors = cpr["mem_acc_voltage"]
    corner_acc_map = cpr["mem_acc_supply"]["corner_acc_map"]
    levels = []
    for i in range(8):
        selector = selectors[i]
        mask = corner_acc_map[selector - 1] << cpr["mem_acc_supply"]["acc_sel_l1_bit_pos"]
        levels.append({
            "gfx_corner": i + 1,
            "frequency_hz": frequencies[i],
            "fuse_corner": 0 if i == 0 else 1 if i <= 2 else 2 if i <= 4 else 3,
            "voltage_source_level": voltage_source[i],
            "quotient_source_level": quotient_source[i],
            "partial_binning_override": partial[i],
            "open_loop_uv": open_loop[i],
            "floor_uv": floors[i],
            "ceiling_uv": ceiling[i],
            "mem_acc_selector": selector,
            "mem_acc_mask": mask,
        })

    opp = observation["opp_pairs_uv"]
    expected_180 = open_loop[0]
    expected_710 = open_loop[7]
    if force_highest is not None:
        require(expected_180 == opp["180000000"] and expected_710 == opp["710000000"],
                f"reference voltage endpoints {expected_180}/{expected_710} differ from "
                f"Android OPP {opp['180000000']}/{opp['710000000']}")
    initial = levels[1]
    return {
        "status": "ok",
        "coverage": "open-loop-voltage-only",
        "calibration_complete": False,
        "interpolation_allowed": interpolation,
        "cpr_allowed_hw": cpr_allowed_hw,
        "fuse_corner_post_dtb_adjustment_uv": adjusted,
        "levels": levels,
        "initial_pwrlevel": {
            "pwrlevel": 6,
            "frequency_hz": initial["frequency_hz"],
            "gfx_corner": 2,
            "open_loop_uv": initial["open_loop_uv"],
            "mem_acc_selector": initial["mem_acc_selector"],
            "mem_acc_mask": initial["mem_acc_mask"],
        },
        "cross_checks": {
            "opp_180_expected_uv": expected_180,
            "opp_180_observed_uv": opp["180000000"],
            "opp_710_expected_uv": expected_710,
            "opp_710_observed_uv": opp["710000000"],
        },
    }


def parse_cpr4_observation(text: str, cpr: dict) -> dict:
    rev = one(r"cpr3_msm8996_mmss_read_fuse_data: gfx_corner: CPR fusing revision = (\d+)",
              text, "gfx CPR fusing revision")
    lim = one(r"cpr3_msm8996_mmss_read_fuse_data: gfx_corner: CPR limitation = ([^\r\n]+)",
              text, "gfx CPR limitation")
    limitation_label = lim.group(1).strip()
    require(limitation_label in LIMITATION_VALUES,
            f"unsupported limitation text: {limitation_label!r}")
    limitation_value, limitation_note = LIMITATION_VALUES[limitation_label]
    fusing_revision = int(rev.group(1))

    open_matches = list(re.finditer(
        r"cpr3_msm8996_mmss_calculate_open_loop_voltages: gfx_corner: "
        r"fuse_corner\[(\d+)\] open-loop=\s*(\d+) uV", text, re.MULTILINE))
    require(len(open_matches) == 4, f"fuse-corner open-loop lines: expected 4, got {len(open_matches)}")
    by_corner = {}
    for match in open_matches:
        index = int(match.group(1))
        require(0 <= index < 4 and index not in by_corner,
                f"duplicate or invalid fuse corner index {index}")
        by_corner[index] = int(match.group(2))
    require(set(by_corner) == {0, 1, 2, 3}, "missing fuse corner open-loop index")
    reported = [by_corner[i] for i in range(4)]

    refs = REF_REV0_UV if fusing_revision == 0 else REF_V2_UV
    raw = []
    ambiguous_sentinel = []
    for i, value in enumerate(reported):
        diff = value - refs[i]
        require(diff % 10000 == 0, f"fuse corner {i} is not on the 10 mV conversion grid")
        steps = abs(diff) // 10000
        require(steps <= 15, f"fuse corner {i} raw magnitude exceeds five-bit range")
        reconstructed = steps if diff >= 0 else 0x10 | steps
        raw.append(reconstructed)
        if i <= 1 and reconstructed == 0x1F:
            ambiguous_sentinel.append(i)

    opp = {}
    for match in re.finditer(r"gfx3d_clk_src: set OPP pair\((\d+) Hz:\s*(\d+) uV\)", text):
        frequency, voltage = int(match.group(1)), int(match.group(2))
        if frequency in opp:
            require(opp[frequency] == voltage, f"conflicting OPP voltage for {frequency} Hz")
        opp[frequency] = voltage
    require(180000000 in opp and 710000000 in opp, "missing 180/710 MHz GPU OPP pair")

    mode_match = list(re.finditer(r"cpr3_regulator_init_ctrl: gfx: Default CPR mode = ([^\r\n]+)", text))
    mode = mode_match[0].group(1).strip() if len(mode_match) == 1 else None

    force_logs = list(re.finditer(
        r"Fusing requires all operation at the highest corner", text))
    if force_logs:
        require(len(force_logs) == 1, "force-highest log appears more than once")
        force_present = True
        force_value = 1
        force_evidence = "nonzero-info-log"
        require(opp[180000000] == opp[710000000],
                "force-highest log contradicts lower 180 MHz OPP voltage")
    elif opp[180000000] < opp[710000000]:
        force_present = True
        force_value = 0
        force_evidence = "opp-180-below-710"
    else:
        force_present = False
        force_value = None
        force_evidence = "equal-or-nonascending-opp-without-log"

    observation = {
        "fusing_revision": fusing_revision,
        "limitation_label": limitation_label,
        "limitation_value": limitation_value,
        "limitation_value_note": limitation_note,
        "fuse_corner_generator_voltage_uv": reported,
        "reconstructed_init_voltage_raw": raw,
        "reconstructed_init_voltage_raw_hex": [f"0x{value:02x}" for value in raw],
        "reconstruction_note": "derived by inverting the cpr3 5-bit sign/magnitude conversion; log is pre-DTB-adjustment",
        "ambiguous_partial_binning_sentinel_corners": ambiguous_sentinel,
        "force_highest_corner_present": force_present,
        "force_highest_corner": force_value,
        "force_highest_evidence": force_evidence,
        "opp_pairs_uv": {
            "180000000": opp[180000000],
            "710000000": opp[710000000],
        },
        "default_cpr_mode": mode,
        "line_numbers": {
            "fusing_revision": text[:rev.start()].count("\n") + 1,
            "limitation": text[:lim.start()].count("\n") + 1,
        },
    }
    observation["offline_model_input"] = {
        "available": True,
        "fusing_rev": fusing_revision,
        "init_voltage": raw,
        "limitation_present": True,
        "limitation": limitation_value,
        "force_highest_corner_present": force_present,
        "force_highest_corner": force_value,
    }
    return observation


def build_report(text: str, source_label: str, cpr: dict, source_bytes: bytes) -> dict:
    observation = parse_cpr4_observation(text, cpr)
    if observation["limitation_value"] == 2:
        plan = reference_voltage_plan(observation, cpr)
    elif not observation["force_highest_corner_present"]:
        plan = {
            "status": "blocked",
            "coverage": "missing-fields",
            "reason": "force_highest_corner not proven by log/OPP evidence",
        }
    else:
        plan = reference_voltage_plan(observation, cpr)
    targets = reference_target_quotients(observation, cpr, plan)
    aging_allowed = bool(cpr["aging_allow_voltage_adjustment"])
    return {
        "schema": 1,
        "source": {
            "file_label": source_label,
            "sha256": hashlib.sha256(source_bytes).hexdigest(),
            "bytes": len(source_bytes),
            "provenance": "existing device Android dmesg/ramoops report; no new hardware access",
        },
        "observed": observation,
        "reference_voltage_plan": plan,
        "reference_target_quotients": targets,
        "calibration_complete": False,
        "target_quotients_covered": False,
        "aging_policy_covered": True,
        "aging_covered": not aging_allowed,
        "actual_rail_voltage_measured": False,
        "write_permit": False,
        "missing_for_completion": [
            "four 4-bit offset-voltage fuse values; final fused target quotients are unverified",
            "aging init quotient difference and measured quotient difference (if aging is enabled; actual DTB disables aging)",
            "single CPR4 calibration/programming owner",
            "PM8005 S1 target voltage and write authority",
            "shared MX baseline and mem-acc/GX clock/GDSC owners",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--dtb-evidence", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--source-label", default="img/android-dmesg-ramoops.txt")
    args = parser.parse_args()
    raw = args.input.read_bytes()
    text = raw.decode("utf-8", errors="strict")
    board = json.loads(args.dtb_evidence.read_text(encoding="utf-8"))
    cpr = board["board"]["gfx_power"]["cpr4"]
    report = build_report(text, args.source_label, cpr, raw)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    plan = report["reference_voltage_plan"]
    print(f"PASS: {report['source']['file_label']} rev={report['observed']['fusing_revision']} "
          f"limitation={report['observed']['limitation_label']} "
          f"force_highest={report['observed']['force_highest_corner']} "
          f"reference={plan['status']} calibration_complete=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())