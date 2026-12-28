// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuSupplyCore.h"

#include <cassert>
#include <cstring>

using namespace cheeseburger_gpu_supply;

static Cpr4FuseWords goodFuses()
{
    Cpr4FuseWords f = {};
    f.available = true;
    f.fusing_rev = 1U;
    f.init_voltage[0] = 0U;
    f.init_voltage[1] = 0x1fU;
    f.init_voltage[2] = 0U;
    f.init_voltage[3] = 0x1fU;
    f.limitation_present = true;
    f.limitation = kCpr4LimitationNone;
    f.force_highest_corner_present = true;
    f.force_highest_corner = 0U;
    return f;
}

int main()
{
    // Pinned PVT1 / LineageOS constants.
    assert(kPm8005RegBase == 0x1400ULL && kPm8005RegSize == 0x100U);
    assert(kPm8005MinUv == 516000U && kPm8005MaxUv == 1088000U);
    assert(kPm8005EnableTimeUs == 500U);
    assert(kCpr4CtrlBase == 0x05061000ULL && kCpr4CtrlSize == 0x4000U);
    assert(kCpr4FuseBase == 0x00784000ULL && kCpr4FuseSize == 0x1000U);
    assert(kCpr4AgingAllowed == 0x05065204ULL);
    assert(kMemAccMmioBase == 0x001fcf004ULL && kMemAccBitPos == 0U &&
           kMemAccBitSize == 1U);
    assert(kMemAccCornerMap[0] == 1U && kMemAccCornerMap[1] == 0U);
    assert(kCpr4CornerCount == 8U && kCpr4FuseCornerCount == 4U &&
           kCpr4FuseComboCount == 8U);
    assert(kCpr4CornerFmaxMap[0] == 1U && kCpr4CornerFmaxMap[1] == 3U &&
           kCpr4CornerFmaxMap[2] == 5U && kCpr4CornerFmaxMap[3] == 8U);
    assert(kCpr4CornerFrequenciesHz[0] == 180000000U &&
           kCpr4CornerFrequenciesHz[1] == 257000000U &&
           kCpr4CornerFrequenciesHz[7] == 710000000U);
    assert(kCpr4MemAccVoltage[0] == 1U && kCpr4MemAccVoltage[3] == 2U);
    assert(kInitialPwrLevel == 6U && kInitialFrequencyHz == 257000000U &&
           kInitialGfxCorner == 2U && kInitialMxLevel == 0x80U);
    assert(kCprInitVoltageFields[0].row == 65U &&
           kCprInitVoltageFields[0].low_bit == 39U &&
           kCprInitVoltageFields[0].high_bit == 43U);
    assert(kCprInitVoltageFields[3].low_bit == 24U &&
           kCprInitVoltageFields[3].high_bit == 28U);
    assert(kCprFusingRevField.row == 39U && kCprFusingRevField.low_bit == 48U &&
           kCprFusingRevField.high_bit == 50U);

    // cpr3_convert_open_loop_voltage_fuse(): MSB is sign, lower four bits are
    // magnitude for the five-bit MSM8998 fuse.
    int32_t uv = 0;
    assert(cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 0U, 5U, &uv) && uv == 516000);
    assert(cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 15U, 5U, &uv) && uv == 666000);
    assert(cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 16U, 5U, &uv) && uv == 516000);
    assert(cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 31U, 5U, &uv) && uv == 366000);
    assert(!cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 32U, 5U, &uv));
    assert(!cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 0U, 0U, &uv));
    assert(!cpr3ConvertOpenLoopVoltageFuse(516000, 10000, 0U, 5U, nullptr));

    // Raw CPR4-v2 conversion, rev0 reference row, and monotonic enforcement.
    Cpr4FuseWords f = {};
    f.available = true;
    f.fusing_rev = 0U;
    f.init_voltage[0] = 0U;
    f.init_voltage[1] = 0x10U;
    f.init_voltage[2] = 0x1fU;
    f.init_voltage[3] = 0x0fU;
    Cpr4Calibration c = computeCpr4RawCalibration(f);
    assert(c.status == Cpr4CalibrationStatus::Ok);
    assert(c.open_loop_uv[0] == 616000U && c.open_loop_uv[1] == 740000U);
    assert(c.open_loop_uv[2] == 740000U && c.open_loop_uv[3] == 1174000U);

    // Non-rev0 references plus MSM8998 partial-binning sentinels 0xe/0xf in
    // fuse corners 0 and 1 become the minimum 0x1f before conversion.
    f = {};
    f.available = true;
    f.fusing_rev = 1U;
    f.init_voltage[0] = 0x0fU;
    f.init_voltage[1] = 0x0eU;
    f.init_voltage[2] = 0U;
    f.init_voltage[3] = 0U;
    c = computeCpr4RawCalibration(f);
    assert(c.status == Cpr4CalibrationStatus::Ok);
    assert(c.open_loop_uv[0] == 366000U && c.open_loop_uv[1] == 478000U);
    assert(c.open_loop_uv[2] == 752000U && c.open_loop_uv[3] == 924000U);

    f.available = false;
    assert(computeCpr4RawCalibration(f).status == Cpr4CalibrationStatus::FuseWordsMissing);
    f = goodFuses();
    f.fusing_rev = 8U;
    assert(computeCpr4RawCalibration(f).status == Cpr4CalibrationStatus::InvalidFusingRevision);
    f = goodFuses();
    f.init_voltage[2] = 0x20U;
    assert(computeCpr4RawCalibration(f).status == Cpr4CalibrationStatus::InvalidFuseValue);

    // PM8005 plan validates provider and voltage range without claiming an
    // SPMI register encoding.  Missing target remains distinguishable from a
    // valid range plan.
    Pm8005Request p = planPm8005S1Voltage(false, true, 700000U);
    assert(p.status == Pm8005RequestStatus::ProviderMissing);
    p = planPm8005S1Voltage(true, false, 700000U);
    assert(p.status == Pm8005RequestStatus::ProviderMissing);
    p = planPm8005S1Voltage(true, true, 515999U);
    assert(p.status == Pm8005RequestStatus::VoltageOutOfRange);
    p = planPm8005S1Voltage(true, true, 1088001U);
    assert(p.status == Pm8005RequestStatus::VoltageOutOfRange);
    p = planPm8005S1Voltage(true, true, 700000U);
    assert(p.status == Pm8005RequestStatus::Ok && p.voltage_uv == 700000U &&
           p.enable_time_us == 500U);

    // mem-acc selector encoding is selector 1 -> 1 and selector 2 -> 0, shifted
    // into the pinned acc-sel-l1 bit.  No provider means no encoded write.
    MemAccEncoding m = encodeGfxMemAccSelector(false, 1U);
    assert(m.status == MemAccEncodeStatus::ProviderMissing && m.encoded_mask == 0U);
    m = encodeGfxMemAccSelector(true, 0U);
    assert(m.status == MemAccEncodeStatus::SelectorOutOfRange);
    m = encodeGfxMemAccSelector(true, 3U);
    assert(m.status == MemAccEncodeStatus::SelectorOutOfRange);
    m = encodeGfxMemAccSelector(true, 1U);
    assert(m.status == MemAccEncodeStatus::Ok && m.encoded_mask == 1U);
    m = encodeGfxMemAccSelector(true, 2U);
    assert(m.status == MemAccEncodeStatus::Ok && m.encoded_mask == 0U);

    // First blocker ordering and acquisition text walk the real dependency
    // chain; each later item becomes visible only after prior evidence exists.
    GpuSupplyInputs in = {};
    GpuSupplyAssessment a = assessGpuSupply(in);
    assert(a.first_blocker == SupplyBlocker::SpmiBusOwnerMissing);
    assert(std::strcmp(supplyBlockerName(a.first_blocker), "spmi-bus-owner-missing") == 0);
    assert(std::strstr(supplyBlockerAcquisition(a.first_blocker), "SPMI") != nullptr);
    assert(a.cpr4_raw_open_loop.status == Cpr4CalibrationStatus::FuseWordsMissing);
    assert(a.initial_gfx_corner == 2U && a.initial_mx_level == 0x80U);

    in.spmi_bus_owner_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::Pm8005S1ProviderMissing);
    in.pm8005_s1_provider_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::Cpr4ControllerOwnerMissing);
    in.cpr4_controller_owner_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::Cpr4FuseWordsMissing);
    in.cpr4_fuses = goodFuses();
    in.cpr4_fuses.limitation_present = false;
    assert(assessGpuSupply(in).first_blocker ==
           SupplyBlocker::Cpr4FuseFieldsMissing);
    in.cpr4_fuses = goodFuses();
    in.cpr4_fuses.limitation = kCpr4LimitationUnsupported;
    assert(assessGpuSupply(in).first_blocker ==
           SupplyBlocker::Cpr4UnsupportedChip);
    in.cpr4_fuses = goodFuses();
    assert(assessGpuSupply(in).cpr4_offline.status == Cpr4CalibrationStatus::Ok);
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::Cpr4CalibrationOwnerMissing);
    in.cpr4_calibration_owner_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::Pm8005S1TargetVoltageMissing);
    in.pm8005_target_known = true;
    in.pm8005_target_uv = 700000U;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::GfxMemAccProviderMissing);
    in.gfx_mem_acc_provider_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::SharedMxOwnerMissing);
    in.shared_mx_owner_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::SharedMxBaselineMissing);
    in.shared_mx_baseline_known = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::Gfx3dRootClockOwnerMissing);
    in.gfx3d_root_clock_owner_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::GdscProbeOwnerMissing);
    in.gdsc_probe_owner_ready = true;
    assert(assessGpuSupply(in).first_blocker == SupplyBlocker::GxGdscrWaitUnverified);
    in.gx_gdscr_wait_verified = true;
    a = assessGpuSupply(in);
    assert(a.first_blocker == SupplyBlocker::None);
    assert(a.initial_pm8005_plan.status == Pm8005RequestStatus::Ok);
    assert(a.initial_mem_acc.status == MemAccEncodeStatus::Ok &&
           a.initial_mem_acc.selector == 1U &&
           a.initial_mem_acc.encoded_mask == 1U);

    in.pm8005_target_uv = 515999U;
    a = assessGpuSupply(in);
    assert(a.first_blocker == SupplyBlocker::Pm8005S1TargetVoltageInvalid);
    in.pm8005_target_uv = 1088001U;
    a = assessGpuSupply(in);
    assert(a.first_blocker == SupplyBlocker::Pm8005S1TargetVoltageInvalid);

    // Pinned PVT1 CPR4 v2 DTB properties and field layout.
    assert(kCpr4VoltageStepUv == 4000U);
    assert(kCpr4AllowVoltageInterpolation);
    assert(kCpr4ScaledOpenLoopAsCeiling);
    assert(kCpr4FloorToCeilingMaxRangePresent);
    assert(!kCpr4OpenLoopAdjustmentPresent && !kCpr4OpenLoopMinDiffPresent);
    assert(kCpr4FmaxCornerIndex[0] == 0U && kCpr4FmaxCornerIndex[1] == 2U &&
           kCpr4FmaxCornerIndex[2] == 4U && kCpr4FmaxCornerIndex[3] == 7U);
    assert(kCpr4VoltageCeilingByComboUv[0][0] == 716000U &&
           kCpr4VoltageCeilingByComboUv[1][0] == 724000U &&
           kCpr4VoltageCeilingByComboUv[7][7] == 1088000U);
    assert(kCpr4FuseAdjustmentByComboUv[0][0] == 60000U &&
           kCpr4FuseAdjustmentByComboUv[7][1] == 0U);
    assert(kCpr4FloorToCeilingMaxRangeUv[5] == 40000U &&
           kCpr4FloorToCeilingMaxRangeUv[7] == 50000U);
    assert(kCprLimitationField.row == 41U &&
           kCprLimitationField.low_bit == 46U &&
           kCprLimitationField.high_bit == 47U);
    assert(kCprForceHighestCornerField.row == 100U &&
           kCprForceHighestCornerField.low_bit == 45U &&
           kCprForceHighestCornerField.high_bit == 45U);
    assert(kCprOffsetVoltageFields[0].low_bit == 56U &&
           kCprOffsetVoltageFields[3].high_bit == 47U);
    assert(kCprAgingInitQuotDiffField.segment[0].row == 65U &&
           kCprAgingInitQuotDiffField.segment[0].low_bit == 60U &&
           kCprAgingInitQuotDiffField.segment[1].row == 66U &&
           kCprAgingInitQuotDiffField.segment[1].high_bit == 3U);
    assert(cpr3Interpolate(180U, 576000U, 342U, 658000U, 257U) == 614976U);
    assert(cpr3RoundUpVoltage(570000U, 4000U) == 572000U);
    assert(cpr3RoundUpVoltage(616000U, 4000U) == 616000U);
    assert(cpr4FuseCornerForLevel(0U) == 0U &&
           cpr4FuseCornerForLevel(1U) == 1U &&
           cpr4FuseCornerForLevel(2U) == 1U &&
           cpr4FuseCornerForLevel(3U) == 2U &&
           cpr4FuseCornerForLevel(7U) == 3U);

    // Synthetic vector: rev1, fuses 0/3/6/8, limitation none, no force.
    Cpr4FuseWords synthetic = {};
    synthetic.available = true;
    synthetic.fusing_rev = 1U;
    synthetic.init_voltage[0] = 0U;
    synthetic.init_voltage[1] = 3U;
    synthetic.init_voltage[2] = 6U;
    synthetic.init_voltage[3] = 8U;
    synthetic.limitation_present = true;
    synthetic.limitation = kCpr4LimitationNone;
    synthetic.force_highest_corner_present = true;
    synthetic.force_highest_corner = 0U;
    Cpr4OfflineResult r = computeCpr4Offline(synthetic);
    assert(r.status == Cpr4CalibrationStatus::Ok && r.fuse_combo == 1U &&
           r.interpolation_allowed && r.cpr_allowed_hw &&
           r.limitation == kCpr4LimitationNone &&
           r.force_highest_corner == 0U);
    assert(r.coverage == Cpr4CalibrationCoverage::OpenLoopVoltageOnly &&
           !r.target_quotients_covered && r.aging_covered &&
           !r.calibration_complete);
    const uint32_t expected_reported[4] = {516000U, 658000U, 812000U, 1004000U};
    const uint32_t expected_fused[4] = {576000U, 658000U, 812000U, 1004000U};
    const uint32_t expected_open[8] = {
        576000U, 616000U, 660000U, 724000U,
        812000U, 892000U, 968000U, 1004000U,
    };
    const uint32_t expected_floor[8] = {
        536000U, 576000U, 620000U, 684000U,
        772000U, 852000U, 920000U, 956000U,
    };
    for (uint32_t i = 0U; i < 4U; ++i) {
        assert(r.fuse_corner_reported_uv[i] == expected_reported[i]);
        assert(r.fuse_corner_uv[i] == expected_fused[i]);
    }
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].frequency_hz == kCpr4CornerFrequenciesHz[i]);
        assert(r.level[i].fuse_corner == cpr4FuseCornerForLevel(i));
        assert(r.level[i].voltage_source_level == i);
        assert(r.level[i].quotient_source_level == i);
        assert(!r.level[i].partial_binning_override);
        assert(r.level[i].open_loop_uv == expected_open[i]);
        assert(r.level[i].floor_uv == expected_floor[i]);
        assert(r.level[i].ceiling_uv == expected_open[i]);
        const uint32_t selector = kCpr4MemAccVoltage[i];
        const uint32_t expected_mask = kMemAccCornerMap[selector - 1U];
        assert(r.level[i].mem_acc_selector == selector);
        assert(r.level[i].mem_acc_encoded_mask == expected_mask);
    }
    assert(r.initial_gfx_corner == 2U &&
           r.initial_frequency_hz == 257000000U &&
           r.initial_open_loop_uv == 616000U &&
           r.initial_mem_acc_mask == 1U);
    assert(kInitialPwrLevel == 6U && kInitialFrequencyHz == 257000000U &&
           kInitialGfxCorner == 2U && kInitialMxLevel == 0x80U);

    // Fuse limitation 3 disables CPR and interpolation even though the DTB
    // bool allows interpolation; it still computes the fused open-loop plan.
    synthetic.limitation = kCpr4LimitationNoCprOrInterpolation;
    r = computeCpr4Offline(synthetic);
    const uint32_t expected_no_interp_open[8] = {
        576000U, 660000U, 660000U, 812000U,
        812000U, 968000U, 1004000U, 1004000U,
    };
    const uint32_t expected_no_interp_floor[8] = {
        536000U, 620000U, 620000U, 772000U,
        772000U, 928000U, 956000U, 956000U,
    };
    assert(r.status == Cpr4CalibrationStatus::Ok &&
           !r.cpr_allowed_hw && !r.interpolation_allowed);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_no_interp_open[i]);
        assert(r.level[i].floor_uv == expected_no_interp_floor[i]);
    }
    synthetic.limitation = kCpr4LimitationNone;

    // Same fuses with rev0 select the rev0 references and combo-0 ceilings.
    synthetic.fusing_rev = 0U;
    r = computeCpr4Offline(synthetic);
    const uint32_t expected_rev0_open[8] = {
        676000U, 716000U, 772000U, 820000U,
        888000U, 948000U, 1016000U, 1088000U,
    };
    const uint32_t expected_rev0_floor[8] = {
        636000U, 676000U, 732000U, 780000U,
        848000U, 908000U, 968000U, 1040000U,
    };
    assert(r.status == Cpr4CalibrationStatus::Ok && r.fuse_combo == 0U);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_rev0_open[i]);
        assert(r.level[i].floor_uv == expected_rev0_floor[i]);
    }
    synthetic.fusing_rev = 1U;

    // force_highest_corner takes priority over all partial-binning sentinels,
    // copies corner 7 voltages to corners 0..6, preserves every frequency,
    // and does not overwrite the later per-corner mem-acc initialization.
    synthetic.init_voltage[0] = 0x0fU;
    synthetic.init_voltage[1] = 0x0fU;
    synthetic.force_highest_corner = 1U;
    r = computeCpr4Offline(synthetic);
    assert(r.status == Cpr4CalibrationStatus::Ok &&
           r.force_highest_corner == 1U &&
           r.initial_open_loop_uv == 1004000U);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].frequency_hz == kCpr4CornerFrequenciesHz[i]);
        assert(r.level[i].floor_uv == 956000U);
        assert(r.level[i].open_loop_uv == 1004000U);
        assert(r.level[i].ceiling_uv == 1004000U);
        assert(r.level[i].voltage_source_level == 7U);
        assert(r.level[i].quotient_source_level == 7U);
        assert(!r.level[i].partial_binning_override);
        assert(r.level[i].mem_acc_selector == kCpr4MemAccVoltage[i]);
        assert(r.level[i].mem_acc_encoded_mask ==
               kMemAccCornerMap[kCpr4MemAccVoltage[i] - 1U]);
    }
    synthetic.force_highest_corner = 0U;

    // 0xF (next) and 0xE (safe) with both low fuses sentinel: both use the
    // safe corner for voltage, but 0xF copies target-quotient parameters from
    // the next fuse corner while 0xE copies them from the safe fuse corner.
    // mem-acc is parsed afterwards per physical corner.
    synthetic.init_voltage[0] = 0x0fU;
    synthetic.init_voltage[1] = 0x0fU;
    synthetic.init_voltage[2] = 0U;
    synthetic.init_voltage[3] = 0U;
    r = computeCpr4Offline(synthetic);
    const uint32_t expected_pb_open[8] = {
        752000U, 752000U, 752000U, 752000U,
        752000U, 824000U, 892000U, 924000U,
    };
    const uint32_t expected_pb_floor[8] = {
        712000U, 712000U, 712000U, 712000U,
        712000U, 784000U, 844000U, 876000U,
    };
    assert(r.status == Cpr4CalibrationStatus::Ok);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_pb_open[i]);
        assert(r.level[i].floor_uv == expected_pb_floor[i]);
        assert(r.level[i].mem_acc_selector == kCpr4MemAccVoltage[i]);
    }
    assert(r.level[0].partial_binning_override &&
           r.level[0].voltage_source_level == 4U &&
           r.level[0].quotient_source_level == 2U);
    assert(r.level[1].voltage_source_level == 4U &&
           r.level[1].quotient_source_level == 2U);
    assert(r.level[2].voltage_source_level == 4U &&
           r.level[2].quotient_source_level == 4U);

    synthetic.init_voltage[0] = 0x0eU;
    synthetic.init_voltage[1] = 0x0eU;
    r = computeCpr4Offline(synthetic);
    assert(r.status == Cpr4CalibrationStatus::Ok);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_pb_open[i]);
        assert(r.level[i].floor_uv == expected_pb_floor[i]);
        assert(r.level[i].mem_acc_selector == kCpr4MemAccVoltage[i]);
    }
    for (uint32_t i = 0U; i < 4U; ++i) {
        assert(r.level[i].partial_binning_override);
        assert(r.level[i].voltage_source_level == 4U);
        assert(r.level[i].quotient_source_level == 4U);
    }

    // Observed on-device Android dmesg fields from img/android-dmesg-ramoops.txt:
    // rev2, limitation none, fuse-corner conversion 586/668/802/964 mV, and
    // OPP 180 MHz=648 mV / 710 MHz=964 mV.  Reconstruct raw init fuses
    // [7,4,5,4] and cross-check the independent observed OPP endpoints.  This
    // is an imported report, not a new fuse read; target quotients/aging are
    // explicitly not covered and the result remains non-calibrated.
    Cpr4FuseWords observed = {};
    observed.available = true;
    observed.fusing_rev = 2U;
    observed.init_voltage[0] = 7U;
    observed.init_voltage[1] = 4U;
    observed.init_voltage[2] = 5U;
    observed.init_voltage[3] = 4U;
    observed.limitation_present = true;
    observed.limitation = kCpr4LimitationNone;
    observed.force_highest_corner_present = true;
    observed.force_highest_corner = 0U;
    r = computeCpr4Offline(observed);
    const uint32_t expected_observed_reported[4] = {
        586000U, 668000U, 802000U, 964000U,
    };
    const uint32_t expected_observed_fused[4] = {
        646000U, 668000U, 802000U, 964000U,
    };
    const uint32_t expected_observed_open[8] = {
        648000U, 660000U, 668000U, 724000U,
        804000U, 872000U, 932000U, 964000U,
    };
    const uint32_t expected_observed_floor[8] = {
        608000U, 620000U, 628000U, 684000U,
        764000U, 832000U, 884000U, 916000U,
    };
    assert(r.status == Cpr4CalibrationStatus::Ok &&
           r.fuse_combo == 2U && r.interpolation_allowed &&
           r.coverage == Cpr4CalibrationCoverage::OpenLoopVoltageOnly &&
           !r.target_quotients_covered && r.aging_covered &&
           !r.calibration_complete);
    for (uint32_t i = 0U; i < 4U; ++i) {
        assert(r.fuse_corner_reported_uv[i] == expected_observed_reported[i]);
        assert(r.fuse_corner_uv[i] == expected_observed_fused[i]);
    }
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_observed_open[i]);
        assert(r.level[i].floor_uv == expected_observed_floor[i]);
    }
    assert(r.level[0].open_loop_uv == 648000U);  // Android OPP 180 MHz
    assert(r.level[7].open_loop_uv == 964000U);  // Android OPP 710 MHz
    assert(r.initial_gfx_corner == 2U &&
           r.initial_frequency_hz == 257000000U &&
           r.initial_open_loop_uv == 660000U &&
           r.initial_mem_acc_mask == 1U);

    // Exact PVT1 DT target-quotient table after the explicit closed-loop
    // adjustment selected for fuse combo 2 and increasing monotonicity.
    const uint32_t expected_observed_quotients[8][16] = {
        {0, 0, 0, 0, 544, 588, 0, 0, 0, 0, 0, 0, 0, 0, 294, 0},
        {0, 0, 0, 0, 557, 597, 0, 0, 0, 0, 0, 0, 0, 0, 294, 0},
        {0, 0, 0, 0, 694, 736, 0, 0, 0, 0, 0, 0, 0, 0, 345, 0},
        {0, 0, 0, 0, 781, 825, 0, 0, 0, 0, 0, 0, 0, 0, 412, 0},
        {0, 0, 0, 0, 964, 1013, 0, 0, 0, 0, 1143, 0, 1138, 1055, 0, 0},
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1368, 0, 1353, 1221, 0, 0},
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1491, 0, 1453, 1276, 0, 0},
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1627, 0, 1578, 1353, 0, 0},
    };
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
            assert(r.target_quotients_dt_adjusted[i][j] ==
                   expected_observed_quotients[i][j]);
            assert(r.target_quotients[i][j] ==
                   expected_observed_quotients[i][j]);
        }
    }
    assert(!r.offset_voltage_fuses_present);
    assert(!r.aging_allowed && r.aging_covered);
    assert(r.aging_adjustment_uv == 0 && r.aging_open_loop_adjustment_uv == 0);

    int32_t quotient_adjust = 0;
    assert(cpr3QuotAdjustment(2377, 90000, &quotient_adjust) &&
           quotient_adjust == 213);
    assert(cpr3QuotAdjustment(-2377, 90000, &quotient_adjust) &&
           quotient_adjust == -213);
    assert(cpr3QuotAdjustment(2377, -90000, &quotient_adjust) &&
           quotient_adjust == -213);
    assert(cpr3QuotAdjustment(-2377, -90000, &quotient_adjust) &&
           quotient_adjust == 213);
    int32_t voltage_adjust = 0;
    assert(cpr3VoltageAdjustment(1620, 10, &voltage_adjust) &&
           voltage_adjust == 6172);
    assert(cpr3VoltageAdjustment(0, 10, &voltage_adjust) &&
           voltage_adjust == 0);
    assert(cpr3RoundUpSigned(6172, kCpr4VoltageStepUv) == 8000);

    // Offset fuse raw values are 4-bit sign/magnitude on a 10 mV grid.  The
    // DTB map applies fused corners 0..3 only to GFX corners 5..8.
    Cpr4FuseWords fused = observed;
    fused.offset_voltage_present = true;
    fused.offset_voltage[0] = 0U;
    fused.offset_voltage[1] = 1U;
    fused.offset_voltage[2] = 8U;   // sign bit set, zero magnitude
    fused.offset_voltage[3] = 15U;  // -70 mV
    Cpr4OfflineResult with_offsets = computeCpr4Offline(fused);
    assert(with_offsets.status == Cpr4CalibrationStatus::Ok);
    assert(with_offsets.offset_voltage_fuses_present);
    assert(with_offsets.offset_voltage_uv[0] == 0 &&
           with_offsets.offset_voltage_uv[1] == 10000 &&
           with_offsets.offset_voltage_uv[2] == 0 &&
           with_offsets.offset_voltage_uv[3] == -70000);
    assert(with_offsets.fused_closed_loop_adjustment_by_corner_uv[4] == 0 &&
           with_offsets.fused_closed_loop_adjustment_by_corner_uv[5] == 10000 &&
           with_offsets.fused_closed_loop_adjustment_by_corner_uv[6] == 0 &&
           with_offsets.fused_closed_loop_adjustment_by_corner_uv[7] == -70000);
    assert(with_offsets.target_quotients_covered);
    assert(with_offsets.aging_covered);
    assert(with_offsets.coverage ==
           Cpr4CalibrationCoverage::OpenLoopAndTargetQuotients);
    assert(!with_offsets.calibration_complete);
    assert(with_offsets.target_quotients[5][10] == 1389U);
    assert(with_offsets.target_quotients[6][10] == 1491U);
    assert(with_offsets.target_quotients[7][10] == 1491U); // increasing clamp
    assert(with_offsets.target_quotients[7][12] == 1453U);
    assert(with_offsets.target_quotients[7][13] == 1276U);

    // Explicit zero offset fuses are present data, unlike an absent field.
    Cpr4FuseWords explicit_zero_offsets = observed;
    explicit_zero_offsets.offset_voltage_present = true;
    Cpr4OfflineResult zero_offsets = computeCpr4Offline(explicit_zero_offsets);
    assert(zero_offsets.status == Cpr4CalibrationStatus::Ok);
    assert(zero_offsets.offset_voltage_fuses_present);
    assert(zero_offsets.target_quotients_covered);
    assert(zero_offsets.coverage ==
           Cpr4CalibrationCoverage::OpenLoopAndTargetQuotients);
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        assert(zero_offsets.offset_voltage_uv[i] == 0);
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
            assert(zero_offsets.target_quotients[i][j] ==
                   expected_observed_quotients[i][j]);
        }
    }

    // A non-positive fused adjustment selects decreasing monotonicity.
    Cpr4FuseWords negative_offset = observed;
    negative_offset.offset_voltage_present = true;
    negative_offset.offset_voltage[3] = 15U;
    Cpr4OfflineResult decreasing = computeCpr4Offline(negative_offset);
    assert(decreasing.status == Cpr4CalibrationStatus::Ok);
    assert(decreasing.target_quotients_covered);
    assert(decreasing.target_quotients[7][10] == 1476U);
    assert(decreasing.target_quotients[6][10] == 1476U);
    assert(decreasing.target_quotients[5][10] == 1368U);

    // Missing offset fuse words must never become zero.  With aging enabled,
    // an explicit offset set still stays incomplete until both aging inputs
    // exist.  The actual PVT1 policy disables aging, so its disabled state is
    // covered without inventing an aging-fuse value.
    Cpr4FuseWords aging_missing = fused;
    aging_missing.offset_voltage[0] = 0U;
    aging_missing.offset_voltage[1] = 0U;
    aging_missing.offset_voltage[2] = 0U;
    aging_missing.offset_voltage[3] = 0U;
    Cpr4OfflineResult aging_blocked =
        computeCpr4OfflineWithPolicy(aging_missing, true, true);
    assert(aging_blocked.status == Cpr4CalibrationStatus::Ok);
    assert(aging_blocked.aging_allowed);
    assert(!aging_blocked.aging_covered);
    assert(!aging_blocked.target_quotients_covered);
    assert(aging_blocked.coverage == Cpr4CalibrationCoverage::OpenLoopVoltageOnly);
    assert(aging_blocked.aging_adjustment_uv == 0);

    Cpr4FuseWords aging_ready = aging_missing;
    aging_ready.aging_init_quot_diff_present = true;
    aging_ready.aging_init_quot_diff = 0x89U;  // sign + magnitude 9 => -9
    aging_ready.aging_measured_quot_diff_present = true;
    aging_ready.aging_measured_quot_diff = 1;
    Cpr4OfflineResult aged =
        computeCpr4OfflineWithPolicy(aging_ready, true, true);
    assert(aged.status == Cpr4CalibrationStatus::Ok);
    assert(aged.aging_covered && aged.target_quotients_covered);
    assert(aged.aging_init_quot_diff == -9);
    assert(aged.aging_measured_quot_diff == 1);
    assert(aged.aging_adjustment_uv == 6172);
    assert(aged.aging_open_loop_adjustment_uv == 8000);
    assert(aged.initial_open_loop_uv == 668000U);
    assert(aged.target_quotients[0][4] == 558U);
    assert(aged.target_quotients[4][10] == 1156U);
    assert(aged.target_quotients[7][13] == 1364U);
    assert(aged.level[0].floor_uv == 616000U &&
           aged.level[0].open_loop_uv == 656000U &&
           aged.level[0].ceiling_uv == 656000U);
    assert(!aged.calibration_complete);

    Cpr4FuseWords supplied_but_disabled = fused;
    supplied_but_disabled.aging_init_quot_diff_present = true;
    supplied_but_disabled.aging_init_quot_diff = 10U;
    supplied_but_disabled.aging_measured_quot_diff_present = true;
    supplied_but_disabled.aging_measured_quot_diff = 20;
    Cpr4OfflineResult disabled_with_inputs =
        computeCpr4Offline(supplied_but_disabled);
    assert(disabled_with_inputs.status == Cpr4CalibrationStatus::Ok);
    assert(disabled_with_inputs.aging_init_quot_diff_present &&
           disabled_with_inputs.aging_init_quot_diff == 10);
    assert(disabled_with_inputs.aging_measured_quot_diff_present &&
           disabled_with_inputs.aging_measured_quot_diff == 20);
    assert(disabled_with_inputs.aging_covered);
    assert(disabled_with_inputs.aging_adjustment_uv == 0);

    Cpr4FuseWords bad_offset = fused;
    bad_offset.offset_voltage[0] = 16U;
    assert(computeCpr4Offline(bad_offset).status ==
           Cpr4CalibrationStatus::InvalidFuseValue);
    Cpr4FuseWords bad_aging = aging_ready;
    bad_aging.aging_init_quot_diff = 0x100U;
    assert(computeCpr4OfflineWithPolicy(bad_aging, true, true).status ==
           Cpr4CalibrationStatus::InvalidFuseValue);
    Cpr4FuseWords bad_aging_disabled = supplied_but_disabled;
    bad_aging_disabled.aging_init_quot_diff = 0x100U;
    assert(computeCpr4Offline(bad_aging_disabled).status ==
           Cpr4CalibrationStatus::InvalidFuseValue);

    // Missing/invalid calibration fields stay blocked; synthetic or imported
    // data never becomes a calibration owner or a write permit.
    synthetic.available = false;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::FuseWordsMissing);
    synthetic = {};
    synthetic.available = true;
    synthetic.fusing_rev = 1U;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::FuseFieldsMissing);
    synthetic.limitation_present = true;
    synthetic.limitation = kCpr4LimitationNone;
    synthetic.force_highest_corner_present = true;
    synthetic.force_highest_corner = 0U;
    synthetic.fusing_rev = 8U;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::InvalidFusingRevision);
    synthetic.fusing_rev = 1U;
    synthetic.limitation = 4U;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::InvalidLimitation);
    synthetic.limitation = kCpr4LimitationUnsupported;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::UnsupportedChip);
    synthetic.limitation = kCpr4LimitationNone;
    synthetic.force_highest_corner = 2U;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::InvalidForceHighestCorner);
    synthetic.force_highest_corner = 0U;
    synthetic.init_voltage[2] = 0x20U;
    assert(computeCpr4Offline(synthetic).status ==
           Cpr4CalibrationStatus::InvalidFuseValue);
    return 0;
}