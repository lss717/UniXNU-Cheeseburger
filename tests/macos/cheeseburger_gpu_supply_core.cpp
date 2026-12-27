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

    // Pinned PVT1 CPR4 v2 DTB properties and helper arithmetic.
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
    assert(cpr3Interpolate(180U, 576000U, 342U, 658000U, 257U) == 614976U);
    assert(cpr3RoundUpVoltage(570000U, 4000U) == 572000U);
    assert(cpr3RoundUpVoltage(616000U, 4000U) == 616000U);
    assert(cpr4FuseCornerForLevel(0U) == 0U &&
           cpr4FuseCornerForLevel(1U) == 1U &&
           cpr4FuseCornerForLevel(2U) == 1U &&
           cpr4FuseCornerForLevel(3U) == 2U &&
           cpr4FuseCornerForLevel(7U) == 3U);

    // Synthetic vector: rev1, fuses 0/3/6/8, interpolation allowed.
    Cpr4FuseWords synthetic = {};
    synthetic.available = true;
    synthetic.fusing_rev = 1U;
    synthetic.init_voltage[0] = 0U;
    synthetic.init_voltage[1] = 3U;
    synthetic.init_voltage[2] = 6U;
    synthetic.init_voltage[3] = 8U;
    Cpr4OfflineResult r = computeCpr4Offline(synthetic, true);
    assert(r.status == Cpr4CalibrationStatus::Ok && r.fuse_combo == 1U &&
           r.interpolation_allowed);
    const uint32_t expected_fused[4] = {576000U, 658000U, 812000U, 1004000U};
    const uint32_t expected_open[8] = {
        576000U, 616000U, 660000U, 724000U,
        812000U, 892000U, 968000U, 1004000U,
    };
    const uint32_t expected_floor[8] = {
        536000U, 576000U, 620000U, 684000U,
        772000U, 852000U, 920000U, 956000U,
    };
    for (uint32_t i = 0U; i < 4U; ++i)
        assert(r.fuse_corner_uv[i] == expected_fused[i]);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].frequency_hz == kCpr4CornerFrequenciesHz[i]);
        assert(r.level[i].fuse_corner == cpr4FuseCornerForLevel(i));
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

    // Same fuses with rev0 select the rev0 references and combo-0 ceilings.
    synthetic.fusing_rev = 0U;
    r = computeCpr4Offline(synthetic, true);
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

    // Turning interpolation off changes intermediate corners but still
    // applies 4 mV rounding, ceiling clipping, and floor-to-ceiling range.
    synthetic.fusing_rev = 1U;
    r = computeCpr4Offline(synthetic, false);
    const uint32_t expected_no_interp_open[8] = {
        576000U, 660000U, 660000U, 812000U,
        812000U, 968000U, 1004000U, 1004000U,
    };
    const uint32_t expected_no_interp_floor[8] = {
        536000U, 620000U, 620000U, 772000U,
        772000U, 928000U, 956000U, 956000U,
    };
    assert(r.status == Cpr4CalibrationStatus::Ok && !r.interpolation_allowed);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_no_interp_open[i]);
        assert(r.level[i].floor_uv == expected_no_interp_floor[i]);
    }

    // MSM8998 partial-binning sentinel: 0x0f substitutes minimum for fuse
    // conversion, then the override copies the safe higher corner's voltage.
    synthetic.init_voltage[0] = 0x0fU;
    synthetic.init_voltage[1] = 0U;
    synthetic.init_voltage[2] = 0U;
    synthetic.init_voltage[3] = 0U;
    r = computeCpr4Offline(synthetic, true);
    const uint32_t expected_pb_open[8] = {
        628000U, 628000U, 628000U, 680000U,
        752000U, 824000U, 892000U, 924000U,
    };
    const uint32_t expected_pb_floor[8] = {
        588000U, 588000U, 588000U, 640000U,
        712000U, 784000U, 844000U, 876000U,
    };
    assert(r.status == Cpr4CalibrationStatus::Ok &&
           r.fuse_corner_uv[0] == 426000U && r.fuse_corner_uv[1] == 628000U);
    for (uint32_t i = 0U; i < 8U; ++i) {
        assert(r.level[i].open_loop_uv == expected_pb_open[i]);
        assert(r.level[i].floor_uv == expected_pb_floor[i]);
    }

    // Missing/invalid fuse input stays blocked; no synthetic vector is a
    // calibration owner or a write permit.
    synthetic.available = false;
    assert(computeCpr4Offline(synthetic, true).status ==
           Cpr4CalibrationStatus::FuseWordsMissing);
    synthetic = {};
    synthetic.available = true;
    synthetic.fusing_rev = 8U;
    assert(computeCpr4Offline(synthetic, true).status ==
           Cpr4CalibrationStatus::InvalidFusingRevision);
    synthetic.fusing_rev = 1U;
    synthetic.init_voltage[2] = 0x20U;
    assert(computeCpr4Offline(synthetic, true).status ==
           Cpr4CalibrationStatus::InvalidFuseValue);

    return 0;
}