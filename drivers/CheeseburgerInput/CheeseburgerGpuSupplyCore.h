// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.2: pinned PVT1 PM8005 S1 / CPR4 v2 / gfx_mem_acc / shared rwmx
// supply model.  This file interprets DTB facts and fuse formulas offline.  It
// contains no SPMI, RPM, MMIO, regulator-register or firmware access, and its
// raw CPR open-loop values are not a write permit for the CPR4 controller.
#pragma once

#include <stdint.h>

namespace cheeseburger_gpu_supply {

// PVT1 /soc/qcom,spmi@800f000/qcom,pm8005@5/regulator@1400
constexpr uint64_t kPm8005RegBase = 0x00001400ULL;
constexpr uint32_t kPm8005RegSize = 0x00000100U;
constexpr uint32_t kPm8005MinUv = 516000U;
constexpr uint32_t kPm8005MaxUv = 1088000U;
constexpr uint32_t kPm8005EnableTimeUs = 500U;

// PVT1 /soc/cpr4-ctrl@5061000 and /soc/regulator@1fcf004
constexpr uint64_t kCpr4CtrlBase = 0x05061000ULL;
constexpr uint32_t kCpr4CtrlSize = 0x00004000U;
constexpr uint64_t kCpr4FuseBase = 0x00784000ULL;
constexpr uint32_t kCpr4FuseSize = 0x00001000U;
constexpr uint64_t kCpr4AgingAllowed = 0x05065204ULL;
constexpr uint64_t kMemAccMmioBase = 0x001fcf004ULL;
constexpr uint32_t kMemAccBitPos = 0U;
constexpr uint32_t kMemAccBitSize = 1U;
constexpr uint32_t kMemAccCornerMap[2] = {1U, 0U};

constexpr uint32_t kCpr4CornerCount = 8U;
constexpr uint32_t kCpr4FuseCornerCount = 4U;
constexpr uint32_t kCpr4FuseComboCount = 8U;
constexpr uint32_t kCpr4CornerFmaxMap[kCpr4FuseCornerCount] = {1U, 3U, 5U, 8U};
constexpr uint32_t kCpr4CornerFrequenciesHz[kCpr4CornerCount] = {
    180000000U, 257000000U, 342000000U, 414000000U,
    515000000U, 596000000U, 670000000U, 710000000U,
};
constexpr uint32_t kCpr4MemAccVoltage[kCpr4CornerCount] = {1U, 1U, 1U, 2U, 2U, 2U, 2U, 2U};
constexpr uint32_t kCpr4VoltageFloorUv[kCpr4CornerCount] = {
    516000U, 516000U, 532000U, 584000U, 632000U, 672000U, 712000U, 756000U,
};
constexpr uint32_t kCpr4VoltageCeilingUv[kCpr4CornerCount] = {
    716000U, 716000U, 772000U, 880000U, 908000U, 948000U, 1016000U, 1088000U,
};
// qcom,initial-pwrlevel = <6>; pwrlevel@6 is 257 MHz, FMAX row 2, GFX
// corner 2 (one-based) and MX 0x80.  These remain table facts, not writes.
constexpr uint32_t kInitialPwrLevel = 6U;
constexpr uint32_t kInitialFrequencyHz = 257000000U;
constexpr uint32_t kInitialGfxCorner = 2U;
constexpr uint32_t kInitialMxLevel = 0x80U;

constexpr uint32_t kCprFuseLength = 5U;
constexpr uint32_t kCprFuseMaxValue = 0x1fU;
constexpr uint32_t kCprFuseStepUv = 10000U;
constexpr uint32_t kCprFuseComboMax = 8U;
constexpr uint32_t kCprV2Rev0RefUv[kCpr4FuseCornerCount] = {
    616000U, 740000U, 828000U, 1024000U,
};
constexpr uint32_t kCprV2RefUv[kCpr4FuseCornerCount] = {
    516000U, 628000U, 752000U, 924000U,
};

// MSM8998 MMSS init-voltage fuse fields from LineageOS 9932c9e3
// cpr3-mmss-regulator.c.  They are listed so the acquisition method is exact;
// no value is guessed or bundled.
struct CprFuseField {
    uint32_t row;
    uint32_t low_bit;
    uint32_t high_bit;
};
constexpr CprFuseField kCprInitVoltageFields[kCpr4FuseCornerCount] = {
    {65U, 39U, 43U}, {65U, 34U, 38U}, {65U, 29U, 33U}, {65U, 24U, 28U},
};
constexpr CprFuseField kCprFusingRevField = {39U, 48U, 50U};

struct Cpr4FuseWords {
    bool available;
    uint32_t fusing_rev;
    uint32_t init_voltage[kCpr4FuseCornerCount];
};

enum class Cpr4CalibrationStatus {
    Ok = 0,
    FuseWordsMissing,
    InvalidFusingRevision,
    InvalidFuseValue,
};

static inline const char *cpr4CalibrationStatusName(Cpr4CalibrationStatus status)
{
    switch (status) {
    case Cpr4CalibrationStatus::Ok: return "ok";
    case Cpr4CalibrationStatus::FuseWordsMissing: return "fuse-words-missing";
    case Cpr4CalibrationStatus::InvalidFusingRevision: return "invalid-fusing-revision";
    case Cpr4CalibrationStatus::InvalidFuseValue: return "invalid-fuse-value";
    default: return "invalid";
    }
}

struct Cpr4Calibration {
    Cpr4CalibrationStatus status;
    uint32_t open_loop_uv[kCpr4FuseCornerCount];
};

static inline bool cpr3ConvertOpenLoopVoltageFuse(int32_t ref_uv, int32_t step_uv,
                                                   uint32_t fuse, uint32_t fuse_len,
                                                   int32_t *out_uv)
{
    if (out_uv == nullptr || fuse_len == 0U || fuse_len > 31U) return false;
    const uint32_t sign_bit = 1U << (fuse_len - 1U);
    const uint32_t value_mask = sign_bit - 1U;
    const uint64_t allowed = (1ULL << fuse_len) - 1ULL;
    if ((static_cast<uint64_t>(fuse) & ~allowed) != 0ULL) return false;
    const int32_t sign = (fuse & sign_bit) != 0U ? -1 : 1;
    const int32_t steps = static_cast<int32_t>(fuse & value_mask);
    *out_uv = ref_uv + sign * steps * step_uv;
    return true;
}

// Pure CP4-v2 raw open-loop conversion.  It applies the MSM8998 partial-binning
// sentinel substitution and monotonicity rule, but deliberately does not invent
// target quotients, aging correction, or closed-loop programming.
static inline Cpr4Calibration computeCpr4RawCalibration(const Cpr4FuseWords &fuses)
{
    Cpr4Calibration result = {};
    result.status = Cpr4CalibrationStatus::FuseWordsMissing;
    if (!fuses.available) return result;
    if (fuses.fusing_rev >= kCprFuseComboMax) {
        result.status = Cpr4CalibrationStatus::InvalidFusingRevision;
        return result;
    }
    for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i) {
        if (fuses.init_voltage[i] > kCprFuseMaxValue) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
    }
    const uint32_t *refs = fuses.fusing_rev == 0U ? kCprV2Rev0RefUv : kCprV2RefUv;
    int32_t converted[kCpr4FuseCornerCount] = {};
    for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i) {
        uint32_t fuse = fuses.init_voltage[i];
        if (i <= 1U && (fuse == 0x0eU || fuse == 0x0fU)) fuse = kCprFuseMaxValue;
        if (!cpr3ConvertOpenLoopVoltageFuse(static_cast<int32_t>(refs[i]),
                                             static_cast<int32_t>(kCprFuseStepUv),
                                             fuse, kCprFuseLength, &converted[i]) ||
            converted[i] <= 0) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
    }
    for (uint32_t i = 1U; i < kCpr4FuseCornerCount; ++i) {
        if (converted[i] < converted[i - 1U]) converted[i] = converted[i - 1U];
    }
    for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i)
        result.open_loop_uv[i] = static_cast<uint32_t>(converted[i]);
    result.status = Cpr4CalibrationStatus::Ok;
    return result;
}

enum class Pm8005RequestStatus {
    Ok = 0,
    ProviderMissing,
    VoltageOutOfRange,
};

struct Pm8005Request {
    Pm8005RequestStatus status;
    uint32_t voltage_uv;
    uint32_t enable_time_us;
};

// Offline range planning only.  The PM8005 S1 SPMI register encoding is not
// implemented and no selector/register value is asserted from the DTB.
static inline Pm8005Request planPm8005S1Voltage(bool spmi_bus_ready,
                                                bool provider_ready,
                                                uint32_t voltage_uv)
{
    Pm8005Request plan = {};
    plan.voltage_uv = voltage_uv;
    plan.enable_time_us = kPm8005EnableTimeUs;
    if (!spmi_bus_ready || !provider_ready) {
        plan.status = Pm8005RequestStatus::ProviderMissing;
    } else if (voltage_uv < kPm8005MinUv || voltage_uv > kPm8005MaxUv) {
        plan.status = Pm8005RequestStatus::VoltageOutOfRange;
    } else {
        plan.status = Pm8005RequestStatus::Ok;
    }
    return plan;
}

enum class MemAccEncodeStatus {
    Ok = 0,
    ProviderMissing,
    SelectorOutOfRange,
    MapInvalid,
};

struct MemAccEncoding {
    MemAccEncodeStatus status;
    uint32_t selector;
    uint32_t encoded_mask;
};

// qcom,corner-acc-map has two one-bit values.  Selector 1 maps to map[0]=1
// and selector 2 to map[1]=0, placed at acc-sel-l1-bit-pos.  This is an
// offline bit pattern only; the actual MMIO write still needs a provider.
static inline MemAccEncoding encodeGfxMemAccSelector(bool provider_ready,
                                                     uint32_t selector)
{
    MemAccEncoding result = {};
    result.selector = selector;
    if (!provider_ready) {
        result.status = MemAccEncodeStatus::ProviderMissing;
        return result;
    }
    if (selector < 1U || selector > 2U) {
        result.status = MemAccEncodeStatus::SelectorOutOfRange;
        return result;
    }
    const uint32_t value = kMemAccCornerMap[selector - 1U];
    if (kMemAccBitSize == 0U || kMemAccBitSize >= 32U ||
        kMemAccBitPos + kMemAccBitSize > 32U ||
        (value & ~((1U << kMemAccBitSize) - 1U)) != 0U) {
        result.status = MemAccEncodeStatus::MapInvalid;
        return result;
    }
    result.encoded_mask = value << kMemAccBitPos;
    result.status = MemAccEncodeStatus::Ok;
    return result;
}

enum class SupplyBlocker {
    None = 0,
    SpmiBusOwnerMissing,
    Pm8005S1ProviderMissing,
    Cpr4ControllerOwnerMissing,
    Cpr4FuseWordsMissing,
    Cpr4FuseWordsInvalid,
    Cpr4CalibrationOwnerMissing,
    Pm8005S1TargetVoltageMissing,
    Pm8005S1TargetVoltageInvalid,
    GfxMemAccProviderMissing,
    SharedMxOwnerMissing,
    SharedMxBaselineMissing,
    Gfx3dRootClockOwnerMissing,
    GdscProbeOwnerMissing,
    GxGdscrWaitUnverified,
};

struct GpuSupplyInputs {
    bool spmi_bus_owner_ready;
    bool pm8005_s1_provider_ready;
    bool cpr4_controller_owner_ready;
    Cpr4FuseWords cpr4_fuses;
    bool cpr4_calibration_owner_ready;
    bool pm8005_target_known;
    uint32_t pm8005_target_uv;
    bool gfx_mem_acc_provider_ready;
    bool shared_mx_owner_ready;
    bool shared_mx_baseline_known;
    bool gfx3d_root_clock_owner_ready;
    bool gdsc_probe_owner_ready;
    bool gx_gdscr_wait_verified;
};

struct GpuSupplyAssessment {
    SupplyBlocker first_blocker;
    Cpr4Calibration cpr4_raw_open_loop;
    Pm8005Request initial_pm8005_plan;
    MemAccEncoding initial_mem_acc;
    uint32_t initial_gfx_corner;
    uint32_t initial_mx_level;
};

static inline const char *supplyBlockerName(SupplyBlocker blocker)
{
    switch (blocker) {
    case SupplyBlocker::None: return "none";
    case SupplyBlocker::SpmiBusOwnerMissing: return "spmi-bus-owner-missing";
    case SupplyBlocker::Pm8005S1ProviderMissing: return "pm8005-s1-provider-missing";
    case SupplyBlocker::Cpr4ControllerOwnerMissing: return "cpr4-controller-owner-missing";
    case SupplyBlocker::Cpr4FuseWordsMissing: return "cpr4-fuse-words-missing";
    case SupplyBlocker::Cpr4FuseWordsInvalid: return "cpr4-fuse-words-invalid";
    case SupplyBlocker::Cpr4CalibrationOwnerMissing: return "cpr4-calibration-owner-missing";
    case SupplyBlocker::Pm8005S1TargetVoltageMissing: return "pm8005-s1-target-voltage-missing";
    case SupplyBlocker::Pm8005S1TargetVoltageInvalid: return "pm8005-s1-target-voltage-invalid";
    case SupplyBlocker::GfxMemAccProviderMissing: return "gfx-mem-acc-provider-missing";
    case SupplyBlocker::SharedMxOwnerMissing: return "shared-mx-owner-missing";
    case SupplyBlocker::SharedMxBaselineMissing: return "shared-mx-baseline-missing";
    case SupplyBlocker::Gfx3dRootClockOwnerMissing: return "gfx3d-root-clock-owner-missing";
    case SupplyBlocker::GdscProbeOwnerMissing: return "gdsc-probe-owner-missing";
    case SupplyBlocker::GxGdscrWaitUnverified: return "gx-gdscr-wait-unverified";
    default: return "invalid";
    }
}

static inline const char *supplyBlockerAcquisition(SupplyBlocker blocker)
{
    switch (blocker) {
    case SupplyBlocker::None:
        return "all explicit owners and evidence are present; this still is not a write permit";
    case SupplyBlocker::SpmiBusOwnerMissing:
        return "bind one SPMI arbiter owner for PM8005 USID 5 without a second transport";
    case SupplyBlocker::Pm8005S1ProviderMissing:
        return "implement qcom,qpnp-regulator at SPMI reg base 0x1400 with 500us enable timing";
    case SupplyBlocker::Cpr4ControllerOwnerMissing:
        return "add one CPR4 MMSS controller owner and prove exclusive access to 0x05061000";
    case SupplyBlocker::Cpr4FuseWordsMissing:
        return "read fuse rows 65 bits 39:43/34:38/29:33/24:28 and row 39 bits 48:50 through the SoC fuse reader";
    case SupplyBlocker::Cpr4FuseWordsInvalid:
        return "re-read the five-bit init fuses and three-bit fusing revision; do not substitute zeros or guessed words";
    case SupplyBlocker::Cpr4CalibrationOwnerMissing:
        return "bind the CPR4 calibration/programming owner; raw open-loop conversion is offline evidence only";
    case SupplyBlocker::Pm8005S1TargetVoltageMissing:
        return "run the CPR4 calibration owner to produce the PM8005 S1 target in 516000..1088000 uV";
    case SupplyBlocker::Pm8005S1TargetVoltageInvalid:
        return "recompute the CPR4 target; it is outside the pinned PM8005 S1 range";
    case SupplyBlocker::GfxMemAccProviderMissing:
        return "add one qcom,mem-acc-regulator owner for 0x01fcf004 with the pinned one-bit selector map";
    case SupplyBlocker::SharedMxOwnerMissing:
        return "reuse the existing single RPM reader through cheeseburger_rpm_mx::MxVoteManager; never open a second reader";
    case SupplyBlocker::SharedMxBaselineMissing:
        return "obtain the current shared rwmx aggregate from the sole RPM owner and record unknown versus observed baseline";
    case SupplyBlocker::Gfx3dRootClockOwnerMissing:
        return "bind the single gfx3d_clk_src root-clock owner and prove force-enable-root-clk reference handling";
    case SupplyBlocker::GdscProbeOwnerMissing:
        return "bind the single gx GDSC owner and prove probe-time GDSCR wait/control-field initialization";
    case SupplyBlocker::GxGdscrWaitUnverified:
        return "read and compare GX_GDSCR wait bits against the GDSC probe contract before any request";
    default:
        return "invalid";
    }
}

static inline SupplyBlocker firstSupplyBlocker(const GpuSupplyInputs &inputs,
                                               const Cpr4Calibration &calibration)
{
    if (!inputs.spmi_bus_owner_ready) return SupplyBlocker::SpmiBusOwnerMissing;
    if (!inputs.pm8005_s1_provider_ready) return SupplyBlocker::Pm8005S1ProviderMissing;
    if (!inputs.cpr4_controller_owner_ready) return SupplyBlocker::Cpr4ControllerOwnerMissing;
    if (!inputs.cpr4_fuses.available) return SupplyBlocker::Cpr4FuseWordsMissing;
    if (calibration.status != Cpr4CalibrationStatus::Ok)
        return SupplyBlocker::Cpr4FuseWordsInvalid;
    if (!inputs.cpr4_calibration_owner_ready) return SupplyBlocker::Cpr4CalibrationOwnerMissing;
    if (!inputs.pm8005_target_known) return SupplyBlocker::Pm8005S1TargetVoltageMissing;
    if (inputs.pm8005_target_uv < kPm8005MinUv ||
        inputs.pm8005_target_uv > kPm8005MaxUv)
        return SupplyBlocker::Pm8005S1TargetVoltageInvalid;
    if (!inputs.gfx_mem_acc_provider_ready) return SupplyBlocker::GfxMemAccProviderMissing;
    if (!inputs.shared_mx_owner_ready) return SupplyBlocker::SharedMxOwnerMissing;
    if (!inputs.shared_mx_baseline_known) return SupplyBlocker::SharedMxBaselineMissing;
    if (!inputs.gfx3d_root_clock_owner_ready) return SupplyBlocker::Gfx3dRootClockOwnerMissing;
    if (!inputs.gdsc_probe_owner_ready) return SupplyBlocker::GdscProbeOwnerMissing;
    if (!inputs.gx_gdscr_wait_verified) return SupplyBlocker::GxGdscrWaitUnverified;
    return SupplyBlocker::None;
}

static inline GpuSupplyAssessment assessGpuSupply(const GpuSupplyInputs &inputs)
{
    GpuSupplyAssessment result = {};
    result.cpr4_raw_open_loop = computeCpr4RawCalibration(inputs.cpr4_fuses);
    // Only a CPR4 programming owner may supply this target.  The raw fuse
    // conversion and DT voltage floor/ceiling are not a calibrated target.
    result.initial_pm8005_plan = planPm8005S1Voltage(
        inputs.spmi_bus_owner_ready, inputs.pm8005_s1_provider_ready,
        inputs.pm8005_target_known ? inputs.pm8005_target_uv : 0U);
    result.initial_gfx_corner = kInitialGfxCorner;
    result.initial_mx_level = kInitialMxLevel;
    result.initial_mem_acc = encodeGfxMemAccSelector(
        inputs.gfx_mem_acc_provider_ready,
        kCpr4MemAccVoltage[kInitialGfxCorner - 1U]);
    result.first_blocker = firstSupplyBlocker(inputs, result.cpr4_raw_open_loop);
    return result;
}

}  // namespace cheeseburger_gpu_supply
