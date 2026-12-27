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
// Full PVT1 CPR4 v2 DTB tables selected by fuse combo (MSM8998 has no
// speed-bin fuse, so fuse_combo == fusing_rev).  qcom,allow-voltage-
// interpolation and qcom,cpr-scaled-open-loop-voltage-as-ceiling are both
// present as empty boolean properties in the pinned FDT.
constexpr uint32_t kCpr4VoltageStepUv = 4000U;
constexpr bool kCpr4AllowVoltageInterpolation = true;
constexpr bool kCpr4ScaledOpenLoopAsCeiling = true;
constexpr bool kCpr4FloorToCeilingMaxRangePresent = true;
constexpr bool kCpr4OpenLoopAdjustmentPresent = false;
constexpr bool kCpr4OpenLoopMinDiffPresent = false;
constexpr uint32_t kCpr4FmaxCornerIndex[kCpr4FuseCornerCount] = {0U, 2U, 4U, 7U};
constexpr uint32_t kCpr4VoltageCeilingByComboUv[kCpr4FuseComboCount][kCpr4CornerCount] = {
    {716000U, 716000U, 772000U, 880000U, 908000U, 948000U, 1016000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
    {724000U, 724000U, 772000U, 832000U, 916000U, 968000U, 1024000U, 1088000U},
};
constexpr uint32_t kCpr4FuseAdjustmentByComboUv[kCpr4FuseComboCount][kCpr4FuseCornerCount] = {
    {60000U, 0U, 0U, 0U}, {60000U, 0U, 0U, 0U},
    {60000U, 0U, 0U, 0U}, {60000U, 0U, 0U, 0U},
    {60000U, 0U, 0U, 0U}, {60000U, 0U, 0U, 0U},
    {60000U, 0U, 0U, 0U}, {60000U, 0U, 0U, 0U},
};
constexpr uint32_t kCpr4FloorToCeilingMaxRangeUv[kCpr4CornerCount] = {
    40000U, 40000U, 40000U, 40000U, 40000U, 40000U, 50000U, 50000U,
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
constexpr CprFuseField kCprLimitationField = {41U, 46U, 47U};
constexpr CprFuseField kCprForceHighestCornerField = {100U, 45U, 45U};
constexpr CprFuseField kCprOffsetVoltageFields[kCpr4FuseCornerCount] = {
    {65U, 56U, 59U}, {65U, 52U, 55U}, {65U, 48U, 51U}, {65U, 44U, 47U},
};
struct CprFuseParam {
    CprFuseField segment[2];
};
constexpr CprFuseParam kCprAgingInitQuotDiffField = {{
    {65U, 60U, 63U}, {66U, 0U, 3U},
}};

// Driver encodings from cpr3-mmss-regulator.c.  A non-MSM8998-compatible
// limitation value must be handled explicitly; it cannot be defaulted to 0.
constexpr uint32_t kCpr4LimitationNone = 0U;
constexpr uint32_t kCpr4LimitationUnsupported = 2U;
constexpr uint32_t kCpr4LimitationNoCprOrInterpolation = 3U;
constexpr uint32_t kCpr4LimitationMax = 3U;
constexpr uint32_t kCpr4ForceHighestCornerMax = 1U;

struct Cpr4FuseWords {
    // "available" covers the original fusing_rev + four init_voltage words.
    // limitation and force_highest_corner carry explicit presence bits because
    // missing fields must not silently become driver value 0.
    bool available;
    uint32_t fusing_rev;
    uint32_t init_voltage[kCpr4FuseCornerCount];
    bool limitation_present;
    uint32_t limitation;
    bool force_highest_corner_present;
    uint32_t force_highest_corner;
};

enum class Cpr4CalibrationStatus {
    Ok = 0,
    FuseWordsMissing,
    FuseFieldsMissing,
    InvalidFusingRevision,
    InvalidFuseValue,
    InvalidLimitation,
    InvalidForceHighestCorner,
    UnsupportedChip,
};

static inline const char *cpr4CalibrationStatusName(Cpr4CalibrationStatus status)
{
    switch (status) {
    case Cpr4CalibrationStatus::Ok: return "ok";
    case Cpr4CalibrationStatus::FuseWordsMissing: return "fuse-words-missing";
    case Cpr4CalibrationStatus::FuseFieldsMissing: return "fuse-fields-missing";
    case Cpr4CalibrationStatus::InvalidFusingRevision: return "invalid-fusing-revision";
    case Cpr4CalibrationStatus::InvalidFuseValue: return "invalid-fuse-value";
    case Cpr4CalibrationStatus::InvalidLimitation: return "invalid-limitation";
    case Cpr4CalibrationStatus::InvalidForceHighestCorner:
        return "invalid-force-highest-corner";
    case Cpr4CalibrationStatus::UnsupportedChip: return "unsupported-chip";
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

static inline uint64_t cpr3Interpolate(uint64_t x1, uint64_t y1,
                                       uint64_t x2, uint64_t y2, uint64_t x)
{
    if (x1 >= x2 || y1 > y2 || x1 > x || x > x2) return y2;
    const uint64_t temp = ((x2 - x) * (y2 - y1)) / (x2 - x1);
    return y2 - temp;
}

static inline uint32_t cpr3RoundUpVoltage(uint32_t uv, uint32_t step_uv)
{
    if (step_uv == 0U) return uv;
    return ((uv + step_uv - 1U) / step_uv) * step_uv;
}

static inline uint32_t cpr4FuseCornerForLevel(uint32_t level)
{
    for (uint32_t j = 0U; j < kCpr4FuseCornerCount; ++j) {
        if (level + 1U <= kCpr4CornerFmaxMap[j]) return j;
    }
    return kCpr4FuseCornerCount - 1U;
}

enum class Cpr4CalibrationCoverage : uint8_t {
    MissingFields = 0,
    OpenLoopVoltageOnly,
    Complete,
};

static inline const char *cpr4CalibrationCoverageName(
    Cpr4CalibrationCoverage coverage)
{
    switch (coverage) {
    case Cpr4CalibrationCoverage::MissingFields: return "missing-fields";
    case Cpr4CalibrationCoverage::OpenLoopVoltageOnly:
        return "open-loop-voltage-only";
    case Cpr4CalibrationCoverage::Complete: return "complete";
    default: return "invalid";
    }
}

struct Cpr4OfflineLevel {
    uint32_t frequency_hz;
    uint32_t fuse_corner;
    uint32_t voltage_source_level;
    uint32_t quotient_source_level;
    bool partial_binning_override;
    uint32_t floor_uv;
    uint32_t open_loop_uv;
    uint32_t ceiling_uv;
    uint32_t mem_acc_selector;
    uint32_t mem_acc_encoded_mask;
};

struct Cpr4OfflineResult {
    Cpr4CalibrationStatus status;
    Cpr4CalibrationCoverage coverage;
    uint32_t fuse_combo;
    bool dt_allow_voltage_interpolation;
    bool interpolation_allowed;
    bool cpr_allowed_hw;
    bool limitation_present;
    uint32_t limitation;
    bool force_highest_corner_present;
    uint32_t force_highest_corner;
    uint32_t fuse_corner_reported_uv[kCpr4FuseCornerCount];
    uint32_t fuse_corner_uv[kCpr4FuseCornerCount];
    Cpr4OfflineLevel level[kCpr4CornerCount];
    uint32_t initial_gfx_corner;
    uint32_t initial_frequency_hz;
    uint32_t initial_open_loop_uv;
    uint32_t initial_mem_acc_mask;
    bool target_quotients_covered;
    bool aging_covered;
    bool calibration_complete;
};

// Offline transcription of cpr3_msm8996_mmss_calculate_open_loop_voltages(),
// cpr3_limit_open_loop_voltages(), cpr3_open_loop_voltage_as_ceiling(),
// cpr3_limit_floor_voltages() and the MSM8998 partial-binning override,
// using the pinned PVT1 DTB tables.  The actual DT interpolation policy is
// fixed by kCpr4AllowVoltageInterpolation and can only be disabled by the
// fuse limitation value 3.  It consumes synthetic or already-captured inputs
// only; it never reads fuses and is not a CPR4 programming request.
static inline Cpr4OfflineResult computeCpr4OfflineWithDtbPolicy(
    const Cpr4FuseWords &fuses, bool dt_allow_voltage_interpolation)
{
    Cpr4OfflineResult result = {};
    result.status = Cpr4CalibrationStatus::FuseWordsMissing;
    result.coverage = Cpr4CalibrationCoverage::MissingFields;
    result.fuse_combo = 0xffffffffU;
    result.dt_allow_voltage_interpolation = dt_allow_voltage_interpolation;
    if (!fuses.available) return result;
    if (!fuses.limitation_present || !fuses.force_highest_corner_present) {
        result.status = Cpr4CalibrationStatus::FuseFieldsMissing;
        return result;
    }
    if (fuses.fusing_rev >= kCpr4FuseComboCount) {
        result.status = Cpr4CalibrationStatus::InvalidFusingRevision;
        return result;
    }
    if (fuses.limitation > kCpr4LimitationMax) {
        result.status = Cpr4CalibrationStatus::InvalidLimitation;
        return result;
    }
    if (fuses.force_highest_corner > kCpr4ForceHighestCornerMax) {
        result.status = Cpr4CalibrationStatus::InvalidForceHighestCorner;
        return result;
    }
    for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i) {
        if (fuses.init_voltage[i] > kCprFuseMaxValue) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
    }
    if (fuses.limitation == kCpr4LimitationUnsupported) {
        result.status = Cpr4CalibrationStatus::UnsupportedChip;
        return result;
    }

    result.fuse_combo = fuses.fusing_rev;  // MSM8998 speed-bin fuse is unused.
    result.limitation_present = true;
    result.limitation = fuses.limitation;
    result.force_highest_corner_present = true;
    result.force_highest_corner = fuses.force_highest_corner;
    result.cpr_allowed_hw =
        fuses.limitation != kCpr4LimitationNoCprOrInterpolation;
    result.interpolation_allowed =
        dt_allow_voltage_interpolation &&
        fuses.limitation != kCpr4LimitationNoCprOrInterpolation;

    const uint32_t *refs = fuses.fusing_rev == 0U ? kCprV2Rev0RefUv
                                                  : kCprV2RefUv;
    uint32_t original[kCpr4FuseCornerCount] = {};
    uint32_t fuse_volt[kCpr4FuseCornerCount] = {};
    for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i) {
        original[i] = fuses.init_voltage[i];
        uint32_t raw = original[i];
        if (i <= 1U && (raw == 0x0eU || raw == 0x0fU))
            raw = kCprFuseMaxValue;
        int32_t converted = 0;
        if (!cpr3ConvertOpenLoopVoltageFuse(
                static_cast<int32_t>(refs[i]),
                static_cast<int32_t>(kCprFuseStepUv), raw,
                kCprFuseLength, &converted) ||
            converted <= 0) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        result.fuse_corner_reported_uv[i] = static_cast<uint32_t>(converted);
        const int64_t adjusted = static_cast<int64_t>(converted) +
            static_cast<int64_t>(kCpr4FuseAdjustmentByComboUv[result.fuse_combo][i]);
        if (adjusted <= 0 || adjusted > 0xffffffffLL) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        fuse_volt[i] = static_cast<uint32_t>(adjusted);
    }
    for (uint32_t i = 1U; i < kCpr4FuseCornerCount; ++i) {
        if (fuse_volt[i] < fuse_volt[i - 1U]) fuse_volt[i] = fuse_volt[i - 1U];
    }
    for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i)
        result.fuse_corner_uv[i] = fuse_volt[i];

    uint32_t open_loop[kCpr4CornerCount] = {};
    if (!result.interpolation_allowed) {
        for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
            const uint32_t fuse_corner = cpr4FuseCornerForLevel(i);
            open_loop[i] = fuse_volt[fuse_corner];
        }
    } else {
        for (uint32_t i = 0U; i <= kCpr4FmaxCornerIndex[0]; ++i)
            open_loop[i] = fuse_volt[0];
        for (uint32_t f = 1U; f < kCpr4FuseCornerCount; ++f) {
            const uint32_t low = kCpr4FmaxCornerIndex[f - 1U];
            const uint32_t high = kCpr4FmaxCornerIndex[f];
            for (uint32_t i = low + 1U; i <= high; ++i) {
                open_loop[i] = static_cast<uint32_t>(cpr3Interpolate(
                    kCpr4CornerFrequenciesHz[low], fuse_volt[f - 1U],
                    kCpr4CornerFrequenciesHz[high], fuse_volt[f],
                    kCpr4CornerFrequenciesHz[i]));
            }
        }
    }

    uint32_t floor_uv[kCpr4CornerCount] = {};
    uint32_t ceiling_uv[kCpr4CornerCount] = {};
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        floor_uv[i] = cpr3RoundUpVoltage(kCpr4VoltageFloorUv[i],
                                         kCpr4VoltageStepUv);
        ceiling_uv[i] = cpr3RoundUpVoltage(
            kCpr4VoltageCeilingByComboUv[result.fuse_combo][i],
            kCpr4VoltageStepUv);
        if (floor_uv[i] > ceiling_uv[i]) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        uint32_t value = cpr3RoundUpVoltage(open_loop[i], kCpr4VoltageStepUv);
        if (value < floor_uv[i]) value = floor_uv[i];
        else if (value > ceiling_uv[i]) value = ceiling_uv[i];
        open_loop[i] = value;
    }
    if (kCpr4ScaledOpenLoopAsCeiling) {
        for (uint32_t i = 0U; i < kCpr4CornerCount; ++i)
            ceiling_uv[i] = open_loop[i];
    }
    if (kCpr4FloorToCeilingMaxRangePresent) {
        for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
            const uint32_t span = kCpr4FloorToCeilingMaxRangeUv[i];
            const uint32_t floor_new = ceiling_uv[i] > span
                ? cpr3RoundUpVoltage(ceiling_uv[i] - span, kCpr4VoltageStepUv)
                : 0U;
            if (floor_new > floor_uv[i]) floor_uv[i] = floor_new;
            if (open_loop[i] < floor_uv[i]) open_loop[i] = floor_uv[i];
        }
    }
    for (uint32_t i = 1U; i < kCpr4CornerCount; ++i) {
        if (floor_uv[i] < floor_uv[i - 1U]) {
            floor_uv[i] = floor_uv[i - 1U];
            if (open_loop[i] < floor_uv[i]) open_loop[i] = floor_uv[i];
            if (ceiling_uv[i] < floor_uv[i]) ceiling_uv[i] = floor_uv[i];
        }
    }

    uint32_t voltage_source[kCpr4CornerCount] = {};
    uint32_t quotient_source[kCpr4CornerCount] = {};
    bool partial_override[kCpr4CornerCount] = {};
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        voltage_source[i] = i;
        quotient_source[i] = i;
    }

    if (fuses.force_highest_corner != 0U) {
        // cpr3_msm8998_partial_binning_override(): force-highest takes
        // priority over every partial-binning sentinel and keeps each
        // physical corner's frequency.
        for (uint32_t k = 0U; k < kCpr4CornerCount - 1U; ++k) {
            floor_uv[k] = floor_uv[kCpr4CornerCount - 1U];
            open_loop[k] = open_loop[kCpr4CornerCount - 1U];
            ceiling_uv[k] = ceiling_uv[kCpr4CornerCount - 1U];
            voltage_source[k] = kCpr4CornerCount - 1U;
            quotient_source[k] = kCpr4CornerCount - 1U;
            partial_override[k] = false;
        }
    } else {
        // cpr3_msm8998_partial_binning_override(): raw 0xF copies parameters
        // from the next fuse corner and raw 0xE from the first higher safe
        // fuse corner; in both cases safe-corner voltages are applied, while
        // mem-acc is parsed afterwards per physical corner by cpr3_mem_acc_init.
        for (uint32_t i = 0U; i <= 1U; ++i) {
            if (original[i] != 0x0eU && original[i] != 0x0fU) continue;
            uint32_t safe = i + 1U;
            while (safe <= 1U &&
                   (original[safe] == 0x0eU || original[safe] == 0x0fU))
                ++safe;
            const uint32_t target_fuse_corner =
                original[i] == 0x0fU ? i + 1U : safe;
            const uint32_t low = i > 0U ? kCpr4FmaxCornerIndex[i] : 0U;
            const uint32_t high = kCpr4FmaxCornerIndex[i + 1U] - 1U;
            const uint32_t voltage_level = kCpr4FmaxCornerIndex[safe];
            const uint32_t quotient_level =
                kCpr4FmaxCornerIndex[target_fuse_corner];
            for (uint32_t k = low; k <= high; ++k) {
                floor_uv[k] = floor_uv[voltage_level];
                open_loop[k] = open_loop[voltage_level];
                ceiling_uv[k] = ceiling_uv[voltage_level];
                voltage_source[k] = voltage_level;
                quotient_source[k] = quotient_level;
                partial_override[k] = true;
            }
        }
    }

    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        Cpr4OfflineLevel &level = result.level[i];
        level.frequency_hz = kCpr4CornerFrequenciesHz[i];
        level.fuse_corner = cpr4FuseCornerForLevel(i);
        level.voltage_source_level = voltage_source[i];
        level.quotient_source_level = quotient_source[i];
        level.partial_binning_override = partial_override[i];
        level.floor_uv = floor_uv[i];
        level.open_loop_uv = open_loop[i];
        level.ceiling_uv = ceiling_uv[i];
        // cpr3_mem_acc_init() runs after the partial-binning override and
        // therefore applies the per-physical-corner DTB value, not a copied
        // sentinel source.
        level.mem_acc_selector = kCpr4MemAccVoltage[i];
        const uint32_t selector = level.mem_acc_selector;
        uint32_t map_value = 0U;
        if (selector >= 1U && selector <= 2U)
            map_value = kMemAccCornerMap[selector - 1U];
        level.mem_acc_encoded_mask = map_value << kMemAccBitPos;
    }
    const uint32_t initial_index = kInitialGfxCorner - 1U;
    result.initial_gfx_corner = kInitialGfxCorner;
    result.initial_frequency_hz = result.level[initial_index].frequency_hz;
    result.initial_open_loop_uv = result.level[initial_index].open_loop_uv;
    result.initial_mem_acc_mask =
        result.level[initial_index].mem_acc_encoded_mask;
    // This model covers open-loop voltage/floor/ceiling and mem-acc mapping
    // only.  Target quotients, RO scaling, offset-voltage fuses, aging fuses
    // and measured aging are outside this result and must never be inferred
    // as calibrated.
    result.target_quotients_covered = false;
    result.aging_covered = false;
    result.calibration_complete = false;
    result.coverage = Cpr4CalibrationCoverage::OpenLoopVoltageOnly;
    result.status = Cpr4CalibrationStatus::Ok;
    return result;
}

static inline Cpr4OfflineResult computeCpr4Offline(const Cpr4FuseWords &fuses)
{
    return computeCpr4OfflineWithDtbPolicy(fuses,
                                           kCpr4AllowVoltageInterpolation);
}
enum class SupplyBlocker {
    None = 0,
    SpmiBusOwnerMissing,
    Pm8005S1ProviderMissing,
    Cpr4ControllerOwnerMissing,
    Cpr4FuseWordsMissing,
    Cpr4FuseFieldsMissing,
    Cpr4UnsupportedChip,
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
    Cpr4OfflineResult cpr4_offline;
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
    case SupplyBlocker::Cpr4FuseFieldsMissing: return "cpr4-fuse-fields-missing";
    case SupplyBlocker::Cpr4UnsupportedChip: return "cpr4-unsupported-chip";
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
    case SupplyBlocker::Cpr4FuseFieldsMissing:
        return "read limitation row 41 bits 46:47 and force-highest row 100 bit 45 explicitly; missing fields are not zero";
    case SupplyBlocker::Cpr4UnsupportedChip:
        return "fuse limitation value 2 marks this chip unsupported; do not enable CPR or substitute guessed values";
    case SupplyBlocker::Cpr4FuseWordsInvalid:
        return "re-read the five-bit init fuses, three-bit fusing revision, limitation and force-highest fields; do not substitute zeros or guessed words";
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
                                               const Cpr4OfflineResult &offline)
{
    if (!inputs.spmi_bus_owner_ready) return SupplyBlocker::SpmiBusOwnerMissing;
    if (!inputs.pm8005_s1_provider_ready) return SupplyBlocker::Pm8005S1ProviderMissing;
    if (!inputs.cpr4_controller_owner_ready) return SupplyBlocker::Cpr4ControllerOwnerMissing;
    if (!inputs.cpr4_fuses.available) return SupplyBlocker::Cpr4FuseWordsMissing;
    if (!inputs.cpr4_fuses.limitation_present ||
        !inputs.cpr4_fuses.force_highest_corner_present)
        return SupplyBlocker::Cpr4FuseFieldsMissing;
    if (offline.status == Cpr4CalibrationStatus::UnsupportedChip)
        return SupplyBlocker::Cpr4UnsupportedChip;
    if (offline.status != Cpr4CalibrationStatus::Ok)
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
    result.cpr4_offline = computeCpr4Offline(inputs.cpr4_fuses);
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
    result.first_blocker = firstSupplyBlocker(inputs, result.cpr4_offline);
    return result;
}

}  // namespace cheeseburger_gpu_supply
