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
constexpr uint32_t kCpr4RoCount = 16U;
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
// Exact qcom,cpr-target-quotients and qcom,cpr-ro-scaling-factor arrays from
// PVT1 FDT #3.  RO entries are zero for masked/unused ring oscillators.
constexpr uint32_t kCpr4TargetQuotients[kCpr4CornerCount][kCpr4RoCount] = {
    {0U, 0U, 0U, 0U, 331U, 357U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 115U, 0U},
    {0U, 0U, 0U, 0U, 467U, 500U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 199U, 0U},
    {0U, 0U, 0U, 0U, 628U, 665U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 290U, 0U},
    {0U, 0U, 0U, 0U, 762U, 805U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 397U, 0U},
    {0U, 0U, 0U, 0U, 964U, 1013U, 0U, 0U, 0U, 0U, 1143U, 0U, 1138U, 1055U, 0U, 0U},
    {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1306U, 0U, 1289U, 1168U, 0U, 0U},
    {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1468U, 0U, 1429U, 1256U, 0U, 0U},
    {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1627U, 0U, 1578U, 1353U, 0U, 0U},
};
constexpr uint32_t kCpr4RoScalingFactors[kCpr4CornerCount][kCpr4RoCount] = {
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
    {0U, 0U, 0U, 0U, 2377U, 2571U, 0U, 0U, 0U, 0U, 2168U, 0U, 2209U, 1849U, 1997U, 0U},
};
// qcom,cpr-closed-loop-voltage-adjustment has one 8-corner tuple per fuse
// combo.  PVT1 repeats the same tuple for combos 0..7.
constexpr int32_t kCpr4ClosedLoopVoltageAdjustmentByComboUv
    [kCpr4FuseComboCount][kCpr4CornerCount] = {
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
    {90000, 38000, 28000, 8000, 0, 29000, 11000, 0},
};
constexpr uint32_t kCpr4FusedClosedLoopVoltageAdjustmentMap
    [kCpr4CornerCount] = {0U, 0U, 0U, 0U, 1U, 2U, 3U, 4U};
constexpr uint32_t kCpr4AgingRoScalingFactor = 1620U;
constexpr bool kCpr4AgingPolicyAllowed = false;
constexpr bool kCpr4AgingOpenLoopAdjustmentAllowed = true;
constexpr uint32_t kCpr4AgingRefCorner = 8U;
constexpr uint32_t kCpr4AgingRefVoltageUv = 1088000U;
constexpr uint32_t kCpr4AgingMaxAdjustmentUv = 15000U;
constexpr uint32_t kCpr4AgingDerateUnity = 1000U;
constexpr uint32_t kCpr4OffsetVoltageFuseLength = 4U;
constexpr uint32_t kCpr4AgingInitQuotDiffFuseLength = 8U;
constexpr uint32_t kCpr4OffsetVoltageStepUv = 10000U;
constexpr int32_t kCpr4AgingInitQuotDiffScale = 1;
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
    // Every later fuse or runtime input carries an explicit presence bit:
    // missing fields must never silently become driver value 0.
    bool available;
    uint32_t fusing_rev;
    uint32_t init_voltage[kCpr4FuseCornerCount];
    bool limitation_present;
    uint32_t limitation;
    bool force_highest_corner_present;
    uint32_t force_highest_corner;
    bool offset_voltage_present;
    uint32_t offset_voltage[kCpr4FuseCornerCount];
    bool aging_init_quot_diff_present;
    uint32_t aging_init_quot_diff;
    bool aging_measured_quot_diff_present;
    int32_t aging_measured_quot_diff;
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

// cpr3_quot_adjustment() and cpr3_voltage_adjustment() from cpr3-util.c.
// Both multiply magnitudes first and truncate toward zero; the sign is the
// product of the two input signs.  Returning bool makes overflowing inputs a
// rejected offline vector instead of relying on implementation-defined wrap.
static inline bool cpr3QuotAdjustment(int32_t ro_scale, int32_t volt_adjust,
                                      int32_t *out_quot_adjust)
{
    if (out_quot_adjust == nullptr) return false;
    const int64_t ro_mag = ro_scale < 0 ? -static_cast<int64_t>(ro_scale)
                                        : static_cast<int64_t>(ro_scale);
    const int64_t volt_mag = volt_adjust < 0
        ? -static_cast<int64_t>(volt_adjust)
        : static_cast<int64_t>(volt_adjust);
    const uint64_t magnitude =
        (static_cast<uint64_t>(ro_mag) * static_cast<uint64_t>(volt_mag)) /
        1000000ULL;
    if (magnitude > 2147483647ULL) return false;
    const int64_t signed_magnitude = static_cast<int64_t>(magnitude);
    const int64_t value = ((ro_scale < 0) != (volt_adjust < 0))
        ? -signed_magnitude : signed_magnitude;
    if (value < -2147483647LL - 1LL || value > 2147483647LL) return false;
    *out_quot_adjust = static_cast<int32_t>(value);
    return true;
}

static inline bool cpr3VoltageAdjustment(int32_t ro_scale, int32_t quot_adjust,
                                         int32_t *out_volt_adjust)
{
    if (out_volt_adjust == nullptr) return false;
    if (ro_scale == 0) {
        *out_volt_adjust = 0;
        return true;
    }
    const int64_t ro_mag = ro_scale < 0 ? -static_cast<int64_t>(ro_scale)
                                        : static_cast<int64_t>(ro_scale);
    const int64_t quot_mag = quot_adjust < 0
        ? -static_cast<int64_t>(quot_adjust)
        : static_cast<int64_t>(quot_adjust);
    const uint64_t numerator =
        static_cast<uint64_t>(quot_mag) * 1000000ULL;
    const uint64_t magnitude =
        numerator / static_cast<uint64_t>(ro_mag);
    if (magnitude > 2147483647ULL) return false;
    const int64_t signed_magnitude = static_cast<int64_t>(magnitude);
    const int64_t value = ((ro_scale < 0) != (quot_adjust < 0))
        ? -signed_magnitude : signed_magnitude;
    if (value < -2147483647LL - 1LL || value > 2147483647LL) return false;
    *out_volt_adjust = static_cast<int32_t>(value);
    return true;
}

static inline int32_t cpr3RoundUpSigned(int32_t value, uint32_t step)
{
    if (step == 0U) return value;
    const int64_t step_signed = static_cast<int64_t>(step);
    return static_cast<int32_t>((static_cast<int64_t>(value) +
                                 step_signed - 1LL) / step_signed *
                                step_signed);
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
    OpenLoopAndTargetQuotients,
    Complete,
};

static inline const char *cpr4CalibrationCoverageName(
    Cpr4CalibrationCoverage coverage)
{
    switch (coverage) {
    case Cpr4CalibrationCoverage::MissingFields: return "missing-fields";
    case Cpr4CalibrationCoverage::OpenLoopVoltageOnly:
        return "open-loop-voltage-only";
    case Cpr4CalibrationCoverage::OpenLoopAndTargetQuotients:
        return "open-loop-and-target-quotients";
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
    bool offset_voltage_fuses_present;
    int32_t offset_voltage_uv[kCpr4FuseCornerCount];
    int32_t fused_closed_loop_adjustment_by_corner_uv[kCpr4CornerCount];
    uint32_t target_quotients_dt_adjusted[kCpr4CornerCount][kCpr4RoCount];
    uint32_t target_quotients[kCpr4CornerCount][kCpr4RoCount];
    bool aging_policy_present;
    bool aging_allowed;
    bool aging_open_loop_adjustment_allowed;
    bool aging_init_quot_diff_present;
    int32_t aging_init_quot_diff;
    bool aging_measured_quot_diff_present;
    int32_t aging_measured_quot_diff;
    int32_t aging_adjustment_uv;
    int32_t aging_open_loop_adjustment_uv;
    bool target_quotients_covered;
    bool aging_covered;
    bool calibration_complete;
};

static inline bool cpr3AddQuotientAdjustment(uint32_t *target_quot,
                                               int32_t ro_scale,
                                               int32_t volt_adjust_uv)
{
    if (target_quot == nullptr) return false;
    if (*target_quot == 0U) return true;
    int32_t adjustment = 0;
    if (!cpr3QuotAdjustment(ro_scale, volt_adjust_uv, &adjustment)) return false;
    const int64_t updated = static_cast<int64_t>(*target_quot) + adjustment;
    if (updated < 0 || updated > 0xffffffffLL) return false;
    *target_quot = static_cast<uint32_t>(updated);
    return true;
}

static inline void cpr3EnforceIncreasingQuotients(
    uint32_t target_quot[kCpr4CornerCount][kCpr4RoCount])
{
    for (uint32_t i = 1U; i < kCpr4CornerCount; ++i) {
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
            if (target_quot[i][j] != 0U &&
                target_quot[i][j] < target_quot[i - 1U][j]) {
                target_quot[i][j] = target_quot[i - 1U][j];
            }
        }
    }
}

static inline void cpr3EnforceDecreasingQuotients(
    uint32_t target_quot[kCpr4CornerCount][kCpr4RoCount])
{
    for (int32_t i = static_cast<int32_t>(kCpr4CornerCount) - 2; i >= 0; --i) {
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
            const uint32_t index = static_cast<uint32_t>(i);
            if (target_quot[index + 1U][j] != 0U &&
                target_quot[index][j] > target_quot[index + 1U][j]) {
                target_quot[index][j] = target_quot[index + 1U][j];
            }
        }
    }
}

// Offline transcription of the pinned MSM8998 CPR4-v2 path:
//   cpr3_parse_common_corner_data(),
//   cpr3_adjust_target_quotients(),
//   cpr3_msm8996_mmss_calculate_open_loop_voltages(),
//   cpr3_limit_open_loop_voltages(),
//   cpr3_open_loop_voltage_as_ceiling(),
//   cpr3_limit_floor_voltages(),
//   cpr3_msm8998_partial_binning_override(), and
//   cpr3_regulator_readjust_volt_and_quot() for a supplied aging sample.
//
// Target quotients, RO scaling, explicit closed-loop adjustment, fused offset
// mapping and whether aging is allowed all come from the pinned PVT1 DTB and
// LineageOS 9932c9e3.  Missing offset fuses or an enabled aging policy without
// both its fuse and measurement remain explicitly incomplete.  This function
// consumes only synthetic or previously captured inputs and is not a hardware
// read, a controller programming request or a write permit.
static inline Cpr4OfflineResult computeCpr4OfflineWithPolicy(
    const Cpr4FuseWords &fuses,
    bool dt_allow_voltage_interpolation,
    bool dt_aging_allowed)
{
    Cpr4OfflineResult result = {};
    result.status = Cpr4CalibrationStatus::FuseWordsMissing;
    result.coverage = Cpr4CalibrationCoverage::MissingFields;
    result.fuse_combo = 0xffffffffU;
    result.dt_allow_voltage_interpolation = dt_allow_voltage_interpolation;
    result.aging_policy_present = true;
    result.aging_allowed = dt_aging_allowed;
    result.aging_open_loop_adjustment_allowed =
        kCpr4AgingOpenLoopAdjustmentAllowed;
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
    uint32_t absolute_ceiling_uv[kCpr4CornerCount] = {};
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        floor_uv[i] = cpr3RoundUpVoltage(kCpr4VoltageFloorUv[i],
                                         kCpr4VoltageStepUv);
        absolute_ceiling_uv[i] = cpr3RoundUpVoltage(
            kCpr4VoltageCeilingByComboUv[result.fuse_combo][i],
            kCpr4VoltageStepUv);
        ceiling_uv[i] = absolute_ceiling_uv[i];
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
        for (uint32_t k = 0U; k < kCpr4CornerCount - 1U; ++k) {
            floor_uv[k] = floor_uv[kCpr4CornerCount - 1U];
            open_loop[k] = open_loop[kCpr4CornerCount - 1U];
            ceiling_uv[k] = ceiling_uv[kCpr4CornerCount - 1U];
            voltage_source[k] = kCpr4CornerCount - 1U;
            quotient_source[k] = kCpr4CornerCount - 1U;
            partial_override[k] = false;
        }
    } else {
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

    // Target quotients are parsed before open-loop selection and adjusted by
    // the explicit DT voltage adjustment selected for this fuse combo, then by
    // the fused offset map when all four 4-bit offset fuses are present.
    uint32_t quotients_dt_pre[kCpr4CornerCount][kCpr4RoCount] = {};
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j)
            quotients_dt_pre[i][j] = kCpr4TargetQuotients[i][j];
        const int32_t voltage_adjust =
            kCpr4ClosedLoopVoltageAdjustmentByComboUv[result.fuse_combo][i];
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
            if (!cpr3AddQuotientAdjustment(
                    &quotients_dt_pre[i][j],
                    static_cast<int32_t>(kCpr4RoScalingFactors[i][j]),
                    voltage_adjust)) {
                result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                return result;
            }
        }
    }
    cpr3EnforceIncreasingQuotients(quotients_dt_pre);

    uint32_t quotients_fused_pre[kCpr4CornerCount][kCpr4RoCount] = {};
    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i)
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j)
            quotients_fused_pre[i][j] = quotients_dt_pre[i][j];

    result.offset_voltage_fuses_present = fuses.offset_voltage_present;
    if (fuses.offset_voltage_present) {
        int32_t fuse_offset_uv[kCpr4FuseCornerCount] = {};
        for (uint32_t i = 0U; i < kCpr4FuseCornerCount; ++i) {
            if (fuses.offset_voltage[i] >=
                (1U << kCpr4OffsetVoltageFuseLength)) {
                result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                return result;
            }
            int32_t converted = 0;
            if (!cpr3ConvertOpenLoopVoltageFuse(
                    0, static_cast<int32_t>(kCpr4OffsetVoltageStepUv),
                    fuses.offset_voltage[i], kCpr4OffsetVoltageFuseLength,
                    &converted)) {
                result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                return result;
            }
            fuse_offset_uv[i] = converted;
            result.offset_voltage_uv[i] = converted;
        }
        bool any_positive = false;
        for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
            const uint32_t mapped =
                kCpr4FusedClosedLoopVoltageAdjustmentMap[i];
            int32_t adjustment = 0;
            if (mapped != 0U) {
                if (mapped > kCpr4FuseCornerCount) {
                    result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                    return result;
                }
                adjustment = fuse_offset_uv[mapped - 1U];
            }
            result.fused_closed_loop_adjustment_by_corner_uv[i] = adjustment;
            if (adjustment > 0) any_positive = true;
            for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
                if (!cpr3AddQuotientAdjustment(
                        &quotients_fused_pre[i][j],
                        static_cast<int32_t>(kCpr4RoScalingFactors[i][j]),
                        adjustment)) {
                    result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                    return result;
                }
            }
        }
        if (any_positive)
            cpr3EnforceIncreasingQuotients(quotients_fused_pre);
        else
            cpr3EnforceDecreasingQuotients(quotients_fused_pre);
    }

    for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
        const uint32_t source = quotient_source[i];
        for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
            result.target_quotients_dt_adjusted[i][j] =
                quotients_dt_pre[source][j];
            result.target_quotients[i][j] =
                fuses.offset_voltage_present ? quotients_fused_pre[source][j]
                                             : quotients_dt_pre[source][j];
        }
    }

    // Aging policy.  PVT1 explicitly disables aging, so no aging fuse or
    // runtime measurement is required for this policy.  Supplied fields are
    // still decoded and recorded; if a future/synthetic policy enables aging,
    // both the init-quotient-difference fuse and measured quotient difference
    // are required before the aging term is accepted.
    bool aging_init_ok = false;
    bool aging_measured_ok = false;
    if (fuses.aging_init_quot_diff_present) {
        if (fuses.aging_init_quot_diff >=
            (1U << kCpr4AgingInitQuotDiffFuseLength)) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        int32_t converted = 0;
        if (!cpr3ConvertOpenLoopVoltageFuse(
                0, kCpr4AgingInitQuotDiffScale,
                fuses.aging_init_quot_diff,
                kCpr4AgingInitQuotDiffFuseLength, &converted)) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        result.aging_init_quot_diff_present = true;
        result.aging_init_quot_diff = converted;
        aging_init_ok = true;
    }
    if (fuses.aging_measured_quot_diff_present) {
        result.aging_measured_quot_diff_present = true;
        result.aging_measured_quot_diff = fuses.aging_measured_quot_diff;
        aging_measured_ok = true;
    }

    result.aging_covered = !dt_aging_allowed;
    if (dt_aging_allowed && aging_init_ok && aging_measured_ok) {
        const int64_t quotient_delta =
            static_cast<int64_t>(result.aging_measured_quot_diff) -
            static_cast<int64_t>(result.aging_init_quot_diff);
        if (quotient_delta < -2147483647LL - 1LL ||
            quotient_delta > 2147483647LL) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        int32_t aging_voltage = 0;
        if (!cpr3VoltageAdjustment(
                static_cast<int32_t>(kCpr4AgingRoScalingFactor),
                static_cast<int32_t>(quotient_delta), &aging_voltage)) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        int64_t derived_voltage =
            (static_cast<int64_t>(aging_voltage) *
             static_cast<int64_t>(kCpr4AgingDerateUnity)) / 1000LL;
        if (derived_voltage > static_cast<int64_t>(kCpr4AgingMaxAdjustmentUv))
            derived_voltage = kCpr4AgingMaxAdjustmentUv;
        if (derived_voltage < -2147483647LL - 1LL ||
            derived_voltage > 2147483647LL) {
            result.status = Cpr4CalibrationStatus::InvalidFuseValue;
            return result;
        }
        const int32_t applied_voltage = static_cast<int32_t>(derived_voltage);
        result.aging_adjustment_uv = applied_voltage;
        const int32_t rounded_open_loop = kCpr4AgingOpenLoopAdjustmentAllowed
            ? cpr3RoundUpSigned(applied_voltage, kCpr4VoltageStepUv) : 0;
        result.aging_open_loop_adjustment_uv = rounded_open_loop;
        for (uint32_t i = 0U; i < kCpr4CornerCount; ++i) {
            const uint32_t ro_source = quotient_source[i];
            for (uint32_t j = 0U; j < kCpr4RoCount; ++j) {
                if (!cpr3AddQuotientAdjustment(
                        &result.target_quotients[i][j],
                        static_cast<int32_t>(kCpr4RoScalingFactors[ro_source][j]),
                        applied_voltage)) {
                    result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                    return result;
                }
            }
            const int64_t absolute_ceiling =
                absolute_ceiling_uv[voltage_source[i]];
            int64_t aged_ceiling = static_cast<int64_t>(ceiling_uv[i]) +
                rounded_open_loop;
            if (aged_ceiling > absolute_ceiling)
                aged_ceiling = absolute_ceiling;
            int64_t aged_floor = static_cast<int64_t>(floor_uv[i]) +
                rounded_open_loop;
            if (aged_floor > aged_ceiling) aged_floor = aged_ceiling;
            int64_t aged_open_loop = static_cast<int64_t>(open_loop[i]) +
                rounded_open_loop;
            if (aged_open_loop > aged_ceiling)
                aged_open_loop = aged_ceiling;
            if (aged_ceiling < 0 || aged_floor < 0 || aged_open_loop < 0 ||
                aged_ceiling > 0xffffffffLL || aged_floor > 0xffffffffLL ||
                aged_open_loop > 0xffffffffLL) {
                result.status = Cpr4CalibrationStatus::InvalidFuseValue;
                return result;
            }
            ceiling_uv[i] = static_cast<uint32_t>(aged_ceiling);
            floor_uv[i] = static_cast<uint32_t>(aged_floor);
            open_loop[i] = static_cast<uint32_t>(aged_open_loop);
        }
        result.aging_covered = true;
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

    result.target_quotients_covered =
        fuses.offset_voltage_present && result.aging_covered;
    result.calibration_complete = false;
    result.coverage = result.target_quotients_covered
        ? Cpr4CalibrationCoverage::OpenLoopAndTargetQuotients
        : Cpr4CalibrationCoverage::OpenLoopVoltageOnly;
    result.status = Cpr4CalibrationStatus::Ok;
    return result;
}

static inline Cpr4OfflineResult computeCpr4OfflineWithDtbPolicy(
    const Cpr4FuseWords &fuses, bool dt_allow_voltage_interpolation)
{
    return computeCpr4OfflineWithPolicy(fuses,
                                        dt_allow_voltage_interpolation,
                                        kCpr4AgingPolicyAllowed);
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
