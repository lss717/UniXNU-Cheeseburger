// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.4: pure model for the PM8005 S1 QPNP FTSMPS2 read-only snapshot.
// This header performs no MMIO, SPMI, PMIC or RPM operation.  The kernel
// adapter supplies only values read through the existing shared PMIC lock and
// its dedicated observer lane.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "CheeseburgerGpuA2B3Core.h"

namespace cheeseburger_gpu_a2b4 {

using cheeseburger_gpu_a2b3::ApidMapRecord;
using cheeseburger_gpu_a2b3::IdentityObservation;
using cheeseburger_gpu_a2b3::MappingResult;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_a2b3::readOutcomeName;

// qpnp-regulator.c / msm8998 PVT1 PM8005 S1 identity and COMMON2 registers.
// Only these observer-visible registers are in the A2b.4 read whitelist.
constexpr uint8_t kFts426Type = 0x1cU;
constexpr uint8_t kFts426Subtype = 0x0aU;
constexpr uint8_t kPm8005VoltageLsb = 0x40U;
constexpr uint8_t kPm8005VoltageMsb = 0x41U;
constexpr uint8_t kPm8005Mode = 0x45U;
constexpr uint8_t kPm8005Enable = 0x46U;
constexpr uint8_t kPm8005StepCtrl = 0x61U;
constexpr uint8_t kPm8005UpperLimitLsb = 0x68U;
constexpr uint8_t kPm8005UpperLimitMsb = 0x69U;

constexpr uint32_t kFtsmps426MinSetPointUv = 320000U;
constexpr uint32_t kFtsmps426MaxSetPointUv = 1352000U;
constexpr uint32_t kFtsmps426StepUv = 4000U;
constexpr uint32_t kPm8005Pvt1MinUv = 516000U;
constexpr uint32_t kPm8005Pvt1MaxUv = 1088000U;
constexpr uint8_t kQpnpCommon2ModeMask = 0x07U;
constexpr uint8_t kQpnpCommon2EnableMask = 0x80U;
constexpr uint8_t kFtsmps2StepCtrlDelayMask = 0x03U;
constexpr uint32_t kFtsmps2ClockRateKhz = 4800U;
constexpr uint32_t kFtsmps2StepDelay = 2U;
constexpr uint32_t kFtsmps2StepMarginNum = 10U;
constexpr uint32_t kFtsmps2StepMarginDen = 11U;

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled,
    ConflictW1,
    ConflictA1,
    ConflictA2A,
    ConflictA2A1,
    ConflictA2A2,
    ConflictA2A3,
    ConflictA2B,
    ConflictA2B3,
};

struct GateInputs {
    bool requested_present;
    uint32_t requested_value;
    bool w1_present;
    uint32_t w1_value;
    bool a1_present;
    uint32_t a1_value;
    bool a2a_present;
    uint32_t a2a_value;
    bool a2a1_present;
    uint32_t a2a1_value;
    bool a2a2_present;
    uint32_t a2a2_value;
    bool a2a3_present;
    uint32_t a2a3_value;
    bool a2b_present;
    uint32_t a2b_value;
    bool a2b3_present;
    uint32_t a2b3_value;
};

static inline GateDecision a2b4Gate(const GateInputs &inputs)
{
    if (!inputs.requested_present || inputs.requested_value != 1U)
        return GateDecision::Disabled;
    if (inputs.w1_present && inputs.w1_value != 0U)
        return GateDecision::ConflictW1;
    if (inputs.a1_present && inputs.a1_value == 1U)
        return GateDecision::ConflictA1;
    if (inputs.a2a_present && inputs.a2a_value == 1U)
        return GateDecision::ConflictA2A;
    if (inputs.a2a1_present && inputs.a2a1_value == 1U)
        return GateDecision::ConflictA2A1;
    if (inputs.a2a2_present && inputs.a2a2_value == 1U)
        return GateDecision::ConflictA2A2;
    if (inputs.a2a3_present && inputs.a2a3_value == 1U)
        return GateDecision::ConflictA2A3;
    if (inputs.a2b_present && inputs.a2b_value == 1U)
        return GateDecision::ConflictA2B;
    if (inputs.a2b3_present && inputs.a2b3_value == 1U)
        return GateDecision::ConflictA2B3;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::Disabled: return "disabled";
    case GateDecision::Enabled: return "enabled";
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::ConflictA2A: return "a2a-conflict";
    case GateDecision::ConflictA2A1: return "a2a1-conflict";
    case GateDecision::ConflictA2A2: return "a2a2-conflict";
    case GateDecision::ConflictA2A3: return "a2a3-conflict";
    case GateDecision::ConflictA2B: return "a2b-conflict";
    case GateDecision::ConflictA2B3: return "a2b3-conflict";
    default: return "invalid";
    }
}

static inline const char *precheckReason(GateDecision gate, bool log_enabled,
                                         bool board_ok, uint32_t arb_version)
{
    if (gate == GateDecision::Disabled) return "disabled";
    if (gate != GateDecision::Enabled) return gateDecisionReason(gate);
    if (!log_enabled) return "log-policy";
    if (!board_ok) return "wrong-board";
    if (!cheeseburger_gpu_a2b3::spmiArbIsV3(arb_version)) return "arb-version";
    return "ok";
}

enum class IdentityMatchStatus : uint8_t {
    NotRun = 0,
    Ok,
    TypeTimeout,
    TypeFailed,
    SubtypeTimeout,
    SubtypeFailed,
    SubtypeNotRun,
    WrongType,
    WrongSubtype,
};

static inline const char *identityMatchStatusName(IdentityMatchStatus status)
{
    switch (status) {
    case IdentityMatchStatus::NotRun: return "not-run";
    case IdentityMatchStatus::Ok: return "ok";
    case IdentityMatchStatus::TypeTimeout: return "type-timeout";
    case IdentityMatchStatus::TypeFailed: return "type-failed";
    case IdentityMatchStatus::SubtypeTimeout: return "subtype-timeout";
    case IdentityMatchStatus::SubtypeFailed: return "subtype-failed";
    case IdentityMatchStatus::SubtypeNotRun: return "subtype-not-run";
    case IdentityMatchStatus::WrongType: return "wrong-type";
    case IdentityMatchStatus::WrongSubtype: return "wrong-subtype";
    default: return "invalid";
    }
}

// Unlike A2b.3's identityStatus(), A2b.4 requires both values to match the
// PM8005 S1 FTS426/FTSMPS2 pair before any configuration register is read.
static inline IdentityMatchStatus fts426IdentityStatus(
    const IdentityObservation &identity)
{
    if (identity.type_read == ReadOutcome::NotAttempted)
        return IdentityMatchStatus::NotRun;
    if (identity.type_read == ReadOutcome::Timeout)
        return IdentityMatchStatus::TypeTimeout;
    if (identity.type_read != ReadOutcome::Ok)
        return IdentityMatchStatus::TypeFailed;
    if (identity.type_value != kFts426Type)
        return IdentityMatchStatus::WrongType;
    if (identity.subtype_read == ReadOutcome::NotAttempted)
        return IdentityMatchStatus::SubtypeNotRun;
    if (identity.subtype_read == ReadOutcome::Timeout)
        return IdentityMatchStatus::SubtypeTimeout;
    if (identity.subtype_read != ReadOutcome::Ok)
        return IdentityMatchStatus::SubtypeFailed;
    if (identity.subtype_value != kFts426Subtype)
        return IdentityMatchStatus::WrongSubtype;
    return IdentityMatchStatus::Ok;
}

struct Pm8005ConfigObservation {
    ReadOutcome voltage_read;
    uint8_t voltage_lsb;
    uint8_t voltage_msb;
    ReadOutcome mode_read;
    uint8_t mode_raw;
    ReadOutcome enable_read;
    uint8_t enable_raw;
    ReadOutcome upper_limit_read;
    uint8_t upper_limit_lsb;
    uint8_t upper_limit_msb;
    ReadOutcome step_read;
    uint8_t step_raw;
};

static inline uint32_t configObserverCommandWrites(
    const Pm8005ConfigObservation &observation)
{
    uint32_t writes = 0U;
    if (observation.voltage_read != ReadOutcome::NotAttempted) ++writes;
    if (observation.mode_read != ReadOutcome::NotAttempted) ++writes;
    if (observation.enable_read != ReadOutcome::NotAttempted) ++writes;
    if (observation.upper_limit_read != ReadOutcome::NotAttempted) ++writes;
    if (observation.step_read != ReadOutcome::NotAttempted) ++writes;
    return writes;
}

static inline uint32_t totalObserverCommandWrites(
    const IdentityObservation &identity,
    const Pm8005ConfigObservation &observation)
{
    return cheeseburger_gpu_a2b3::observerCommandWrites(identity) +
           configObserverCommandWrites(observation);
}

// Observer commands are AP MMIO writes to the SPMI arbiter; this probe has no
// PMIC peripheral write path whatsoever.
static inline uint32_t pmicPeripheralWrites(const IdentityObservation &,
                                            const Pm8005ConfigObservation &)
{
    return 0U;
}

struct Pm8005VoltageDecode {
    uint16_t raw;
    uint32_t uv;
    bool step_aligned;
    bool hardware_range_ok;
    bool board_range_ok;
};

static inline uint16_t littleEndian16(uint8_t lsb, uint8_t msb)
{
    return static_cast<uint16_t>(static_cast<uint16_t>(lsb) |
                                 (static_cast<uint16_t>(msb) << 8U));
}

static inline Pm8005VoltageDecode decodePm8005Voltage(uint8_t lsb, uint8_t msb)
{
    Pm8005VoltageDecode decode = {};
    decode.raw = littleEndian16(lsb, msb);
    // COMMON2 voltage registers are little-endian millivolts.  The FTS426
    // set-point range is 320000..1352000 uV in 4000 uV steps.
    decode.uv = static_cast<uint32_t>(decode.raw) * 1000U;
    decode.step_aligned = (decode.uv % kFtsmps426StepUv) == 0U;
    decode.hardware_range_ok =
        decode.uv >= kFtsmps426MinSetPointUv &&
        decode.uv <= kFtsmps426MaxSetPointUv;
    decode.board_range_ok =
        decode.uv >= kPm8005Pvt1MinUv && decode.uv <= kPm8005Pvt1MaxUv;
    return decode;
}

struct Pm8005ModeDecode {
    uint8_t raw;
    uint8_t code;
    bool valid;
    const char *name;
};

static inline const char *fts426ModeName(uint8_t code)
{
    switch (code) {
    case 3U: return "bypass";
    case 4U: return "retention";
    case 5U: return "lpm";
    case 6U: return "auto";
    case 7U: return "hpm";
    default: return "invalid";
    }
}

static inline Pm8005ModeDecode decodePm8005Mode(uint8_t raw)
{
    Pm8005ModeDecode decode = {};
    decode.raw = raw;
    decode.code = static_cast<uint8_t>(raw & kQpnpCommon2ModeMask);
    decode.valid = (raw & ~kQpnpCommon2ModeMask) == 0U &&
                   decode.code >= 3U && decode.code <= 7U;
    decode.name = decode.valid ? fts426ModeName(decode.code) : "invalid";
    return decode;
}

struct Pm8005EnableDecode {
    uint8_t raw;
    bool software_enabled;
};

static inline Pm8005EnableDecode decodePm8005Enable(uint8_t raw)
{
    Pm8005EnableDecode decode = {};
    decode.raw = raw;
    decode.software_enabled = (raw & kQpnpCommon2EnableMask) != 0U;
    return decode;
}

struct Pm8005StepDecode {
    uint8_t raw;
    uint8_t delay_code;
    uint8_t reserved_bits;
    uint32_t delay_scale;
    uint32_t slew_uv_per_us;
};

static inline uint32_t ftsmps2SlewUvPerUs(uint8_t raw, uint32_t step_uv)
{
    const uint32_t delay = static_cast<uint32_t>(raw & kFtsmps2StepCtrlDelayMask);
    uint64_t slew = static_cast<uint64_t>(kFtsmps2ClockRateKhz) * step_uv;
    slew /= static_cast<uint64_t>(1000U * (kFtsmps2StepDelay << delay));
    slew = (slew * kFtsmps2StepMarginNum) / kFtsmps2StepMarginDen;
    if (slew == 0U) slew = 1U;
    return static_cast<uint32_t>(slew);
}

static inline Pm8005StepDecode decodePm8005Step(uint8_t raw)
{
    Pm8005StepDecode decode = {};
    decode.raw = raw;
    decode.delay_code = static_cast<uint8_t>(raw & kFtsmps2StepCtrlDelayMask);
    decode.reserved_bits = static_cast<uint8_t>(raw & ~kFtsmps2StepCtrlDelayMask);
    decode.delay_scale = kFtsmps2StepDelay << decode.delay_code;
    decode.slew_uv_per_us = ftsmps2SlewUvPerUs(raw, kFtsmps426StepUv);
    return decode;
}

enum class ConfigStatus : uint8_t {
    NotRun = 0,
    ReadTimeout,
    ReadFailed,
    InvalidVoltageStep,
    VoltageOutOfHardwareRange,
    VoltageOutOfBoardRange,
    InvalidMode,
    UpperLimitOutOfHardwareRange,
    LimitsInconsistent,
    UpperLimitBelowBoardMax,
    Disabled,
    Ok,
};

struct Pm8005ConfigReport {
    ConfigStatus status;
    Pm8005VoltageDecode voltage;
    Pm8005ModeDecode mode;
    Pm8005EnableDecode enable;
    Pm8005VoltageDecode upper_limit;
    Pm8005StepDecode step;
    bool mandatory_reads_ok;
    bool set_in_board;
    bool set_le_uls;
    bool uls_covers_board;
    bool hardware_config_valid;
    bool board_config_compatible;
    bool software_enabled;
    bool step_read_ok;
};

static inline const char *configStatusName(ConfigStatus status)
{
    switch (status) {
    case ConfigStatus::NotRun: return "not-run";
    case ConfigStatus::ReadTimeout: return "read-timeout";
    case ConfigStatus::ReadFailed: return "read-failed";
    case ConfigStatus::InvalidVoltageStep: return "voltage-step";
    case ConfigStatus::VoltageOutOfHardwareRange: return "voltage-hw-range";
    case ConfigStatus::VoltageOutOfBoardRange: return "voltage-board-range";
    case ConfigStatus::InvalidMode: return "invalid-mode";
    case ConfigStatus::UpperLimitOutOfHardwareRange:
        return "upper-limit-hw-range";
    case ConfigStatus::LimitsInconsistent: return "limits-inconsistent";
    case ConfigStatus::UpperLimitBelowBoardMax:
        return "upper-limit-below-board-max";
    case ConfigStatus::Disabled: return "disabled";
    case ConfigStatus::Ok: return "ok";
    default: return "invalid";
    }
}

static inline Pm8005ConfigReport evaluatePm8005Config(
    const Pm8005ConfigObservation &observation)
{
    Pm8005ConfigReport report = {};
    report.status = ConfigStatus::NotRun;

    const bool attempted_timeout =
        observation.voltage_read == ReadOutcome::Timeout ||
        observation.mode_read == ReadOutcome::Timeout ||
        observation.enable_read == ReadOutcome::Timeout ||
        observation.upper_limit_read == ReadOutcome::Timeout;
    const bool attempted_failed =
        observation.voltage_read == ReadOutcome::Failed ||
        observation.mode_read == ReadOutcome::Failed ||
        observation.enable_read == ReadOutcome::Failed ||
        observation.upper_limit_read == ReadOutcome::Failed;
    if (attempted_timeout) {
        report.status = ConfigStatus::ReadTimeout;
        return report;
    }
    if (attempted_failed) {
        report.status = ConfigStatus::ReadFailed;
        return report;
    }
    if (observation.voltage_read != ReadOutcome::Ok ||
        observation.mode_read != ReadOutcome::Ok ||
        observation.enable_read != ReadOutcome::Ok ||
        observation.upper_limit_read != ReadOutcome::Ok) {
        return report;
    }

    report.mandatory_reads_ok = true;
    report.voltage = decodePm8005Voltage(observation.voltage_lsb,
                                         observation.voltage_msb);
    report.mode = decodePm8005Mode(observation.mode_raw);
    report.enable = decodePm8005Enable(observation.enable_raw);
    report.upper_limit = decodePm8005Voltage(observation.upper_limit_lsb,
                                             observation.upper_limit_msb);
    if (observation.step_read == ReadOutcome::Ok) {
        report.step = decodePm8005Step(observation.step_raw);
        report.step_read_ok = true;
    }
    report.software_enabled = report.enable.software_enabled;
    report.set_in_board = report.voltage.board_range_ok;
    report.set_le_uls = report.voltage.uv <= report.upper_limit.uv;
    report.uls_covers_board =
        report.upper_limit.uv >= kPm8005Pvt1MaxUv;
    report.hardware_config_valid =
        report.voltage.step_aligned && report.voltage.hardware_range_ok &&
        report.mode.valid && report.upper_limit.hardware_range_ok &&
        report.set_le_uls;
    report.board_config_compatible =
        report.hardware_config_valid && report.set_in_board &&
        report.uls_covers_board;

    if (!report.voltage.step_aligned) {
        report.status = ConfigStatus::InvalidVoltageStep;
    } else if (!report.voltage.hardware_range_ok) {
        report.status = ConfigStatus::VoltageOutOfHardwareRange;
    } else if (!report.set_in_board) {
        report.status = ConfigStatus::VoltageOutOfBoardRange;
    } else if (!report.mode.valid) {
        report.status = ConfigStatus::InvalidMode;
    } else if (!report.upper_limit.hardware_range_ok) {
        report.status = ConfigStatus::UpperLimitOutOfHardwareRange;
    } else if (!report.set_le_uls) {
        report.status = ConfigStatus::LimitsInconsistent;
    } else if (!report.uls_covers_board) {
        report.status = ConfigStatus::UpperLimitBelowBoardMax;
    } else if (!report.software_enabled) {
        report.status = ConfigStatus::Disabled;
    } else {
        report.status = ConfigStatus::Ok;
    }
    return report;
}
}  // namespace cheeseburger_gpu_a2b4