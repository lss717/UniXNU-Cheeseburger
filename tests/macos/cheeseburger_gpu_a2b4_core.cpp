// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2B4Core.h"

#include <cassert>
#include <cstring>

using namespace cheeseburger_gpu_a2b4;

static IdentityObservation goodIdentity()
{
    IdentityObservation id = {};
    id.type_read = ReadOutcome::Ok;
    id.type_value = kFts426Type;
    id.subtype_read = ReadOutcome::Ok;
    id.subtype_value = kFts426Subtype;
    return id;
}

static Pm8005ConfigObservation goodConfig()
{
    Pm8005ConfigObservation c = {};
    c.voltage_read = ReadOutcome::Ok;
    c.voltage_lsb = 0x38U;  // 0x0238 mV = 568000 uV
    c.voltage_msb = 0x02U;
    c.mode_read = ReadOutcome::Ok;
    c.mode_raw = 0x06U;
    c.enable_read = ReadOutcome::Ok;
    c.enable_raw = 0x80U;
    c.upper_limit_read = ReadOutcome::Ok;
    c.upper_limit_lsb = 0x60U;  // 0x0460 mV = 1120000 uV
    c.upper_limit_msb = 0x04U;
    c.step_read = ReadOutcome::Ok;
    c.step_raw = 0x02U;
    return c;
}

int main()
{
    static_assert(kFts426Type == 0x1cU && kFts426Subtype == 0x0aU,
                  "PM8005 S1 FTS426 identity mismatch");
    assert(kPm8005VoltageLsb == 0x40U && kPm8005VoltageMsb == 0x41U);
    assert(kPm8005Mode == 0x45U && kPm8005Enable == 0x46U);
    assert(kPm8005StepCtrl == 0x61U && kPm8005UpperLimitLsb == 0x68U &&
           kPm8005UpperLimitMsb == 0x69U);
    assert(kFtsmps426StepUv == 4000U);
    assert(kFtsmps426MinSetPointUv == 320000U &&
           kFtsmps426MaxSetPointUv == 1352000U);
    assert(kPm8005Pvt1MinUv == 516000U && kPm8005Pvt1MaxUv == 1088000U);

    // Default-off gate and mutual exclusion with w1 and every prior GPU probe.
    GateInputs gate = {};
    assert(a2b4Gate(gate) == GateDecision::Disabled);
    gate.requested_present = true;
    gate.requested_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::Enabled);
    gate.w1_present = true;
    gate.w1_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictW1);
    gate.w1_value = 0U;
    assert(a2b4Gate(gate) == GateDecision::Enabled);
    gate.a1_present = true; gate.a1_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA1);
    gate.a1_value = 0U;
    gate.a2a_present = true; gate.a2a_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA2A);
    gate.a2a_value = 0U;
    gate.a2a1_present = true; gate.a2a1_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA2A1);
    gate.a2a1_value = 0U;
    gate.a2a2_present = true; gate.a2a2_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA2A2);
    gate.a2a2_value = 0U;
    gate.a2a3_present = true; gate.a2a3_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA2A3);
    gate.a2a3_value = 0U;
    gate.a2b_present = true; gate.a2b_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA2B);
    gate.a2b_value = 0U;
    gate.a2b3_present = true; gate.a2b3_value = 1U;
    assert(a2b4Gate(gate) == GateDecision::ConflictA2B3);
    gate.a2b3_value = 0U;
    assert(a2b4Gate(gate) == GateDecision::Enabled);

    assert(std::strcmp(precheckReason(GateDecision::Enabled, false, true,
                                      0x30000000U), "log-policy") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, false,
                                      0x30000000U), "wrong-board") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, true,
                                      0x40000000U), "arb-version") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, true,
                                      0x30000000U), "ok") == 0);

    // Both identity values must match before configuration is eligible.
    IdentityObservation id = goodIdentity();
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::Ok);
    id.subtype_value = 0x08U;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::WrongSubtype);
    id = goodIdentity();
    id.type_value = 0x03U;
    id.subtype_read = ReadOutcome::NotAttempted;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::WrongType);
    id = goodIdentity();
    id.type_read = ReadOutcome::Timeout;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::TypeTimeout);
    id = goodIdentity();
    id.type_read = ReadOutcome::Failed;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::TypeFailed);
    id = goodIdentity();
    id.subtype_read = ReadOutcome::Timeout;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::SubtypeTimeout);
    id = goodIdentity();
    id.subtype_read = ReadOutcome::Failed;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::SubtypeFailed);
    id = goodIdentity();
    id.subtype_read = ReadOutcome::NotAttempted;
    assert(fts426IdentityStatus(id) == IdentityMatchStatus::SubtypeNotRun);

    // COMMON2 voltage is little-endian millivolts.  4 mV alignment, hardware
    // set-point range, and PVT1 S1 range are separate predicates.
    Pm8005VoltageDecode v = decodePm8005Voltage(0x38U, 0x02U);
    assert(v.raw == 0x0238U && v.uv == 568000U && v.step_aligned &&
           v.hardware_range_ok && v.board_range_ok);
    v = decodePm8005Voltage(0x02U, 0x38U);
    assert(v.raw == 0x3802U && v.uv == 14338000U && !v.hardware_range_ok);
    v = decodePm8005Voltage(0x3aU, 0x02U);  // 570000 uV, not 4 mV aligned
    assert(v.uv == 570000U && !v.step_aligned && v.hardware_range_ok);
    v = decodePm8005Voltage(0xf4U, 0x01U);  // 500000 uV: HW yes, PVT1 no
    assert(v.uv == 500000U && v.step_aligned && v.hardware_range_ok &&
           !v.board_range_ok);

    assert(decodePm8005Mode(0x03U).valid &&
           std::strcmp(decodePm8005Mode(0x03U).name, "bypass") == 0);
    assert(decodePm8005Mode(0x04U).valid && decodePm8005Mode(0x04U).code == 4U);
    assert(decodePm8005Mode(0x05U).valid && decodePm8005Mode(0x05U).code == 5U);
    assert(decodePm8005Mode(0x06U).valid &&
           std::strcmp(decodePm8005Mode(0x06U).name, "auto") == 0);
    assert(decodePm8005Mode(0x07U).valid &&
           std::strcmp(decodePm8005Mode(0x07U).name, "hpm") == 0);
    assert(!decodePm8005Mode(0x02U).valid);
    assert(!decodePm8005Mode(0x86U).valid);
    assert(decodePm8005Enable(0x80U).software_enabled);
    assert(!decodePm8005Enable(0x7fU).software_enabled);

    // FTSMPS2 slew-rate formula from qpnp-regulator.c with the pinned 4 mV
    // step and 4800 kHz clock, including the 10/11 margin and integer order.
    assert(ftsmps2SlewUvPerUs(0x00U, 4000U) == 8727U);
    assert(ftsmps2SlewUvPerUs(0x01U, 4000U) == 4363U);
    assert(ftsmps2SlewUvPerUs(0x02U, 4000U) == 2181U);
    assert(ftsmps2SlewUvPerUs(0x03U, 4000U) == 1090U);
    Pm8005StepDecode step = decodePm8005Step(0x02U);
    assert(step.delay_code == 2U && step.delay_scale == 8U &&
           step.slew_uv_per_us == 2181U && step.reserved_bits == 0U);
    step = decodePm8005Step(0xffU);
    assert(step.delay_code == 3U && step.reserved_bits == 0xfcU &&
           step.slew_uv_per_us == 1090U);

    // Full snapshots: the board-constraint direction is board max <= ULS.
    // PVT1 S1 max is 1088000 uV; a hardware limit at or above it covers the
    // board even when it exceeds the board's own maximum.
    Pm8005ConfigObservation c = goodConfig();
    Pm8005ConfigReport report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::Ok && report.mandatory_reads_ok &&
           report.set_in_board && report.set_le_uls &&
           report.uls_covers_board && report.hardware_config_valid &&
           report.board_config_compatible && report.software_enabled &&
           report.step_read_ok);
    assert(report.voltage.uv == 568000U && report.upper_limit.uv == 1120000U);
    assert(report.step.slew_uv_per_us == 2181U);
    assert(configObserverCommandWrites(c) == 5U);
    assert(totalObserverCommandWrites(goodIdentity(), c) == 7U);
    assert(pmicPeripheralWrites(goodIdentity(), c) == 0U);

    c = goodConfig();
    c.enable_raw = 0x00U;
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::Disabled && !report.software_enabled &&
           report.hardware_config_valid && report.board_config_compatible);

    // Exact replay of the 2026-12-27 A2b.4 on-device snapshot.  It is a
    // compatible configuration with the software-enable bit clear; it is not
    // a measured rail voltage and 752 mV is not the 257 MHz target.
    c = goodConfig();
    c.voltage_lsb = 0xf0U; c.voltage_msb = 0x02U;      // 0x02f0 = 752 mV
    c.mode_raw = 0x06U;
    c.enable_raw = 0x00U;
    c.upper_limit_lsb = 0x60U; c.upper_limit_msb = 0x04U;  // 0x0460 = 1120 mV
    c.step_raw = 0x81U;
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::Disabled &&
           report.voltage.uv == 752000U &&
           !report.software_enabled &&
           report.set_in_board && report.set_le_uls &&
           report.uls_covers_board && report.hardware_config_valid &&
           report.board_config_compatible);
    assert(report.step.delay_code == 1U && report.step.delay_scale == 4U &&
           report.step.slew_uv_per_us == 4363U);

    // ULS equal to the board maximum, above it, and below it.
    c = goodConfig();
    c.upper_limit_lsb = 0x40U; c.upper_limit_msb = 0x04U;  // 1088 mV exactly
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::Ok && report.uls_covers_board &&
           report.board_config_compatible);
    c.upper_limit_lsb = 0x60U; c.upper_limit_msb = 0x04U;  // 1120 mV above
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::Ok && report.uls_covers_board &&
           report.board_config_compatible);
    c.upper_limit_lsb = 0xe8U; c.upper_limit_msb = 0x03U;  // 1000 mV below
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::UpperLimitBelowBoardMax &&
           report.hardware_config_valid && report.set_le_uls &&
           !report.uls_covers_board && !report.board_config_compatible);

    // A set point above the hardware ULS is independently inconsistent.
    c = goodConfig();
    c.voltage_lsb = 0x84U; c.voltage_msb = 0x03U;          // 900 mV
    c.upper_limit_lsb = 0x20U; c.upper_limit_msb = 0x03U;  // 800 mV
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::LimitsInconsistent &&
           report.set_in_board && !report.set_le_uls &&
           !report.hardware_config_valid && !report.board_config_compatible);

    c = goodConfig();
    c.voltage_read = ReadOutcome::Failed;
    c.mode_read = ReadOutcome::NotAttempted;
    c.enable_read = ReadOutcome::NotAttempted;
    c.upper_limit_read = ReadOutcome::NotAttempted;
    c.step_read = ReadOutcome::NotAttempted;
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::ReadFailed &&
           configObserverCommandWrites(c) == 1U &&
           pmicPeripheralWrites(goodIdentity(), c) == 0U);

    c = goodConfig();
    c.voltage_read = ReadOutcome::Timeout;
    assert(evaluatePm8005Config(c).status == ConfigStatus::ReadTimeout);

    c = goodConfig();
    c.mode_read = ReadOutcome::Timeout;
    assert(evaluatePm8005Config(c).status == ConfigStatus::ReadTimeout);

    c = goodConfig();
    c.voltage_lsb = 0xf4U; c.voltage_msb = 0x01U;  // 500000 uV: HW yes, board no
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::VoltageOutOfBoardRange &&
           report.hardware_config_valid && !report.set_in_board &&
           !report.board_config_compatible);

    c = goodConfig();
    c.voltage_lsb = 0x3aU; c.voltage_msb = 0x02U;  // unaligned 570000
    assert(evaluatePm8005Config(c).status ==
           ConfigStatus::InvalidVoltageStep);

    c = goodConfig();
    // Correct little-endian bytes 0x08/0x04 yield 0x0408 = 1032 mV; feeding
    // the byte-swapped order yields 0x0804 = 2052 mV (aligned, out of range).
    c.voltage_lsb = 0x04U; c.voltage_msb = 0x08U;
    assert(evaluatePm8005Config(c).status ==
           ConfigStatus::VoltageOutOfHardwareRange);

    c = goodConfig();
    c.mode_raw = 0x02U;
    assert(evaluatePm8005Config(c).status == ConfigStatus::InvalidMode);

    c = goodConfig();
    c.upper_limit_lsb = 0x78U; c.upper_limit_msb = 0x05U;  // 1400 mV > hardware
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::UpperLimitOutOfHardwareRange &&
           !report.hardware_config_valid && !report.board_config_compatible);

    c = goodConfig();
    c.step_read = ReadOutcome::Failed;
    report = evaluatePm8005Config(c);
    assert(report.status == ConfigStatus::Ok && !report.step_read_ok);
    return 0;
}