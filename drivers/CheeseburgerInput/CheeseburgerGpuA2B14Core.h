// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.14: pure preflight/replay model for the read-only PM8005 S1 probe.
// It consumes already-observed SPMI mapping, identity, provider-capture, lane
// and consumer facts.  It performs no MMIO/SPMI/RPM operation.
#pragma once

#include <stdint.h>

#include "CheeseburgerGpuA2B3Core.h"
#include "CheeseburgerGpuA2B4Core.h"
#include "CheeseburgerPmicCore.h"

namespace cheeseburger_gpu_a2b14 {

using cheeseburger_gpu_a2b3::ApidMapRecord;
using cheeseburger_gpu_a2b3::MappingResult;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::analyzePm8005Mapping;
using cheeseburger_gpu_a2b3::spmiDecodePpid;
using cheeseburger_gpu_a2b4::Pm8005ConfigObservation;
using cheeseburger_gpu_a2b4::Pm8005ConfigReport;
using cheeseburger_gpu_a2b4::ConfigStatus;
using cheeseburger_gpu_a2b4::evaluatePm8005Config;
using cheeseburger_pmic::SpmiLane;

// A2b.4 observed baseline on this PVT1 unit.  A2b.14 requires a new boot to
// match it exactly before reporting baseline-consistent; a mismatch is a
// read-only drift result, never a write instruction.
constexpr uint8_t kA2b4VoltageLsb = 0xf0U;
constexpr uint8_t kA2b4VoltageMsb = 0x02U;
constexpr uint8_t kA2b4ModeRaw = 0x06U;
constexpr uint8_t kA2b4EnableRaw = 0x00U;
constexpr uint8_t kA2b4UpperLimitLsb = 0x60U;
constexpr uint8_t kA2b4UpperLimitMsb = 0x04U;
constexpr uint8_t kA2b4StepRaw = 0x81U;

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled,
    ConflictW1,
    ConflictPriorGpu,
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
    bool a2b4_present;
    uint32_t a2b4_value;
    bool a2b7_present;
    uint32_t a2b7_value;
};

static inline GateDecision a2b14Gate(const GateInputs &inputs)
{
    if (!inputs.requested_present || inputs.requested_value != 1U)
        return GateDecision::Disabled;
    if (inputs.w1_present && inputs.w1_value != 0U)
        return GateDecision::ConflictW1;
    const bool prior_gpu =
        (inputs.a1_present && inputs.a1_value == 1U) ||
        (inputs.a2a_present && inputs.a2a_value == 1U) ||
        (inputs.a2a1_present && inputs.a2a1_value == 1U) ||
        (inputs.a2a2_present && inputs.a2a2_value == 1U) ||
        (inputs.a2a3_present && inputs.a2a3_value == 1U) ||
        (inputs.a2b_present && inputs.a2b_value == 1U) ||
        (inputs.a2b3_present && inputs.a2b3_value == 1U) ||
        (inputs.a2b4_present && inputs.a2b4_value == 1U) ||
        (inputs.a2b7_present && inputs.a2b7_value == 1U);
    if (prior_gpu) return GateDecision::ConflictPriorGpu;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionName(GateDecision gate)
{
    switch (gate) {
    case GateDecision::Disabled: return "disabled";
    case GateDecision::Enabled: return "enabled";
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictPriorGpu: return "prior-gpu-conflict";
    default: return "invalid";
    }
}

enum class ProbeOutcome : uint8_t {
    Ok = 0,
    MappingFailed,
    KnownConsumerCollision,
    KnownConsumerOwnerMismatch,
    KnownLaneBusy,
    KnownLanePoisoned,
    LaneNotClean,
    LaneUnavailable,
    PmicPeripheralWriteObserved,
    IdentityMissing,
    CaptureMissing,
    ObserverCountMismatch,
    BaselineInvalid,
    BaselineDrift,
};

static inline const char *probeOutcomeName(ProbeOutcome outcome)
{
    switch (outcome) {
    case ProbeOutcome::Ok: return "ok";
    case ProbeOutcome::MappingFailed: return "mapping-failed";
    case ProbeOutcome::KnownConsumerCollision: return "known-consumer-collision";
    case ProbeOutcome::KnownConsumerOwnerMismatch: return "known-consumer-owner-mismatch";
    case ProbeOutcome::KnownLaneBusy: return "known-lane-busy";
    case ProbeOutcome::KnownLanePoisoned: return "known-lane-poisoned";
    case ProbeOutcome::LaneNotClean: return "lane-not-clean";
    case ProbeOutcome::LaneUnavailable: return "lane-unavailable";
    case ProbeOutcome::PmicPeripheralWriteObserved: return "pmic-write-observed";
    case ProbeOutcome::IdentityMissing: return "identity-missing";
    case ProbeOutcome::CaptureMissing: return "capture-missing";
    case ProbeOutcome::ObserverCountMismatch: return "observer-count-mismatch";
    case ProbeOutcome::BaselineInvalid: return "baseline-invalid";
    case ProbeOutcome::BaselineDrift: return "baseline-drift";
    default: return "invalid";
    }
}

struct EvidenceInputs {
    uint32_t arb_version;
    const ApidMapRecord *records;
    uint32_t record_count;
    const int32_t *known_apids;
    const uint32_t *known_owners;
    uint32_t known_count;
    bool identity_ok;
    uint32_t identity_reads;
    bool capture_ok;
    uint32_t capture_reads;
    Pm8005ConfigObservation config;
    SpmiLane lane_before;
    SpmiLane lane_after;
    const SpmiLane *known_lanes;
    uint32_t known_lane_count;
    uint32_t pmic_peripheral_writes;
    uint32_t provider_write_transactions;
};

struct EvidenceReport {
    ProbeOutcome outcome;
    MappingStatus mapping_status;
    uint32_t ppid;
    uint32_t sid;
    uint32_t peripheral;
    uint32_t apid;
    uint32_t owner_raw;
    uint32_t owner_low3;
    uint32_t owner_reserved;
    bool mapping_unique;
    bool owner_is_ee0;
    bool known_consumer_scan_ok;
    bool known_consumer_collision;
    bool known_consumer_owner_mismatch;
    uint32_t known_consumer_count;
    bool identity_ok;
    bool capture_ok;
    bool known_lanes_idle;
    bool known_lanes_poisoned;
    bool lane_clean_before;
    bool lane_idle_after;
    bool lane_poisoned_after;
    uint32_t lane_generation_before;
    uint32_t lane_generation_after;
    uint32_t expected_observer_commands;
    uint32_t observer_command_writes;
    uint32_t pmic_peripheral_writes;
    uint32_t provider_write_transactions;
    bool baseline_internal_ok;
    bool baseline_reference_match;
    bool read_owner_separate_observable;
    bool global_exclusive_owner_proven;
    bool actual_rail_observable;
    bool write_acceptance_observable;
    Pm8005ConfigReport config_report;
};

static inline EvidenceReport evaluateA2b14Evidence(const EvidenceInputs &in)
{
    EvidenceReport out = {};
    out.outcome = ProbeOutcome::MappingFailed;
    out.mapping_status = MappingStatus::NoMapping;
    out.ppid = 0xffffffffU;
    out.sid = 0xffffffffU;
    out.peripheral = 0xffffffffU;
    out.apid = 0xffffffffU;
    out.owner_raw = 0xffffffffU;
    out.owner_low3 = 0xffffffffU;
    out.owner_reserved = 0xffffffffU;

    const MappingResult mapping = analyzePm8005Mapping(
        in.records, in.record_count, in.arb_version);
    out.mapping_status = mapping.status;
    out.mapping_unique = mapping.status == MappingStatus::Ok && mapping.match_count == 1U;
    if (mapping.status == MappingStatus::Ok) {
        out.apid = mapping.matched_apid;
        out.owner_raw = mapping.owner_raw;
        out.owner_low3 = mapping.owner;
        out.owner_reserved = mapping.owner_raw & ~0x7U;
        out.ppid = spmiDecodePpid(mapping.matched_map);
        out.sid = (out.ppid >> 8U) & 0xfU;
        out.peripheral = out.ppid & 0xffU;
    }
    out.owner_is_ee0 = mapping.status == MappingStatus::Ok &&
                       out.owner_low3 == 0U && out.owner_reserved == 0U;

    out.known_consumer_collision = false;
    out.known_consumer_owner_mismatch = false;
    out.known_consumer_count = 0U;
    if (in.known_apids != nullptr && in.known_owners != nullptr) {
        for (uint32_t i = 0U; i < in.known_count; ++i) {
            if (in.known_apids[i] < 0) continue;
            ++out.known_consumer_count;
            if (mapping.status == MappingStatus::Ok &&
                static_cast<uint32_t>(in.known_apids[i]) == mapping.matched_apid)
                out.known_consumer_collision = true;
            if ((in.known_owners[i] & 0x7U) != 0U ||
                (in.known_owners[i] & ~0x7U) != 0U)
                out.known_consumer_owner_mismatch = true;
        }
    }
    out.known_consumer_scan_ok =
        !out.known_consumer_collision && !out.known_consumer_owner_mismatch;

    out.known_lanes_idle = true;
    out.known_lanes_poisoned = false;
    if (in.known_lanes != nullptr) {
        for (uint32_t i = 0U; i < in.known_lane_count; ++i) {
            if (in.known_lanes[i].active) out.known_lanes_idle = false;
            if (in.known_lanes[i].poisoned) out.known_lanes_poisoned = true;
        }
    }

    out.lane_clean_before = in.lane_before.generation == 0U &&
                            !in.lane_before.active && !in.lane_before.poisoned;
    out.lane_idle_after = !in.lane_after.active;
    out.lane_poisoned_after = in.lane_after.poisoned;
    out.lane_generation_before = in.lane_before.generation;
    out.lane_generation_after = in.lane_after.generation;

    out.identity_ok = in.identity_ok;
    out.capture_ok = in.capture_ok;
    out.expected_observer_commands = in.identity_reads + in.capture_reads;
    out.observer_command_writes = in.lane_after.generation;
    out.pmic_peripheral_writes = in.pmic_peripheral_writes;
    out.provider_write_transactions = in.provider_write_transactions;

    out.config_report = evaluatePm8005Config(in.config);
    out.baseline_internal_ok =
        out.config_report.mandatory_reads_ok && out.config_report.step_read_ok &&
        out.config_report.hardware_config_valid &&
        out.config_report.board_config_compatible &&
        (out.config_report.status == ConfigStatus::Disabled ||
         out.config_report.status == ConfigStatus::Ok);
    out.baseline_reference_match =
        in.config.voltage_lsb == kA2b4VoltageLsb &&
        in.config.voltage_msb == kA2b4VoltageMsb &&
        in.config.mode_raw == kA2b4ModeRaw &&
        in.config.enable_raw == kA2b4EnableRaw &&
        in.config.upper_limit_lsb == kA2b4UpperLimitLsb &&
        in.config.upper_limit_msb == kA2b4UpperLimitMsb &&
        in.config.step_raw == kA2b4StepRaw;

    out.read_owner_separate_observable = false;
    out.global_exclusive_owner_proven = false;
    out.actual_rail_observable = false;
    out.write_acceptance_observable = false;

    if (mapping.status != MappingStatus::Ok) {
        out.outcome = ProbeOutcome::MappingFailed;
    } else if (out.pmic_peripheral_writes != 0U ||
               out.provider_write_transactions != 0U) {
        out.outcome = ProbeOutcome::PmicPeripheralWriteObserved;
    } else if (!out.known_consumer_scan_ok) {
        out.outcome = out.known_consumer_collision
                          ? ProbeOutcome::KnownConsumerCollision
                          : ProbeOutcome::KnownConsumerOwnerMismatch;
    } else if (!out.known_lanes_idle) {
        out.outcome = ProbeOutcome::KnownLaneBusy;
    } else if (out.known_lanes_poisoned) {
        out.outcome = ProbeOutcome::KnownLanePoisoned;
    } else if (!out.lane_clean_before) {
        out.outcome = ProbeOutcome::LaneNotClean;
    } else if (out.lane_poisoned_after || !out.lane_idle_after) {
        out.outcome = ProbeOutcome::LaneUnavailable;
    } else if (!in.identity_ok || in.identity_reads != 2U) {
        out.outcome = ProbeOutcome::IdentityMissing;
    } else if (!in.capture_ok || in.capture_reads != 5U) {
        out.outcome = ProbeOutcome::CaptureMissing;
    } else if (out.observer_command_writes != out.expected_observer_commands ||
               out.expected_observer_commands != 7U) {
        out.outcome = ProbeOutcome::ObserverCountMismatch;
    } else if (!out.baseline_internal_ok) {
        out.outcome = ProbeOutcome::BaselineInvalid;
    } else if (!out.baseline_reference_match) {
        out.outcome = ProbeOutcome::BaselineDrift;
    } else {
        out.outcome = ProbeOutcome::Ok;
    }
    return out;
}

}  // namespace cheeseburger_gpu_a2b14
