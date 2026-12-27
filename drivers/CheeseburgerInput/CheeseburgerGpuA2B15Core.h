// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.15: owner-semantics resolution, 18-record A2b.14 replay, and
// read-only PmicButtons -> A2b.13 provider/lease pre-write admission.
// It performs no MMIO/SPMI/RPM operation and never authorizes a write.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2B14Core.h"
#include "CheeseburgerGpuPowerLeaseCore.h"
#include "CheeseburgerPmic8005ProviderCore.h"

namespace cheeseburger_gpu_a2b15 {

using cheeseburger_gpu_a2b14::kA2b4EnableRaw;
using cheeseburger_gpu_a2b14::kA2b4ModeRaw;
using cheeseburger_gpu_a2b14::kA2b4StepRaw;
using cheeseburger_gpu_a2b14::kA2b4UpperLimitLsb;
using cheeseburger_gpu_a2b14::kA2b4UpperLimitMsb;
using cheeseburger_gpu_a2b14::kA2b4VoltageLsb;
using cheeseburger_gpu_a2b14::kA2b4VoltageMsb;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_a2b4::ConfigStatus;
using cheeseburger_gpu_a2b4::Pm8005ConfigObservation;
using cheeseburger_gpu_a2b4::Pm8005ConfigReport;
using cheeseburger_gpu_a2b4::evaluatePm8005Config;
using cheeseburger_gpu_supply::GpuSupplyInputs;
using cheeseburger_gpu_supply::GpuSupplyAssessment;
using cheeseburger_gpu_supply::assessGpuSupply;
using cheeseburger_gpu_supply::supplyBlockerName;
using cheeseburger_rpm_owner::RpmOwnerEvidence;
using cheeseburger_rpm_owner::RpmOwnerAssessment;
using cheeseburger_rpm_owner::assessRpmOwner;
using cheeseburger_rpm_owner::rpmOwnerBlockerName;
using cheeseburger_rpm_owner::rpmOwnerReady;
using cheeseburger_pmic8005::Pm8005OwnerBinding;
using cheeseburger_pmic::SpmiLane;

constexpr uint32_t kSpmiArbVersionV2Min = 0x20010000U;
constexpr uint32_t kSpmiArbVersionV3Min = 0x30000000U;
constexpr uint32_t kSpmiArbVersionV5Min = 0x50000000U;
constexpr uint32_t kSpmiOwnerMask = 0x7U;
constexpr uint32_t kSpmiMapIrqOwnerBit = 1U << 24U;
constexpr uint32_t kAttestedArbVersion = 0x30000000U;
constexpr uint32_t kAttestedArbFeatures = 3U;

enum class SpmiArbBranch : uint8_t {
    Unknown = 0,
    V1,
    V2,
    V3,
    V5,
};

static inline const char *spmiArbBranchName(SpmiArbBranch branch)
{
    switch (branch) {
    case SpmiArbBranch::Unknown: return "unknown";
    case SpmiArbBranch::V1: return "v1";
    case SpmiArbBranch::V2: return "v2";
    case SpmiArbBranch::V3: return "v3";
    case SpmiArbBranch::V5: return "v5";
    default: return "invalid";
    }
}

// Raw ownership-table observations are separated from version-specific
// software derivations.  The board's observed version is 0x30000000 and its
// Linux dispatch selects pmic_arb_v3, whose find_apid path aliases the single
// ownership low-3-bit field to both write_owner and irq_owner.  Version 5 is
// modeled only as a contrast: its map word carries an independent IRQ-owner
// bit and uses different duplicate-mapping rules.
struct OwnerResolution {
    SpmiArbBranch branch;
    bool arb_version_observed;
    bool version_dispatch_known;
    bool owner_raw_observed;
    uint32_t owner_raw;
    uint32_t owner_low3;
    bool owner_reserved_zero;
    bool write_owner_known;
    uint32_t write_owner;
    bool irq_owner_known;
    uint32_t irq_owner;
    bool irq_owner_uses_map_bit;
    bool write_owner_checked_by_mode;
    bool find_apid_aliases_write_and_irq_owner;
    bool read_owner_known;
    bool global_exclusive_owner_known;
};

// Hardware version 0x30000000 dispatches to pmic_arb_v3, which binds
// pmic_arb_ppid_to_apid_v2 and pmic_arb_mode_v1_v3 (not the v5 map path).
static inline OwnerResolution resolveSpmiOwnerSemantics(
    bool arb_version_observed, uint32_t arb_version,
    bool owner_raw_observed, uint32_t owner_raw,
    uint32_t map_word, bool single_mapping_only)
{
    OwnerResolution out = {};
    out.branch = SpmiArbBranch::Unknown;
    out.arb_version_observed = arb_version_observed;
    out.owner_raw_observed = owner_raw_observed;
    out.owner_raw = owner_raw;
    out.owner_low3 = owner_raw & kSpmiOwnerMask;
    out.owner_reserved_zero = (owner_raw & ~kSpmiOwnerMask) == 0U;
    out.write_owner = 0xffffffffU;
    out.irq_owner = 0xffffffffU;
    out.read_owner_known = false;
    out.global_exclusive_owner_known = false;

    if (arb_version_observed) {
        out.version_dispatch_known = true;
        if (arb_version < kSpmiArbVersionV2Min)
            out.branch = SpmiArbBranch::V1;
        else if (arb_version < kSpmiArbVersionV3Min)
            out.branch = SpmiArbBranch::V2;
        else if (arb_version < kSpmiArbVersionV5Min)
            out.branch = SpmiArbBranch::V3;
        else
            out.branch = SpmiArbBranch::V5;
    }

    if (out.branch == SpmiArbBranch::V2 ||
        out.branch == SpmiArbBranch::V3) {
        out.find_apid_aliases_write_and_irq_owner = true;
        out.write_owner_checked_by_mode =
            out.branch == SpmiArbBranch::V2;
        if (owner_raw_observed && out.owner_reserved_zero) {
            out.write_owner_known = true;
            out.write_owner = out.owner_low3;
            out.irq_owner_known = true;
            out.irq_owner = out.owner_low3;
        }
    } else if (out.branch == SpmiArbBranch::V5) {
        out.irq_owner_uses_map_bit = true;
        out.write_owner_checked_by_mode = true;
        if (owner_raw_observed && out.owner_reserved_zero) {
            out.write_owner_known = true;
            out.write_owner = out.owner_low3;
        }
        if (out.write_owner_known &&
            (map_word & kSpmiMapIrqOwnerBit) != 0U &&
            single_mapping_only) {
            out.irq_owner_known = true;
            out.irq_owner = out.write_owner;
        }
    }
    return out;
}

enum class ExternalConsumerState : uint8_t {
    Unknown = 0,
    KnownQuiescent,
    KnownConflict,
};

static inline const char *externalConsumerStateName(ExternalConsumerState state)
{
    switch (state) {
    case ExternalConsumerState::Unknown: return "unknown";
    case ExternalConsumerState::KnownQuiescent: return "known-quiescent";
    case ExternalConsumerState::KnownConflict: return "known-conflict";
    default: return "invalid";
    }
}

constexpr uint32_t kPrewriteBlockerNone = 0U;
constexpr uint32_t kPrewriteBlockerReplayInvalid = 1U << 0U;
constexpr uint32_t kPrewriteBlockerReportInconsistent = 1U << 1U;
constexpr uint32_t kPrewriteBlockerPmicWritesObserved = 1U << 2U;
constexpr uint32_t kPrewriteBlockerCaptureIncomplete = 1U << 3U;
constexpr uint32_t kPrewriteBlockerOwnerSemantics = 1U << 4U;
constexpr uint32_t kPrewriteBlockerLocalOwner = 1U << 5U;
constexpr uint32_t kPrewriteBlockerSharedLockLane = 1U << 6U;
constexpr uint32_t kPrewriteBlockerW1Conflict = 1U << 7U;
constexpr uint32_t kPrewriteBlockerExternalUnknown = 1U << 8U;
constexpr uint32_t kPrewriteBlockerExternalConflict = 1U << 9U;
constexpr uint32_t kPrewriteBlockerBaselineInvalid = 1U << 10U;
constexpr uint32_t kPrewriteBlockerBaselineDrift = 1U << 11U;
constexpr uint32_t kPrewriteBlockerRereadMissing = 1U << 12U;
constexpr uint32_t kPrewriteBlockerOwnerChanged = 1U << 13U;
constexpr uint32_t kPrewriteBlockerBaselineChanged = 1U << 14U;
constexpr uint32_t kPrewriteBlockerRereadTimeout = 1U << 15U;
constexpr uint32_t kPrewriteBlockerActualRailUnknown = 1U << 16U;
constexpr uint32_t kPrewriteBlockerProductionWriteMissing = 1U << 17U;
constexpr uint32_t kPrewriteBlockerRpmOwner = 1U << 18U;
constexpr uint32_t kPrewriteBlockerGxSupply = 1U << 19U;

// The 18 CB-GA2B14 records emitted by the successful A2b.14 on-device run.
// Fields are explicit per record below so the replay is not a text-pattern
// check: it is a strict ordered observation state machine.
enum class A2b14RecordKind : uint8_t {
    GateOpen = 0,
    BoardPass,
    Isolation,
    Map,
    Ownership,
    ConsumerApids,
    ConsumerOwners,
    ConsumerLanes,
    ProbeLaneBefore,
    Identity,
    Capture,
    ProbeLaneAfter,
    CfgSet,
    CfgUls,
    Baseline,
    Evidence,
    Writes,
    Done,
    Count,
};

struct A2b14Record {
    A2b14RecordKind kind;
    uint32_t v[10];
};

struct A2b14Observation {
    bool valid;
    bool gate_open;
    bool board_pass;
    bool isolation_local_ok;
    bool rpm_global_unknown;
    uint32_t w1_arg;
    uint32_t prior_gpu;
    uint32_t new_rpm_reader;
    MappingStatus map_status;
    uint32_t map_matches;
    uint32_t map_apid;
    uint32_t map_owner;
    uint32_t map_raw;
    uint32_t ownership_apid;
    uint32_t ownership_ppid;
    uint32_t ownership_sid;
    uint32_t ownership_peripheral;
    uint32_t ownership_owner_low3;
    uint32_t ownership_raw;
    uint32_t reported_write_owner;
    uint32_t reported_irq_owner;
    int32_t consumer_apids[5];
    uint32_t consumer_owners[5];
    SpmiLane consumer_lanes[3];
    SpmiLane lane_before;
    SpmiLane lane_after;
    bool identity_ok;
    uint32_t qpnp_type;
    uint32_t qpnp_subtype;
    uint32_t identity_reads;
    bool capture_ok;
    uint32_t capture_reads;
    uint32_t capture_write_transactions;
    uint32_t capture_write_callbacks;
    Pm8005ConfigObservation config;
    uint32_t reported_voltage_uv;
    uint32_t reported_slew_uv_per_us;
    uint32_t cfg_summary_code;
    bool baseline_internal_ok;
    bool baseline_reference_ok;
    bool baseline_drift;
    bool baseline_compat;
    uint32_t observer_reads;
    uint32_t observer_commands;
    uint32_t pmic_peripheral_writes;
    uint32_t provider_write_transactions;
    uint32_t write_callbacks;
    uint32_t error_code;
    bool done_result_ok;
    uint32_t done_observer_reads;
    uint32_t done_observer_commands;
    uint32_t done_pmic_peripheral_writes;
    uint32_t done_provider_write_transactions;
    uint32_t done_write_callbacks;
    uint32_t done_error_code;
};

static inline ReadOutcome recordedReadOutcome(uint32_t value)
{
    if (value > static_cast<uint32_t>(ReadOutcome::Failed))
        return ReadOutcome::Failed;
    return static_cast<ReadOutcome>(value);
}

static inline bool replayA2b14Records(const A2b14Record *records,
                                      uint32_t count,
                                      A2b14Observation *out)
{
    if (out == nullptr) return false;
    memset(out, 0, sizeof(*out));
    if (records == nullptr || count != static_cast<uint32_t>(A2b14RecordKind::Count))
        return false;

    A2b14Observation o = {};
    for (uint32_t i = 0U; i < count; ++i) {
        if (static_cast<uint32_t>(records[i].kind) != i) return false;
        const uint32_t *v = records[i].v;
        switch (records[i].kind) {
        case A2b14RecordKind::GateOpen:
            o.gate_open = v[0] == 1U;
            break;
        case A2b14RecordKind::BoardPass:
            o.board_pass = v[0] == 1U && v[1] == 1U;
            break;
        case A2b14RecordKind::Isolation:
            o.w1_arg = v[0];
            o.prior_gpu = v[1];
            o.new_rpm_reader = v[2];
            o.rpm_global_unknown = v[3] == 1U;
            o.isolation_local_ok =
                o.w1_arg == 0U && o.prior_gpu == 0U && o.new_rpm_reader == 0U;
            break;
        case A2b14RecordKind::Map:
            o.map_status = static_cast<MappingStatus>(v[0]);
            o.map_matches = v[1];
            o.map_apid = v[2];
            o.map_owner = v[3];
            o.map_raw = v[4];
            break;
        case A2b14RecordKind::Ownership:
            o.ownership_apid = v[0];
            o.ownership_ppid = v[1];
            o.ownership_sid = v[2];
            o.ownership_peripheral = v[3];
            o.ownership_owner_low3 = v[4];
            o.ownership_raw = v[5];
            o.reported_write_owner = v[6];
            o.reported_irq_owner = v[7];
            break;
        case A2b14RecordKind::ConsumerApids:
            for (uint32_t j = 0U; j < 5U; ++j)
                o.consumer_apids[j] = static_cast<int32_t>(v[j]);
            break;
        case A2b14RecordKind::ConsumerOwners:
            for (uint32_t j = 0U; j < 5U; ++j) o.consumer_owners[j] = v[j];
            break;
        case A2b14RecordKind::ConsumerLanes:
            o.consumer_lanes[0] = {v[0], v[1] != 0U, v[2] != 0U};
            o.consumer_lanes[1] = {v[3], v[4] != 0U, v[5] != 0U};
            o.consumer_lanes[2] = {v[6], v[7] != 0U, v[8] != 0U};
            break;
        case A2b14RecordKind::ProbeLaneBefore:
            o.lane_before = {v[0], v[1] != 0U, v[2] != 0U};
            break;
        case A2b14RecordKind::Identity:
            o.identity_ok = v[0] == 1U;
            o.qpnp_type = v[1];
            o.qpnp_subtype = v[2];
            o.identity_reads = v[3];
            break;
        case A2b14RecordKind::Capture:
            o.capture_ok = v[0] == 1U;
            o.capture_reads = v[1];
            o.capture_write_transactions = v[2];
            o.capture_write_callbacks = v[3];
            break;
        case A2b14RecordKind::ProbeLaneAfter:
            o.lane_after = {v[0], v[1] != 0U, v[2] != 0U};
            break;
        case A2b14RecordKind::CfgSet:
            o.config.voltage_lsb = static_cast<uint8_t>(v[0] & 0xffU);
            o.config.voltage_msb = static_cast<uint8_t>((v[0] >> 8U) & 0xffU);
            o.reported_voltage_uv = v[1];
            o.config.voltage_read = recordedReadOutcome(v[2]);
            o.config.mode_raw = static_cast<uint8_t>(v[3] & 0xffU);
            o.config.mode_read = recordedReadOutcome(v[5]);
            o.config.enable_raw = static_cast<uint8_t>(v[6] & 0xffU);
            o.config.enable_read = recordedReadOutcome(v[8]);
            break;
        case A2b14RecordKind::CfgUls:
            o.config.upper_limit_lsb = static_cast<uint8_t>(v[0] & 0xffU);
            o.config.upper_limit_msb =
                static_cast<uint8_t>((v[0] >> 8U) & 0xffU);
            o.config.upper_limit_read = recordedReadOutcome(v[2]);
            o.config.step_raw = static_cast<uint8_t>(v[3] & 0xffU);
            o.reported_slew_uv_per_us = v[4];
            o.config.step_read = recordedReadOutcome(v[5]);
            o.cfg_summary_code = v[6];
            break;
        case A2b14RecordKind::Baseline:
            o.baseline_internal_ok = v[0] == 1U;
            o.baseline_reference_ok = v[1] == 1U;
            o.baseline_drift = v[2] != 0U;
            o.baseline_compat = v[3] == 1U;
            break;
        case A2b14RecordKind::Evidence:
            break;
        case A2b14RecordKind::Writes:
            o.observer_reads = v[0];
            o.observer_commands = v[1];
            o.pmic_peripheral_writes = v[2];
            o.provider_write_transactions = v[3];
            o.write_callbacks = v[4];
            o.error_code = v[5];
            break;
        case A2b14RecordKind::Done:
            o.done_result_ok = v[0] == 1U;
            o.done_observer_reads = v[1];
            o.done_observer_commands = v[2];
            o.done_pmic_peripheral_writes = v[3];
            o.done_provider_write_transactions = v[4];
            o.done_write_callbacks = v[5];
            o.done_error_code = v[6];
            break;
        case A2b14RecordKind::Count:
        default:
            return false;
        }
    }
    o.valid = true;
    *out = o;
    return true;
}

struct A2b15PrewriteInputs {
    bool arb_version_observed;
    uint32_t arb_version;
    A2b14Observation observed;
    bool pmic_buttons_shared_owner_ready;
    ExternalConsumerState external_consumer_state;
    bool actual_rail_state_known;
    bool production_write_callback_ready;
    bool fresh_reread_present;
    uint32_t fresh_owner_raw;
    uint8_t fresh_enable_raw;
    uint8_t fresh_mode_raw;
    uint16_t fresh_voltage_mv;
    uint8_t fresh_upper_limit_lsb;
    uint8_t fresh_upper_limit_msb;
    uint8_t fresh_step_raw;
    SpmiLane fresh_lane;
    RpmOwnerEvidence rpm_owner;
    GpuSupplyInputs gx_supply;
};

struct A2b15PrewriteDecision {
    bool replay_valid;
    OwnerResolution owner;
    bool reported_values_consistent;
    bool local_owner_verified;
    bool shared_lock_lane_ready;
    bool capture_config_valid;
    bool baseline_internal_ok;
    bool baseline_reference_match;
    bool baseline_drift;
    bool software_enable_bit_observed;
    bool software_enable_bit_set;
    bool actual_rail_state_known;
    bool external_consumer_state_known;
    bool w1_zero_observed;
    bool w1_conflict;
    bool fresh_reread_present;
    bool fresh_reread_ok;
    bool fresh_reread_owner_changed;
    bool fresh_reread_baseline_changed;
    bool production_write_callback_ready;
    bool rpm_global_owner_proven;
    Pm8005OwnerBinding provider_binding;
    Pm8005ConfigReport config_report;
    RpmOwnerAssessment rpm_owner_assessment;
    GpuSupplyAssessment gx_supply_assessment;
    uint32_t s1_blocker_mask;
    const char *s1_first_blocker;
    bool s1_preconditions_met;
    uint32_t gx_blocker_mask;
    const char *gx_first_blocker;
    const char *gx_rpm_first_blocker;
    const char *gx_supply_first_blocker;
    bool gx_preconditions_met;
    bool authorizes_write;
};

static inline bool isLaneClean(const SpmiLane &lane)
{
    return lane.generation == 0U && !lane.active && !lane.poisoned;
}

static inline bool isLaneIdleUnpoisoned(const SpmiLane &lane)
{
    return !lane.active && !lane.poisoned;
}

static inline bool isLaneUsableForReread(const SpmiLane &lane)
{
    return !lane.active && !lane.poisoned;
}

static inline const char *firstS1BlockerName(uint32_t mask)
{
    if ((mask & kPrewriteBlockerReplayInvalid) != 0U) return "observed-replay-invalid";
    if ((mask & kPrewriteBlockerReportInconsistent) != 0U) return "reported-values-inconsistent";
    if ((mask & kPrewriteBlockerPmicWritesObserved) != 0U) return "pmic-writes-observed";
    if ((mask & kPrewriteBlockerOwnerSemantics) != 0U) return "owner-semantics-unresolved";
    if ((mask & kPrewriteBlockerLocalOwner) != 0U) return "local-owner-unverified";
    if ((mask & kPrewriteBlockerSharedLockLane) != 0U) return "shared-lock-lane-unverified";
    if ((mask & kPrewriteBlockerW1Conflict) != 0U) return "rpm-w1-raw-conflict";
    if ((mask & kPrewriteBlockerCaptureIncomplete) != 0U) return "capture-incomplete";
    if ((mask & kPrewriteBlockerExternalUnknown) != 0U) return "external-consumer-state-unknown";
    if ((mask & kPrewriteBlockerExternalConflict) != 0U) return "external-consumer-conflict";
    if ((mask & kPrewriteBlockerBaselineInvalid) != 0U) return "baseline-invalid";
    if ((mask & kPrewriteBlockerBaselineDrift) != 0U) return "baseline-drift";
    if ((mask & kPrewriteBlockerRereadMissing) != 0U) return "fresh-reread-missing";
    if ((mask & kPrewriteBlockerOwnerChanged) != 0U) return "owner-changed-at-reread";
    if ((mask & kPrewriteBlockerBaselineChanged) != 0U) return "baseline-changed-at-reread";
    if ((mask & kPrewriteBlockerRereadTimeout) != 0U) return "reread-timeout-or-lane-poisoned";
    if ((mask & kPrewriteBlockerActualRailUnknown) != 0U) return "actual-rail-state-unknown";
    if ((mask & kPrewriteBlockerProductionWriteMissing) != 0U) return "pm8005-write-path-missing";
    return "none";
}

static inline A2b15PrewriteDecision evaluateA2b15Prewrite(
    const A2b15PrewriteInputs &inputs)
{
    A2b15PrewriteDecision out = {};
    out.owner = resolveSpmiOwnerSemantics(
        inputs.arb_version_observed, inputs.arb_version,
        inputs.observed.valid, inputs.observed.ownership_raw,
        inputs.observed.map_raw, true);
    out.replay_valid = inputs.observed.valid;
    out.authorizes_write = false;
    out.actual_rail_state_known = inputs.actual_rail_state_known;
    out.external_consumer_state_known =
        inputs.external_consumer_state == ExternalConsumerState::KnownQuiescent;
    out.software_enable_bit_observed =
        inputs.observed.config.enable_read == ReadOutcome::Ok;
    out.software_enable_bit_set =
        out.software_enable_bit_observed &&
        (inputs.observed.config.enable_raw & 0x80U) != 0U;
    out.w1_zero_observed = inputs.observed.w1_arg == 0U;
    out.w1_conflict = !out.w1_zero_observed ||
        inputs.rpm_owner.w1_raw_diagnostic_selected ||
        inputs.rpm_owner.w1_raw_ring_touched;
    out.production_write_callback_ready =
        inputs.production_write_callback_ready;
    out.fresh_reread_present = inputs.fresh_reread_present;
    out.config_report = evaluatePm8005Config(inputs.observed.config);
    out.rpm_owner_assessment = assessRpmOwner(inputs.rpm_owner);
    out.gx_supply_assessment = assessGpuSupply(inputs.gx_supply);
    out.rpm_global_owner_proven = rpmOwnerReady(out.rpm_owner_assessment);
    out.gx_rpm_first_blocker =
        rpmOwnerBlockerName(out.rpm_owner_assessment.first_blocker);
    out.gx_supply_first_blocker =
        supplyBlockerName(out.gx_supply_assessment.first_blocker);

    const A2b14Observation &o = inputs.observed;
    bool report_consistent = o.valid;
    if (report_consistent) {
        report_consistent = o.map_apid == o.ownership_apid &&
            o.map_owner == o.ownership_owner_low3 &&
            o.ownership_ppid == 0x514U &&
            o.ownership_sid == 5U &&
            o.ownership_peripheral == 0x14U &&
            ((o.map_raw >> 8U) & 0xfffU) == o.ownership_ppid;
    }
    if (report_consistent && out.config_report.mandatory_reads_ok) {
        report_consistent =
            out.config_report.voltage.uv == o.reported_voltage_uv;
    }
    if (report_consistent && out.config_report.step_read_ok) {
        report_consistent =
            out.config_report.step.slew_uv_per_us == o.reported_slew_uv_per_us;
    }
    if (report_consistent && out.owner.write_owner_known) {
        report_consistent =
            o.reported_write_owner == out.owner.write_owner;
    }
    if (report_consistent && out.owner.irq_owner_known) {
        report_consistent =
            o.reported_irq_owner == out.owner.irq_owner;
    }
    out.reported_values_consistent = report_consistent;

    const bool mapping_ok =
        o.valid && o.gate_open && o.board_pass && o.isolation_local_ok &&
        o.rpm_global_unknown && o.map_status == MappingStatus::Ok &&
        o.map_matches == 1U && o.ownership_ppid == 0x514U &&
        o.ownership_sid == 5U && o.ownership_peripheral == 0x14U &&
        out.owner.write_owner_known && out.owner.irq_owner_known &&
        out.owner.write_owner == 0U && out.owner.irq_owner == 0U &&
        o.identity_ok && o.qpnp_type == 0x1cU && o.qpnp_subtype == 0x0aU &&
        o.identity_reads == 2U;
    out.local_owner_verified = mapping_ok &&
        inputs.pmic_buttons_shared_owner_ready;
    out.shared_lock_lane_ready = mapping_ok &&
        isLaneClean(o.lane_before) &&
        isLaneIdleUnpoisoned(o.lane_after) &&
        o.lane_after.generation == 7U;
    out.capture_config_valid = o.valid && o.capture_ok &&
        o.capture_reads == 5U && o.capture_write_transactions == 0U &&
        o.capture_write_callbacks == 0U && o.identity_ok;

    out.baseline_internal_ok = out.capture_config_valid &&
        out.config_report.mandatory_reads_ok && out.config_report.step_read_ok &&
        out.config_report.hardware_config_valid &&
        out.config_report.board_config_compatible &&
        (out.config_report.status == ConfigStatus::Disabled ||
         out.config_report.status == ConfigStatus::Ok) &&
        o.baseline_internal_ok && o.baseline_compat;
    const bool exact_reference =
        o.config.voltage_lsb == kA2b4VoltageLsb &&
        o.config.voltage_msb == kA2b4VoltageMsb &&
        o.config.mode_raw == kA2b4ModeRaw &&
        o.config.enable_raw == kA2b4EnableRaw &&
        o.config.upper_limit_lsb == kA2b4UpperLimitLsb &&
        o.config.upper_limit_msb == kA2b4UpperLimitMsb &&
        o.config.step_raw == kA2b4StepRaw;
    out.baseline_reference_match =
        out.baseline_internal_ok && exact_reference &&
        o.baseline_reference_ok && !o.baseline_drift;
    out.baseline_drift = o.baseline_drift ||
        !o.baseline_reference_ok || !exact_reference;

    out.fresh_reread_owner_changed = false;
    out.fresh_reread_baseline_changed = false;
    out.fresh_reread_ok = false;
    if (inputs.fresh_reread_present) {
        out.fresh_reread_owner_changed =
            inputs.fresh_owner_raw != o.ownership_raw;
        const uint16_t expected_voltage = static_cast<uint16_t>(
            static_cast<uint16_t>(o.config.voltage_lsb) |
            (static_cast<uint16_t>(o.config.voltage_msb) << 8U));
        out.fresh_reread_baseline_changed =
            inputs.fresh_enable_raw != o.config.enable_raw ||
            inputs.fresh_mode_raw != o.config.mode_raw ||
            inputs.fresh_voltage_mv != expected_voltage ||
            inputs.fresh_upper_limit_lsb != o.config.upper_limit_lsb ||
            inputs.fresh_upper_limit_msb != o.config.upper_limit_msb ||
            inputs.fresh_step_raw != o.config.step_raw;
        out.fresh_reread_ok =
            isLaneUsableForReread(inputs.fresh_lane) &&
            !out.fresh_reread_owner_changed &&
            !out.fresh_reread_baseline_changed;
    }

    out.provider_binding.shared_spmi_owner_ready =
        inputs.pmic_buttons_shared_owner_ready && out.local_owner_verified;
    out.provider_binding.shared_lock_and_lane_ready =
        out.shared_lock_lane_ready;
    out.provider_binding.unique_ppid_514_ee0_mapping =
        out.local_owner_verified;
    out.provider_binding.fts426_identity_verified =
        o.valid && o.identity_ok && o.qpnp_type == 0x1cU &&
        o.qpnp_subtype == 0x0aU && o.identity_reads == 2U;
    out.provider_binding.external_consumer_state_known =
        inputs.external_consumer_state == ExternalConsumerState::KnownQuiescent;

    uint32_t common = kPrewriteBlockerNone;
    if (!o.valid) common |= kPrewriteBlockerReplayInvalid;
    if (o.valid && !out.reported_values_consistent)
        common |= kPrewriteBlockerReportInconsistent;
    if (o.pmic_peripheral_writes != 0U ||
        o.provider_write_transactions != 0U ||
        o.write_callbacks != 0U ||
        o.done_pmic_peripheral_writes != 0U ||
        o.done_provider_write_transactions != 0U ||
        o.done_write_callbacks != 0U)
        common |= kPrewriteBlockerPmicWritesObserved;
    if (!out.capture_config_valid)
        common |= kPrewriteBlockerCaptureIncomplete;
    if (!out.owner.version_dispatch_known || !out.owner.write_owner_known ||
        !out.owner.irq_owner_known || out.owner.branch != SpmiArbBranch::V3)
        common |= kPrewriteBlockerOwnerSemantics;
    if (!out.local_owner_verified)
        common |= kPrewriteBlockerLocalOwner;
    if (!out.shared_lock_lane_ready ||
        !inputs.pmic_buttons_shared_owner_ready)
        common |= kPrewriteBlockerSharedLockLane;
    if (out.w1_conflict)
        common |= kPrewriteBlockerW1Conflict;
    if (inputs.external_consumer_state == ExternalConsumerState::Unknown)
        common |= kPrewriteBlockerExternalUnknown;
    else if (inputs.external_consumer_state == ExternalConsumerState::KnownConflict)
        common |= kPrewriteBlockerExternalConflict;
    if (!out.baseline_internal_ok)
        common |= kPrewriteBlockerBaselineInvalid;
    if (out.baseline_drift || !out.baseline_reference_match)
        common |= kPrewriteBlockerBaselineDrift;
    if (!inputs.fresh_reread_present)
        common |= kPrewriteBlockerRereadMissing;
    else {
        if (out.fresh_reread_owner_changed)
            common |= kPrewriteBlockerOwnerChanged;
        if (out.fresh_reread_baseline_changed)
            common |= kPrewriteBlockerBaselineChanged;
        if (!isLaneUsableForReread(inputs.fresh_lane))
            common |= kPrewriteBlockerRereadTimeout;
    }
    if (!inputs.actual_rail_state_known)
        common |= kPrewriteBlockerActualRailUnknown;
    if (!inputs.production_write_callback_ready)
        common |= kPrewriteBlockerProductionWriteMissing;

    out.s1_blocker_mask = common;
    out.s1_first_blocker = firstS1BlockerName(out.s1_blocker_mask);
    out.s1_preconditions_met = out.s1_blocker_mask == kPrewriteBlockerNone;

    out.gx_blocker_mask = out.s1_blocker_mask;
    if (!out.rpm_global_owner_proven)
        out.gx_blocker_mask |= kPrewriteBlockerRpmOwner;
    if (out.gx_supply_assessment.first_blocker !=
        cheeseburger_gpu_supply::SupplyBlocker::None)
        out.gx_blocker_mask |= kPrewriteBlockerGxSupply;
    out.gx_preconditions_met = out.gx_blocker_mask == kPrewriteBlockerNone;

    if (strcmp(out.s1_first_blocker, "none") != 0)
        out.gx_first_blocker = out.s1_first_blocker;
    else if (!out.rpm_global_owner_proven)
        out.gx_first_blocker = out.gx_rpm_first_blocker;
    else if (out.gx_supply_assessment.first_blocker !=
             cheeseburger_gpu_supply::SupplyBlocker::None)
        out.gx_first_blocker = out.gx_supply_first_blocker;
    else
        out.gx_first_blocker = "none";

    return out;
}

}  // namespace cheeseburger_gpu_a2b15
