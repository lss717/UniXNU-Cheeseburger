// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2B14Core.h"
#include "CheeseburgerPmic8005ProviderCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2b14;
using namespace cheeseburger_pmic8005;
using cheeseburger_gpu_a2b3::ApidMapRecord;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_a2b4::ConfigStatus;
using cheeseburger_gpu_a2b4::Pm8005ConfigObservation;

static ApidMapRecord records[512];

static void fill_records(uint32_t map_apid = 1U, uint32_t map_word = 0x00051400U,
                         uint32_t owner_raw = 0U, bool duplicate = false)
{
    std::memset(records, 0, sizeof(records));
    for (uint32_t i = 0U; i < 512U; ++i) records[i].apid = i;
    records[map_apid].map_word = map_word;
    records[map_apid].owner_raw = owner_raw;
    if (duplicate) {
        records[218].map_word = map_word;
        records[218].owner_raw = owner_raw;
    }
}

static Pm8005ConfigObservation good_config()
{
    Pm8005ConfigObservation c = {};
    c.voltage_read = ReadOutcome::Ok;
    c.voltage_lsb = 0xf0U;
    c.voltage_msb = 0x02U;
    c.mode_read = ReadOutcome::Ok;
    c.mode_raw = 0x06U;
    c.enable_read = ReadOutcome::Ok;
    c.enable_raw = 0x00U;
    c.upper_limit_read = ReadOutcome::Ok;
    c.upper_limit_lsb = 0x60U;
    c.upper_limit_msb = 0x04U;
    c.step_read = ReadOutcome::Ok;
    c.step_raw = 0x81U;
    return c;
}

static EvidenceInputs good_evidence()
{
    fill_records();
    static const int32_t known_apids[] = {4, 218, 219, -1, -1, -1, -1, -1, -1};
    static const uint32_t known_owners[] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    EvidenceInputs e = {};
    e.arb_version = 0x30000000U;
    e.records = records;
    e.record_count = 512U;
    e.known_apids = known_apids;
    e.known_owners = known_owners;
    e.known_count = 9U;
    e.identity_ok = true;
    e.identity_reads = 2U;
    e.capture_ok = true;
    e.capture_reads = 5U;
    e.config = good_config();
    e.lane_before = {};
    e.lane_after = {7U, false, false};
    static const SpmiLane known_lanes[] = {{}, {}, {}};
    e.known_lanes = known_lanes;
    e.known_lane_count = 3U;
    e.pmic_peripheral_writes = 0U;
    return e;
}

struct ReadOnlyReplay {
    Pm8005ConfigObservation observation = good_config();
    ReadOutcome mode_outcome = ReadOutcome::Ok;
    ReadOutcome enable_outcome = ReadOutcome::Ok;
    unsigned voltage_calls = 0U;
    unsigned mode_calls = 0U;
    unsigned enable_calls = 0U;
    unsigned upper_calls = 0U;
    unsigned step_calls = 0U;
};

static ReadOutcome replay_voltage(void *context, uint8_t *lsb, uint8_t *msb)
{
    ReadOnlyReplay *r = static_cast<ReadOnlyReplay *>(context);
    ++r->voltage_calls;
    *lsb = r->observation.voltage_lsb;
    *msb = r->observation.voltage_msb;
    return ReadOutcome::Ok;
}

static ReadOutcome replay_mode(void *context, uint8_t *raw)
{
    ReadOnlyReplay *r = static_cast<ReadOnlyReplay *>(context);
    ++r->mode_calls;
    if (r->mode_outcome != ReadOutcome::Ok) return r->mode_outcome;
    *raw = r->observation.mode_raw;
    return ReadOutcome::Ok;
}

static ReadOutcome replay_enable(void *context, uint8_t *raw)
{
    ReadOnlyReplay *r = static_cast<ReadOnlyReplay *>(context);
    ++r->enable_calls;
    if (r->enable_outcome != ReadOutcome::Ok) return r->enable_outcome;
    *raw = r->observation.enable_raw;
    return ReadOutcome::Ok;
}

static ReadOutcome replay_upper(void *context, uint8_t *lsb, uint8_t *msb)
{
    ReadOnlyReplay *r = static_cast<ReadOnlyReplay *>(context);
    ++r->upper_calls;
    *lsb = r->observation.upper_limit_lsb;
    *msb = r->observation.upper_limit_msb;
    return ReadOutcome::Ok;
}

static ReadOutcome replay_step(void *context, uint8_t *raw)
{
    ReadOnlyReplay *r = static_cast<ReadOnlyReplay *>(context);
    ++r->step_calls;
    *raw = r->observation.step_raw;
    return ReadOutcome::Ok;
}

static Pm8005ProviderIo read_only_io(ReadOnlyReplay *replay)
{
    Pm8005ProviderIo io = {};
    io.context = replay;
    io.read_voltage_pair = replay_voltage;
    io.read_mode = replay_mode;
    io.read_enable = replay_enable;
    io.read_upper_limit_pair = replay_upper;
    io.read_step = replay_step;
    // Deliberately leave write_voltage_pair, write_enable and wait_us null.
    return io;
}

int main()
{
    // The real provider's capture path works with read callbacks only; arm and
    // all write methods remain unavailable without the write callbacks.
    {
        ReadOnlyReplay replay;
        Pm8005S1ProviderCore provider(read_only_io(&replay));
        assert(!provider.ioReady());
        assert(provider.readsReady());
        Pm8005ConfigObservation obs = {};
        assert(provider.capture(&obs) == Pm8005ProviderOutcome::Success);
        assert(provider.stats().read_calls == 5U);
        assert(provider.stats().write_transactions == 0U);
        assert(obs.voltage_lsb == 0xf0U && obs.voltage_msb == 0x02U);
        assert(obs.mode_raw == 0x06U && obs.enable_raw == 0x00U);
        assert(obs.upper_limit_lsb == 0x60U && obs.upper_limit_msb == 0x04U);
        assert(obs.step_raw == 0x81U);
        assert(replay.voltage_calls == 1U && replay.mode_calls == 1U &&
               replay.enable_calls == 1U && replay.upper_calls == 1U &&
               replay.step_calls == 1U);
        assert(provider.arm(Pm8005OwnerBinding{}, obs) ==
               Pm8005ProviderOutcome::MissingIo);
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::InvalidState);
        assert(provider.setVoltage(700000U) == Pm8005ProviderOutcome::InvalidState);
    }

    // A read failure during provider capture is bounded and never reaches a
    // write callback.
    {
        ReadOnlyReplay replay;
        replay.enable_outcome = ReadOutcome::Timeout;
        Pm8005S1ProviderCore provider(read_only_io(&replay));
        Pm8005ConfigObservation obs = {};
        assert(provider.capture(&obs) == Pm8005ProviderOutcome::ReadTimeout);
        assert(provider.stats().read_calls == 3U);
        assert(provider.stats().write_transactions == 0U);
        assert(replay.voltage_calls == 1U && replay.mode_calls == 1U &&
               replay.enable_calls == 1U);
        assert(replay.upper_calls == 0U && replay.step_calls == 0U);
    }

    // Full read-only evidence replay: mapping, owner, known consumers, lane
    // identity, provider capture and baseline all agree.
    {
        ReadOnlyReplay replay;
        Pm8005S1ProviderCore provider(read_only_io(&replay));
        EvidenceInputs e = good_evidence();
        Pm8005ConfigObservation obs = {};
        assert(provider.capture(&obs) == Pm8005ProviderOutcome::Success);
        e.config = obs;
        e.capture_reads = provider.stats().read_calls;
        const EvidenceReport report = evaluateA2b14Evidence(e);
        assert(report.outcome == ProbeOutcome::Ok);
        assert(report.mapping_status == MappingStatus::Ok && report.mapping_unique);
        assert(report.apid == 1U && report.ppid == 0x514U && report.sid == 5U &&
               report.peripheral == 0x14U);
        assert(report.owner_low3 == 0U && report.owner_reserved == 0U &&
               report.owner_is_ee0);
        assert(report.known_consumer_count == 3U && report.known_consumer_scan_ok);
        assert(report.identity_ok && report.capture_ok);
        assert(report.known_lanes_idle && !report.known_lanes_poisoned);
        assert(report.lane_clean_before && report.lane_idle_after &&
               !report.lane_poisoned_after);
        assert(report.lane_generation_before == 0U && report.lane_generation_after == 7U);
        assert(report.expected_observer_commands == 7U &&
               report.observer_command_writes == 7U);
        assert(report.pmic_peripheral_writes == 0U);
        assert(report.provider_write_transactions == 0U);
        assert(report.baseline_internal_ok && report.baseline_reference_match);
        assert(report.config_report.status == ConfigStatus::Disabled);
        assert(report.config_report.board_config_compatible);
        assert(!report.read_owner_separate_observable);
        assert(!report.global_exclusive_owner_proven);
        assert(!report.actual_rail_observable);
        assert(!report.write_acceptance_observable);
    }

    // Boot-arg gate: default off, exact 1 only, and no other GPU/W1 probe.
    {
        GateInputs g = {};
        assert(a2b14Gate(g) == GateDecision::Disabled);
        g.requested_present = true;
        g.requested_value = 2U;
        assert(a2b14Gate(g) == GateDecision::Disabled);
        g.requested_value = 1U;
        assert(a2b14Gate(g) == GateDecision::Enabled);
        g.w1_present = true;
        g.w1_value = 20U;
        assert(a2b14Gate(g) == GateDecision::ConflictW1);
        g.w1_present = false;
        g.w1_value = 0U;
        bool *prior_present[] = {
            &g.a1_present, &g.a2a_present, &g.a2a1_present,
            &g.a2a2_present, &g.a2a3_present, &g.a2b_present,
            &g.a2b3_present, &g.a2b4_present, &g.a2b7_present,
        };
        uint32_t *const prior_value[] = {
            &g.a1_value, &g.a2a_value, &g.a2a1_value,
            &g.a2a2_value, &g.a2a3_value, &g.a2b_value,
            &g.a2b3_value, &g.a2b4_value, &g.a2b7_value,
        };
        for (unsigned i = 0U; i < sizeof(prior_present) / sizeof(prior_present[0]); ++i) {
            *prior_present[i] = true;
            *prior_value[i] = 1U;
            assert(a2b14Gate(g) == GateDecision::ConflictPriorGpu);
            *prior_value[i] = 0U;
            assert(a2b14Gate(g) == GateDecision::Enabled);
            *prior_present[i] = false;
        }
    }

    // Mapping/ownership failures stop before identity capture.
    {
        EvidenceInputs e = good_evidence();
        records[1].map_word = 0U;
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::MappingFailed);
    }
    {
        EvidenceInputs e = good_evidence();
        records[218].map_word = 0x00051400U;
        records[218].owner_raw = 0U;
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.outcome == ProbeOutcome::MappingFailed);
        assert(r.mapping_status == MappingStatus::DuplicateMapping);
    }
    {
        EvidenceInputs e = good_evidence();
        records[1].owner_raw = 1U;
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.mapping_status == MappingStatus::ForeignOwner);
        assert(r.outcome == ProbeOutcome::MappingFailed);
    }
    {
        EvidenceInputs e = good_evidence();
        records[1].owner_raw = 0x8U;
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.mapping_status == MappingStatus::OwnerInvalid);
        assert(r.outcome == ProbeOutcome::MappingFailed);
    }

    // Existing known-consumer collision and owner mismatch are separately
    // observable and fail closed.
    {
        EvidenceInputs e = good_evidence();
        static const int32_t colliding[] = {4, 218, 1};
        static const uint32_t owners[] = {0, 0, 0};
        e.known_apids = colliding;
        e.known_owners = owners;
        e.known_count = 3U;
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.known_consumer_collision);
        assert(r.outcome == ProbeOutcome::KnownConsumerCollision);
    }
    {
        EvidenceInputs e = good_evidence();
        static const int32_t known[] = {4, 218, 219};
        static const uint32_t owners[] = {0, 2, 0};
        e.known_apids = known;
        e.known_owners = owners;
        e.known_count = 3U;
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.known_consumer_owner_mismatch);
        assert(r.outcome == ProbeOutcome::KnownConsumerOwnerMismatch);
    }

    // Lane, identity, capture, write and counter faults have distinct
    // outcomes; PMIC peripheral writes are always zero in this model.
    {
        EvidenceInputs e = good_evidence();
        const SpmiLane busy[] = {{1U, true, false}};
        e.known_lanes = busy;
        e.known_lane_count = 1U;
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::KnownLaneBusy);
    }
    {
        EvidenceInputs e = good_evidence();
        const SpmiLane poisoned[] = {{1U, false, true}};
        e.known_lanes = poisoned;
        e.known_lane_count = 1U;
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::KnownLanePoisoned);
    }
    {
        EvidenceInputs e = good_evidence();
        e.lane_before = {1U, false, false};
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::LaneNotClean);
    }
    {
        EvidenceInputs e = good_evidence();
        e.lane_after = {2U, false, true};
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.outcome == ProbeOutcome::LaneUnavailable && r.lane_poisoned_after);
    }
    {
        EvidenceInputs e = good_evidence();
        e.pmic_peripheral_writes = 1U;
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::PmicPeripheralWriteObserved);
    }
    {
        EvidenceInputs e = good_evidence();
        e.provider_write_transactions = 1U;
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.outcome == ProbeOutcome::PmicPeripheralWriteObserved);
        assert(r.provider_write_transactions == 1U);
    }
    {
        EvidenceInputs e = good_evidence();
        e.identity_ok = false;
        e.identity_reads = 1U;
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::IdentityMissing);
    }
    {
        EvidenceInputs e = good_evidence();
        e.capture_ok = false;
        e.capture_reads = 4U;
        e.lane_after = {6U, false, false};
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::CaptureMissing);
    }
    {
        EvidenceInputs e = good_evidence();
        e.lane_after = {6U, false, false};
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::ObserverCountMismatch);
    }

    // Baseline validity and cross-boot consistency are separate checks.
    {
        EvidenceInputs e = good_evidence();
        e.config.upper_limit_lsb = 0x00U;
        e.config.upper_limit_msb = 0x04U;  // 1024 mV, below board max
        assert(evaluateA2b14Evidence(e).outcome == ProbeOutcome::BaselineInvalid);
    }
    {
        EvidenceInputs e = good_evidence();
        e.config.voltage_lsb = 0xe8U;      // 744 mV, valid but different baseline
        const EvidenceReport r = evaluateA2b14Evidence(e);
        assert(r.baseline_internal_ok);
        assert(!r.baseline_reference_match);
        assert(r.outcome == ProbeOutcome::BaselineDrift);
    }

    std::puts("PASS: GPU-A2b.14 read-only preflight/replay regressions");
    return 0;
}
