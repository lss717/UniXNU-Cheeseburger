// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2B16Core.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_gpu_a2b16;
using cheeseburger_gpu_a2b15::ExternalConsumerState;
using cheeseburger_gpu_a2b15::kAttestedArbVersion;
using cheeseburger_gpu_a2b15::kPrewriteBlockerActualRailUnknown;
using cheeseburger_gpu_a2b15::kPrewriteBlockerBaselineDrift;
using cheeseburger_gpu_a2b15::kPrewriteBlockerCaptureIncomplete;
using cheeseburger_gpu_a2b15::kPrewriteBlockerExternalUnknown;
using cheeseburger_gpu_a2b15::kPrewriteBlockerOwnerChanged;
using cheeseburger_gpu_a2b15::kPrewriteBlockerRereadTimeout;
using cheeseburger_gpu_a2b15::kPrewriteBlockerW1Conflict;
using cheeseburger_gpu_a2b15::replayA2b14Records;
using cheeseburger_gpu_a2b15::A2b14Record;
using cheeseburger_gpu_a2b15::A2b14RecordKind;
using cheeseburger_gpu_a2b15::A2b14Observation;
using cheeseburger_gpu_a2b15::A2b15PrewriteInputs;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_pmic8005_spmi::Pm8005SpmiBlocker;
using cheeseburger_pmic8005_spmi::Pm8005SpmiCommand;
using cheeseburger_pmic8005_spmi::Pm8005SpmiEmitOutcome;
using cheeseburger_pmic8005_spmi::Pm8005SpmiWriteOutcome;
using cheeseburger_rpm_owner::RpmOwnerEvidence;
using cheeseburger_pmic::SpmiLane;

static A2b14Record rec(A2b14RecordKind kind, uint32_t a = 0U, uint32_t b = 0U,
                       uint32_t c = 0U, uint32_t d = 0U, uint32_t e = 0U,
                       uint32_t f = 0U, uint32_t g = 0U, uint32_t h = 0U,
                       uint32_t i = 0U)
{
    A2b14Record r = {};
    r.kind = kind;
    r.v[0] = a; r.v[1] = b; r.v[2] = c; r.v[3] = d; r.v[4] = e;
    r.v[5] = f; r.v[6] = g; r.v[7] = h; r.v[8] = i;
    return r;
}

static void fill_actual_records(A2b14Record records[18])
{
    records[0] = rec(A2b14RecordKind::GateOpen, 1U);
    records[1] = rec(A2b14RecordKind::BoardPass, 1U, 1U);
    records[2] = rec(A2b14RecordKind::Isolation, 0U, 0U, 0U, 1U);
    records[3] = rec(A2b14RecordKind::Map,
                     static_cast<uint32_t>(MappingStatus::Ok), 1U, 1U, 0U,
                     0x00051400U);
    records[4] = rec(A2b14RecordKind::Ownership, 1U, 0x514U, 5U, 0x14U,
                     0U, 0x00000000U, 0U, 0U);
    records[5] = rec(A2b14RecordKind::ConsumerApids, 4U, 218U, 219U,
                     0xffffffffU, 0xffffffffU, 5U, 11U);
    records[6] = rec(A2b14RecordKind::ConsumerOwners, 0U, 0U, 0U, 0U, 0U);
    records[7] = rec(A2b14RecordKind::ConsumerLanes, 6U, 0U, 0U, 16U, 0U, 0U,
                     0U, 0U, 0U);
    records[8] = rec(A2b14RecordKind::ProbeLaneBefore, 0U, 0U, 0U);
    records[9] = rec(A2b14RecordKind::Identity, 1U, 0x1cU, 0x0aU, 2U);
    records[10] = rec(A2b14RecordKind::Capture, 1U, 5U, 0U, 0U);
    records[11] = rec(A2b14RecordKind::ProbeLaneAfter, 7U, 0U, 0U);
    records[12] = rec(A2b14RecordKind::CfgSet, 0x02f0U, 752000U, 1U, 0x06U,
                      1U, 1U, 0x00U, 0U, 1U);
    records[13] = rec(A2b14RecordKind::CfgUls, 0x0460U, 1120000U, 1U, 0x81U,
                      4363U, 1U, 0U);
    records[14] = rec(A2b14RecordKind::Baseline, 1U, 1U, 0U, 1U);
    records[15] = rec(A2b14RecordKind::Evidence, 0U);
    records[16] = rec(A2b14RecordKind::Writes, 7U, 7U, 0U, 0U, 0U, 0U);
    records[17] = rec(A2b14RecordKind::Done, 1U, 7U, 7U, 0U, 0U, 0U, 0U);
}

static RpmOwnerEvidence complete_rpm(bool w1_selected = false,
                                     bool w1_touched = false)
{
    RpmOwnerEvidence e = {};
    e.production_owner_ready = true;
    e.owner_identity_verified = true;
    e.global_single_reader_proven = true;
    e.global_single_writer_proven = true;
    e.transport_bound_to_owner = true;
    e.rx_dispatch_owner_ready = true;
    e.queues_quiescent = true;
    e.w1_raw_diagnostic_selected = w1_selected;
    e.w1_raw_ring_touched = w1_touched;
    return e;
}

static A2b15PrewriteInputs actual_prewrite(const A2b14Observation &observed)
{
    A2b15PrewriteInputs in = {};
    in.arb_version_observed = true;
    in.arb_version = kAttestedArbVersion;
    in.observed = observed;
    in.pmic_buttons_shared_owner_ready = true;
    in.external_consumer_state = ExternalConsumerState::Unknown;
    in.actual_rail_state_known = false;
    in.production_write_callback_ready = false;
    in.fresh_reread_present = false;
    return in;
}

static A2b15PrewriteInputs synthetic_local_ready(
    const A2b14Observation &observed, bool complete_rpm_owner)
{
    A2b15PrewriteInputs in = actual_prewrite(observed);
    in.external_consumer_state = ExternalConsumerState::KnownQuiescent;
    in.actual_rail_state_known = true;
    in.production_write_callback_ready = true;
    in.fresh_reread_present = true;
    in.fresh_owner_raw = observed.ownership_raw;
    in.fresh_enable_raw = observed.config.enable_raw;
    in.fresh_mode_raw = observed.config.mode_raw;
    in.fresh_voltage_mv = static_cast<uint16_t>(
        static_cast<uint16_t>(observed.config.voltage_lsb) |
        (static_cast<uint16_t>(observed.config.voltage_msb) << 8U));
    in.fresh_upper_limit_lsb = observed.config.upper_limit_lsb;
    in.fresh_upper_limit_msb = observed.config.upper_limit_msb;
    in.fresh_step_raw = observed.config.step_raw;
    in.fresh_lane = {0U, false, false};
    in.rpm_owner = complete_rpm_owner ? complete_rpm() : RpmOwnerEvidence{};
    return in;
}

static A2b16Inputs transaction_ready(const A2b15PrewriteInputs &prewrite)
{
    A2b16Inputs in = {};
    in.prewrite = prewrite;
    in.transaction_shared_lock_held = true;
    in.transaction_dedicated_observer_lane_owned = true;
    return in;
}

struct FakeSpmiBus {
    std::vector<Pm8005SpmiCommand> commands;
    Pm8005SpmiEmitOutcome next = Pm8005SpmiEmitOutcome::Completed;

    Pm8005SpmiEmitOutcome emit(const Pm8005SpmiCommand *command)
    {
        assert(command != nullptr);
        commands.push_back(*command);
        const Pm8005SpmiEmitOutcome outcome = next;
        next = Pm8005SpmiEmitOutcome::Completed;
        return outcome;
    }
};

static Pm8005SpmiEmitOutcome emit_trampoline(void *context,
                                             const Pm8005SpmiCommand *command)
{
    return static_cast<FakeSpmiBus *>(context)->emit(command);
}

int main()
{
    A2b14Record records[18];
    fill_actual_records(records);
    A2b14Observation observed = {};
    assert(replayA2b14Records(records, 18U, &observed));
    assert(observed.valid);

    // Actual A2b.14 evidence stays blocked in both layers.  No lane or injected
    // callback is touched by the combined gate.
    {
        A2b16Inputs actual = {};
        actual.prewrite = actual_prewrite(observed);
        const A2b16Decision d = evaluateA2b16S1Gate(actual);
        assert(!d.s1_hardware_requires_rpm_owner);
        assert(d.s1_current_impl_requires_rpm_owner);
        assert(!d.s1_prewrite_non_rpm_ready);
        assert(!d.s1_current_impl_spmi_gate_ready);
        assert(!d.s1_injected_emit_gate_ready);
        assert(!d.authorizes_write && !d.runtime_write_permit);
        assert(std::strcmp(d.s1_combined_first_blocker,
                           "external-consumer-state-unknown") == 0);

        FakeSpmiBus bus;
        SpmiLane lane = {};
        const A2b16InjectedEmitResult result = attemptA2b16InjectedEmit(
            actual, &lane, 0x94U, 0x02U, emit_trampoline, &bus);
        assert(result.prewrite_blocked_before_spmi);
        assert(!result.spmi_gate_invoked);
        assert(!result.decision.s1_injected_emit_gate_ready);
        assert(bus.commands.empty());
        assert(!lane.active && !lane.poisoned && lane.generation == 0U);
    }

    // The interface correction: with every local A2b.15 precondition met but
    // no RPM owner evidence, A2b.15 can report its S1 non-RPM gate ready while
    // the current A2b.13 write contract still blocks at its own bottom gate.
    {
        A2b16Inputs no_rpm = transaction_ready(
            synthetic_local_ready(observed, false));
        const A2b16Decision d = evaluateA2b16S1Gate(no_rpm);
        assert(d.a2b15.s1_preconditions_met);
        assert(d.s1_prewrite_non_rpm_ready);
        assert(d.s1_prewrite_non_rpm_blocker_mask == 0U);
        assert(!d.s1_current_impl_spmi_gate_ready);
        assert(d.spmi_gate_assessment.first_blocker ==
               Pm8005SpmiBlocker::RpmOwnerBlocked);
        assert((d.spmi_gate_assessment.blocker_mask & (1U << 6U)) != 0U);
        assert(std::strcmp(d.s1_current_impl_spmi_gate_first_blocker,
                           "rpm-owner-or-w1-conflict") == 0);
        assert(std::strcmp(d.s1_combined_first_blocker,
                           "rpm-owner-or-w1-conflict") == 0);
        assert(!d.s1_injected_emit_gate_ready);
        assert(!d.authorizes_write && !d.runtime_write_permit);

        FakeSpmiBus bus;
        SpmiLane lane = {};
        const A2b16InjectedEmitResult result = attemptA2b16InjectedEmit(
            no_rpm, &lane, 0x94U, 0x02U, emit_trampoline, &bus);
        assert(!result.prewrite_blocked_before_spmi);
        assert(result.spmi_gate_invoked);
        assert(result.spmi.outcome == Pm8005SpmiWriteOutcome::Blocked);
        assert(result.spmi.gate_blocker == Pm8005SpmiBlocker::RpmOwnerBlocked);
        assert(result.spmi.emit_calls == 0U);
        assert(bus.commands.empty());
        assert(!lane.active && !lane.poisoned && lane.generation == 0U);
        assert(!result.decision.authorizes_write);
    }

    // With all gates supplied for a host-only injected callback, the combined
    // layer reaches the unchanged A2b.13 encoder exactly once.  This remains a
    // test-only callback gate; the decision never authorizes a production write.
    {
        A2b16Inputs ready = transaction_ready(
            synthetic_local_ready(observed, true));
        const A2b16Decision d = evaluateA2b16S1Gate(ready);
        assert(d.a2b15.s1_preconditions_met);
        assert(d.s1_prewrite_non_rpm_ready);
        assert(d.s1_current_impl_spmi_gate_ready);
        assert(d.s1_injected_emit_gate_ready);
        assert(std::strcmp(d.s1_combined_first_blocker, "none") == 0);
        assert(!d.authorizes_write && !d.runtime_write_permit);

        FakeSpmiBus bus;
        SpmiLane lane = {};
        const A2b16InjectedEmitResult result = attemptA2b16InjectedEmit(
            ready, &lane, 0x94U, 0x02U, emit_trampoline, &bus);
        assert(!result.prewrite_blocked_before_spmi);
        assert(result.spmi_gate_invoked);
        assert(result.spmi.outcome == Pm8005SpmiWriteOutcome::Completed);
        assert(result.spmi.emit_calls == 1U && result.spmi.generation == 1U);
        assert(!result.spmi.lane_poisoned && !lane.active && !lane.poisoned);
        assert(bus.commands.size() == 1U);
        const Pm8005SpmiCommand &c = bus.commands[0];
        assert(c.sid == 5U && c.ppid == 0x0514U && c.ee == 0U);
        assert(c.offset == 0x40U && c.length == 2U && c.command == 0x401U);
        assert(c.data == 0x0294U && c.mapped_apid == 1U);
        assert(!result.decision.authorizes_write);
    }

    // W1 selected/touched is a hard conflict in both layers.  The A2b.15
    // pre-write gate short-circuits before any lane or callback, while the
    // A2b.13 gate independently reports RpmOwnerBlocked if reached.
    for (unsigned variant = 0U; variant < 2U; ++variant) {
        A2b15PrewriteInputs in = synthetic_local_ready(observed, true);
        in.rpm_owner = complete_rpm(variant == 0U, variant == 1U);
        A2b16Inputs x = transaction_ready(in);
        const A2b16Decision d = evaluateA2b16S1Gate(x);
        assert(d.a2b15.w1_conflict);
        assert((d.a2b15.s1_blocker_mask & kPrewriteBlockerW1Conflict) != 0U);
        assert(d.spmi_gate_assessment.first_blocker ==
               Pm8005SpmiBlocker::RpmOwnerBlocked);
        assert(!d.s1_prewrite_non_rpm_ready);
        assert(!d.s1_injected_emit_gate_ready);
        assert(std::strcmp(d.s1_combined_first_blocker,
                           "rpm-w1-raw-conflict") == 0);

        FakeSpmiBus bus;
        SpmiLane lane = {};
        const A2b16InjectedEmitResult result = attemptA2b16InjectedEmit(
            x, &lane, 0x94U, 0x02U, emit_trampoline, &bus);
        assert(result.prewrite_blocked_before_spmi);
        assert(!result.spmi_gate_invoked);
        assert(bus.commands.empty());
        assert(lane.generation == 0U && !lane.active && !lane.poisoned);
    }

    // External consumer, owner, baseline, reread and timeout failures all stop
    // at the A2b.15 gate before the A2b.13 lane/callback is entered.
    {
        A2b16Inputs external_unknown = transaction_ready(
            synthetic_local_ready(observed, true));
        external_unknown.prewrite.external_consumer_state =
            ExternalConsumerState::Unknown;
        const A2b16Decision eu = evaluateA2b16S1Gate(external_unknown);
        assert(eu.s1_prewrite_non_rpm_ready == false);
        assert((eu.s1_prewrite_non_rpm_blocker_mask &
                kPrewriteBlockerExternalUnknown) != 0U);

        A2b15PrewriteInputs owner_changed =
            synthetic_local_ready(observed, true);
        owner_changed.observed.ownership_raw = 1U;
        owner_changed.observed.map_owner = 1U;
        owner_changed.observed.ownership_owner_low3 = 1U;
        owner_changed.observed.reported_write_owner = 1U;
        owner_changed.observed.reported_irq_owner = 1U;
        A2b16Inputs owner_changed_x = transaction_ready(owner_changed);
        const A2b16Decision oc = evaluateA2b16S1Gate(owner_changed_x);
        assert(!oc.a2b15.local_owner_verified);
        assert(!oc.s1_prewrite_non_rpm_ready);

        A2b15PrewriteInputs reread_changed =
            synthetic_local_ready(observed, true);
        reread_changed.fresh_owner_raw = 1U;
        A2b16Inputs reread_changed_x = transaction_ready(reread_changed);
        const A2b16Decision rc = evaluateA2b16S1Gate(reread_changed_x);
        assert((rc.s1_prewrite_non_rpm_blocker_mask &
                kPrewriteBlockerOwnerChanged) != 0U);

        A2b15PrewriteInputs drift =
            synthetic_local_ready(observed, true);
        drift.observed.config.voltage_lsb = 0xf4U;
        drift.observed.config.voltage_msb = 0x02U;
        drift.observed.reported_voltage_uv = 756000U;
        drift.observed.baseline_reference_ok = false;
        drift.observed.baseline_drift = true;
        drift.fresh_voltage_mv = 0x02f4U;
        A2b16Inputs drift_x = transaction_ready(drift);
        const A2b16Decision bd = evaluateA2b16S1Gate(drift_x);
        assert((bd.s1_prewrite_non_rpm_blocker_mask &
                kPrewriteBlockerBaselineDrift) != 0U);

        A2b15PrewriteInputs timeout =
            synthetic_local_ready(observed, true);
        timeout.observed.capture_ok = false;
        timeout.observed.capture_reads = 3U;
        timeout.observed.config.enable_read = ReadOutcome::Timeout;
        timeout.observed.lane_after = {5U, false, true};
        timeout.fresh_lane = {5U, false, true};
        A2b16Inputs timeout_x = transaction_ready(timeout);
        const A2b16Decision to = evaluateA2b16S1Gate(timeout_x);
        assert((to.s1_prewrite_non_rpm_blocker_mask &
                kPrewriteBlockerCaptureIncomplete) != 0U);
        assert((to.s1_prewrite_non_rpm_blocker_mask &
                kPrewriteBlockerRereadTimeout) != 0U);

        const A2b16Inputs *candidates[] = {&external_unknown,
                                           &owner_changed_x,
                                           &reread_changed_x,
                                           &drift_x, &timeout_x};
        for (const A2b16Inputs *candidate : candidates) {
            FakeSpmiBus bus;
            SpmiLane lane = {};
            const A2b16InjectedEmitResult result = attemptA2b16InjectedEmit(
                *candidate, &lane, 0x94U, 0x02U, emit_trampoline, &bus);
            assert(result.prewrite_blocked_before_spmi);
            assert(!result.spmi_gate_invoked);
            assert(bus.commands.empty());
            assert(lane.generation == 0U && !lane.active && !lane.poisoned);
        }
    }

    // Call-site lock/lane facts are not inferred from the historical snapshot:
    // even with complete RPM evidence, a missing transaction capability is
    // rejected by the bottom A2b.13 gate before any callback.
    {
        A2b16Inputs no_lock = transaction_ready(
            synthetic_local_ready(observed, true));
        no_lock.transaction_shared_lock_held = false;
        const A2b16Decision l = evaluateA2b16S1Gate(no_lock);
        assert(l.s1_prewrite_non_rpm_ready);
        assert(l.spmi_gate_assessment.first_blocker ==
               Pm8005SpmiBlocker::SharedLockNotHeld);
        assert(std::strcmp(l.s1_combined_first_blocker,
                           "spmi-shared-lock-not-held") == 0);

        FakeSpmiBus bus;
        SpmiLane lane = {};
        const A2b16InjectedEmitResult result = attemptA2b16InjectedEmit(
            no_lock, &lane, 0x94U, 0x02U, emit_trampoline, &bus);
        assert(result.spmi_gate_invoked);
        assert(result.spmi.outcome == Pm8005SpmiWriteOutcome::Blocked);
        assert(result.spmi.emit_calls == 0U);
        assert(bus.commands.empty() && lane.generation == 0U);

        A2b16Inputs no_lane = transaction_ready(
            synthetic_local_ready(observed, true));
        no_lane.transaction_dedicated_observer_lane_owned = false;
        const A2b16Decision ln = evaluateA2b16S1Gate(no_lane);
        assert(ln.spmi_gate_assessment.first_blocker ==
               Pm8005SpmiBlocker::DedicatedLaneMissing);
        assert(!ln.s1_injected_emit_gate_ready);
    }

    std::puts("PASS: GPU-A2b.16 combined PM8005 prewrite and SPMI gate regressions");
    return 0;
}
