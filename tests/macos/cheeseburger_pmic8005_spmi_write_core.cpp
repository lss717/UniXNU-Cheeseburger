// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerPmic8005SpmiWriteCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_pmic8005_spmi;
using namespace cheeseburger_rpm_owner;
using cheeseburger_pmic::SpmiLane;

static RpmOwnerEvidence ready_rpm()
{
    RpmOwnerEvidence e = {};
    e.production_owner_ready = true;
    e.owner_identity_verified = true;
    e.global_single_reader_proven = true;
    e.global_single_writer_proven = true;
    e.transport_bound_to_owner = true;
    e.rx_dispatch_owner_ready = true;
    e.queues_quiescent = true;
    return e;
}

static Pm8005SpmiOwnerGate ready_gate()
{
    Pm8005SpmiOwnerGate g = {};
    g.shared_spmi_owner_ready = true;
    g.shared_lock_held = true;
    g.dedicated_observer_lane_owned = true;
    g.unique_ppid_514_ee0_mapping = true;
    g.write_owner_ee0 = true;
    g.mapped_apid = 42u;
    g.rpm_owner = ready_rpm();
    return g;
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
    // Exact COMMON2 two-byte EXT_WRITEL encoding: command 0x401 and little
    // endian packed data.  A split one-byte write at 0x40 or 0x41 is rejected.
    {
        Pm8005SpmiCommand c = {};
        assert(encodePm8005S1VoltageWrite(0x40u, 2u, 0xbcu, 0x02u, &c));
        assert(c.sid == 5u && c.ppid == 0x0514u && c.ee == 0u);
        assert(c.offset == 0x40u && c.length == 2u);
        assert(c.command == 0x401u);
        assert(c.data == 0x02bcu);
        assert(!encodePm8005S1VoltageWrite(0x40u, 1u, 0xbcu, 0u, &c));
        assert(!encodePm8005S1VoltageWrite(0x41u, 1u, 0x02u, 0u, &c));
        assert(!encodePm8005S1VoltageWrite(0x41u, 2u, 0xbcu, 0x02u, &c));
        assert(!encodePm8005S1VoltageWrite(0x40u, 3u, 0xbcu, 0x02u, &c));
        assert(!encodePm8005S1VoltageWrite(0x40u, 2u, 0xbcu, 0x02u, nullptr));
    }

    // Successful single transaction: exactly one callback, one generation,
    // lane returned active=false and not poisoned.
    {
        FakeSpmiBus bus;
        SpmiLane lane = {};
        const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
            ready_gate(), &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
        assert(r.outcome == Pm8005SpmiWriteOutcome::Completed);
        assert(r.gate_blocker == Pm8005SpmiBlocker::None && r.blocker_mask == 0u);
        assert(r.emit_calls == 1u && r.generation == 1u);
        assert(!r.lane_poisoned && !lane.active && !lane.poisoned);
        assert(bus.commands.size() == 1u);
        const Pm8005SpmiCommand &c = bus.commands[0];
        assert(c.command == 0x401u && c.data == 0x02bcu);
        assert(c.sid == 5u && c.ppid == 0x0514u && c.ee == 0u);
        assert(c.offset == 0x40u && c.length == 2u && c.mapped_apid == 42u);
    }

    // Definite rejection emits once and completes the lane without poisoning.
    {
        FakeSpmiBus bus;
        bus.next = Pm8005SpmiEmitOutcome::Rejected;
        SpmiLane lane = {};
        const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
            ready_gate(), &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
        assert(r.outcome == Pm8005SpmiWriteOutcome::Rejected);
        assert(r.emit_calls == 1u && !lane.active && !lane.poisoned);
        assert(bus.commands.size() == 1u);
    }

    // Unknown bus outcome poisons the lane in the same generation.  The
    // poisoned lane can never be reused.
    {
        FakeSpmiBus bus;
        bus.next = Pm8005SpmiEmitOutcome::Unknown;
        SpmiLane lane = {};
        const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
            ready_gate(), &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
        assert(r.outcome == Pm8005SpmiWriteOutcome::Unknown);
        assert(r.lane_poisoned && !lane.active && lane.poisoned);
        assert(r.generation == 1u && r.emit_calls == 1u);
        const Pm8005SpmiWriteResult again = writePm8005S1VoltagePair(
            ready_gate(), &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
        assert(again.outcome == Pm8005SpmiWriteOutcome::LaneUnavailable);
        assert(again.emit_calls == 0u && bus.commands.size() == 1u);
    }

    // Every gate fact independently blocks before lane acquisition or emit.
    {
        struct Case {
            int field;
            Pm8005SpmiBlocker blocker;
        };
        const Case cases[] = {
            {0, Pm8005SpmiBlocker::SharedOwnerMissing},
            {1, Pm8005SpmiBlocker::SharedLockNotHeld},
            {2, Pm8005SpmiBlocker::DedicatedLaneMissing},
            {3, Pm8005SpmiBlocker::UniqueMappingMissing},
            {4, Pm8005SpmiBlocker::WriteOwnerNotEe0},
        };
        for (const Case &c : cases) {
            Pm8005SpmiOwnerGate gate = ready_gate();
            bool *fields[] = {
                &gate.shared_spmi_owner_ready, &gate.shared_lock_held,
                &gate.dedicated_observer_lane_owned,
                &gate.unique_ppid_514_ee0_mapping, &gate.write_owner_ee0,
            };
            *fields[c.field] = false;
            FakeSpmiBus bus;
            SpmiLane lane = {};
            const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
                gate, &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
            assert(r.outcome == Pm8005SpmiWriteOutcome::Blocked);
            assert(r.gate_blocker == c.blocker);
            assert(r.emit_calls == 0u && bus.commands.empty());
            assert(!lane.active && !lane.poisoned && lane.generation == 0u);
        }
    }

    // Reserved/invalid APID is rejected.
    {
        Pm8005SpmiOwnerGate gate = ready_gate();
        gate.mapped_apid = 0x1ffu;
        FakeSpmiBus bus;
        SpmiLane lane = {};
        const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
            gate, &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
        assert(r.outcome == Pm8005SpmiWriteOutcome::Blocked);
        assert(r.gate_blocker == Pm8005SpmiBlocker::MappedApidInvalid);
        assert(bus.commands.empty() && !lane.active);
    }

    // W1 raw diagnostic, touched state and a second RPM reader/writer conflict
    // through the shared A2b.10 owner evidence: no lane or emit is allowed.
    {
        struct RpmCase {
            bool RpmOwnerEvidence::*field;
        };
        const RpmCase cases[] = {
            {&RpmOwnerEvidence::w1_raw_diagnostic_selected},
            {&RpmOwnerEvidence::w1_raw_ring_touched},
            {&RpmOwnerEvidence::other_reader_or_writer_present},
            {&RpmOwnerEvidence::global_single_reader_proven},
        };
        for (const RpmCase &c : cases) {
            Pm8005SpmiOwnerGate gate = ready_gate();
            gate.rpm_owner.*c.field = false;
            if (c.field == &RpmOwnerEvidence::w1_raw_diagnostic_selected ||
                c.field == &RpmOwnerEvidence::w1_raw_ring_touched ||
                c.field == &RpmOwnerEvidence::other_reader_or_writer_present) {
                gate.rpm_owner.*c.field = true;
                // Keep all other RPM facts true so the conflict is isolated.
                if (c.field == &RpmOwnerEvidence::other_reader_or_writer_present)
                    gate.rpm_owner.global_single_reader_proven = true;
            }
            FakeSpmiBus bus;
            SpmiLane lane = {};
            const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
                gate, &lane, 0xbcu, 0x02u, emit_trampoline, &bus);
            assert(r.outcome == Pm8005SpmiWriteOutcome::Blocked);
            assert(r.gate_blocker == Pm8005SpmiBlocker::RpmOwnerBlocked);
            assert((r.blocker_mask & (1u << 6u)) != 0u);
            assert(bus.commands.empty() && !lane.active);
        }
    }

    // An already-active lane is unavailable and cannot steal/compose another
    // transaction.  A null callback fails before lane acquisition.
    {
        FakeSpmiBus bus;
        SpmiLane active_lane = {};
        assert(spmiLaneBegin(&active_lane));
        const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
            ready_gate(), &active_lane, 0xbcu, 0x02u, emit_trampoline, &bus);
        assert(r.outcome == Pm8005SpmiWriteOutcome::LaneUnavailable);
        assert(bus.commands.empty());
        assert(active_lane.active);
    }
    {
        SpmiLane lane = {};
        const Pm8005SpmiWriteResult r = writePm8005S1VoltagePair(
            ready_gate(), &lane, 0xbcu, 0x02u, nullptr, nullptr);
        assert(r.outcome == Pm8005SpmiWriteOutcome::InvalidCallback);
        assert(r.emit_calls == 0u && lane.generation == 0u && !lane.active);
    }

    std::puts("PASS: GPU-A2b.13 PM8005 SPMI two-byte command regressions");
    return 0;
}
