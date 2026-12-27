// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2B15Core.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2b15;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_a2b4::ConfigStatus;
using cheeseburger_gpu_supply::GpuSupplyInputs;
using cheeseburger_gpu_power_lease::PowerLeaseBaseline;
using cheeseburger_gpu_power_lease::PowerLeaseProvider;
using cheeseburger_gpu_power_lease::PowerLeaseTargets;
using cheeseburger_gpu_power_lease::SupplyLeaseMachine;
using cheeseburger_gpu_power_lease::LeaseState;
using cheeseburger_rpm_mx::MxBaselineSource;
using cheeseburger_rpm_mx::MxKey;
using cheeseburger_rpm_mx::MxSet;
using cheeseburger_rpm_mx::MxVoteManager;
using cheeseburger_rpm_mx::RpmReceiveStatus;
using cheeseburger_rpm_mx::RpmSingleReaderChannel;
using cheeseburger_rpm_mx::RpmTransport;
using cheeseburger_rpm_owner::RpmOwnerEvidence;
using cheeseburger_pmic8005::Pm8005ProviderIo;
using cheeseburger_pmic8005::Pm8005ProviderOutcome;
using cheeseburger_pmic8005::Pm8005S1ProviderCore;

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
    // The 18 records actually emitted by the single A2b.14 on-device run.
    records[0] = rec(A2b14RecordKind::GateOpen, 1U);
    records[1] = rec(A2b14RecordKind::BoardPass, 1U, 1U);
    records[2] = rec(A2b14RecordKind::Isolation, 0U, 0U, 0U, 1U);
    records[3] = rec(A2b14RecordKind::Map,
                     static_cast<uint32_t>(MappingStatus::Ok), 1U, 1U, 0U,
                     0x00051400U);
    records[4] = rec(A2b14RecordKind::Ownership, 1U, 0x514U, 5U, 0x14U,
                     0U, 0x00000000U, 0U, 0U);
    records[5] = rec(A2b14RecordKind::ConsumerApids, 4U, 218U, 219U, 0xffffffffU,
                     0xffffffffU, 5U, 11U);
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

static RpmOwnerEvidence no_rpm_owner()
{
    RpmOwnerEvidence e = {};
    return e;
}

static RpmOwnerEvidence complete_rpm_owner(bool w1_selected = false,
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

static GpuSupplyInputs observed_supply_inputs()
{
    GpuSupplyInputs s = {};
    s.spmi_bus_owner_ready = true;  // local PmicButtons owner/mapping was observed
    // No production write path, CPR4 owner, mem-acc, RPM/MX or GDSC owner exists.
    return s;
}

static GpuSupplyInputs complete_supply_inputs()
{
    GpuSupplyInputs s = {};
    s.spmi_bus_owner_ready = true;
    s.pm8005_s1_provider_ready = true;
    s.cpr4_controller_owner_ready = true;
    s.cpr4_fuses.available = true;
    s.cpr4_fuses.fusing_rev = 2U;
    s.cpr4_fuses.init_voltage[0] = 7U;
    s.cpr4_fuses.init_voltage[1] = 4U;
    s.cpr4_fuses.init_voltage[2] = 5U;
    s.cpr4_fuses.init_voltage[3] = 4U;
    s.cpr4_fuses.limitation_present = true;
    s.cpr4_fuses.limitation = 0U;
    s.cpr4_fuses.force_highest_corner_present = true;
    s.cpr4_fuses.force_highest_corner = 0U;
    s.cpr4_fuses.offset_voltage_present = false;
    s.cpr4_calibration_owner_ready = true;
    s.pm8005_target_known = true;
    s.pm8005_target_uv = 660000U;
    s.gfx_mem_acc_provider_ready = true;
    s.shared_mx_owner_ready = true;
    s.shared_mx_baseline_known = true;
    s.gfx3d_root_clock_owner_ready = true;
    s.gdsc_probe_owner_ready = true;
    s.gx_gdscr_wait_verified = true;
    return s;
}

static A2b15PrewriteInputs actual_inputs(const A2b14Observation &observed)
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
    in.rpm_owner = no_rpm_owner();
    in.gx_supply = observed_supply_inputs();
    return in;
}

static bool ready_for_s1(const A2b15PrewriteInputs &base,
                         A2b15PrewriteInputs *out)
{
    *out = base;
    out->external_consumer_state = ExternalConsumerState::KnownQuiescent;
    out->actual_rail_state_known = true;
    out->production_write_callback_ready = true;
    out->fresh_reread_present = true;
    out->fresh_owner_raw = base.observed.ownership_raw;
    out->fresh_enable_raw = base.observed.config.enable_raw;
    out->fresh_mode_raw = base.observed.config.mode_raw;
    out->fresh_voltage_mv = static_cast<uint16_t>(
        static_cast<uint16_t>(base.observed.config.voltage_lsb) |
        (static_cast<uint16_t>(base.observed.config.voltage_msb) << 8U));
    out->fresh_upper_limit_lsb = base.observed.config.upper_limit_lsb;
    out->fresh_upper_limit_msb = base.observed.config.upper_limit_msb;
    out->fresh_step_raw = base.observed.config.step_raw;
    out->fresh_lane = {0U, false, false};
    return true;
}

struct WriteCallbackProbe {
    uint32_t read_calls = 0U;
    uint32_t write_calls = 0U;
    uint32_t wait_calls = 0U;
};

static ReadOutcome dummy_read_pair(void *context, uint8_t *lsb, uint8_t *msb)
{
    auto *p = static_cast<WriteCallbackProbe *>(context);
    ++p->read_calls;
    if (lsb != nullptr) *lsb = 0U;
    if (msb != nullptr) *msb = 0U;
    return ReadOutcome::Failed;
}

static ReadOutcome dummy_read_byte(void *context, uint8_t *value)
{
    auto *p = static_cast<WriteCallbackProbe *>(context);
    ++p->read_calls;
    if (value != nullptr) *value = 0U;
    return ReadOutcome::Failed;
}

static cheeseburger_pmic8005::Pm8005WriteOutcome dummy_write_pair(
    void *context, uint8_t, uint8_t)
{
    auto *p = static_cast<WriteCallbackProbe *>(context);
    ++p->write_calls;
    return cheeseburger_pmic8005::Pm8005WriteOutcome::NotApplied;
}

static cheeseburger_pmic8005::Pm8005WriteOutcome dummy_write_byte(
    void *context, uint8_t)
{
    auto *p = static_cast<WriteCallbackProbe *>(context);
    ++p->write_calls;
    return cheeseburger_pmic8005::Pm8005WriteOutcome::NotApplied;
}

static bool dummy_wait(void *context, uint32_t)
{
    auto *p = static_cast<WriteCallbackProbe *>(context);
    ++p->wait_calls;
    return false;
}

static Pm8005ProviderIo dummy_io(WriteCallbackProbe *probe)
{
    Pm8005ProviderIo io = {};
    io.context = probe;
    io.read_voltage_pair = dummy_read_pair;
    io.read_mode = dummy_read_byte;
    io.read_enable = dummy_read_byte;
    io.read_upper_limit_pair = dummy_read_pair;
    io.read_step = dummy_read_byte;
    io.write_voltage_pair = dummy_write_pair;
    io.write_enable = dummy_write_byte;
    io.wait_us = dummy_wait;
    return io;
}

class NullRpmTransport : public RpmTransport {
public:
    bool submit(const uint32_t *, uint32_t) override
    {
        ++submit_calls;
        return false;
    }
    RpmReceiveStatus receive(uint32_t *, uint32_t, uint32_t *word_count) override
    {
        ++receive_calls;
        if (word_count != nullptr) *word_count = 0U;
        return RpmReceiveStatus::NoFrame;
    }
    uint32_t submit_calls = 0U;
    uint32_t receive_calls = 0U;
};

static PowerLeaseTargets lease_targets()
{
    PowerLeaseTargets t = {};
    t.pm8005_target_uv = 660000U;
    t.gfx_corner = 2U;
    t.gfx_mem_acc_selector = 1U;
    t.mx_active_level = 128U;
    t.mx_active_enable = 1U;
    return t;
}

static PowerLeaseBaseline lease_baseline(const RpmOwnerEvidence &rpm,
                                         bool external_known)
{
    PowerLeaseBaseline b = {};
    b.pm8005_known = true;
    b.pm8005_enabled = false;
    b.pm8005_set_uv = 752000U;
    b.gfx_corner_known = true;
    b.gfx_corner_enabled = false;
    b.gfx_corner = 1U;
    b.gfx_mem_acc_known = true;
    b.gfx_mem_acc_selector = 2U;
    b.gfx3d_root_clock_known = true;
    b.gfx3d_root_clock_enabled = false;
    b.external_consumer_state_known = external_known;
    b.rpm_owner = rpm;
    return b;
}

static void seed_mx(MxVoteManager *mx)
{
    assert(mx->establishBaseline(MxSet::Active, MxKey::Level, 384U,
                                 MxBaselineSource::OwnerBoot));
    assert(mx->establishBaseline(MxSet::Active, MxKey::Enable, 1U,
                                 MxBaselineSource::OwnerBoot));
    assert(mx->establishBaseline(MxSet::Sleep, MxKey::Level, 16U,
                                 MxBaselineSource::OwnerBoot));
    assert(mx->establishBaseline(MxSet::Sleep, MxKey::Enable, 0U,
                                 MxBaselineSource::OwnerBoot));
}

int main()
{
    // Version dispatch and the two ownership implementations are distinct.
    {
        const OwnerResolution v3 = resolveSpmiOwnerSemantics(
            true, 0x30000000U, true, 0U, 0x00051400U, true);
        assert(v3.branch == SpmiArbBranch::V3);
        assert(v3.version_dispatch_known && v3.owner_raw_observed);
        assert(v3.write_owner_known && v3.write_owner == 0U);
        assert(v3.irq_owner_known && v3.irq_owner == 0U);
        assert(v3.find_apid_aliases_write_and_irq_owner);
        assert(!v3.irq_owner_uses_map_bit && !v3.write_owner_checked_by_mode);
        assert(!v3.read_owner_known && !v3.global_exclusive_owner_known);

        const OwnerResolution v5_no_irq = resolveSpmiOwnerSemantics(
            true, 0x50000000U, true, 0U, 0x00051400U, true);
        assert(v5_no_irq.branch == SpmiArbBranch::V5);
        assert(v5_no_irq.write_owner_known && v5_no_irq.write_owner == 0U);
        assert(!v5_no_irq.irq_owner_known && v5_no_irq.irq_owner_uses_map_bit);
        assert(!v5_no_irq.find_apid_aliases_write_and_irq_owner);

        const OwnerResolution v5_map_irq = resolveSpmiOwnerSemantics(
            true, 0x50000000U, true, 0U, 0x01051400U, true);
        assert(v5_map_irq.irq_owner_known && v5_map_irq.irq_owner == 0U);

        const OwnerResolution v2 = resolveSpmiOwnerSemantics(
            true, 0x20010000U, true, 0U, 0x00051400U, true);
        assert(v2.branch == SpmiArbBranch::V2);
        assert(v2.write_owner_checked_by_mode);
        assert(v2.write_owner == 0U && v2.irq_owner == 0U);

        const OwnerResolution none = resolveSpmiOwnerSemantics(
            false, 0U, false, 0U, 0U, true);
        assert(none.branch == SpmiArbBranch::Unknown);
        assert(!none.write_owner_known && !none.irq_owner_known);
    }

    A2b14Record records[18];
    fill_actual_records(records);
    A2b14Observation observed = {};
    assert(replayA2b14Records(records, 18U, &observed));
    assert(observed.valid && observed.gate_open && observed.board_pass);
    assert(observed.map_status == MappingStatus::Ok && observed.map_matches == 1U);
    assert(observed.map_apid == 1U && observed.map_raw == 0x00051400U);
    assert(observed.ownership_ppid == 0x514U && observed.ownership_sid == 5U &&
           observed.ownership_peripheral == 0x14U);
    assert(observed.identity_ok && observed.qpnp_type == 0x1cU &&
           observed.qpnp_subtype == 0x0aU && observed.identity_reads == 2U);
    assert(observed.capture_ok && observed.capture_reads == 5U &&
           observed.capture_write_transactions == 0U &&
           observed.capture_write_callbacks == 0U);
    assert(observed.lane_before.generation == 0U && !observed.lane_before.active);
    assert(observed.lane_after.generation == 7U && !observed.lane_after.active &&
           !observed.lane_after.poisoned);
    assert(observed.config.voltage_lsb == 0xf0U &&
           observed.config.voltage_msb == 0x02U &&
           observed.config.mode_raw == 0x06U &&
           observed.config.enable_raw == 0x00U &&
           observed.config.upper_limit_lsb == 0x60U &&
           observed.config.upper_limit_msb == 0x04U &&
           observed.config.step_raw == 0x81U);

    A2b14Observation missing = {};
    assert(!replayA2b14Records(records, 17U, &missing));
    assert(!missing.valid);
    A2b14Record out_of_order[18];
    std::memcpy(out_of_order, records, sizeof(out_of_order));
    A2b14Record tmp = out_of_order[9];
    out_of_order[9] = out_of_order[10];
    out_of_order[10] = tmp;
    assert(!replayA2b14Records(out_of_order, 18U, &missing));

    A2b15PrewriteInputs actual = actual_inputs(observed);
    const A2b15PrewriteDecision actual_decision = evaluateA2b15Prewrite(actual);
    assert(actual_decision.replay_valid);
    assert(actual_decision.reported_values_consistent);
    assert(actual_decision.owner.branch == SpmiArbBranch::V3);
    assert(actual_decision.local_owner_verified);
    assert(actual_decision.shared_lock_lane_ready);
    assert(actual_decision.baseline_reference_match && !actual_decision.baseline_drift);
    assert(actual_decision.config_report.status == ConfigStatus::Disabled);
    assert(actual_decision.software_enable_bit_observed &&
           !actual_decision.software_enable_bit_set);
    assert(!actual_decision.actual_rail_state_known);
    assert(actual_decision.w1_zero_observed && !actual_decision.w1_conflict);
    assert(!actual_decision.rpm_global_owner_proven);
    assert(actual_decision.s1_blocker_mask & kPrewriteBlockerExternalUnknown);
    assert(actual_decision.s1_blocker_mask & kPrewriteBlockerActualRailUnknown);
    assert(actual_decision.s1_blocker_mask & kPrewriteBlockerProductionWriteMissing);
    assert(actual_decision.s1_blocker_mask & kPrewriteBlockerRereadMissing);
    assert(std::strcmp(actual_decision.s1_first_blocker,
                       "external-consumer-state-unknown") == 0);
    assert(std::strcmp(actual_decision.gx_rpm_first_blocker,
                       "rpm-production-owner-missing") == 0);
    assert(std::strcmp(actual_decision.gx_supply_first_blocker,
                       "pm8005-s1-provider-missing") == 0);
    assert(!actual_decision.s1_preconditions_met && !actual_decision.gx_preconditions_met);
    assert(!actual_decision.authorizes_write);

    // The actual A2b.13 provider binding must reject the unproven external
    // consumer state, and a read-only preflight must never invoke write paths.
    {
        WriteCallbackProbe probe;
        Pm8005S1ProviderCore provider(dummy_io(&probe));
        assert(provider.arm(actual_decision.provider_binding, observed.config) ==
               Pm8005ProviderOutcome::BindingBlocked);
        assert(probe.read_calls == 0U && probe.write_calls == 0U &&
               probe.wait_calls == 0U);
        assert(provider.stats().write_transactions == 0U);
    }

    // The actual A2b.13 lease preflight is blocked and makes no provider or
    // RPM calls.
    {
        NullRpmTransport transport;
        RpmSingleReaderChannel channel(&transport);
        MxVoteManager mx(channel, 1U, 1000U);
        seed_mx(&mx);
        PowerLeaseProvider none = {};
        SupplyLeaseMachine lease(observed_supply_inputs(),
                                 lease_baseline(no_rpm_owner(), false),
                                 lease_targets(), none, mx);
        assert(lease.state() == LeaseState::Blocked);
        assert(std::strcmp(lease.blocker(), "pm8005-s1-provider-missing") == 0);
        assert(lease.providerCalls() == 0U && lease.mxSteps() == 0U);
        assert(transport.submit_calls == 0U && transport.receive_calls == 0U);
    }

    // If the synthetic evidence gates are all supplied, local bindings are
    // sufficient for provider arm() only; no write method is called.
    A2b15PrewriteInputs ready_inputs = {};
    assert(ready_for_s1(actual, &ready_inputs));
    const A2b15PrewriteDecision ready = evaluateA2b15Prewrite(ready_inputs);
    assert(ready.s1_preconditions_met && !ready.gx_preconditions_met);
    assert(!ready.authorizes_write);
    assert(ready.provider_binding.external_consumer_state_known);
    {
        WriteCallbackProbe probe;
        Pm8005S1ProviderCore provider(dummy_io(&probe));
        assert(provider.arm(ready.provider_binding, observed.config) ==
               Pm8005ProviderOutcome::Success);
        assert(probe.read_calls == 0U && probe.write_calls == 0U &&
               probe.wait_calls == 0U);
        assert(provider.stats().write_transactions == 0U);
    }

    // Owner change: both the historical observation and a pre-write reread
    // must fail closed.
    {
        A2b15PrewriteInputs changed = actual;
        changed.observed.ownership_raw = 1U;
        changed.observed.map_owner = 1U;
        changed.observed.ownership_owner_low3 = 1U;
        changed.observed.reported_write_owner = 1U;
        changed.observed.reported_irq_owner = 1U;
        const A2b15PrewriteDecision d = evaluateA2b15Prewrite(changed);
        assert(!d.local_owner_verified);
        assert((d.s1_blocker_mask & kPrewriteBlockerLocalOwner) != 0U);
        assert(std::strcmp(d.s1_first_blocker, "local-owner-unverified") == 0);
        assert(!d.s1_preconditions_met && !d.authorizes_write);

        A2b15PrewriteInputs reread = ready_inputs;
        reread.fresh_owner_raw = 1U;
        const A2b15PrewriteDecision r = evaluateA2b15Prewrite(reread);
        assert(r.fresh_reread_owner_changed);
        assert((r.s1_blocker_mask & kPrewriteBlockerOwnerChanged) != 0U);
        assert(std::strcmp(r.s1_first_blocker, "owner-changed-at-reread") == 0);
    }

    // Baseline drift is a read-only gate, never a write trigger.
    {
        A2b15PrewriteInputs drift = ready_inputs;
        drift.observed.config.voltage_lsb = 0xf4U;
        drift.observed.config.voltage_msb = 0x02U;
        drift.observed.reported_voltage_uv = 756000U;
        drift.observed.baseline_reference_ok = false;
        drift.observed.baseline_drift = true;
        drift.fresh_voltage_mv = 0x02f4U;
        const A2b15PrewriteDecision d = evaluateA2b15Prewrite(drift);
        assert(d.baseline_drift && !d.baseline_reference_match);
        assert((d.s1_blocker_mask & kPrewriteBlockerBaselineDrift) != 0U);
        assert(std::strcmp(d.s1_first_blocker, "baseline-drift") == 0);
        assert(!d.s1_preconditions_met && !d.authorizes_write);
    }

    // External consumer unknown is a first-class blocker even when all local
    // read evidence and software-enable=0 are present.
    {
        A2b15PrewriteInputs unknown = ready_inputs;
        unknown.external_consumer_state = ExternalConsumerState::Unknown;
        const A2b15PrewriteDecision d = evaluateA2b15Prewrite(unknown);
        assert(d.software_enable_bit_observed && !d.software_enable_bit_set);
        assert(d.external_consumer_state_known == false);
        assert(d.s1_blocker_mask & kPrewriteBlockerExternalUnknown);
        assert(std::strcmp(d.s1_first_blocker,
                           "external-consumer-state-unknown") == 0);
    }

    // W1 raw ownership and unresolved RPM ownership block the GX lease
    // preflight before any provider or transport call.
    {
        A2b15PrewriteInputs w1 = ready_inputs;
        w1.rpm_owner = complete_rpm_owner(true, true);
        w1.gx_supply = complete_supply_inputs();
        const A2b15PrewriteDecision d = evaluateA2b15Prewrite(w1);
        assert(d.w1_conflict);
        assert(d.s1_blocker_mask & kPrewriteBlockerW1Conflict);
        assert(std::strcmp(d.gx_rpm_first_blocker,
                           "rpm-w1-raw-diagnostic-selected") == 0);
        assert(!d.gx_preconditions_met && !d.authorizes_write);

        NullRpmTransport transport;
        RpmSingleReaderChannel channel(&transport);
        MxVoteManager mx(channel, 1U, 1000U);
        seed_mx(&mx);
        PowerLeaseProvider none = {};
        SupplyLeaseMachine lease(complete_supply_inputs(),
                                 lease_baseline(w1.rpm_owner, true),
                                 lease_targets(), none, mx);
        assert(lease.state() == LeaseState::Blocked);
        assert(std::strcmp(lease.blocker(),
                           "rpm-w1-raw-diagnostic-selected") == 0);
        assert(lease.providerCalls() == 0U && lease.mxSteps() == 0U);
        assert(transport.submit_calls == 0U && transport.receive_calls == 0U);
    }

    // Timeout/capture failure and poisoned lane fail closed with no writes.
    {
        A2b15PrewriteInputs timeout = ready_inputs;
        timeout.observed.capture_ok = false;
        timeout.observed.capture_reads = 3U;
        timeout.observed.config.enable_read = ReadOutcome::Timeout;
        timeout.observed.lane_after = {5U, false, true};
        timeout.fresh_lane = {5U, false, true};
        const A2b15PrewriteDecision d = evaluateA2b15Prewrite(timeout);
        assert(d.s1_blocker_mask & kPrewriteBlockerCaptureIncomplete);
        assert(d.s1_blocker_mask & kPrewriteBlockerRereadTimeout);
        assert(d.s1_blocker_mask & kPrewriteBlockerBaselineInvalid);
        assert(!d.s1_preconditions_met && !d.authorizes_write);

        WriteCallbackProbe probe;
        Pm8005S1ProviderCore provider(dummy_io(&probe));
        assert(provider.arm(ready.provider_binding, timeout.observed.config) ==
               Pm8005ProviderOutcome::InvalidBaseline);
        assert(probe.read_calls == 0U && probe.write_calls == 0U &&
               probe.wait_calls == 0U);
        assert(provider.stats().write_transactions == 0U);
    }

    std::puts("PASS: GPU-A2b.15 owner semantics and read-only pre-write regressions");
    return 0;
}
