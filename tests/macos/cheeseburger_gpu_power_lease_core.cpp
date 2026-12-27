// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuPowerLeaseCore.h"

#include <cassert>
#include <cstring>
#include <deque>
#include <vector>

using namespace cheeseburger_gpu_power_lease;
using namespace cheeseburger_gpu_supply;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_owner;
using namespace cheeseburger_gpu_provider;

struct FakeTransport : RpmTransport {
    struct Submission {
        uint32_t words[kRpmRequestWordCount];
    };
    std::vector<Submission> writes;
    std::deque<std::vector<uint32_t> > replies;
    bool auto_ack = true;
    bool fail_next_submit = false;
    bool no_reply = false;
    unsigned submit_attempts = 0;
    unsigned receive_calls = 0;

    bool submit(const uint32_t *words, uint32_t word_count) override
    {
        ++submit_attempts;
        if (fail_next_submit) {
            fail_next_submit = false;
            return false;
        }
        if (words == nullptr || word_count != kRpmRequestWordCount) return false;
        Submission s = {};
        std::memcpy(s.words, words, sizeof(s.words));
        writes.push_back(s);
        if (auto_ack && !no_reply) {
            replies.push_back({kRpmReplyMagic, 12U, kRpmReplyMsgIdType, 4U, words[6]});
        }
        return true;
    }

    RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                             uint32_t *word_count) override
    {
        ++receive_calls;
        if (word_count == nullptr) return RpmReceiveStatus::TransportError;
        *word_count = 0U;
        if (replies.empty()) return RpmReceiveStatus::NoFrame;
        const std::vector<uint32_t> &reply = replies.front();
        if (words == nullptr || reply.size() > capacity_words) {
            replies.pop_front();
            return RpmReceiveStatus::TransportError;
        }
        std::memcpy(words, reply.data(), reply.size() * sizeof(uint32_t));
        *word_count = static_cast<uint32_t>(reply.size());
        replies.pop_front();
        return RpmReceiveStatus::Frame;
    }
};

enum FakeOp : int {
    kPmEnable = 1,
    kPmDisable,
    kPmSetVoltage,
    kPmRestoreVoltage,
    kGfxEnable,
    kGfxDisable,
    kMemAccSelect,
    kMemAccRestore,
    kRootClockEnable,
    kRootClockDisable,
};

struct FakeProvider {
    std::vector<int> ops;
    int fail_op = 0;
    bool pm_enabled = false;
    uint32_t pm_uv = 0;
    bool gfx_enabled = false;
    uint32_t gfx_corner = 0;
    uint32_t mem_acc = 0;
    bool root_clock = false;

    ProviderOperationResult record(int op, bool held)
    {
        ops.push_back(op);
        if (fail_op == op) {
            fail_op = 0;
            return providerFailure(ProviderOutcome::NotApplied,
                                   ProviderWriteEffect::None,
                                   ProviderVerification::NotRequired,
                                   false, true);
        }
        return providerCompleted(true, held);
    }
};

static ProviderOperationResult pm_set_enabled(void *context, bool enabled)
{
    FakeProvider *p = static_cast<FakeProvider *>(context);
    ProviderOperationResult r = p->record(enabled ? kPmEnable : kPmDisable, enabled);
    if (providerOperationCompleted(r)) p->pm_enabled = enabled;
    return r;
}

static ProviderOperationResult pm_set_voltage(void *context, uint32_t uv)
{
    FakeProvider *p = static_cast<FakeProvider *>(context);
    const bool held = uv != 752000U;
    ProviderOperationResult r = p->record(kPmSetVoltage, held);
    if (providerOperationCompleted(r)) p->pm_uv = uv;
    return r;
}

static ProviderOperationResult gfx_set(void *context, bool enabled, uint32_t corner)
{
    FakeProvider *p = static_cast<FakeProvider *>(context);
    ProviderOperationResult r = p->record(enabled ? kGfxEnable : kGfxDisable, enabled);
    if (providerOperationCompleted(r)) {
        p->gfx_enabled = enabled;
        p->gfx_corner = corner;
    }
    return r;
}

static ProviderOperationResult mem_acc_set(void *context, uint32_t selector)
{
    FakeProvider *p = static_cast<FakeProvider *>(context);
    ProviderOperationResult r = p->record(kMemAccSelect, selector != 2U);
    if (providerOperationCompleted(r)) p->mem_acc = selector;
    return r;
}

static ProviderOperationResult root_clock_set(void *context, bool enabled)
{
    FakeProvider *p = static_cast<FakeProvider *>(context);
    ProviderOperationResult r = p->record(enabled ? kRootClockEnable : kRootClockDisable,
                                          enabled);
    if (providerOperationCompleted(r)) p->root_clock = enabled;
    return r;
}

static PowerLeaseProvider provider_ops(FakeProvider *p)
{
    PowerLeaseProvider ops = {};
    ops.context = p;
    ops.pm8005_set_enabled = pm_set_enabled;
    ops.pm8005_set_voltage = pm_set_voltage;
    ops.gfx_corner_set_enabled = gfx_set;
    ops.gfx_mem_acc_set_selector = mem_acc_set;
    ops.gfx3d_root_clock_set_enabled = root_clock_set;
    return ops;
}

struct MxHarness {
    FakeTransport transport;
    RpmSingleReaderChannel channel;
    MxVoteManager mx;
    MxHarness(uint32_t active_level, uint32_t active_enable,
              uint32_t sleep_level = 16U, uint32_t sleep_enable = 0U)
        : channel(&transport), mx(channel, 1U, 1000U)
    {
        assert(mx.establishBaseline(MxSet::Active, MxKey::Level, active_level,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Active, MxKey::Enable, active_enable,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Sleep, MxKey::Level, sleep_level,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Sleep, MxKey::Enable, sleep_enable,
                                    MxBaselineSource::OwnerBoot));
    }
};

static GpuSupplyInputs make_supply()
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
    s.cpr4_fuses.limitation = kCpr4LimitationNone;
    s.cpr4_fuses.force_highest_corner_present = true;
    s.cpr4_fuses.force_highest_corner = 0U;
    s.cpr4_fuses.offset_voltage_present = false;
    s.cpr4_calibration_owner_ready = true;
    s.pm8005_target_known = true;
    s.pm8005_target_uv = 700000U;  // synthetic range-safe value, never a device target
    s.gfx_mem_acc_provider_ready = true;
    s.shared_mx_owner_ready = true;
    s.shared_mx_baseline_known = true;
    s.gfx3d_root_clock_owner_ready = true;
    s.gdsc_probe_owner_ready = true;
    s.gx_gdscr_wait_verified = true;
    return s;
}

static RpmOwnerEvidence make_rpm_owner()
{
    RpmOwnerEvidence o = {};
    o.production_owner_ready = true;
    o.owner_identity_verified = true;
    o.global_single_reader_proven = true;
    o.global_single_writer_proven = true;
    o.transport_bound_to_owner = true;
    o.rx_dispatch_owner_ready = true;
    o.queues_quiescent = true;
    return o;
}

static PowerLeaseBaseline make_baseline()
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
    b.external_consumer_state_known = true;
    b.rpm_owner = make_rpm_owner();
    return b;
}

static PowerLeaseTargets make_targets()
{
    PowerLeaseTargets t = {};
    t.pm8005_target_uv = 700000U;
    t.gfx_corner = 2U;
    t.gfx_mem_acc_selector = 1U;
    t.mx_active_level = 128U;
    t.mx_active_enable = 1U;
    return t;
}

static void pump(SupplyLeaseMachine &machine, uint64_t start_ms, uint64_t step_ms,
                 uint32_t limit)
{
    for (uint32_t i = 0; i < limit; ++i) {
        const LeaseState before = machine.state();
        const uint64_t now = start_ms + static_cast<uint64_t>(i) * step_ms;
        if (before == LeaseState::Ready && machine.state() != LeaseState::WaitingMxAcquire)
            return;
        machine.tick(now);
        if (machine.state() == LeaseState::Ready ||
            machine.state() == LeaseState::Released ||
            machine.state() == LeaseState::RolledBack ||
            machine.state() == LeaseState::RetainedUnknown) {
            return;
        }
    }
}

static bool trace_contains(const PowerLeaseResult &r, LeaseOp op)
{
    for (uint32_t i = 0; i < r.trace_count; ++i)
        if (r.trace[i].op == op) return true;
    return false;
}

static int trace_index(const PowerLeaseResult &r, LeaseOp op)
{
    for (uint32_t i = 0; i < r.trace_count; ++i)
        if (r.trace[i].op == op) return static_cast<int>(i);
    return -1;
}

int main()
{
    // Preflight: the real device state must stop before any provider or Mx
    // operation when the baseline/owner evidence is incomplete.
    {
        GpuSupplyInputs supply = make_supply();
        supply.cpr4_fuses.offset_voltage_present = false;
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        baseline.external_consumer_state_known = false;
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::Blocked);
        assert(std::strcmp(r.blocker, "external-consumer-state-unknown") == 0);
        assert(provider.ops.empty() && mx.transport.writes.empty());
    }

    // The W1 raw diagnostic and the production MxVoteManager cannot share one
    // boot's RPM rings.  Selection blocks before any provider or MX action.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        baseline.rpm_owner.w1_raw_diagnostic_selected = true;
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::Blocked);
        assert(std::strcmp(r.blocker, "rpm-w1-raw-diagnostic-selected") == 0);
        assert(provider.ops.empty());
        assert(mx.transport.submit_attempts == 0U);
        assert(mx.transport.writes.empty());
    }

    // A completed W1 raw run still leaves the rings unreconciled.  Empty rings
    // and a passed probe are not a hand-off proof.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        baseline.rpm_owner.w1_raw_ring_touched = true;
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::Blocked);
        assert(std::strcmp(r.blocker, "rpm-w1-raw-state-unreconciled") == 0);
        assert(provider.ops.empty() && mx.transport.writes.empty());
    }

    // RpmSingleReaderChannel::claim() and a ready supply are local facts only:
    // without global single-reader/single-writer proof and one transport owner,
    // no provider or MX step may run.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        baseline.rpm_owner.global_single_reader_proven = false;
        baseline.rpm_owner.global_single_writer_proven = false;
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::Blocked);
        assert(std::strcmp(r.blocker, "rpm-single-reader-unproven") == 0);
        assert(provider.ops.empty() && mx.transport.writes.empty());
    }

    // Baseline 384 + GPU 128/1 is already satisfied: no provider or RPM write.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        assert(mx.transport.writes.empty());
        m.release(20U);
        pump(m, 20U, 1U, 16U);
        assert(m.state() == LeaseState::Released);
        assert(mx.transport.writes.empty());
    }

    // Baseline 64 + enable 0: the lease writes 128 then 1, and on release
    // clears only its own demand and restores 64 then 0 in the shared ledger.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        assert(mx.transport.writes.size() == 2U);
        assert(mx.transport.writes[0].words[13] == 128U);
        assert(mx.transport.writes[1].words[11] == 0x6e657773U);
        assert(mx.transport.writes[1].words[13] == 1U);
        const uint32_t held = m.heldMask();
        assert(held & kLeasePm8005Bit);
        assert(held & kLeaseGfxCornerBit);
        assert(held & kLeaseGfxMemAccBit);
        assert(held & kLeaseSharedMxBit);
        assert(held & kLeaseRootClockBit);
        m.release(20U);
        pump(m, 20U, 1U, 24U);
        assert(m.state() == LeaseState::Released);
        assert(mx.transport.writes.size() == 4U);
        assert(mx.transport.writes[2].words[13] == 64U);
        assert(mx.transport.writes[3].words[11] == 0x6e657773U);
        assert(mx.transport.writes[3].words[13] == 0U);
        const PowerLeaseResult r = m.result();
        assert(trace_index(r, LeaseOp::Pm8005Enable) < trace_index(r, LeaseOp::Pm8005SetVoltage));
        assert(trace_index(r, LeaseOp::Pm8005SetVoltage) < trace_index(r, LeaseOp::GfxCornerEnable));
        assert(trace_index(r, LeaseOp::GfxCornerEnable) < trace_index(r, LeaseOp::GfxMemAccSelect));
        assert(trace_index(r, LeaseOp::GfxMemAccSelect) < trace_index(r, LeaseOp::MxSetDemand));
        assert(trace_index(r, LeaseOp::MxSetDemand) < trace_index(r, LeaseOp::Gfx3dRootClockEnable));
        assert(trace_index(r, LeaseOp::Gfx3dRootClockDisable) < trace_index(r, LeaseOp::MxClearDemand));
        assert(trace_index(r, LeaseOp::MxClearDemand) < trace_index(r, LeaseOp::GfxMemAccRestore));
        assert(trace_index(r, LeaseOp::GfxMemAccRestore) < trace_index(r, LeaseOp::GfxCornerDisable));
        assert(trace_index(r, LeaseOp::GfxCornerDisable) < trace_index(r, LeaseOp::Pm8005RestoreVoltage));
        assert(trace_index(r, LeaseOp::Pm8005RestoreVoltage) < trace_index(r, LeaseOp::Pm8005Disable));
    }

    // Failures at each synchronous provider step must roll back only what was
    // acquired by this lease and never call a later provider.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        provider.fail_op = kGfxEnable;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RolledBack);
        assert(std::strcmp(r.blocker, "gfx-corner-enable-failed") == 0);
        assert(trace_contains(r, LeaseOp::Pm8005RestoreVoltage));
        assert(trace_contains(r, LeaseOp::Pm8005Disable));
        assert(!trace_contains(r, LeaseOp::MxSetDemand));
        assert(mx.transport.writes.empty());
        assert(provider.pm_enabled == false && provider.gfx_enabled == false);
    }

    // Mx acquire timeout leaves the shared resource unknown.  Lower resources
    // are retained; the machine must not assume they can be unwound.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        mx.transport.auto_ack = false;
        mx.transport.no_reply = true;
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 250U, 12U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "ack-timeout") == 0);
        assert(r.retained_mask & kLeasePm8005Bit);
        assert(r.retained_mask & kLeaseGfxCornerBit);
        assert(r.retained_mask & kLeaseGfxMemAccBit);
        assert(r.retained_mask & kLeaseSharedMxBit);
        assert(provider.pm_enabled == true && provider.gfx_enabled == true);
        assert(!trace_contains(r, LeaseOp::Gfx3dRootClockEnable));
        assert(!trace_contains(r, LeaseOp::GfxCornerDisable));
    }

    // A rollback failure after the GX path is otherwise ready must retain the
    // remaining resources rather than continue unwinding past an ambiguous
    // provider state.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        provider.fail_op = kGfxDisable;
        m.release(20U);
        pump(m, 20U, 1U, 20U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "rollback-gfx-corner-failed") == 0);
        assert(r.retained_mask & kLeaseGfxCornerBit);
        assert(r.retained_mask & kLeasePm8005Bit);
        assert(!(r.retained_mask & kLeaseRootClockBit));
        assert(provider.pm_enabled == true && provider.gfx_enabled == true);
    }

    // A provider that is already enabled at the same target must not be
    // disabled on rollback; only the voltage/lease changes made by this
    // machine are owned.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        baseline.pm8005_enabled = true;
        baseline.pm8005_set_uv = 752000U;
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        provider.pm_enabled = true;
        provider.pm_uv = baseline.pm8005_set_uv;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        assert(!trace_contains(m.result(), LeaseOp::Pm8005Enable));
        m.release(20U);
        pump(m, 20U, 1U, 16U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::Released);
        assert(trace_contains(r, LeaseOp::Pm8005RestoreVoltage));
        assert(!trace_contains(r, LeaseOp::Pm8005Disable));
        assert(provider.pm_enabled == true && provider.pm_uv == 752000U);
    }

    // CX hold is a preflight blocker for the RPM/MX step, not a cue to touch
    // any provider or make a partial transaction.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(384U, 1U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx, true);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::Blocked);
        assert(std::strcmp(r.blocker, "cx-hold-active") == 0);
        assert(provider.ops.empty() && mx.transport.writes.empty());
    }

    // A failure while setting mem-acc must unwind the already-enabled Gfx
    // corner and PM8005 S1, and must not touch shared MX.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        provider.fail_op = kMemAccSelect;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RolledBack);
        assert(std::strcmp(r.blocker, "gfx-mem-acc-failed") == 0);
        assert(mx.transport.writes.empty());
        assert(!trace_contains(r, LeaseOp::MxSetDemand));
        assert(trace_contains(r, LeaseOp::GfxCornerDisable));
        assert(trace_contains(r, LeaseOp::Pm8005Disable));
        assert(provider.pm_enabled == false && provider.gfx_enabled == false);
    }

    // A failure at root-clock enable happens after Mx was applied.  The
    // machine must withdraw its own Mx demand and only then tear down the
    // supply path; it cannot leave an orphaned RPM vote.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        provider.fail_op = kRootClockEnable;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 24U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RolledBack);
        assert(std::strcmp(r.blocker, "gfx3d-root-clock-enable-failed") == 0);
        assert(mx.transport.writes.size() == 4U);
        assert(mx.transport.writes[2].words[13] == 64U);
        assert(mx.transport.writes[3].words[11] == 0x6e657773U);
        assert(mx.transport.writes[3].words[13] == 0U);
        assert(trace_index(r, LeaseOp::MxClearDemand) < trace_index(r, LeaseOp::GfxMemAccRestore));
        assert(trace_index(r, LeaseOp::GfxMemAccRestore) < trace_index(r, LeaseOp::GfxCornerDisable));
        assert(trace_index(r, LeaseOp::GfxCornerDisable) < trace_index(r, LeaseOp::Pm8005Disable));
        assert(provider.pm_enabled == false && provider.gfx_enabled == false);
    }

    // A rejection of the first MX key leaves no acknowledged shared vote.
    // The manager is terminal, so the coordinator must cancel its local
    // demands and roll back only the lower resources it acquired.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        mx.transport.auto_ack = false;
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        m.tick(0U);
        assert(m.state() == LeaseState::WaitingMxAcquire);
        assert(mx.transport.writes.size() == 1U);
        mx.transport.replies.push_back({kRpmReplyMagic, 24U,
                                        kRpmReplyMsgIdType, 4U,
                                        mx.transport.writes[0].words[6],
                                        kRpmReplyErrorType, 4U,
                                        kRpmReplyErrorType});
        pump(m, 1U, 1U, 20U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RolledBack);
        assert(std::strcmp(r.blocker, "mx-acquire-rejected") == 0);
        assert(mx.transport.writes.size() == 1U);
        assert(!trace_contains(r, LeaseOp::Gfx3dRootClockEnable));
        assert(provider.pm_enabled == false && provider.gfx_enabled == false);
    }

    // If the first MX key was acknowledged and a later key is rejected, the
    // manager cannot withdraw the first vote through its terminal Rejected
    // state.  Retain every lower lease and the shared-MX lease for external
    // reconciliation rather than pretending the first key was undone.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        mx.transport.auto_ack = false;
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        m.tick(0U);
        assert(m.state() == LeaseState::WaitingMxAcquire);
        assert(mx.transport.writes.size() == 1U);
        mx.transport.replies.push_back({kRpmReplyMagic, 12U,
                                        kRpmReplyMsgIdType, 4U,
                                        mx.transport.writes[0].words[6]});
        m.tick(1U);
        assert(m.state() == LeaseState::WaitingMxAcquire);
        assert(mx.transport.writes.size() == 2U);
        mx.transport.replies.push_back({kRpmReplyMagic, 24U,
                                        kRpmReplyMsgIdType, 4U,
                                        mx.transport.writes[1].words[6],
                                        kRpmReplyErrorType, 4U,
                                        kRpmReplyErrorType});
        m.tick(2U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "mx-acquire-rejected-after-apply") == 0);
        assert(r.retained_mask & kLeaseSharedMxBit);
        assert(r.retained_mask & kLeasePm8005Bit);
        assert(r.retained_mask & kLeaseGfxCornerBit);
        assert(r.retained_mask & kLeaseGfxMemAccBit);
        assert(!(r.retained_mask & kLeaseRootClockBit));
        assert(provider.pm_enabled == true && provider.gfx_enabled == true);
        assert(mx.transport.writes.size() == 2U);
    }

    // A concurrent authoritative baseline observation is not replaced with a
    // stale pre-acquire snapshot: withdrawal targets the newly observed
    // external aggregate while still removing only the GPU demand.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        assert(mx.transport.writes.size() == 2U);
        assert(mx.mx.observeBaseline(MxSet::Active, MxKey::Level, 256U,
                                     MxBaselineSource::OwnerReconciled));
        assert(mx.mx.observeBaseline(MxSet::Active, MxKey::Enable, 1U,
                                     MxBaselineSource::OwnerReconciled));
        m.release(20U);
        pump(m, 20U, 1U, 24U);
        assert(m.state() == LeaseState::Released);
        assert(mx.transport.writes.size() == 3U);
        assert(mx.transport.writes[2].words[13] == 256U);
    }

    // Losing an authoritative MX baseline during hold must stop withdrawal:
    // the remote aggregate is unknown, so no stale target may be written and
    // lower resources/root state must be treated conservatively.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        assert(mx.transport.writes.size() == 2U);
        assert(mx.mx.invalidateBaseline(MxSet::Active, MxKey::Level));
        m.release(20U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "baseline-unknown") == 0);
        assert(mx.transport.writes.size() == 2U);
        assert(r.retained_mask & kLeaseSharedMxBit);
        assert(r.retained_mask & kLeasePm8005Bit);
        assert(r.retained_mask & kLeaseGfxCornerBit);
        assert(r.retained_mask & kLeaseGfxMemAccBit);
        assert(!(r.retained_mask & kLeaseRootClockBit));
        assert(provider.pm_enabled == true && provider.gfx_enabled == true);
    }

    // A remote rejection of the first withdrawal request means the shared
    // vote may still exist.  Keep the root clock released, but retain MX and
    // all lower supply leases instead of issuing an unbounded retry.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        assert(mx.transport.writes.size() == 2U);
        mx.transport.auto_ack = false;
        m.release(20U);
        assert(m.state() == LeaseState::WaitingMxWithdraw);
        assert(mx.transport.writes.size() == 3U);
        mx.transport.replies.push_back({kRpmReplyMagic, 24U,
                                        kRpmReplyMsgIdType, 4U,
                                        mx.transport.writes[2].words[6],
                                        kRpmReplyErrorType, 4U,
                                        kRpmReplyErrorType});
        m.tick(21U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "reply-rejected") == 0);
        assert(mx.transport.writes.size() == 3U);
        assert(!(r.retained_mask & kLeaseRootClockBit));
        assert(r.retained_mask & kLeaseSharedMxBit);
        assert(r.retained_mask & kLeasePm8005Bit);
        assert(provider.pm_enabled == true && provider.gfx_enabled == true);
    }

    // Withdraw timeout makes the shared MX state unknown.  The coordinator
    // must stop after the already-safe root-clock disable and retain MX plus
    // the still-needed lower supply leases instead of blindly restoring them.
    {
        GpuSupplyInputs supply = make_supply();
        PowerLeaseBaseline baseline = make_baseline();
        PowerLeaseTargets targets = make_targets();
        MxHarness mx(64U, 0U);
        FakeProvider provider;
        PowerLeaseProvider ops = provider_ops(&provider);
        SupplyLeaseMachine m(supply, baseline, targets, ops, mx.mx);
        pump(m, 0U, 1U, 16U);
        assert(m.state() == LeaseState::Ready);
        mx.transport.auto_ack = false;
        mx.transport.no_reply = true;
        m.release(20U);
        pump(m, 300U, 250U, 12U);
        const PowerLeaseResult r = m.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "ack-timeout") == 0);
        assert(r.retained_mask & kLeaseSharedMxBit);
        assert(r.retained_mask & kLeasePm8005Bit);
        assert(r.retained_mask & kLeaseGfxCornerBit);
        assert(r.retained_mask & kLeaseGfxMemAccBit);
        assert(!(r.retained_mask & kLeaseRootClockBit));
        assert(!trace_contains(r, LeaseOp::GfxMemAccRestore));
        assert(!trace_contains(r, LeaseOp::GfxCornerDisable));
        assert(provider.pm_enabled == true && provider.gfx_enabled == true);
    }

    std::puts("PASS: GPU-A2b.9 power-lease dependency/rollback host regressions");
    return 0;
}
