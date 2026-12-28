// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuPowerLeaseCore.h"
#include "CheeseburgerGpuPmic8005LeaseAdapter.h"
#include "CheeseburgerPmic8005ProviderCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <vector>

using namespace cheeseburger_gpu_power_lease;
using namespace cheeseburger_gpu_provider;
using namespace cheeseburger_gpu_pmic_adapter;
using namespace cheeseburger_pmic8005;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_owner;
using cheeseburger_gpu_a2b3::ReadOutcome;

struct FakePmBus {
    struct Write {
        uint8_t kind;
        uint8_t first;
        uint8_t second;
    };
    uint8_t voltage_lsb = 0xf0u;
    uint8_t voltage_msb = 0x02u;
    uint8_t mode = 6u;
    uint8_t enable = 0x00u;
    uint8_t uls_lsb = 0x60u;
    uint8_t uls_msb = 0x04u;
    uint8_t step = 0x00u;
    ReadOutcome voltage_read = ReadOutcome::Ok;
    ReadOutcome mode_read = ReadOutcome::Ok;
    ReadOutcome enable_read = ReadOutcome::Ok;
    ReadOutcome upper_read = ReadOutcome::Ok;
    ReadOutcome step_read = ReadOutcome::Ok;
    Pm8005WriteOutcome voltage_write = Pm8005WriteOutcome::Applied;
    Pm8005WriteOutcome enable_write = Pm8005WriteOutcome::Applied;
    bool fail_enable_readback = false;
    bool fail_voltage_readback = false;
    unsigned fail_wait_call = 0u;
    unsigned wait_call = 0u;
    bool enable_written = false;
    bool voltage_written = false;
    std::vector<Write> writes;
    std::vector<uint32_t> waits;

    void set_voltage(uint32_t uv)
    {
        voltage_lsb = static_cast<uint8_t>((uv / 1000u) & 0xffu);
        voltage_msb = static_cast<uint8_t>(((uv / 1000u) >> 8u) & 0xffu);
    }
};

static ReadOutcome pm_read_voltage(void *context, uint8_t *lsb, uint8_t *msb)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    if (p->voltage_read != ReadOutcome::Ok) return p->voltage_read;
    if (p->voltage_written && p->fail_voltage_readback) return ReadOutcome::Timeout;
    *lsb = p->voltage_lsb;
    *msb = p->voltage_msb;
    return ReadOutcome::Ok;
}

static ReadOutcome pm_read_mode(void *context, uint8_t *raw)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    if (p->mode_read != ReadOutcome::Ok) return p->mode_read;
    *raw = p->mode;
    return ReadOutcome::Ok;
}

static ReadOutcome pm_read_enable(void *context, uint8_t *raw)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    if (p->enable_read != ReadOutcome::Ok) return p->enable_read;
    if (p->enable_written && p->fail_enable_readback) return ReadOutcome::Timeout;
    *raw = p->enable;
    return ReadOutcome::Ok;
}

static ReadOutcome pm_read_upper(void *context, uint8_t *lsb, uint8_t *msb)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    if (p->upper_read != ReadOutcome::Ok) return p->upper_read;
    *lsb = p->uls_lsb;
    *msb = p->uls_msb;
    return ReadOutcome::Ok;
}

static ReadOutcome pm_read_step(void *context, uint8_t *raw)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    if (p->step_read != ReadOutcome::Ok) return p->step_read;
    *raw = p->step;
    return ReadOutcome::Ok;
}

static Pm8005WriteOutcome pm_write_voltage(void *context, uint8_t lsb, uint8_t msb)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    p->writes.push_back({1u, lsb, msb});
    const Pm8005WriteOutcome outcome = p->voltage_write;
    p->voltage_write = Pm8005WriteOutcome::Applied;
    if (outcome == Pm8005WriteOutcome::Applied) {
        p->voltage_lsb = lsb;
        p->voltage_msb = msb;
        p->voltage_written = true;
    }
    return outcome;
}

static Pm8005WriteOutcome pm_write_enable(void *context, uint8_t raw)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    p->writes.push_back({2u, raw, 0u});
    const Pm8005WriteOutcome outcome = p->enable_write;
    p->enable_write = Pm8005WriteOutcome::Applied;
    if (outcome == Pm8005WriteOutcome::Applied) {
        p->enable = raw;
        p->enable_written = true;
    }
    return outcome;
}

static bool pm_wait(void *context, uint32_t microseconds)
{
    FakePmBus *p = static_cast<FakePmBus *>(context);
    p->waits.push_back(microseconds);
    ++p->wait_call;
    return p->fail_wait_call == 0u || p->wait_call != p->fail_wait_call;
}

static Pm8005ProviderIo make_pm_io(FakePmBus *bus)
{
    Pm8005ProviderIo io = {};
    io.context = bus;
    io.read_voltage_pair = pm_read_voltage;
    io.read_mode = pm_read_mode;
    io.read_enable = pm_read_enable;
    io.read_upper_limit_pair = pm_read_upper;
    io.read_step = pm_read_step;
    io.write_voltage_pair = pm_write_voltage;
    io.write_enable = pm_write_enable;
    io.wait_us = pm_wait;
    return io;
}

struct OtherProviders {
    std::vector<int> ops;
};

enum OtherOp {
    kCornerEnable = 1,
    kCornerDisable,
    kMemAccSelect,
    kMemAccRestore,
    kRootClockEnable,
    kRootClockDisable,
};

struct CombinedContext {
    Pm8005S1ProviderCore *pm;
    OtherProviders *other;
};

static ProviderOperationResult other_corner(void *context, bool enabled, uint32_t corner)
{
    CombinedContext *c = static_cast<CombinedContext *>(context);
    c->other->ops.push_back(enabled ? kCornerEnable : kCornerDisable);
    (void)corner;
    return providerCompleted(true, enabled);
}

static ProviderOperationResult other_memacc(void *context, uint32_t selector)
{
    CombinedContext *c = static_cast<CombinedContext *>(context);
    const bool acquire = selector == 1u;
    c->other->ops.push_back(acquire ? kMemAccSelect : kMemAccRestore);
    return providerCompleted(true, acquire);
}

static ProviderOperationResult other_root(void *context, bool enabled)
{
    CombinedContext *c = static_cast<CombinedContext *>(context);
    c->other->ops.push_back(enabled ? kRootClockEnable : kRootClockDisable);
    return providerCompleted(true, enabled);
}

static ProviderOperationResult bridge_enable(void *context, bool enabled)
{
    CombinedContext *c = static_cast<CombinedContext *>(context);
    return pm8005SetEnabledCallback(c->pm, enabled);
}

static ProviderOperationResult bridge_voltage(void *context, uint32_t uv)
{
    CombinedContext *c = static_cast<CombinedContext *>(context);
    return pm8005SetVoltageCallback(c->pm, uv);
}

static ProviderOperationResult bridge_corner(void *context, bool enabled, uint32_t corner)
{
    return other_corner(context, enabled, corner);
}

static ProviderOperationResult bridge_memacc(void *context, uint32_t selector)
{
    return other_memacc(context, selector);
}

static ProviderOperationResult bridge_root(void *context, bool enabled)
{
    return other_root(context, enabled);
}

static PowerLeaseProvider make_lease_ops(CombinedContext *context)
{
    PowerLeaseProvider ops = {};
    ops.context = context;
    ops.pm8005_set_enabled = bridge_enable;
    ops.pm8005_set_voltage = bridge_voltage;
    ops.gfx_corner_set_enabled = bridge_corner;
    ops.gfx_mem_acc_set_selector = bridge_memacc;
    ops.gfx3d_root_clock_set_enabled = bridge_root;
    return ops;
}

struct FakeRpmTransport : RpmTransport {
    std::deque<std::vector<uint32_t> > replies;
    unsigned submit_calls = 0u;
    unsigned receive_calls = 0u;

    bool submit(const uint32_t *words, uint32_t word_count) override
    {
        ++submit_calls;
        if (words == nullptr || word_count != kRpmRequestWordCount) return false;
        replies.push_back({kRpmReplyMagic, 12u, kRpmReplyMsgIdType, 4u, words[6]});
        return true;
    }

    RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                             uint32_t *word_count) override
    {
        ++receive_calls;
        if (word_count == nullptr) return RpmReceiveStatus::TransportError;
        *word_count = 0u;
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

struct MxFixture {
    FakeRpmTransport transport;
    RpmSingleReaderChannel channel;
    MxVoteManager mx;
    MxFixture()
        : transport(), channel(&transport), mx(channel, 1u, 1000u)
    {
        assert(mx.establishBaseline(MxSet::Active, MxKey::Level, 384u,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Active, MxKey::Enable, 1u,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Sleep, MxKey::Level, 16u,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Sleep, MxKey::Enable, 0u,
                                    MxBaselineSource::OwnerBoot));
    }
};

static GpuSupplyInputs make_supply(uint32_t target_uv)
{
    GpuSupplyInputs s = {};
    s.spmi_bus_owner_ready = true;
    s.pm8005_s1_provider_ready = true;
    s.cpr4_controller_owner_ready = true;
    s.cpr4_fuses.available = true;
    s.cpr4_fuses.fusing_rev = 2u;
    s.cpr4_fuses.init_voltage[0] = 7u;
    s.cpr4_fuses.init_voltage[1] = 4u;
    s.cpr4_fuses.init_voltage[2] = 5u;
    s.cpr4_fuses.init_voltage[3] = 4u;
    s.cpr4_fuses.limitation_present = true;
    s.cpr4_fuses.limitation = 0u;
    s.cpr4_fuses.force_highest_corner_present = true;
    s.cpr4_fuses.force_highest_corner = 0u;
    s.cpr4_fuses.offset_voltage_present = false;
    s.cpr4_calibration_owner_ready = true;
    s.pm8005_target_known = true;
    s.pm8005_target_uv = target_uv;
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

static PowerLeaseBaseline make_baseline(bool enabled, uint32_t uv)
{
    PowerLeaseBaseline b = {};
    b.pm8005_known = true;
    b.pm8005_enabled = enabled;
    b.pm8005_set_uv = uv;
    b.gfx_corner_known = true;
    b.gfx_corner_enabled = false;
    b.gfx_corner = 1u;
    b.gfx_mem_acc_known = true;
    b.gfx_mem_acc_selector = 2u;
    b.gfx3d_root_clock_known = true;
    b.gfx3d_root_clock_enabled = false;
    b.external_consumer_state_known = true;
    b.rpm_owner = make_rpm_owner();
    return b;
}

static PowerLeaseTargets make_targets(uint32_t uv)
{
    PowerLeaseTargets t = {};
    t.pm8005_target_uv = uv;
    t.gfx_corner = 2u;
    t.gfx_mem_acc_selector = 1u;
    t.mx_active_level = 128u;
    t.mx_active_enable = 1u;
    return t;
}

static Pm8005OwnerBinding ready_binding()
{
    Pm8005OwnerBinding b = {};
    b.shared_spmi_owner_ready = true;
    b.shared_lock_and_lane_ready = true;
    b.unique_ppid_514_ee0_mapping = true;
    b.fts426_identity_verified = true;
    b.external_consumer_state_known = true;
    return b;
}

struct Scenario {
    FakePmBus bus;
    Pm8005S1ProviderCore pm;
    OtherProviders other;
    CombinedContext combined;
    MxFixture mx;
    PowerLeaseProvider ops;
    GpuSupplyInputs supply;
    PowerLeaseBaseline baseline;
    PowerLeaseTargets targets;
    SupplyLeaseMachine machine;
    Pm8005ConfigObservation observation;

    Scenario(bool baseline_enabled, uint32_t baseline_uv, uint32_t target_uv)
        : bus(), pm(make_pm_io(&bus)), other(), combined{&pm, &other}, mx(),
          ops(make_lease_ops(&combined)), supply(make_supply(target_uv)),
          baseline(make_baseline(baseline_enabled, baseline_uv)),
          targets(make_targets(target_uv)),
          machine(supply, baseline, targets, ops, mx.mx), observation()
    {
        bus.set_voltage(baseline_uv);
        bus.enable = baseline_enabled ? 0x80u : 0x00u;
        assert(pm.capture(&observation) == Pm8005ProviderOutcome::Success);
        assert(pm.arm(ready_binding(), observation) == Pm8005ProviderOutcome::Success);
    }
};

static void pump_until_terminal(SupplyLeaseMachine &m, uint64_t start_ms)
{
    for (uint32_t i = 0u; i < 40u; ++i) {
        const LeaseState state = m.state();
        if (state == LeaseState::Ready || state == LeaseState::Released ||
            state == LeaseState::RolledBack || state == LeaseState::RetainedUnknown ||
            state == LeaseState::Blocked) return;
        m.tick(start_ms + i);
    }
}

static void assert_stable_retained(SupplyLeaseMachine &m, uint32_t busy_writes,
                                   uint32_t busy_provider_calls)
{
    const PowerLeaseResult before = m.result();
    const uint32_t bus_writes = busy_writes;
    const uint32_t provider_calls = busy_provider_calls;
    for (uint32_t i = 0u; i < 5u; ++i) m.tick(1000u + i);
    const PowerLeaseResult after = m.result();
    assert(after.state == LeaseState::RetainedUnknown);
    assert(after.retained_mask == before.retained_mask);
    assert(after.provider_calls == provider_calls);
    assert(after.mx_steps == before.mx_steps);
    // The caller compares concrete command counts where ownership is relevant.
    (void)bus_writes;
}

int main()
{
    // Baseline disabled, target differs: both PM8005 prefix steps are owned.
    {
        Scenario s(false, 752000u, 700000u);
        pump_until_terminal(s.machine, 0u);
        assert(s.machine.state() == LeaseState::Ready);
        const PowerLeaseResult ready = s.machine.result();
        assert((ready.held_mask & kLeasePm8005EnableBit) != 0u);
        assert((ready.held_mask & kLeasePm8005VoltageBit) != 0u);
        assert((ready.held_mask & kLeaseGfxCornerBit) != 0u);
        assert((ready.held_mask & kLeaseGfxMemAccBit) != 0u);
        assert((ready.held_mask & kLeaseSharedMxBit) != 0u);
        assert((ready.held_mask & kLeaseRootClockBit) != 0u);
        assert(s.pm.stats().own_enable && s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 2u);
        assert(s.bus.writes[0].kind == 2u && s.bus.writes[0].first == 0x80u);
        assert(s.bus.writes[1].kind == 1u && s.bus.writes[1].first == 0xbcu &&
               s.bus.writes[1].second == 0x02u);
        assert(s.bus.waits.size() == 2u && s.bus.waits[0] == 500u && s.bus.waits[1] == 6u);

        s.machine.release(100u);
        pump_until_terminal(s.machine, 101u);
        const PowerLeaseResult done = s.machine.result();
        assert(done.state == LeaseState::Released);
        assert(done.held_mask == 0u && done.retained_mask == 0u);
        assert(!s.pm.stats().own_enable && !s.pm.stats().own_voltage);
        assert(!s.pm.stats().faulted);
        assert(s.bus.writes.size() == 4u);
        assert(s.bus.writes[2].kind == 1u && s.bus.writes[2].first == 0xf0u &&
               s.bus.writes[2].second == 0x02u);
        assert(s.bus.writes[3].kind == 2u && s.bus.writes[3].first == 0x00u);
        assert(s.bus.waits.size() == 3u && s.bus.waits[2] == 6u);
        assert(s.other.ops.size() == 6u);
        assert(s.mx.transport.submit_calls == 0u);
    }

    // Baseline already enabled: a differing target creates only a voltage
    // obligation.  The external enable bit is never claimed or disabled, and
    // the composite PM8005 view is cleared correctly after voltage restore.
    {
        Scenario s(true, 752000u, 700000u);
        pump_until_terminal(s.machine, 0u);
        assert(s.machine.state() == LeaseState::Ready);
        const PowerLeaseResult ready = s.machine.result();
        assert((ready.held_mask & kLeasePm8005EnableBit) == 0u);
        assert((ready.held_mask & kLeasePm8005VoltageBit) != 0u);
        assert(!s.pm.stats().own_enable && s.pm.stats().own_voltage);
        s.machine.release(100u);
        pump_until_terminal(s.machine, 101u);
        const PowerLeaseResult done = s.machine.result();
        assert(done.state == LeaseState::Released);
        assert(done.held_mask == 0u && done.retained_mask == 0u);
        assert(s.bus.writes.size() == 2u);
        assert(s.bus.writes[0].kind == 1u && s.bus.writes[1].kind == 1u);
        assert(s.bus.enable == 0x80u);
        assert(s.bus.waits.size() == 2u && s.bus.waits[0] == 6u && s.bus.waits[1] == 6u);
    }

    // Baseline disabled but target equals baseline: enable is owned, voltage
    // is a real no-op and must not leave a voltage bit behind.
    {
        Scenario s(false, 752000u, 752000u);
        pump_until_terminal(s.machine, 0u);
        assert(s.machine.state() == LeaseState::Ready);
        const PowerLeaseResult ready = s.machine.result();
        assert((ready.held_mask & kLeasePm8005EnableBit) != 0u);
        assert((ready.held_mask & kLeasePm8005VoltageBit) == 0u);
        assert(s.pm.stats().own_enable && !s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 1u && s.bus.writes[0].kind == 2u);
        s.machine.release(100u);
        pump_until_terminal(s.machine, 101u);
        const PowerLeaseResult done = s.machine.result();
        assert(done.state == LeaseState::Released && done.held_mask == 0u);
        assert(s.bus.writes.size() == 2u && s.bus.writes[1].first == 0x00u);
        assert(s.bus.waits.size() == 1u && s.bus.waits[0] == 500u);
    }

    // A definite not-applied enable write is still faulted in the concrete
    // provider.  The lease must not attempt rollback or any later step.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.enable_write = Pm8005WriteOutcome::NotApplied;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "not-applied") == 0);
        assert(r.held_mask == 0u && r.retained_mask == 0u);
        assert(r.provider_calls == 1u && r.mx_steps == 0u);
        assert(r.last_provider_result_valid && r.last_provider_op == LeaseOp::Pm8005Enable);
        assert(r.last_provider_result.outcome == ProviderOutcome::NotApplied);
        assert(r.last_provider_result.effect == ProviderWriteEffect::None);
        assert(r.last_provider_result.verification == ProviderVerification::Failed);
        assert(!r.last_provider_result.held_by_us && !r.last_provider_result.rollback_safe);
        assert(s.pm.stats().faulted && !s.pm.stats().own_enable);
        assert(s.bus.writes.size() == 1u && s.other.ops.empty());
        assert_stable_retained(s.machine, 1u, 1u);
        assert(s.bus.writes.size() == 1u);
    }

    // An unknown enable write may have applied; both sides retain the enable
    // obligation and no subsequent voltage/corner/MX/disable command is sent.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.enable_write = Pm8005WriteOutcome::Unknown;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "write-unknown") == 0);
        assert(r.held_mask == kLeasePm8005EnableBit);
        assert(r.retained_mask == kLeasePm8005EnableBit);
        assert(r.last_provider_result.outcome == ProviderOutcome::WriteUnknown);
        assert(r.last_provider_result.effect == ProviderWriteEffect::Unknown);
        assert(r.last_provider_result.held_by_us && !r.last_provider_result.rollback_safe);
        assert(s.pm.stats().faulted && s.pm.stats().own_enable);
        assert(s.bus.writes.size() == 1u && s.other.ops.empty());
        assert_stable_retained(s.machine, 1u, 1u);
        assert(s.bus.writes.size() == 1u);
    }

    // Applied enable followed by readback timeout retains the enable and
    // blocks the downstream voltage/corner/MX steps.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.fail_enable_readback = true;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "verification-failed") == 0);
        assert(r.held_mask == kLeasePm8005EnableBit);
        assert(r.retained_mask == kLeasePm8005EnableBit);
        assert(r.last_provider_result.effect == ProviderWriteEffect::Applied);
        assert(r.last_provider_result.verification == ProviderVerification::Failed);
        assert(r.last_provider_result.held_by_us && !r.last_provider_result.rollback_safe);
        assert(s.pm.stats().faulted && s.pm.stats().own_enable);
        assert(s.bus.writes.size() == 1u && s.other.ops.empty());
    }

    // Voltage write applied, readback times out, and the previous enable
    // obligation is retained without attempting disable.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.fail_voltage_readback = true;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "verification-failed") == 0);
        assert(r.held_mask == (kLeasePm8005EnableBit | kLeasePm8005VoltageBit));
        assert(r.retained_mask == r.held_mask);
        assert(r.last_provider_op == LeaseOp::Pm8005SetVoltage);
        assert(r.last_provider_result.outcome == ProviderOutcome::VerificationFailed);
        assert(r.last_provider_result.effect == ProviderWriteEffect::Applied);
        assert(r.last_provider_result.held_by_us && !r.last_provider_result.rollback_safe);
        assert(s.pm.stats().faulted && s.pm.stats().own_enable &&
               s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 2u && s.other.ops.empty());
        assert(s.bus.waits.size() == 1u && s.bus.waits[0] == 500u);
    }

    // Applied voltage write followed by timing failure retains both PM8005
    // obligations and sends no further command.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.fail_wait_call = 2u;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "timing-failed") == 0);
        assert(r.retained_mask == (kLeasePm8005EnableBit | kLeasePm8005VoltageBit));
        assert(r.last_provider_result.outcome == ProviderOutcome::TimingFailed);
        assert(r.last_provider_result.verification == ProviderVerification::TimingFailed);
        assert(r.last_provider_result.held_by_us && !r.last_provider_result.rollback_safe);
        assert(s.pm.stats().faulted && s.pm.stats().own_enable &&
               s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 2u && s.other.ops.empty());
    }

    // An external change before the first write is a conflict.  It writes
    // nothing and does not attempt a rollback of the unstarted transaction.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.enable = 0x80u;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "conflict") == 0);
        assert(r.held_mask == 0u && r.retained_mask == 0u);
        assert(r.last_provider_result.outcome == ProviderOutcome::Conflict);
        assert(r.last_provider_result.effect == ProviderWriteEffect::None);
        assert(r.last_provider_result.verification == ProviderVerification::Conflict);
        assert(!r.last_provider_result.rollback_safe);
        assert(s.bus.writes.empty() && s.other.ops.empty());
    }

    // Restore failure after a ready lease: the upstream corner/mem-acc/root
    // resources release first, then an unknown voltage restore retains both
    // PM8005 bits and never sends the final disable.
    {
        Scenario s(false, 752000u, 700000u);
        pump_until_terminal(s.machine, 0u);
        assert(s.machine.state() == LeaseState::Ready);
        s.bus.voltage_write = Pm8005WriteOutcome::Unknown;
        s.machine.release(100u);
        pump_until_terminal(s.machine, 101u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "write-unknown") == 0);
        assert(r.held_mask == (kLeasePm8005EnableBit | kLeasePm8005VoltageBit));
        assert(r.retained_mask == r.held_mask);
        assert(r.last_provider_op == LeaseOp::Pm8005RestoreVoltage);
        assert(r.last_provider_result.outcome == ProviderOutcome::WriteUnknown);
        assert(r.last_provider_result.effect == ProviderWriteEffect::Unknown);
        assert(r.last_provider_result.held_by_us && !r.last_provider_result.rollback_safe);
        assert(s.pm.stats().faulted && s.pm.stats().own_enable &&
               s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 3u);
        assert(s.bus.writes.back().kind == 1u);  // no final enable disable
        assert(s.other.ops.size() == 6u);
    }

    // Conflict during voltage restore retains the same PM8005 bits without a
    // write or disabled baseline.
    {
        Scenario s(false, 752000u, 700000u);
        pump_until_terminal(s.machine, 0u);
        assert(s.machine.state() == LeaseState::Ready);
        s.bus.voltage_lsb = 0xf4u;  // external change away from target
        s.machine.release(100u);
        pump_until_terminal(s.machine, 101u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "conflict") == 0);
        assert(r.retained_mask == (kLeasePm8005EnableBit | kLeasePm8005VoltageBit));
        assert(r.last_provider_op == LeaseOp::Pm8005RestoreVoltage);
        assert(r.last_provider_result.outcome == ProviderOutcome::Conflict);
        assert(r.last_provider_result.effect == ProviderWriteEffect::None);
        assert(!r.last_provider_result.rollback_safe);
        assert(s.bus.writes.size() == 2u);  // no restore attempt after conflict
    }

    // An externally enabled baseline that suffers a voltage readback failure
    // retains only our voltage obligation; the external enable bit is never
    // promoted to a lease-owned bit and no disable is sent.
    {
        Scenario s(true, 752000u, 700000u);
        s.bus.fail_voltage_readback = true;
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "verification-failed") == 0);
        assert(r.held_mask == kLeasePm8005VoltageBit);
        assert(r.retained_mask == kLeasePm8005VoltageBit);
        assert((r.retained_mask & kLeasePm8005EnableBit) == 0u);
        assert(s.pm.stats().faulted && !s.pm.stats().own_enable &&
               s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 1u && s.bus.writes[0].kind == 1u);
        assert(s.bus.enable == 0x80u);
    }

    // A conflict after enable succeeded retains the prerequisite enable bit,
    // but does not invent a voltage bit because no voltage write occurred.
    {
        Scenario s(false, 752000u, 700000u);
        s.bus.voltage_lsb = 0xf4u;  // external change after arm, before acquire
        pump_until_terminal(s.machine, 0u);
        const PowerLeaseResult r = s.machine.result();
        assert(r.state == LeaseState::RetainedUnknown);
        assert(std::strcmp(r.blocker, "conflict") == 0);
        assert(r.held_mask == kLeasePm8005EnableBit);
        assert(r.retained_mask == kLeasePm8005EnableBit);
        assert((r.retained_mask & kLeasePm8005VoltageBit) == 0u);
        assert(s.pm.stats().faulted && s.pm.stats().own_enable &&
               !s.pm.stats().own_voltage);
        assert(s.bus.writes.size() == 1u && s.bus.writes[0].kind == 2u);
        assert(s.other.ops.empty());
    }

    std::puts("PASS: GPU-A2b.13 lease/provider typed integration regressions");
    return 0;
}
