// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerPmic8005ProviderCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_pmic8005;
using cheeseburger_gpu_a2b3::ReadOutcome;

struct FakePm8005 {
    struct Write {
        uint8_t kind;  // 1 = voltage pair, 2 = enable
        uint8_t first;
        uint8_t second;
    };
    uint8_t voltage_lsb = 0xf0u;  // 752 mV
    uint8_t voltage_msb = 0x02u;
    uint8_t mode = 6u;             // AUTO
    uint8_t enable = 0x00u;
    uint8_t uls_lsb = 0x60u;       // 1120 mV, covers 1088 mV board max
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
    bool fail_wait = false;
    bool enable_written = false;
    bool voltage_written = false;
    std::vector<Write> writes;
    std::vector<uint32_t> waits;
    unsigned voltage_reads = 0;
    unsigned mode_reads = 0;
    unsigned enable_reads = 0;
    unsigned upper_reads = 0;
    unsigned step_reads = 0;
};

static ReadOutcome fake_voltage_pair(void *context, uint8_t *lsb, uint8_t *msb)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    ++p->voltage_reads;
    if (p->voltage_read != ReadOutcome::Ok) return p->voltage_read;
    if (p->voltage_written && p->fail_voltage_readback) return ReadOutcome::Timeout;
    *lsb = p->voltage_lsb;
    *msb = p->voltage_msb;
    return ReadOutcome::Ok;
}

static ReadOutcome fake_mode(void *context, uint8_t *raw)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    ++p->mode_reads;
    if (p->mode_read != ReadOutcome::Ok) return p->mode_read;
    *raw = p->mode;
    return ReadOutcome::Ok;
}

static ReadOutcome fake_enable(void *context, uint8_t *raw)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    ++p->enable_reads;
    if (p->enable_read != ReadOutcome::Ok) return p->enable_read;
    if (p->enable_written && p->fail_enable_readback) return ReadOutcome::Timeout;
    *raw = p->enable;
    return ReadOutcome::Ok;
}

static ReadOutcome fake_upper_pair(void *context, uint8_t *lsb, uint8_t *msb)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    ++p->upper_reads;
    if (p->upper_read != ReadOutcome::Ok) return p->upper_read;
    *lsb = p->uls_lsb;
    *msb = p->uls_msb;
    return ReadOutcome::Ok;
}

static ReadOutcome fake_step(void *context, uint8_t *raw)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    ++p->step_reads;
    if (p->step_read != ReadOutcome::Ok) return p->step_read;
    *raw = p->step;
    return ReadOutcome::Ok;
}

static Pm8005WriteOutcome fake_write_voltage(void *context, uint8_t lsb, uint8_t msb)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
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

static Pm8005WriteOutcome fake_write_enable(void *context, uint8_t raw)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    p->writes.push_back({2u, raw, 0u});
    const Pm8005WriteOutcome outcome = p->enable_write;
    p->enable_write = Pm8005WriteOutcome::Applied;
    if (outcome == Pm8005WriteOutcome::Applied) {
        p->enable = raw;
        p->enable_written = true;
    }
    return outcome;
}

static bool fake_wait(void *context, uint32_t microseconds)
{
    FakePm8005 *p = static_cast<FakePm8005 *>(context);
    p->waits.push_back(microseconds);
    return !p->fail_wait;
}

static Pm8005ProviderIo fake_io(FakePm8005 *p)
{
    Pm8005ProviderIo io = {};
    io.context = p;
    io.read_voltage_pair = fake_voltage_pair;
    io.read_mode = fake_mode;
    io.read_enable = fake_enable;
    io.read_upper_limit_pair = fake_upper_pair;
    io.read_step = fake_step;
    io.write_voltage_pair = fake_write_voltage;
    io.write_enable = fake_write_enable;
    io.wait_us = fake_wait;
    return io;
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

static Pm8005ConfigObservation capture_or_abort(FakePm8005 &fake)
{
    Pm8005S1ProviderCore provider(fake_io(&fake));
    Pm8005ConfigObservation observation = {};
    assert(provider.capture(&observation) == Pm8005ProviderOutcome::Success);
    return observation;
}

int main()
{
    // Snapshot capture uses only the whitelisted callback groups and never
    // writes PMIC state.
    {
        FakePm8005 fake;
        Pm8005S1ProviderCore provider(fake_io(&fake));
        Pm8005ConfigObservation obs = {};
        assert(provider.capture(&obs) == Pm8005ProviderOutcome::Success);
        assert(obs.voltage_read == ReadOutcome::Ok && obs.mode_read == ReadOutcome::Ok &&
               obs.enable_read == ReadOutcome::Ok && obs.upper_limit_read == ReadOutcome::Ok &&
               obs.step_read == ReadOutcome::Ok);
        assert(fake.voltage_reads == 1u && fake.mode_reads == 1u &&
               fake.enable_reads == 1u && fake.upper_reads == 1u && fake.step_reads == 1u);
        assert(fake.writes.empty() && fake.waits.empty());
        const Pm8005ConfigReport report = evaluatePm8005Config(obs);
        assert(report.status == ConfigStatus::Disabled);
        assert(report.board_config_compatible && report.hardware_config_valid);
        assert(report.upper_limit.uv == 1120000u && !report.upper_limit.board_range_ok);
    }

    // The full modeled transaction follows the pinned order: enable, target,
    // restore set point, disable.  ULS at 1120 mV covers the board max even
    // though it is outside the 1088 mV board operating range.
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::Success);
        assert(provider.setVoltage(700000u) == Pm8005ProviderOutcome::Success);
        assert(provider.setVoltage(752000u) == Pm8005ProviderOutcome::Success);
        assert(provider.setEnabled(false) == Pm8005ProviderOutcome::Success);

        assert(fake.writes.size() == 4u);
        assert(fake.writes[0].kind == 2u && fake.writes[0].first == 0x80u);
        assert(fake.writes[1].kind == 1u && fake.writes[1].first == 0xbcu &&
               fake.writes[1].second == 0x02u);  // synthetic 700 mV
        assert(fake.writes[2].kind == 1u && fake.writes[2].first == 0xf0u &&
               fake.writes[2].second == 0x02u);  // baseline 752 mV
        assert(fake.writes[3].kind == 2u && fake.writes[3].first == 0x00u);
        assert(fake.waits.size() == 3u);
        assert(fake.waits[0] == 500u && fake.waits[1] == 6u && fake.waits[2] == 6u);

        const Pm8005ProviderStats stats = provider.stats();
        assert(stats.armed && !stats.faulted);
        assert(!stats.enable_requested && !stats.own_enable && !stats.own_voltage);
        assert(stats.baseline_voltage_uv == 752000u);
        assert(stats.target_voltage_uv == 700000u);
        assert(stats.write_transactions == 4u && stats.write_bytes_attempted == 6u);
        assert(stats.write_applied == 4u && stats.write_not_applied == 0u &&
               stats.write_unknown == 0u);
        assert(stats.wait_calls == 3u && stats.last_wait_us == 6u);
    }

    // A pre-existing enabled baseline is observed but never claimed or
    // disabled by this provider.
    {
        FakePm8005 fake;
        fake.enable = 0x80u;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::NoChange);
        assert(!provider.stats().own_enable);
        assert(provider.setEnabled(false) == Pm8005ProviderOutcome::Conflict);
        assert(provider.stats().faulted);
        assert(fake.writes.empty());
    }

    // Each binding fact is independently mandatory; a rejected binding has no
    // read/write side effect.
    {
        for (unsigned bit = 0; bit < 5u; ++bit) {
            FakePm8005 fake;
            Pm8005ConfigObservation obs = capture_or_abort(fake);
            Pm8005S1ProviderCore provider(fake_io(&fake));
            Pm8005OwnerBinding binding = ready_binding();
            bool *const fields[] = {
                &binding.shared_spmi_owner_ready,
                &binding.shared_lock_and_lane_ready,
                &binding.unique_ppid_514_ee0_mapping,
                &binding.fts426_identity_verified,
                &binding.external_consumer_state_known,
            };
            *fields[bit] = false;
            assert(provider.arm(binding, obs) == Pm8005ProviderOutcome::BindingBlocked);
            assert(fake.writes.empty());
        }
    }

    // Invalid/hostile baselines and targets are rejected before any write.
    {
        FakePm8005 fake;
        fake.uls_msb = 0x04u;
        fake.uls_lsb = 0x00u;  // 1024 mV, below PVT1 1088 mV max
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::InvalidBaseline);
        assert(fake.writes.empty());
    }
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        assert(provider.setVoltage(700004u) == Pm8005ProviderOutcome::InvalidVoltage);
        assert(provider.setVoltage(515996u) == Pm8005ProviderOutcome::InvalidVoltage);
        assert(provider.setVoltage(1092000u) == Pm8005ProviderOutcome::InvalidVoltage);
        assert(fake.writes.empty());
        assert(!provider.stats().faulted);
    }

    // Concurrent external changes are conflicts, not retries.
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        fake.enable = 0x80u;
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::Conflict);
        assert(provider.stats().faulted && fake.writes.empty());
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::Faulted);
        assert(fake.writes.empty());
    }
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::Success);
        fake.voltage_lsb = 0xf4u;  // external change before our target write
        assert(provider.setVoltage(700000u) == Pm8005ProviderOutcome::Conflict);
        assert(provider.stats().faulted);
        assert(fake.writes.size() == 1u);  // only the enable write
    }

    // A rejected or unknown write latches a fault and permits no blind retry.
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        fake.enable_write = Pm8005WriteOutcome::NotApplied;
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::WriteRejected);
        assert(provider.stats().faulted && !provider.stats().own_enable);
        assert(provider.stats().write_not_applied == 1u);
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::Faulted);
        assert(fake.writes.size() == 1u);
    }
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        fake.enable_write = Pm8005WriteOutcome::Unknown;
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::WriteUnknown);
        assert(provider.stats().faulted && provider.stats().own_enable);
        assert(provider.stats().write_unknown == 1u);
        assert(provider.setEnabled(false) == Pm8005ProviderOutcome::Faulted);
        assert(fake.writes.size() == 1u);
    }

    // A failed readback or timing wait after an applied write preserves the
    // conservative ownership flag and stops.
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        fake.fail_enable_readback = true;
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::ReadbackTimeout);
        assert(provider.stats().faulted && provider.stats().own_enable);
        assert(provider.stats().write_applied == 1u);
    }
    {
        FakePm8005 fake;
        Pm8005ConfigObservation obs = capture_or_abort(fake);
        Pm8005S1ProviderCore provider(fake_io(&fake));
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);
        fake.fail_wait = true;
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::TimingFailed);
        assert(provider.stats().faulted && provider.stats().own_enable);
        assert(fake.waits.size() == 1u && fake.waits[0] == 500u);
    }

    // A read failure during capture is bounded and stops on the first failed
    // group rather than continuing through later registers.
    {
        FakePm8005 fake;
        fake.enable_read = ReadOutcome::Timeout;
        Pm8005S1ProviderCore provider(fake_io(&fake));
        Pm8005ConfigObservation obs = {};
        assert(provider.capture(&obs) == Pm8005ProviderOutcome::ReadTimeout);
        assert(obs.voltage_read == ReadOutcome::Ok);
        assert(obs.mode_read == ReadOutcome::Ok);
        assert(obs.enable_read == ReadOutcome::Timeout);
        assert(obs.upper_limit_read == ReadOutcome::NotAttempted);
        assert(obs.step_read == ReadOutcome::NotAttempted);
        assert(fake.upper_reads == 0u && fake.step_reads == 0u);
        assert(fake.writes.empty());
    }

    // Null callback sets are rejected before arm/capture operations.
    {
        Pm8005ProviderIo io = {};
        Pm8005S1ProviderCore provider(io);
        Pm8005ConfigObservation obs = {};
        assert(!provider.ioReady());
        assert(provider.capture(&obs) == Pm8005ProviderOutcome::MissingIo);
        assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::MissingIo);
        assert(provider.setEnabled(true) == Pm8005ProviderOutcome::InvalidState);
    }

    std::puts("PASS: GPU-A2b.12 PM8005 S1 provider core regressions");
    return 0;
}
