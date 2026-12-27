// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.17: same-value PM8005 S1 request must remain a software no-op.
#include "CheeseburgerPmic8005ProviderCore.h"
#include "CheeseburgerGpuPmic8005LeaseAdapter.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_pmic8005;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_provider::ProviderOutcome;
using cheeseburger_gpu_provider::ProviderWriteEffect;

struct FakePm8005 {
    uint8_t voltage_lsb = 0xf0u;
    uint8_t voltage_msb = 0x02u;
    uint8_t mode = 6u;
    uint8_t enable = 0x00u;
    uint8_t uls_lsb = 0x60u;
    uint8_t uls_msb = 0x04u;
    uint8_t step = 0x00u;
    bool voltage_written = false;
    bool enable_written = false;
    std::vector<uint8_t> writes;

    ReadOutcome readVoltage(uint8_t *lsb, uint8_t *msb) {
        *lsb = voltage_lsb;
        *msb = voltage_msb;
        return ReadOutcome::Ok;
    }
    ReadOutcome readMode(uint8_t *raw) { *raw = mode; return ReadOutcome::Ok; }
    ReadOutcome readEnable(uint8_t *raw) { *raw = enable; return ReadOutcome::Ok; }
    ReadOutcome readUpper(uint8_t *lsb, uint8_t *msb) {
        *lsb = uls_lsb; *msb = uls_msb; return ReadOutcome::Ok;
    }
    ReadOutcome readStep(uint8_t *raw) { *raw = step; return ReadOutcome::Ok; }
    Pm8005WriteOutcome writeVoltage(uint8_t lsb, uint8_t msb) {
        writes.push_back(1u);
        voltage_lsb = lsb; voltage_msb = msb; voltage_written = true;
        return Pm8005WriteOutcome::Applied;
    }
    Pm8005WriteOutcome writeEnable(uint8_t raw) {
        writes.push_back(2u);
        enable = raw; enable_written = true;
        return Pm8005WriteOutcome::Applied;
    }
    bool wait(uint32_t) { return true; }
};

static ReadOutcome rd_voltage(void *context, uint8_t *lsb, uint8_t *msb) {
    return static_cast<FakePm8005 *>(context)->readVoltage(lsb, msb);
}
static ReadOutcome rd_mode(void *context, uint8_t *raw) {
    return static_cast<FakePm8005 *>(context)->readMode(raw);
}
static ReadOutcome rd_enable(void *context, uint8_t *raw) {
    return static_cast<FakePm8005 *>(context)->readEnable(raw);
}
static ReadOutcome rd_upper(void *context, uint8_t *lsb, uint8_t *msb) {
    return static_cast<FakePm8005 *>(context)->readUpper(lsb, msb);
}
static ReadOutcome rd_step(void *context, uint8_t *raw) {
    return static_cast<FakePm8005 *>(context)->readStep(raw);
}
static Pm8005WriteOutcome wr_voltage(void *context, uint8_t lsb, uint8_t msb) {
    return static_cast<FakePm8005 *>(context)->writeVoltage(lsb, msb);
}
static Pm8005WriteOutcome wr_enable(void *context, uint8_t raw) {
    return static_cast<FakePm8005 *>(context)->writeEnable(raw);
}
static bool wait_us(void *context, uint32_t us) {
    return static_cast<FakePm8005 *>(context)->wait(us);
}

static Pm8005ProviderIo io_for(FakePm8005 *fake) {
    Pm8005ProviderIo io = {};
    io.context = fake;
    io.read_voltage_pair = rd_voltage;
    io.read_mode = rd_mode;
    io.read_enable = rd_enable;
    io.read_upper_limit_pair = rd_upper;
    io.read_step = rd_step;
    io.write_voltage_pair = wr_voltage;
    io.write_enable = wr_enable;
    io.wait_us = wait_us;
    return io;
}

static Pm8005OwnerBinding ready_binding() {
    Pm8005OwnerBinding b = {};
    b.shared_spmi_owner_ready = true;
    b.shared_lock_and_lane_ready = true;
    b.unique_ppid_514_ee0_mapping = true;
    b.fts426_identity_verified = true;
    b.external_consumer_state_known = true;
    return b;
}

int main() {
    FakePm8005 fake;
    Pm8005S1ProviderCore provider(io_for(&fake));
    Pm8005ConfigObservation obs = {};
    assert(provider.capture(&obs) == Pm8005ProviderOutcome::Success);
    assert(provider.arm(ready_binding(), obs) == Pm8005ProviderOutcome::Success);

    // Same as the observed 752 mV baseline: no voltage transaction is issued.
    assert(provider.setVoltage(752000u) == Pm8005ProviderOutcome::NoChange);
    const Pm8005ProviderStats stats = provider.stats();
    assert(fake.writes.empty());
    assert(!fake.voltage_written && !fake.enable_written);
    assert(stats.write_transactions == 0u);
    assert(stats.write_bytes_attempted == 0u);
    assert(stats.write_applied == 0u && stats.write_not_applied == 0u &&
           stats.write_unknown == 0u);
    assert(!stats.own_voltage);

    // The typed callback must also report no effect and no ownership.
    FakePm8005 callback_fake;
    Pm8005S1ProviderCore callback_provider(io_for(&callback_fake));
    Pm8005ConfigObservation callback_obs = {};
    assert(callback_provider.capture(&callback_obs) == Pm8005ProviderOutcome::Success);
    assert(callback_provider.arm(ready_binding(), callback_obs) ==
           Pm8005ProviderOutcome::Success);
    const cheeseburger_gpu_provider::ProviderOperationResult result =
        cheeseburger_gpu_pmic_adapter::pm8005SetVoltageCallback(
            &callback_provider, 752000u);
    assert(result.outcome == ProviderOutcome::NoChange);
    assert(result.effect == ProviderWriteEffect::None);
    assert(!result.held_by_us && callback_fake.writes.empty());
    assert(callback_provider.stats().write_transactions == 0u);

    std::puts("PASS: GPU-A2b.17 same-value PM8005 no-op has zero bus writes");
    return 0;
}
