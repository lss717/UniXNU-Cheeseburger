// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure host/kernel logic for the GPU-A2a.1 bounded GCC BIMC_GFX experiment.
//
// The one-shot diagnostic is default-off and debug-only.  When enabled it
// touches exactly one GCC branch clock control register:
//
//   GCC + 0x00046040  GCC_BIMC_GFX_CBCR  (gcc_bimc_gfx_clk)
//
// Register contract sources (pinned LineageOS 9932c9e3 + PVT1 vendor FDT):
//   * include/dt-bindings/clock/msm-clocks-hwio-8998.h: GCC_BIMC_GFX_CBCR
//     is 0x46040; GCC_GPU_CFG_AHB_CBCR (0x71004) and GCC_GPU_BIMC_GFX_CBCR
//     (0x71010) are never written by A2a.1.
//   * drivers/clk/msm/clock-gcc-8998.c: gcc_bimc_gfx_clk has has_sibling=1,
//     check_enable_bit=true, no_halt_check_on_disable=true and no explicit
//     halt_check/toggle_memory initializer, so halt_check is HALT (0) and
//     toggle_memory is false (static storage zero-init).
//   * drivers/clk/msm/clock-local2.c: CBCR bit 0 is the branch enable bit;
//     bits 31:28 are the halt status (0x0 or 0x2 = on, 0x8 = off).
//     branch_clk_enable() ORs bit 0, delays 5 us because
//     no_halt_check_on_disable is set, then polls up to
//     HALT_CHECK_MAX_LOOPS=500 times with udelay(1).  On timeout it calls
//     branch_clk_disable(), which clears only bit 0 and, because of
//     no_halt_check_on_disable, does not poll.  toggle_memory=false means no
//     RETAIN_MEM/RETAIN_PERIPH bit writes are needed.
//
// The experiment is bounded: at most one enable write and one release write.
// The release value is always recomputed from a fresh read (bit 0 cleared,
// every other bit preserved); an old baseline snapshot is never written back.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2Core.h"

namespace cheeseburger_gpu_a2a1 {

using cheeseburger_gpu_a2::OnceGate;
using cheeseburger_gpu_a2::LogPolicy;
using cheeseburger_gpu_a2::LogPolicyState;
using cheeseburger_gpu_a2::parseExactDebugLogPolicy;
using cheeseburger_gpu_a2::logPolicyReason;
using cheeseburger_gpu_a2::boardIdentityMatches;

constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint32_t kGccBimcGfxOffset = 0x00046040U;

constexpr uint32_t kBimcEnableBit = 1U << 0U;
constexpr uint32_t kBimcStatusShift = 28U;
constexpr uint32_t kBimcStatusMask = 0xFU;
constexpr uint32_t kBimcStatusOn = 0x0U;
constexpr uint32_t kBimcStatusOnNoC = 0x2U;
constexpr uint32_t kBimcStatusOff = 0x8U;

constexpr uint32_t kEnablePreDelayUs = 5U;
constexpr uint32_t kPollDelayUs = 1U;
constexpr uint32_t kMaxEnablePolls = 500U;
constexpr uint32_t kMaxReleasePolls = 500U;

struct ResourcePlan {
    uint64_t gcc_base;
    uint32_t gcc_bytes;
    uint32_t bimc_gfx_offset;
    uint32_t enable_pre_delay_us;
    uint32_t poll_delay_us;
    uint32_t max_enable_polls;
    uint32_t max_release_polls;
};

constexpr ResourcePlan kPinnedResourcePlan = {
    kGccBase,
    kGccBytes,
    kGccBimcGfxOffset,
    kEnablePreDelayUs,
    kPollDelayUs,
    kMaxEnablePolls,
    kMaxReleasePolls,
};

static inline bool pinnedResourcePlanValid(const ResourcePlan &p)
{
    if (p.gcc_base != kGccBase || p.gcc_bytes != kGccBytes ||
        p.bimc_gfx_offset != kGccBimcGfxOffset ||
        p.enable_pre_delay_us != kEnablePreDelayUs ||
        p.poll_delay_us != kPollDelayUs ||
        p.max_enable_polls != kMaxEnablePolls ||
        p.max_release_polls != kMaxReleasePolls) {
        return false;
    }
    return p.bimc_gfx_offset <= p.gcc_bytes &&
           p.gcc_bytes - p.bimc_gfx_offset >= 4U;
}

// ---------------------------------------------------------------------------
// Gate (default off, explicit cb-gpu-a2a1=1 only, exclusive with w1/A1/A2a)
// ---------------------------------------------------------------------------

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled = 1,
    ConflictW1 = 2,
    ConflictA1 = 3,
    ConflictA2A = 4,
};

static inline GateDecision a2a1Gate(bool requested_parsed, uint32_t requested_value,
                                    bool w1_parsed, uint32_t w1_value,
                                    bool a1_parsed, uint32_t a1_value,
                                    bool a2a_parsed, uint32_t a2a_value)
{
    if (!requested_parsed || requested_value != 1U) return GateDecision::Disabled;
    // Any active w1 diagnostic (including a w1 channel opened by mainline's
    // shared RPM work) forbids A2a.1.  A w1=0 explicitly leaves it disabled.
    if (w1_parsed && w1_value != 0U) return GateDecision::ConflictW1;
    if (a1_parsed && a1_value == 1U) return GateDecision::ConflictA1;
    if (a2a_parsed && a2a_value == 1U) return GateDecision::ConflictA2A;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::ConflictA2A: return "a2a-conflict";
    case GateDecision::Disabled: return "disabled";
    default: return "enabled";
    }
}

// ---------------------------------------------------------------------------
// BIMC_GFX CBCR decoding
// ---------------------------------------------------------------------------

static inline uint32_t bimcStatusNibble(uint32_t raw)
{
    return (raw >> kBimcStatusShift) & kBimcStatusMask;
}

static inline bool bimcEnableBitSet(uint32_t raw)
{
    return (raw & kBimcEnableBit) != 0U;
}

static inline bool bimcStatusOn(uint32_t status)
{
    return status == kBimcStatusOn || status == kBimcStatusOnNoC;
}

enum class BaselineClass : uint8_t {
    Off = 0,
    AlreadyHeld = 1,
    ConflictOn = 2,
    Invalid = 3,
};

static inline BaselineClass classifyBaseline(uint32_t raw)
{
    if (raw == 0xffffffffU) return BaselineClass::Invalid;
    const uint32_t status = bimcStatusNibble(raw);
    if (bimcEnableBitSet(raw)) {
        return bimcStatusOn(status) ? BaselineClass::AlreadyHeld
                                    : BaselineClass::Invalid;
    }
    if (status == kBimcStatusOff) return BaselineClass::Off;
    if (bimcStatusOn(status)) return BaselineClass::ConflictOn;
    return BaselineClass::Invalid;
}

static inline const char *baselineClassName(BaselineClass value)
{
    switch (value) {
    case BaselineClass::Off: return "off";
    case BaselineClass::AlreadyHeld: return "already-held";
    case BaselineClass::ConflictOn: return "conflict-on";
    default: return "invalid";
    }
}

enum class EnableObs : uint8_t {
    On = 0,
    StillHalted = 1,
    Lost = 2,
    Invalid = 3,
};

static inline EnableObs classifyEnableObservation(uint32_t raw)
{
    if (raw == 0xffffffffU) return EnableObs::Invalid;
    const uint32_t status = bimcStatusNibble(raw);
    if (!bimcEnableBitSet(raw)) {
        return (status == kBimcStatusOn || status == kBimcStatusOnNoC ||
                status == kBimcStatusOff)
                   ? EnableObs::Lost : EnableObs::Invalid;
    }
    if (bimcStatusOn(status)) return EnableObs::On;
    if (status == kBimcStatusOff) return EnableObs::StillHalted;
    return EnableObs::Invalid;
}

static inline const char *enableObsName(EnableObs value)
{
    switch (value) {
    case EnableObs::On: return "on";
    case EnableObs::StillHalted: return "halted";
    case EnableObs::Lost: return "enable-bit-lost";
    default: return "invalid";
    }
}

enum class ReleaseObs : uint8_t {
    RestoredOff = 0,
    StillOn = 1,
    NotStuck = 2,
    Invalid = 3,
};

static inline ReleaseObs classifyReleaseObservation(uint32_t raw)
{
    if (raw == 0xffffffffU) return ReleaseObs::Invalid;
    const uint32_t status = bimcStatusNibble(raw);
    if (bimcEnableBitSet(raw)) {
        return (bimcStatusOn(status) || status == kBimcStatusOff)
                   ? ReleaseObs::NotStuck : ReleaseObs::Invalid;
    }
    if (status == kBimcStatusOff) return ReleaseObs::RestoredOff;
    if (bimcStatusOn(status)) return ReleaseObs::StillOn;
    return ReleaseObs::Invalid;
}

static inline const char *releaseRecoveryName(ReleaseObs value)
{
    switch (value) {
    case ReleaseObs::RestoredOff: return "restored-off";
    case ReleaseObs::StillOn: return "released-still-on";
    case ReleaseObs::NotStuck: return "release-not-stuck";
    default: return "uncertain-invalid";
    }
}

// The enable write only ever ORs bit 0 into the freshly read baseline.
static inline uint32_t enableWriteValue(uint32_t baseline_raw)
{
    return baseline_raw | kBimcEnableBit;
}

// The release write only ever clears bit 0 of the freshly read current value.
// It must be fed a fresh read, never the original baseline snapshot.
static inline uint32_t releaseWriteValue(uint32_t current_raw)
{
    return current_raw & ~kBimcEnableBit;
}

// ---------------------------------------------------------------------------
// Bounded one-shot sequence
// ---------------------------------------------------------------------------

enum class Phase : uint8_t {
    Done = 0,
    ReadBaseline = 1,
    EnableWrite = 2,
    EnablePoll = 3,
    ReleaseRead = 4,
    ReleaseWrite = 5,
    ReleasePoll = 6,
};

enum class Action : uint8_t {
    None = 0,
    ReadBaseline = 1,
    WriteEnable = 2,
    PollEnable = 3,
    ReadRelease = 4,
    WriteRelease = 5,
    PollRelease = 6,
};

struct Machine {
    Phase phase;
    uint32_t reads;
    uint32_t writes;
    uint32_t enable_polls;
    uint32_t release_polls;
    bool own_vote;
    uint32_t baseline_raw;
    uint32_t enable_value;
    uint32_t enable_readback_raw;
    uint32_t mid_raw;
    uint32_t release_base_raw;
    uint32_t release_value;
    uint32_t after_raw;
    const char *first_error;
    const char *recovery;
};

static inline void setFirstError(Machine &m, const char *reason)
{
    if (m.first_error == nullptr) m.first_error = reason;
}

static inline const char *machineFirstError(const Machine &m)
{
    return m.first_error == nullptr ? "none" : m.first_error;
}

static inline Action machineBegin(Machine &m)
{
    memset(&m, 0, sizeof(m));
    m.phase = Phase::ReadBaseline;
    m.recovery = "not-needed";
    return Action::ReadBaseline;
}

static inline Action machineBaselineObserved(Machine &m, uint32_t raw)
{
    if (m.phase != Phase::ReadBaseline) return Action::None;
    ++m.reads;
    m.baseline_raw = raw;
    switch (classifyBaseline(raw)) {
    case BaselineClass::Off:
        m.phase = Phase::EnableWrite;
        return Action::WriteEnable;
    case BaselineClass::AlreadyHeld:
        setFirstError(m, "already-held");
        break;
    case BaselineClass::ConflictOn:
        setFirstError(m, "baseline-conflict-on");
        break;
    default:
        setFirstError(m, "baseline-unknown");
        break;
    }
    m.phase = Phase::Done;
    return Action::None;
}

static inline Action machineEnableWritten(Machine &m, uint32_t written_value)
{
    if (m.phase != Phase::EnableWrite) return Action::None;
    ++m.writes;
    m.own_vote = true;
    m.enable_value = written_value;
    m.enable_polls = 0U;
    m.phase = Phase::EnablePoll;
    return Action::PollEnable;
}

static inline Action machineEnablePolled(Machine &m, uint32_t raw)
{
    if (m.phase != Phase::EnablePoll) return Action::None;
    ++m.reads;
    ++m.enable_polls;
    if (m.enable_polls == 1U) m.enable_readback_raw = raw;
    m.mid_raw = raw;
    switch (classifyEnableObservation(raw)) {
    case EnableObs::On:
        m.phase = Phase::ReleaseRead;
        return Action::ReadRelease;
    case EnableObs::StillHalted:
        if (m.enable_polls >= kMaxEnablePolls) {
            setFirstError(m, "enable-timeout");
            m.phase = Phase::ReleaseRead;
            return Action::ReadRelease;
        }
        return Action::PollEnable;
    case EnableObs::Lost:
        setFirstError(m, "enable-bit-lost");
        m.phase = Phase::ReleaseRead;
        return Action::ReadRelease;
    default:
        setFirstError(m, "enable-poll-invalid");
        m.phase = Phase::ReleaseRead;
        return Action::ReadRelease;
    }
}

static inline Action machineReleaseRead(Machine &m, uint32_t raw)
{
    if (m.phase != Phase::ReleaseRead) return Action::None;
    ++m.reads;
    m.release_base_raw = raw;
    if (raw == 0xffffffffU) {
        setFirstError(m, "release-read-invalid");
        m.recovery = "uncertain-invalid";
        m.after_raw = raw;
        m.phase = Phase::Done;
        return Action::None;
    }
    if (!bimcEnableBitSet(raw)) {
        // Our bit is already clear; do not write anything.  Classify the
        // hardware state that remained so the log distinguishes a restored
        // clock from one held on by some other agent.
        m.after_raw = raw;
        const ReleaseObs obs = classifyReleaseObservation(raw);
        if (obs == ReleaseObs::Invalid) setFirstError(m, "release-read-unknown");
        m.recovery = releaseRecoveryName(obs);
        m.phase = Phase::Done;
        return Action::None;
    }
    m.release_value = releaseWriteValue(raw);
    m.phase = Phase::ReleaseWrite;
    return Action::WriteRelease;
}

static inline Action machineReleaseWritten(Machine &m)
{
    if (m.phase != Phase::ReleaseWrite) return Action::None;
    ++m.writes;
    m.own_vote = false;
    m.release_polls = 0U;
    m.phase = Phase::ReleasePoll;
    return Action::PollRelease;
}

static inline Action machineReleasePolled(Machine &m, uint32_t raw)
{
    if (m.phase != Phase::ReleasePoll) return Action::None;
    ++m.reads;
    ++m.release_polls;
    m.after_raw = raw;
    switch (classifyReleaseObservation(raw)) {
    case ReleaseObs::RestoredOff:
        m.recovery = "restored-off";
        m.phase = Phase::Done;
        return Action::None;
    case ReleaseObs::StillOn:
        if (m.release_polls >= kMaxReleasePolls) {
            m.recovery = "released-still-on";
            m.phase = Phase::Done;
            return Action::None;
        }
        return Action::PollRelease;
    case ReleaseObs::NotStuck:
        setFirstError(m, "release-write-not-stuck");
        m.recovery = "release-not-stuck";
        m.phase = Phase::Done;
        return Action::None;
    default:
        setFirstError(m, "release-poll-invalid");
        m.recovery = "uncertain-invalid";
        m.phase = Phase::Done;
        return Action::None;
    }
}

static inline const char *machineResult(const Machine &m)
{
    if (m.writes == 0U) return "observed";
    return "tested";
}

}  // namespace cheeseburger_gpu_a2a1