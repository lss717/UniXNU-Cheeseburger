// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2A1Core.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2a1;

int main()
{
    // Default off; only explicit cb-gpu-a2a1=1 enables the experiment, and
    // any active w1/A1/A2a probe is a conflict.
    assert(a2a1Gate(false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2a1Gate(true, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2a1Gate(true, 2U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2a1Gate(true, 1U, false, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2a1Gate(true, 1U, true, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2a1Gate(true, 1U, true, 1U, false, 0U, false, 0U) == GateDecision::ConflictW1);
    assert(a2a1Gate(true, 1U, true, 19U, false, 0U, false, 0U) == GateDecision::ConflictW1);
    assert(a2a1Gate(true, 1U, false, 0U, true, 1U, false, 0U) == GateDecision::ConflictA1);
    assert(a2a1Gate(true, 1U, false, 0U, true, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2a1Gate(true, 1U, false, 0U, false, 0U, true, 1U) == GateDecision::ConflictA2A);
    assert(a2a1Gate(true, 1U, false, 0U, false, 0U, true, 0U) == GateDecision::Enabled);
    assert(std::strcmp(gateDecisionReason(GateDecision::ConflictW1), "w1-conflict") == 0);
    assert(std::strcmp(gateDecisionReason(GateDecision::ConflictA1), "a1-conflict") == 0);
    assert(std::strcmp(gateDecisionReason(GateDecision::ConflictA2A), "a2a-conflict") == 0);

    OnceGate once = {false};
    assert(once.tryEnter());
    assert(!once.tryEnter());

    // Pinned PVT1/LineageOS resource plan.
    assert(pinnedResourcePlanValid(kPinnedResourcePlan));
    assert(kGccBase == 0x00100000ULL);
    assert(kGccBytes == 0x000b0000U);
    assert(kGccBimcGfxOffset == 0x00046040U);
    assert(kEnablePreDelayUs == 5U);
    assert(kPollDelayUs == 1U);
    assert(kMaxEnablePolls == 500U);
    assert(kMaxReleasePolls == 500U);
    ResourcePlan bad = kPinnedResourcePlan;
    bad.gcc_base = 0x00000000ULL;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.gcc_bytes = 0x00046040U;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.bimc_gfx_offset = 0x00046041U;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.max_enable_polls = 1000U;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.enable_pre_delay_us = 0U;
    assert(!pinnedResourcePlanValid(bad));

    // Baseline decoding: only an observed halted-off baseline may proceed.
    assert(classifyBaseline(0x80000000U) == BaselineClass::Off);
    assert(classifyBaseline(0x80004000U) == BaselineClass::Off);
    assert(classifyBaseline(0x00000001U) == BaselineClass::AlreadyHeld);
    assert(classifyBaseline(0x20000001U) == BaselineClass::AlreadyHeld);
    assert(classifyBaseline(0x00000000U) == BaselineClass::ConflictOn);
    assert(classifyBaseline(0x00000004U) == BaselineClass::ConflictOn);
    assert(classifyBaseline(0x20000000U) == BaselineClass::ConflictOn);
    assert(classifyBaseline(0x80000001U) == BaselineClass::Invalid);
    assert(classifyBaseline(0x10000000U) == BaselineClass::Invalid);
    assert(classifyBaseline(0x40000000U) == BaselineClass::Invalid);
    assert(classifyBaseline(0xffffffffU) == BaselineClass::Invalid);
    assert(std::strcmp(baselineClassName(BaselineClass::Off), "off") == 0);
    assert(std::strcmp(baselineClassName(BaselineClass::AlreadyHeld), "already-held") == 0);

    // Enable poll and release decoders.
    assert(classifyEnableObservation(0x00000001U) == EnableObs::On);
    assert(classifyEnableObservation(0x20000001U) == EnableObs::On);
    assert(classifyEnableObservation(0x80000001U) == EnableObs::StillHalted);
    assert(classifyEnableObservation(0x20000000U) == EnableObs::Lost);
    assert(classifyEnableObservation(0x80000000U) == EnableObs::Lost);
    assert(classifyEnableObservation(0x10000001U) == EnableObs::Invalid);
    assert(classifyEnableObservation(0xffffffffU) == EnableObs::Invalid);
    assert(classifyReleaseObservation(0x80000000U) == ReleaseObs::RestoredOff);
    assert(classifyReleaseObservation(0x00000004U) == ReleaseObs::StillOn);
    assert(classifyReleaseObservation(0x20000000U) == ReleaseObs::StillOn);
    assert(classifyReleaseObservation(0x80000001U) == ReleaseObs::NotStuck);
    assert(classifyReleaseObservation(0x10000000U) == ReleaseObs::Invalid);
    assert(classifyReleaseObservation(0xffffffffU) == ReleaseObs::Invalid);
    assert(std::strcmp(releaseRecoveryName(ReleaseObs::RestoredOff), "restored-off") == 0);
    assert(std::strcmp(releaseRecoveryName(ReleaseObs::StillOn), "released-still-on") == 0);

    // Writes only ever touch bit 0 and preserve every other bit.
    assert(enableWriteValue(0x80000000U) == 0x80000001U);
    assert(enableWriteValue(0x80004000U) == 0x80004001U);
    assert((enableWriteValue(0x80004000U) & ~kBimcEnableBit) == 0x80004000U);
    assert(releaseWriteValue(0x00004001U) == 0x00004000U);
    assert(releaseWriteValue(0x00000001U) == 0x00000000U);
    assert((releaseWriteValue(0x00004001U) | kBimcEnableBit) == 0x00004001U);

    // Normal bounded sequence: off baseline -> enable -> poll -> on ->
    // fresh release read -> clear bit 0 -> poll -> restored-off.
    Machine m;
    assert(machineBegin(m) == Action::ReadBaseline);
    assert(m.phase == Phase::ReadBaseline && m.reads == 0U && m.writes == 0U);
    assert(std::strcmp(m.recovery, "not-needed") == 0);
    assert(machineBaselineObserved(m, 0x80000000U) == Action::WriteEnable);
    assert(m.phase == Phase::EnableWrite && m.reads == 1U && m.writes == 0U);
    assert(enableWriteValue(m.baseline_raw) == 0x80000001U);
    assert(machineEnableWritten(m, enableWriteValue(m.baseline_raw)) == Action::PollEnable);
    assert(m.phase == Phase::EnablePoll && m.writes == 1U && m.own_vote);
    assert(machineEnablePolled(m, 0x80000001U) == Action::PollEnable);
    assert(m.enable_polls == 1U && m.enable_readback_raw == 0x80000001U);
    assert(machineEnablePolled(m, 0x00000001U) == Action::ReadRelease);
    assert(m.enable_polls == 2U && m.mid_raw == 0x00000001U);
    assert(machineReleaseRead(m, 0x00000001U) == Action::WriteRelease);
    assert(m.release_base_raw == 0x00000001U && m.release_value == 0x00000000U);
    assert(machineReleaseWritten(m) == Action::PollRelease);
    assert(m.writes == 2U && !m.own_vote);
    assert(machineReleasePolled(m, 0x80000000U) == Action::None);
    assert(m.phase == Phase::Done);
    assert(std::strcmp(m.recovery, "restored-off") == 0);
    assert(std::strcmp(machineFirstError(m), "none") == 0);
    assert(m.reads == 5U && m.writes == 2U);
    assert(std::strcmp(machineResult(m), "tested") == 0);

    // 500th enable poll may be the first "on" observation (no timeout).
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    Action action = Action::PollEnable;
    for (unsigned i = 0; i < kMaxEnablePolls; ++i) {
        const uint32_t raw = (i + 1U == kMaxEnablePolls) ? 0x20000001U : 0x80000001U;
        action = machineEnablePolled(m, raw);
        if (i + 1U < kMaxEnablePolls) assert(action == Action::PollEnable);
    }
    assert(action == Action::ReadRelease);
    assert(m.enable_polls == kMaxEnablePolls);
    assert(std::strcmp(machineFirstError(m), "none") == 0);

    // Enable timeout keeps the timeout as first_error and still releases our
    // own bit once, then reports the observed hardware state.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    action = Action::PollEnable;
    for (unsigned i = 0; i < kMaxEnablePolls; ++i) {
        action = machineEnablePolled(m, 0x80000001U);
        if (i + 1U < kMaxEnablePolls) assert(action == Action::PollEnable);
    }
    assert(action == Action::ReadRelease);
    assert(std::strcmp(machineFirstError(m), "enable-timeout") == 0);
    assert(machineReleaseRead(m, 0x80000001U) == Action::WriteRelease);
    assert(m.release_value == 0x80000000U);
    assert(machineReleaseWritten(m) == Action::PollRelease);
    assert(machineReleasePolled(m, 0x80000000U) == Action::None);
    assert(m.writes == 2U);
    assert(std::strcmp(machineFirstError(m), "enable-timeout") == 0);
    assert(std::strcmp(m.recovery, "restored-off") == 0);

    // Baseline blockers never write.
    assert(machineBegin(m) == Action::ReadBaseline);
    assert(machineBaselineObserved(m, 0x00000001U) == Action::None);
    assert(m.writes == 0U && m.reads == 1U);
    assert(std::strcmp(machineFirstError(m), "already-held") == 0);
    assert(std::strcmp(machineResult(m), "observed") == 0);
    assert(machineBegin(m) == Action::ReadBaseline);
    assert(machineBaselineObserved(m, 0x00000004U) == Action::None);
    assert(m.writes == 0U && std::strcmp(machineFirstError(m), "baseline-conflict-on") == 0);
    assert(machineBegin(m) == Action::ReadBaseline);
    assert(machineBaselineObserved(m, 0xffffffffU) == Action::None);
    assert(m.writes == 0U && std::strcmp(machineFirstError(m), "baseline-unknown") == 0);

    // Release must be computed from a fresh read, never an old snapshot: if
    // unrelated bits changed while our bit was set, the release value keeps
    // the new bits and only clears bit 0.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    assert(machineEnablePolled(m, 0x00000001U) == Action::ReadRelease);
    assert(machineReleaseRead(m, 0x00004001U) == Action::WriteRelease);
    assert(m.release_value == 0x00004000U);
    assert(m.release_value != m.baseline_raw);
    assert((m.release_value & 0x00004000U) == 0x00004000U);

    // If the enable bit was lost before the release read, do not issue a
    // second write; just classify the observed hardware state.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    assert(machineEnablePolled(m, 0x20000000U) == Action::ReadRelease);
    assert(std::strcmp(machineFirstError(m), "enable-bit-lost") == 0);
    assert(machineReleaseRead(m, 0x20000000U) == Action::None);
    assert(m.writes == 1U);
    assert(std::strcmp(m.recovery, "released-still-on") == 0);

    // Invalid release read: no further write is attempted from garbage.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    assert(machineEnablePolled(m, 0x00000001U) == Action::ReadRelease);
    assert(machineReleaseRead(m, 0xffffffffU) == Action::None);
    assert(m.writes == 1U);
    assert(std::strcmp(machineFirstError(m), "release-read-invalid") == 0);
    assert(std::strcmp(m.recovery, "uncertain-invalid") == 0);

    // A clear that does not stick is reported, never retried.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    (void)machineEnablePolled(m, 0x00000001U);
    (void)machineReleaseRead(m, 0x00000001U);
    (void)machineReleaseWritten(m);
    assert(machineReleasePolled(m, 0x80000001U) == Action::None);
    assert(m.writes == 2U);
    assert(std::strcmp(machineFirstError(m), "release-write-not-stuck") == 0);
    assert(std::strcmp(m.recovery, "release-not-stuck") == 0);

    // The shared hardware stayed on after our bit was released: report
    // released-still-on, never restored-off and never a failure of our write.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    (void)machineEnablePolled(m, 0x00000001U);
    (void)machineReleaseRead(m, 0x00000001U);
    (void)machineReleaseWritten(m);
    action = Action::PollRelease;
    for (unsigned i = 0; i < kMaxReleasePolls; ++i) {
        action = machineReleasePolled(m, 0x00000004U);
        if (i + 1U < kMaxReleasePolls) assert(action == Action::PollRelease);
    }
    assert(action == Action::None);
    assert(std::strcmp(m.recovery, "released-still-on") == 0);
    assert(std::strcmp(machineFirstError(m), "none") == 0);
    assert(m.writes == 2U);

    // Invalid release poll and bad poll states become uncertain, not retries.
    assert(machineBegin(m) == Action::ReadBaseline);
    (void)machineBaselineObserved(m, 0x80000000U);
    (void)machineEnableWritten(m, 0x80000001U);
    (void)machineEnablePolled(m, 0x00000001U);
    (void)machineReleaseRead(m, 0x00000001U);
    (void)machineReleaseWritten(m);
    assert(machineReleasePolled(m, 0xffffffffU) == Action::None);
    assert(std::strcmp(machineFirstError(m), "release-poll-invalid") == 0);
    assert(std::strcmp(m.recovery, "uncertain-invalid") == 0);

    // Out-of-order calls are ignored rather than acting on a completed phase.
    assert(machineReleaseRead(m, 0x00000001U) == Action::None);
    assert(m.writes == 2U);

    std::puts("PASS: cheeseburger GPU-A2a.1 BIMC_GFX core regressions");
    return 0;
}