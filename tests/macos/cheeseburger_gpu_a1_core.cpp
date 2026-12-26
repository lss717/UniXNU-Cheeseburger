// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA1Core.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

using namespace cheeseburger_gpu_a1;

static GccObservation goodGcc()
{
    GccObservation g = {};
    g.raw[kGccBimcGfx] = 0x00000001U;
    g.raw[kGccGpuBimcGfx] = 0x20000001U;
    g.raw[kGccGpuCfgAhb] = 0x00000001U;
    for (unsigned i = 0; i < kGccReadCount; ++i) g.state[i] = ClockState::On;
    return g;
}

static GpuccObservation goodGpucc()
{
    GpuccObservation g = {};
    g.cxo_cbcr = 0x00000001U;
    g.gfx3d_rcgr = 0x00000000U;
    g.gfx3d_cbcr = 0x20000001U;
    g.cx_gdscr = 0x80000000U;
    g.gx_gdscr = 0x80000000U;
    g.cxo_state = ClockState::On;
    g.gfx3d_rcgr_state = ClockState::On;
    g.gfx3d_cbcr_state = ClockState::On;
    g.cx_power = PowerState::On;
    g.gx_power = PowerState::On;
    return g;
}

int main()
{
    // Default off and explicit-only enablement.
    assert(!gpuA1Requested(false, 0U));
    assert(!gpuA1Requested(true, 0U));
    assert(!gpuA1Requested(true, 2U));
    assert(gpuA1Requested(true, 1U));

    // Repeated entry is consumed once; absent calls do not consume the gate.
    OnceGate once = {false};
    assert(once.tryEnter());
    assert(!once.tryEnter());

    // /chosen/unixnu-log must be the exact little-endian 1/2/1 triple.
    const uint8_t le1[] = {1, 0, 0, 0};
    const uint8_t le2[] = {2, 0, 0, 0};
    const uint8_t le0[] = {0, 0, 0, 0};
    const uint8_t bad_len[] = {1, 0, 0};
    LogPolicy policy = parseExactDebugLogPolicy(
        true, le1, sizeof(le1), le2, sizeof(le2), le1, sizeof(le1));
    assert(policy.state == LogPolicyState::Enabled);
    policy = parseExactDebugLogPolicy(
        false, nullptr, 0, nullptr, 0, nullptr, 0);
    assert(policy.state == LogPolicyState::Absent);
    policy = parseExactDebugLogPolicy(
        true, le1, sizeof(le1), le0, sizeof(le0), le1, sizeof(le1));
    assert(policy.state == LogPolicyState::Disabled);
    policy = parseExactDebugLogPolicy(
        true, le1, sizeof(le1), le2, sizeof(le2), le1, sizeof(le1) - 1);
    assert(policy.state == LogPolicyState::Invalid);
    policy = parseExactDebugLogPolicy(
        true, le1, sizeof(le1), bad_len, sizeof(bad_len), le1, sizeof(le1));
    assert(policy.state == LogPolicyState::Invalid);

    // Board identity tolerates an optional trailing NUL but rejects prefixes,
    // wrong boards, or a compatible list without both pinned identities.
    const uint8_t board[] = "oneplus,cheeseburger";
    const uint8_t board_nul[] = "oneplus,cheeseburger\0";
    const uint8_t board_wrong[] = "oneplus,cheeseburger2";
    const uint8_t compatible[] = "oneplus,cheeseburger\0qcom,msm8998\0";
    const uint8_t compatible_wrong_soc[] = "oneplus,cheeseburger\0qcom,msm8999\0";
    assert(boardIdentityMatches(board, sizeof(board) - 1U,
                                compatible, sizeof(compatible) - 1U));
    assert(boardIdentityMatches(board_nul, sizeof(board_nul) - 1U,
                                compatible, sizeof(compatible) - 1U));
    assert(!boardIdentityMatches(board_wrong, sizeof(board_wrong) - 1U,
                                 compatible, sizeof(compatible) - 1U));
    assert(!boardIdentityMatches(board, sizeof(board) - 1U,
                                 compatible_wrong_soc, sizeof(compatible_wrong_soc) - 1U));

    // Resource pin is exact and range checked before a mapping is requested.
    assert(pinnedResourcePlanValid(kPinnedResourcePlan));
    ResourcePlan bad = kPinnedResourcePlan;
    bad.gcc_bytes = 0x000a0000U;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.gpucc_gx_gdscr_offset = bad.gpucc_bytes;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.gpu_reserved_base = kGpuccBase;
    assert(!pinnedResourcePlanValid(bad));

    // Clock and GDSC decoders are conservative and preserve unknown states.
    assert(branchClockState(0x00000001U) == ClockState::On);
    assert(branchClockState(0x20000001U) == ClockState::On);
    assert(branchClockState(0x00000000U) == ClockState::Off);
    assert(branchClockState(0x80000001U) == ClockState::Off);
    assert(branchClockState(0x10000001U) == ClockState::Unknown);
    assert(branchClockState(0xffffffffU) == ClockState::Unknown);
    assert(rcgClockState(0x00000000U) == ClockState::On);
    assert(rcgClockState(0x7fffffffU) == ClockState::On);
    assert(rcgClockState(0x80000000U) == ClockState::Off);
    assert(rcgClockState(0xffffffffU) == ClockState::Unknown);
    assert(gpuPowerDomainState(0x00000000U) == PowerState::Off);
    assert(gpuPowerDomainState(0x80000000U) == PowerState::On);
    assert(gpuPowerDomainState(0x80000001U) == PowerState::Unknown);
    assert(gpuPowerDomainState(0x80000002U) == PowerState::Unknown);
    assert(gpuPowerDomainState(0xffffffffU) == PowerState::Unknown);

    GccObservation gcc = goodGcc();
    assert(gpuccBusGate(gcc) == GpuccBusGate::Allowed);
    gcc.state[kGccGpuCfgAhb] = ClockState::Off;
    assert(gpuccBusGate(gcc) == GpuccBusGate::Off);
    gcc.state[kGccGpuCfgAhb] = ClockState::Unknown;
    assert(gpuccBusGate(gcc) == GpuccBusGate::Unknown);
    assert(strcmp(gpuccBusGateReason(GpuccBusGate::Allowed), "gpucc-bus-allowed") == 0);

    gcc = goodGcc();
    GpuccObservation gpucc = goodGpucc();
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::DeferredA2);
    gpucc.cx_power = PowerState::Off;
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::PowerOff);
    gpucc.cx_power = PowerState::Unknown;
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::PowerUnknown);
    gpucc = goodGpucc();
    gpucc.cxo_state = ClockState::Off;
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::ClockOff);
    gpucc.cxo_state = ClockState::Unknown;
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::ClockUnknown);
    gpucc = goodGpucc();
    gcc.state[kGccBimcGfx] = ClockState::Off;
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::CoreBusOff);
    gcc.state[kGccBimcGfx] = ClockState::Unknown;
    assert(classifyCoreState(gcc, gpucc) == CoreDecision::CoreBusUnknown);
    assert(strcmp(coreDecisionReason(CoreDecision::DeferredA2), "a1-deferred-a2") == 0);
    assert(strcmp(coreDecisionReason(CoreDecision::PowerUnknown), "power-unknown") == 0);

    std::puts("PASS: cheeseburger GPU-A1 core regressions");
    return 0;
}
