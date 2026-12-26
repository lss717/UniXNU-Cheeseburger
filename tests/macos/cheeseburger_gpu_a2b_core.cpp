// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2BCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2b;

int main()
{
    // Gate: default off, explicit cb-gpu-a2b=1 only, exclusive with all GPU
    // probes (including A2a.3).
    assert(a2bGate(false, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2bGate(true, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2bGate(true, 1U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2bGate(true, 1U, true, 1U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::ConflictW1);
    assert(a2bGate(true, 1U, false, 0U, true, 1U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::ConflictA1);
    assert(a2bGate(true, 1U, false, 0U, false, 0U, true, 1U, false, 0U, false, 0U, false, 0U) == GateDecision::ConflictA2A);
    assert(a2bGate(true, 1U, false, 0U, false, 0U, false, 0U, true, 1U, false, 0U, false, 0U) == GateDecision::ConflictA2A1);
    assert(a2bGate(true, 1U, false, 0U, false, 0U, false, 0U, false, 0U, true, 1U, false, 0U) == GateDecision::ConflictA2A2);
    assert(a2bGate(true, 1U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U, true, 1U) == GateDecision::ConflictA2A3);
    assert(std::strcmp(gateDecisionReason(GateDecision::ConflictA2A3), "a2a3-conflict") == 0);

    // Pinned GPUCC GX/GFX3D offsets from the LineageOS hwio header + PVT1.
    assert(kGpuccGxGdscrOffset == 0x00001094U);
    assert(kGpuccGfx3dCmdRcgrOffset == 0x00001070U);
    assert(kGpuccGfx3dCbcrOffset == 0x00001098U);
    assert(kGpuccGxDomainMiscOffset == 0x00000130U);
    assert(kGpuccGxBcrOffset == 0x00001090U);
    assert(0x05065000ULL + kGpuccGxGdscrOffset == 0x05066094ULL);
    assert(0x05065000ULL + kGpuccGfx3dCmdRcgrOffset == 0x05066070ULL);
    assert(0x05065000ULL + kGpuccGfx3dCbcrOffset == 0x05066098ULL);
    assert(0x05065000ULL + kGpuccGxBcrOffset == 0x05066090ULL);
    assert(0x05065000ULL + kGpuccGxDomainMiscOffset == 0x05065130ULL);
    assert(0x05065000ULL + kGpuccCxGdscrOffset == 0x05066004ULL);
    assert(0x05065000ULL + kGpuccCxHwCtrlOffset == 0x05066008ULL);
    assert(0x05065000ULL + kGpuccCxoCbcrOffset == 0x05066020ULL);

    // GX GDSCR decoder: SW_COLLAPSE bit0, HW_CONTROL bit1, SW_OVERRIDE bit2,
    // PWR_ON bit31 (same gdsc.c bit layout as CX).
    assert(std::strcmp(gxStateName(0x00222001U), "sw-collapsed") == 0);
    assert(std::strcmp(gxStateName(0x00222000U), "requested-no-feedback") == 0);
    assert(std::strcmp(gxStateName(0x80222000U), "on") == 0);
    assert(std::strcmp(gxStateName(0x80222001U), "pwr-on-collapsed") == 0);
    assert(std::strcmp(gxStateName(0x00222003U), "hw-control") == 0);
    assert(std::strcmp(gxStateName(0x00222005U), "sw-override") == 0);
    assert(std::strcmp(gxStateName(0xffffffffU), "invalid") == 0);

    // First GX power-up blocker hierarchy (read-only observation only).
    GxSample s;
    std::memset(&s, 0, sizeof(s));
    s.valid = true;
    s.gx_gdscr = 0x00222001U;  // expected: SW_COLLAPSE=1, PWR_ON=0
    s.gfx3d_cmd_rcgr = 0x00000000U;
    s.gfx3d_cbcr = 0x80000000U;
    assert(std::strcmp(gxFirstBlocker(s), "gx-sw-collapsed") == 0);
    assert(gxBlockerEvidence("gx-sw-collapsed") != nullptr);

    s.gx_gdscr = 0x00222003U;
    assert(std::strcmp(gxFirstBlocker(s), "gx-hw-control") == 0);
    s.gx_gdscr = 0x00222005U;
    assert(std::strcmp(gxFirstBlocker(s), "gx-sw-override") == 0);
    s.gx_gdscr = 0x00222000U;
    assert(std::strcmp(gxFirstBlocker(s), "gx-requested-no-feedback") == 0);
    s.gx_gdscr = 0x80222000U;
    assert(std::strcmp(gxFirstBlocker(s), "gx-pwr-on") == 0);
    s.gx_gdscr = 0x80222001U;
    assert(std::strcmp(gxFirstBlocker(s), "gx-pwr-on-collapsed") == 0);
    s.gx_gdscr = 0xffffffffU;
    assert(std::strcmp(gxFirstBlocker(s), "gx-gdscr-invalid") == 0);
    s.valid = false;
    assert(std::strcmp(gxFirstBlocker(s), "gx-read-not-performed") == 0);

    // GFX3D branch clock decoder (CBCR bit0 enable, nibble 0x0/0x2 on, 0x8 off).
    assert(std::strcmp(gfx3dClockName(0x00000001U), "on") == 0);
    assert(std::strcmp(gfx3dClockName(0x20000001U), "on") == 0);
    assert(std::strcmp(gfx3dClockName(0x80000000U), "off") == 0);
    assert(std::strcmp(gfx3dClockName(0x00000000U), "disabled-status") == 0);
    assert(std::strcmp(gfx3dClockName(0xffffffffU), "invalid") == 0);

    // An all-off GX state on the read-only sample maps to a single clear
    // blocker; this is observation, not a write permit.
    {
        GxSample on;
        std::memset(&on, 0, sizeof(on));
        on.valid = true;
        on.gx_gdscr = 0x00222001U;
        on.gfx3d_cmd_rcgr = 0x00000000U;
        on.gfx3d_cbcr = 0x80000000U;
        assert(std::strcmp(gxFirstBlocker(on), "gx-sw-collapsed") == 0);
        assert(std::strcmp(gfx3dClockName(on.gfx3d_cbcr), "off") == 0);
    }


    // GDSCR probe configuration and unread sample classification.
    assert(gxGdscrProbeWaitFieldsConfigured(0x00282001U));
    assert(!gxGdscrProbeWaitFieldsConfigured(0x00222001U));
    GxSample unread;
    std::memset(&unread, 0, sizeof(unread));
    assert(std::strcmp(gxSampleStateName(unread), "not-read") == 0);
    assert(std::strcmp(gxSampleClockName(unread), "not-read") == 0);
    assert(std::strcmp(gxBlockerCode("gx-read-not-performed"), "not-performed") == 0);

    // Pure GX power-cycle simulator: all prerequisites present.  The base
    // state is deliberately the gdsc_probe wait-field value, not the
    // bootloader's raw 0x00222001 observation.
    GxPrereq p = {};
    p.transaction_owner = true;
    p.cx_held_on = true;
    p.gpucc_access = true;
    p.pm8005_s1_provider = true;
    p.gfx_corner_regulator = true;
    p.gfx_mem_acc_provider = true;
    p.shared_mx_vote_provider = true;
    p.root_clock_provider = true;
    p.gdscr_init_applied = true;
    assert(gxAdmissionBlocker(p, 0x00282001U) == nullptr);

    GxPrereq missing = p;
    missing.transaction_owner = false;
    assert(std::strcmp(gxAdmissionBlocker(missing, 0x00282001U), "gx-owner-missing") == 0);
    missing = p;
    missing.shared_mx_vote_provider = false;
    assert(std::strcmp(gxAdmissionBlocker(missing, 0x00282001U), "gx-shared-mx-missing") == 0);
    missing = p;
    missing.gdscr_init_applied = false;
    assert(std::strcmp(gxAdmissionBlocker(missing, 0x00282001U), "gx-gdscr-init-missing") == 0);
    assert(std::strcmp(gxAdmissionBlocker(p, 0x00222001U), "gx-gdscr-wait-unverified") == 0);
    assert(std::strcmp(gxAdmissionBlocker(p, 0x00282003U), "gx-hw-control") == 0);

    GxSimFaults healthy = {};
    healthy.block_reset_ok = true;
    healthy.aon_reset_ok = true;
    healthy.clamp_clear_ok = true;
    healthy.pwr_on_after_request = true;
    healthy.pwr_off_after_withdraw = true;
    healthy.clamp_assert_ok = true;

    auto findStep = [](const GxSimulation &sim, GxStep step) -> int {
        for (uint32_t i = 0; i < sim.trace_count; ++i) {
            if (sim.trace[i] == step) return static_cast<int>(i);
        }
        return -1;
    };
    auto expectOrder = [&](const GxSimulation &sim, GxStep a, GxStep b) {
        const int ia = findStep(sim, a);
        const int ib = findStep(sim, b);
        assert(ia >= 0 && ib >= 0 && ia < ib);
    };

    GxSimulation ok = simulateGxPowerCycle(p, 0x00282001U, healthy);
    assert(ok.outcome == GxSimOutcome::Disabled);
    assert(std::strcmp(ok.blocker, "none") == 0);
    assert(std::strcmp(ok.retained, "none") == 0);
    assert(ok.modeled_mmio_writes == 8U);
    expectOrder(ok, GxStep::AcquireGfxCorner, GxStep::AcquireGfxMemAcc);
    expectOrder(ok, GxStep::AcquireGfxMemAcc, GxStep::AcquireSharedMxVote);
    expectOrder(ok, GxStep::AcquireSharedMxVote, GxStep::EnableTempRootClock);
    expectOrder(ok, GxStep::EnableTempRootClock, GxStep::AssertGxBlockReset);
    expectOrder(ok, GxStep::AssertGxBlockReset, GxStep::DeassertGxBlockReset);
    expectOrder(ok, GxStep::DeassertGxBlockReset, GxStep::AssertAonReset);
    expectOrder(ok, GxStep::AssertAonReset, GxStep::DeassertAonReset);
    expectOrder(ok, GxStep::DeassertAonReset, GxStep::ClearGmemClamp);
    expectOrder(ok, GxStep::ClearGmemClamp, GxStep::ReadGxGdscrForEnable);
    expectOrder(ok, GxStep::ReadGxGdscrForEnable, GxStep::ClearSwCollapse);
    expectOrder(ok, GxStep::ClearSwCollapse, GxStep::PollGxPowerOn);
    expectOrder(ok, GxStep::PollGxPowerOn, GxStep::DisableTempRootClockAfterEnable);
    expectOrder(ok, GxStep::DisableTempRootClockAfterEnable, GxStep::HoldGpuClocks);
    expectOrder(ok, GxStep::HoldGpuClocks, GxStep::ReadGxGdscrForDisable);
    expectOrder(ok, GxStep::ReadGxGdscrForDisable, GxStep::EnableTempRootClockForDisable);
    expectOrder(ok, GxStep::EnableTempRootClockForDisable, GxStep::SetSwCollapse);
    expectOrder(ok, GxStep::SetSwCollapse, GxStep::PollGxPowerOff);
    expectOrder(ok, GxStep::PollGxPowerOff, GxStep::AssertGmemClamp);
    expectOrder(ok, GxStep::AssertGmemClamp, GxStep::DisableTempRootClockAfterDisable);
    expectOrder(ok, GxStep::DisableTempRootClockAfterDisable, GxStep::ReleaseGpuClocks);
    expectOrder(ok, GxStep::ReleaseGpuClocks, GxStep::ReleaseSharedMxVote);
    expectOrder(ok, GxStep::ReleaseSharedMxVote, GxStep::ReleaseGfxMemAcc);
    expectOrder(ok, GxStep::ReleaseGfxMemAcc, GxStep::ReleaseGfxCorner);

    GxSimulation no_owner = simulateGxPowerCycle(missing, 0x00282001U, healthy);
    assert(no_owner.outcome == GxSimOutcome::Blocked);
    assert(no_owner.trace_count == 0U);
    assert(no_owner.modeled_mmio_writes == 0U);

    GxSimFaults f = healthy;
    f.hw_control_before_request = true;
    GxSimulation ctrl = simulateGxPowerCycle(p, 0x00282001U, f);
    assert(ctrl.outcome == GxSimOutcome::EnableFailedRolledBack);
    assert(std::strcmp(ctrl.blocker, "gx-hw-control-before-request") == 0);
    expectOrder(ctrl, GxStep::ClearGmemClamp, GxStep::RollbackAssertGmemClamp);
    expectOrder(ctrl, GxStep::RollbackAssertGmemClamp, GxStep::RollbackDisableTempRootClock);
    expectOrder(ctrl, GxStep::RollbackDisableTempRootClock, GxStep::RollbackReleaseOwnMxVote);
    expectOrder(ctrl, GxStep::RollbackReleaseOwnMxVote, GxStep::RollbackReleaseGfxCorner);
    assert(findStep(ctrl, GxStep::HoldGpuClocks) < 0);

    f = healthy;
    f.pwr_on_after_request = false;
    GxSimulation no_on = simulateGxPowerCycle(p, 0x00282001U, f);
    assert(no_on.outcome == GxSimOutcome::EnableFailedRolledBack);
    assert(std::strcmp(no_on.blocker, "gx-power-on-timeout") == 0);
    assert(findStep(no_on, GxStep::RollbackSetSwCollapse) >= 0);
    assert(findStep(no_on, GxStep::RollbackAssertGmemClamp) >= 0);
    assert(findStep(no_on, GxStep::HoldGpuClocks) < 0);

    f = healthy;
    f.hw_control_before_disable = true;
    GxSimulation refused = simulateGxPowerCycle(p, 0x00282001U, f);
    assert(refused.outcome == GxSimOutcome::DisableRefusedRetained);
    assert(std::strcmp(refused.blocker, "gx-hw-control-on-disable") == 0);
    assert(std::strcmp(refused.retained, "gpu-clock+mx+mem-acc+gfx-corner") == 0);
    assert(findStep(refused, GxStep::SetSwCollapse) < 0);
    assert(findStep(refused, GxStep::ReleaseSharedMxVote) < 0);

    f = healthy;
    f.pwr_off_after_withdraw = false;
    GxSimulation stuck = simulateGxPowerCycle(p, 0x00282001U, f);
    assert(stuck.outcome == GxSimOutcome::DisableTimeoutRetained);
    assert(std::strcmp(stuck.blocker, "gx-power-off-timeout") == 0);
    assert(findStep(stuck, GxStep::AssertGmemClamp) >= 0);
    assert(findStep(stuck, GxStep::ReleaseSharedMxVote) < 0);
    assert(findStep(stuck, GxStep::ReleaseGfxCorner) < 0);

    f = healthy;
    f.clamp_assert_ok = false;
    GxSimulation no_clamp = simulateGxPowerCycle(p, 0x00282001U, f);
    assert(no_clamp.outcome == GxSimOutcome::DisableTimeoutRetained);
    assert(std::strcmp(no_clamp.blocker, "gx-clamp-assert-failed") == 0);
    assert(findStep(no_clamp, GxStep::ReleaseGfxCorner) < 0);

    std::puts("PASS: cheeseburger GPU-A2b GX read-only probe core regressions");
    return 0;
}