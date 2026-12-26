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
    assert(kGpuccGxBcrOffset == 0x00006090U);
    assert(0x05065000ULL + kGpuccGxGdscrOffset == 0x05066094ULL);
    assert(0x05065000ULL + kGpuccGfx3dCmdRcgrOffset == 0x05065070ULL);
    assert(0x05065000ULL + kGpuccGfx3dCbcrOffset == 0x05065098ULL);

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

    std::puts("PASS: cheeseburger GPU-A2b GX read-only probe core regressions");
    return 0;
}