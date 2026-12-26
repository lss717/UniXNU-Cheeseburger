// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b: hold CX (single reversible request, as in A2a.3) and while the CX
// hw_ctrl feedback is ON, read-only the GPUCC GX/GX3D state words to locate
// the first real GX power-up blocker.  No GX/GFX3D/PLL/CPR/RPM writes.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2A3Core.h"

namespace cheeseburger_gpu_a2b {

using cheeseburger_gpu_a2::ClockState;
using cheeseburger_gpu_a2::branchClockState;
using cheeseburger_gpu_a2::OnceGate;
using cheeseburger_gpu_a2::LogPolicy;
using cheeseburger_gpu_a2::LogPolicyState;
using cheeseburger_gpu_a2::parseExactDebugLogPolicy;
using cheeseburger_gpu_a2::logPolicyReason;
using cheeseburger_gpu_a2::boardIdentityMatches;
using cheeseburger_gpu_a2a2::Summary;
using cheeseburger_gpu_a2a2::Sample;
using cheeseburger_gpu_a2a2::evaluateCxWriteAdmission;
using cheeseburger_gpu_a2a2::CxRequestMachine;
using cheeseburger_gpu_a2a2::CxReqAction;
using cheeseburger_gpu_a2a2::CxWithdrawState;
using cheeseburger_gpu_a2a2::cxReqBegin;
using cheeseburger_gpu_a2a2::cxReqRequestWritten;
using cheeseburger_gpu_a2a2::cxReqFeedbackObserved;
using cheeseburger_gpu_a2a2::cxReqWithdrawObserved;
using cheeseburger_gpu_a2a2::cxReqWithdrawWritten;
using cheeseburger_gpu_a2a2::cxReqSettled;
using cheeseburger_gpu_a2a2::cxReqClockReleaseAllowed;
using cheeseburger_gpu_a2a2::cxReqFirstError;
using cheeseburger_gpu_a2a2::cxWithdrawStateName;
using cheeseburger_gpu_a2a2::kCxPwrOnMask;
using cheeseburger_gpu_a2a2::kCxHwControlMask;
using cheeseburger_gpu_a2a2::kCxSwCollapseMask;
using cheeseburger_gpu_a2a2::kCxSwOverrideMask;
using cheeseburger_gpu_a2a3::retainedResources;
using cheeseburger_gpu_a2a3::cxOutcomeName;
using cheeseburger_gpu_a2a3::kSpinMaxItersPreDelay;
using cheeseburger_gpu_a2a3::kSpinMaxItersShort;
using cheeseburger_gpu_a2a3::kSpinMaxItersSettle;
using cheeseburger_gpu_a2a3::kSpinSettleMaxUs;
using cheeseburger_gpu_a2a2::PrereqResult;
using cheeseburger_gpu_a2a3::cxRequestValue;
using cheeseburger_gpu_a2a3::cxWithdrawValue;

// PVT1 /soc/qcom,gdsc@5066094 (gdsc_gpu_gx) + clock-gpu-8998.c / hwio header.
constexpr uint32_t kGpuccGxGdscrOffset = 0x00001094U;      // GX_GDSCR
constexpr uint32_t kGpuccGfx3dCmdRcgrOffset = 0x00001070U; // GFX3D_CMD_RCGR
constexpr uint32_t kGpuccGfx3dCbcrOffset = 0x00001098U;    // GFX3D_CBCR
constexpr uint32_t kGpuccGxDomainMiscOffset = 0x00000130U; // 0x05065130
constexpr uint32_t kGpuccGxBcrOffset = 0x00006090U;        // 0x05066090

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled = 1,
    ConflictW1 = 2,
    ConflictA1 = 3,
    ConflictA2A = 4,
    ConflictA2A1 = 5,
    ConflictA2A2 = 6,
    ConflictA2A3 = 7,
};

static inline GateDecision a2bGate(bool requested_parsed, uint32_t requested_value,
                                   bool w1_parsed, uint32_t w1_value,
                                   bool a1_parsed, uint32_t a1_value,
                                   bool a2a_parsed, uint32_t a2a_value,
                                   bool a2a1_parsed, uint32_t a2a1_value,
                                   bool a2a2_parsed, uint32_t a2a2_value,
                                   bool a2a3_parsed, uint32_t a2a3_value)
{
    if (!requested_parsed || requested_value != 1U) return GateDecision::Disabled;
    if (w1_parsed && w1_value != 0U) return GateDecision::ConflictW1;
    if (a1_parsed && a1_value == 1U) return GateDecision::ConflictA1;
    if (a2a_parsed && a2a_value == 1U) return GateDecision::ConflictA2A;
    if (a2a1_parsed && a2a1_value == 1U) return GateDecision::ConflictA2A1;
    if (a2a2_parsed && a2a2_value == 1U) return GateDecision::ConflictA2A2;
    if (a2a3_parsed && a2a3_value == 1U) return GateDecision::ConflictA2A3;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::ConflictA2A: return "a2a-conflict";
    case GateDecision::ConflictA2A1: return "a2a1-conflict";
    case GateDecision::ConflictA2A2: return "a2a2-conflict";
    case GateDecision::ConflictA2A3: return "a2a3-conflict";
    case GateDecision::Disabled: return "disabled";
    default: return "enabled";
    }
}

struct GxSample {
    uint32_t gx_gdscr;
    uint32_t gfx3d_cmd_rcgr;
    uint32_t gfx3d_cbcr;
    bool valid;
};

static inline const char *gxStateName(uint32_t raw)
{
    if (raw == 0xffffffffU) return "invalid";
    const bool sw_collapse = (raw & kCxSwCollapseMask) != 0U;
    const bool hw_control = (raw & kCxHwControlMask) != 0U;
    const bool sw_override = (raw & kCxSwOverrideMask) != 0U;
    const bool pwr_on = (raw & kCxPwrOnMask) != 0U;
    if (hw_control) return "hw-control";
    if (sw_override) return "sw-override";
    if (pwr_on && sw_collapse) return "pwr-on-collapsed";
    if (pwr_on && !sw_collapse) return "on";
    if (!pwr_on && !sw_collapse) return "requested-no-feedback";
    return "sw-collapsed";
}

// First GX power-up blocker observed in the read-only sample taken while the
// CX feedback bit is on.  This is an observation only - never a write permit.
static inline const char *gxFirstBlocker(const GxSample &s)
{
    if (!s.valid) return "gx-read-not-performed";
    if (s.gx_gdscr == 0xffffffffU) return "gx-gdscr-invalid";
    if ((s.gx_gdscr & kCxHwControlMask) != 0U) return "gx-hw-control";
    if ((s.gx_gdscr & kCxSwOverrideMask) != 0U) return "gx-sw-override";
    const bool pwr_on = (s.gx_gdscr & kCxPwrOnMask) != 0U;
    const bool sw_collapse = (s.gx_gdscr & kCxSwCollapseMask) != 0U;
    if (!pwr_on && sw_collapse) return "gx-sw-collapsed";
    if (!pwr_on && !sw_collapse) return "gx-requested-no-feedback";
    if (pwr_on && sw_collapse) return "gx-pwr-on-collapsed";
    return "gx-pwr-on";
}

static inline const char *gxBlockerEvidence(const char *blocker)
{
    if (strcmp(blocker, "gx-sw-collapsed") == 0) {
        return "GX GDSCR 0x05066094 SW_COLLAPSE=1/PWR_ON=0: nobody requested GX (kgsl vdd-supply owner absent)";
    }
    if (strcmp(blocker, "gx-hw-control") == 0) {
        return "GX GDSCR 0x05066094 HW_CONTROL=1";
    }
    if (strcmp(blocker, "gx-requested-no-feedback") == 0) {
        return "GX GDSCR SW_COLLAPSE=0 but PWR_ON=0 (request does not produce feedback)";
    }
    if (strcmp(blocker, "gx-pwr-on") == 0) {
        return "GX GDSCR PWR_ON=1 without our request (external/TZ/HYP vote)";
    }
    if (strcmp(blocker, "gx-pwr-on-collapsed") == 0) {
        return "GX GDSCR PWR_ON=1 with SW_COLLAPSE=1 (external vote)";
    }
    if (strcmp(blocker, "gx-gdscr-invalid") == 0) {
        return "GX GDSCR read returned 0xffffffff";
    }
    return "read-only GX/GFX3D observation unavailable";
}

static inline const char *gfx3dClockName(uint32_t cbcr)
{
    if (cbcr == 0xffffffffU) return "invalid";
    const uint32_t status = (cbcr >> 28U) & 0xFU;
    if ((cbcr & 1U) != 0U && (status == 0U || status == 2U)) return "on";
    if ((cbcr & 1U) == 0U && status == 8U) return "off";
    if ((cbcr & 1U) == 0U) return "disabled-status";
    return "unknown";
}

}  // namespace cheeseburger_gpu_a2b