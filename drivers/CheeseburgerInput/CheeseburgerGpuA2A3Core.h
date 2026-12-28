// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2a.3: independent, default-off, single reversible CX GDSC request.
//
// This header holds the pure decision helpers for the A2a.3 adapter.  The
// actual write path lives in CheeseburgerGpuA2A3.h and is limited to:
//   GCC  + 0x00046040  gcc_bimc_gfx_clk CBCR bit 0 (hold / release, <= 2 writes)
//   GPUCC+ 0x00001004  CX GDSCR bit 0 (SW_COLLAPSE: clear request, set withdraw,
//                      <= 2 writes)
// hw_ctrl 0x05066008 is read-only feedback.  GX, PLL, CPR, RPM, KGSL, Q6,
// SMMU, PAS and firmware are never touched.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2A2Core.h"

namespace cheeseburger_gpu_a2a3 {

using cheeseburger_gpu_a2::ClockState;
using cheeseburger_gpu_a2::branchClockState;
using cheeseburger_gpu_a2::clockStateName;
using cheeseburger_gpu_a2::OnceGate;
using cheeseburger_gpu_a2::LogPolicy;
using cheeseburger_gpu_a2::LogPolicyState;
using cheeseburger_gpu_a2::parseExactDebugLogPolicy;
using cheeseburger_gpu_a2::logPolicyReason;
using cheeseburger_gpu_a2::boardIdentityMatches;

using cheeseburger_gpu_a2a2::Summary;
using cheeseburger_gpu_a2a2::Sample;
using cheeseburger_gpu_a2a2::PrereqResult;
using cheeseburger_gpu_a2a2::evaluateCxPrereq;
using cheeseburger_gpu_a2a2::evaluateCxWriteAdmission;
using cheeseburger_gpu_a2a2::CxRequestMachine;
using cheeseburger_gpu_a2a2::CxReqPhase;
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
using cheeseburger_gpu_a2a2::kGccBase;
using cheeseburger_gpu_a2a2::kGccBytes;
using cheeseburger_gpu_a2a2::kGccBimcGfxOffset;
using cheeseburger_gpu_a2a2::kGccGpuCfgAhbOffset;
using cheeseburger_gpu_a2a2::kGccGpuBimcGfxOffset;
using cheeseburger_gpu_a2a2::kGpuccBase;
using cheeseburger_gpu_a2a2::kGpuccBytes;
using cheeseburger_gpu_a2a2::kGpuccCxoCbcrOffset;
using cheeseburger_gpu_a2a2::kGpuccCxGdscrOffset;
using cheeseburger_gpu_a2a2::kGpuccCxHwCtrlOffset;
using cheeseburger_gpu_a2a2::kEnablePreDelayUs;
using cheeseburger_gpu_a2a2::kPollDelayUs;
using cheeseburger_gpu_a2a2::kMaxEnablePolls;
using cheeseburger_gpu_a2a2::kMaxReleasePolls;
using cheeseburger_gpu_a2a2::kEnableDeadlineUs;
using cheeseburger_gpu_a2a2::kReleaseDeadlineUs;
using cheeseburger_gpu_a2a2::kCxSwCollapseMask;
using cheeseburger_gpu_a2a2::kCxHwControlMask;
using cheeseburger_gpu_a2a2::kCxSwOverrideMask;
using cheeseburger_gpu_a2a2::kCxPwrOnMask;
using cheeseburger_gpu_a2a2::kCxWithdrawSettleUs;
using cheeseburger_gpu_a2a2::kMaxCxFeedbackPolls;
using cheeseburger_gpu_a2a2::kCxFeedbackDeadlineUs;

// Bounded short-spin budgets (interrupts/preemption stay enabled).
constexpr uint32_t kSpinMaxItersPreDelay = 40000U;   // 5 us pre-delay
constexpr uint32_t kSpinMaxItersShort = 20000U;     // 1 us poll gap
constexpr uint32_t kSpinMaxItersSettle = 200000U;   // 100 us settle
constexpr uint64_t kSpinSettleMaxUs = 1000U;        // settle phase limit

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled = 1,
    ConflictW1 = 2,
    ConflictA1 = 3,
    ConflictA2A = 4,
    ConflictA2A1 = 5,
    ConflictA2A2 = 6,
};

static inline GateDecision a3Gate(bool requested_parsed, uint32_t requested_value,
                                  bool w1_parsed, uint32_t w1_value,
                                  bool a1_parsed, uint32_t a1_value,
                                  bool a2a_parsed, uint32_t a2a_value,
                                  bool a2a1_parsed, uint32_t a2a1_value,
                                  bool a2a2_parsed, uint32_t a2a2_value)
{
    if (!requested_parsed || requested_value != 1U) return GateDecision::Disabled;
    if (w1_parsed && w1_value != 0U) return GateDecision::ConflictW1;
    if (a1_parsed && a1_value == 1U) return GateDecision::ConflictA1;
    if (a2a_parsed && a2a_value == 1U) return GateDecision::ConflictA2A;
    if (a2a1_parsed && a2a1_value == 1U) return GateDecision::ConflictA2A1;
    if (a2a2_parsed && a2a2_value == 1U) return GateDecision::ConflictA2A2;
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
    case GateDecision::Disabled: return "disabled";
    default: return "enabled";
    }
}

// Only bit 0 of the CX GDSCR is ever changed: clear to request, set to
// withdraw.  Every other bit (including PWR_ON bit31) is preserved.
static inline uint32_t cxRequestValue(uint32_t gdscr_raw)
{
    return gdscr_raw & ~kCxSwCollapseMask;
}

static inline uint32_t cxWithdrawValue(uint32_t gdscr_raw)
{
    return gdscr_raw | kCxSwCollapseMask;
}

// A CX write is allowed only when the same-transaction live admission is
// satisfied while we still hold BIMC_GFX (no dependency on post-release
// restored-off).
static inline bool cxWriteMayRun(const Summary &s)
{
    return evaluateCxWriteAdmission(s).ready;
}

// Highest-level outcome string for the CX attempt, derived only from the
// withdrawal state and the hardware feedback recorded in the model.
static inline const char *cxOutcomeName(const CxRequestMachine &m)
{
    if (m.withdraw_state == CxWithdrawState::NotRequested) return "not-requested";
    if (m.withdraw_state == CxWithdrawState::Uncertain) {
        if (m.recovery != nullptr) return m.recovery;
        return "withdraw-uncertain";
    }
    // Confirmed: SW_COLLAPSE=1 proves our request was withdrawn.  The
    // hardware feedback distinguishes restored-off from released-still-on.
    if (m.recovery != nullptr) return m.recovery;
    return "withdrawn-confirmed";
}

// Explicit list of resources we could not safely release.  When withdrawal
// is uncertain/conflicted both the CX request (SW_COLLAPSE may still be 0)
// and our own BIMC_GFX bit are retained; we never "force" either.
static inline const char *retainedResources(const CxRequestMachine &m)
{
    if (m.withdraw_state == CxWithdrawState::Uncertain) {
        return "cx-domain,bimc-gfx";
    }
    return "none";
}

}  // namespace cheeseburger_gpu_a2a3