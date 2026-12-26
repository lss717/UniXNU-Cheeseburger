// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure host/kernel logic for the GPU-A2a.2 CX-prerequisite transaction.
//
// One boot, one transaction: briefly hold gcc_bimc_gfx_clk (GCC + 0x46040
// bit 0), sample the GPUCC/CX registers only while the access gates are
// observed on, then release our own bit 0 again.  CX itself is READ ONLY in
// this version: the GPUCC CX GDSCR (0x05066004) and hw_ctrl (0x05066008) are
// inspected before, during and after the hold, and a separate, default-off
// CX single-request state machine is provided for review and host tests but
// is NOT wired to MMIO here.
//
// Register map (pinned PVT1 FDT #3 + LineageOS 9932c9e3):
//   GCC    0x00100000 + 0x000b0000:
//     +0x46040  GCC_BIMC_GFX_CBCR     (gcc_bimc_gfx_clk, our own bit 0)
//     +0x71004  GCC_GPU_CFG_AHB_CBCR  (GPUCC register access gate)
//     +0x71010  GCC_GPU_BIMC_GFX_CBCR (GPU BImC clock)
//   GPUCC  0x05065000 + 0x00009000:
//     +0x1020   GPUCC_CXO_CBCR        (root clock for GPUCC RCGs and GDSCs)
//     +0x1004   gdsc_gpu_cx base      (0x05066004)
//     +0x1008   gdsc_gpu_cx hw_ctrl   (0x05066008)
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2Core.h"
#include "CheeseburgerGpuA2A1Core.h"

namespace cheeseburger_gpu_a2a2 {

using cheeseburger_gpu_a2::ClockState;
using cheeseburger_gpu_a2::branchClockState;
using cheeseburger_gpu_a2::clockStateName;
using cheeseburger_gpu_a2::CxGdscBits;
using cheeseburger_gpu_a2::decodeCxGdsc;
using cheeseburger_gpu_a2::OnceGate;
using cheeseburger_gpu_a2::LogPolicy;
using cheeseburger_gpu_a2::LogPolicyState;
using cheeseburger_gpu_a2::parseExactDebugLogPolicy;
using cheeseburger_gpu_a2::logPolicyReason;
using cheeseburger_gpu_a2::boardIdentityMatches;

using cheeseburger_gpu_a2a1::BaselineClass;
using cheeseburger_gpu_a2a1::EnableObs;
using cheeseburger_gpu_a2a1::ReleaseObs;
using cheeseburger_gpu_a2a1::classifyBaseline;
using cheeseburger_gpu_a2a1::classifyEnableObservation;
using cheeseburger_gpu_a2a1::classifyReleaseObservation;
using cheeseburger_gpu_a2a1::enableWriteValue;
using cheeseburger_gpu_a2a1::releaseWriteValue;
using cheeseburger_gpu_a2a1::baselineClassName;
using cheeseburger_gpu_a2a1::enableObsName;
using cheeseburger_gpu_a2a1::releaseRecoveryName;

constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint32_t kGccBimcGfxOffset = 0x00046040U;
constexpr uint32_t kGccGpuCfgAhbOffset = 0x00071004U;
constexpr uint32_t kGccGpuBimcGfxOffset = 0x00071010U;
constexpr uint64_t kGpuccBase = 0x05065000ULL;
constexpr uint32_t kGpuccBytes = 0x00009000U;
constexpr uint32_t kGpuccCxoCbcrOffset = 0x00001020U;
constexpr uint32_t kGpuccCxGdscrOffset = 0x00001004U;
constexpr uint32_t kGpuccCxHwCtrlOffset = 0x00001008U;

constexpr uint32_t kEnablePreDelayUs = 5U;
constexpr uint32_t kPollDelayUs = 1U;
constexpr uint32_t kMaxEnablePolls = 500U;
constexpr uint32_t kMaxReleasePolls = 500U;
constexpr uint64_t kEnableDeadlineUs = 2000U;
constexpr uint64_t kReleaseDeadlineUs = 2000U;

// gdsc.c constants used by the (not yet armed) CX single-request model.
constexpr uint32_t kCxSwCollapseMask = 1U << 0U;
constexpr uint32_t kCxHwControlMask = 1U << 1U;
constexpr uint32_t kCxSwOverrideMask = 1U << 2U;
constexpr uint32_t kCxPwrOnMask = 1U << 31U;
constexpr uint32_t kCxWithdrawSettleUs = 100U;  // TIMEOUT_US in gdsc.c
constexpr uint32_t kMaxCxFeedbackPolls = 500U;  // PVT1 qcom,gds-timeout
constexpr uint64_t kCxFeedbackDeadlineUs = 2000U;

struct ResourcePlan {
    uint64_t gcc_base;
    uint32_t gcc_bytes;
    uint32_t bimc_gfx_offset;
    uint32_t gpu_cfg_ahb_offset;
    uint32_t gpu_bimc_gfx_offset;
    uint64_t gpucc_base;
    uint32_t gpucc_bytes;
    uint32_t cxo_cbcr_offset;
    uint32_t cx_gdscr_offset;
    uint32_t cx_hw_ctrl_offset;
    uint32_t enable_pre_delay_us;
    uint32_t poll_delay_us;
    uint32_t max_enable_polls;
    uint32_t max_release_polls;
    uint64_t enable_deadline_us;
    uint64_t release_deadline_us;
    uint32_t cx_withdraw_settle_us;
    uint32_t max_cx_feedback_polls;
    uint64_t cx_feedback_deadline_us;
};

constexpr ResourcePlan kPinnedResourcePlan = {
    kGccBase,
    kGccBytes,
    kGccBimcGfxOffset,
    kGccGpuCfgAhbOffset,
    kGccGpuBimcGfxOffset,
    kGpuccBase,
    kGpuccBytes,
    kGpuccCxoCbcrOffset,
    kGpuccCxGdscrOffset,
    kGpuccCxHwCtrlOffset,
    kEnablePreDelayUs,
    kPollDelayUs,
    kMaxEnablePolls,
    kMaxReleasePolls,
    kEnableDeadlineUs,
    kReleaseDeadlineUs,
    kCxWithdrawSettleUs,
    kMaxCxFeedbackPolls,
    kCxFeedbackDeadlineUs,
};

static inline bool pinnedResourcePlanValid(const ResourcePlan &p)
{
    if (p.gcc_base != kGccBase || p.gcc_bytes != kGccBytes ||
        p.bimc_gfx_offset != kGccBimcGfxOffset ||
        p.gpu_cfg_ahb_offset != kGccGpuCfgAhbOffset ||
        p.gpu_bimc_gfx_offset != kGccGpuBimcGfxOffset ||
        p.gpucc_base != kGpuccBase || p.gpucc_bytes != kGpuccBytes ||
        p.cxo_cbcr_offset != kGpuccCxoCbcrOffset ||
        p.cx_gdscr_offset != kGpuccCxGdscrOffset ||
        p.cx_hw_ctrl_offset != kGpuccCxHwCtrlOffset ||
        p.enable_pre_delay_us != kEnablePreDelayUs ||
        p.poll_delay_us != kPollDelayUs ||
        p.max_enable_polls != kMaxEnablePolls ||
        p.max_release_polls != kMaxReleasePolls ||
        p.enable_deadline_us != kEnableDeadlineUs ||
        p.release_deadline_us != kReleaseDeadlineUs ||
        p.cx_withdraw_settle_us != kCxWithdrawSettleUs ||
        p.max_cx_feedback_polls != kMaxCxFeedbackPolls ||
        p.cx_feedback_deadline_us != kCxFeedbackDeadlineUs) {
        return false;
    }
    if (p.bimc_gfx_offset + 4U > p.gcc_bytes ||
        p.gpu_cfg_ahb_offset + 4U > p.gcc_bytes ||
        p.gpu_bimc_gfx_offset + 4U > p.gcc_bytes) {
        return false;
    }
    if (p.cxo_cbcr_offset + 4U > p.gpucc_bytes ||
        p.cx_gdscr_offset + 4U > p.gpucc_bytes ||
        p.cx_hw_ctrl_offset + 4U > p.gpucc_bytes) {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Gate (default off, explicit cb-gpu-a2a2=1 only, exclusive with other probes)
// ---------------------------------------------------------------------------

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled = 1,
    ConflictW1 = 2,
    ConflictA1 = 3,
    ConflictA2A = 4,
    ConflictA2A1 = 5,
};

static inline GateDecision a2a2Gate(bool requested_parsed, uint32_t requested_value,
                                    bool w1_parsed, uint32_t w1_value,
                                    bool a1_parsed, uint32_t a1_value,
                                    bool a2a_parsed, uint32_t a2a_value,
                                    bool a2a1_parsed, uint32_t a2a1_value)
{
    if (!requested_parsed || requested_value != 1U) return GateDecision::Disabled;
    if (w1_parsed && w1_value != 0U) return GateDecision::ConflictW1;
    if (a1_parsed && a1_value == 1U) return GateDecision::ConflictA1;
    if (a2a_parsed && a2a_value == 1U) return GateDecision::ConflictA2A;
    if (a2a1_parsed && a2a1_value == 1U) return GateDecision::ConflictA2A1;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::ConflictA2A: return "a2a-conflict";
    case GateDecision::ConflictA2A1: return "a2a1-conflict";
    case GateDecision::Disabled: return "disabled";
    default: return "enabled";
    }
}

// ---------------------------------------------------------------------------
// Fixed-size transaction record
// ---------------------------------------------------------------------------

struct Sample {
    uint32_t bimc_gfx;
    uint32_t gpu_bimc_gfx;
    uint32_t gpu_cfg_ahb;
    uint32_t cxo_cbcr;
    uint32_t cx_gdscr;
    uint32_t cx_hw_ctrl;
    bool gpucc_read;
    bool cx_read;
};

struct Summary {
    Sample before;
    Sample during;
    Sample after;
    uint32_t enable_polls;
    uint32_t release_polls;
    uint32_t reads;
    uint64_t enable_elapsed_us;
    uint64_t release_elapsed_us;
    uint64_t total_elapsed_us;
    uint32_t writes;
    bool own_clock_opened;
    bool gpucc_map_failed;
    bool enable_late_on;
    uint32_t enable_raw;
    uint32_t release_read_raw;
    uint32_t release_write_value;
    uint32_t release_poll_raw;
    uint64_t enable_delay_start_us;
    uint64_t enable_delay_end_us;
    uint64_t enable_first_read_us;
    uint64_t cx_feedback_elapsed_us;
    uint64_t cx_settle_us;
    bool release_late;
    const char *recovery;
    const char *first_error;
};

static inline const char *cxStateName(const CxGdscBits &b)
{
    if (b.invalid_sentinel) return "invalid";
    if (b.hw_control != 0U) return "hw-control";
    if (b.sw_override != 0U) return "sw-override";
    if (b.pwr_on != 0U) return "on";
    if (b.sw_collapse == 0U) return "not-collapsed";
    if (b.hw_feedback_pwr_on != 0U) return "hw-feedback-on";
    return "off-collapsed";
}

struct PrereqResult {
    bool ready;
    const char *first_blocker;
    const char *evidence;
};

static inline PrereqResult evaluateCxPrereq(const Summary &s)
{
    PrereqResult r = {false, "none", "none"};

    if (s.gpucc_map_failed) {
        r.first_blocker = "gpucc-map-failed";
        r.evidence = "map GPUCC 0x05065000+0x9000 read-only after GPU_CFG_AHB is on";
        return r;
    }
    const ClockState ahb = branchClockState(s.during.gpu_cfg_ahb);
    if (ahb != ClockState::On) {
        r.first_blocker = ahb == ClockState::Off ? "gpucc-access-off" : "gpucc-access-unknown";
        r.evidence = "read GCC+0x71004 (GPU_CFG_AHB) while BIMC_GFX is held";
        return r;
    }
    const ClockState gpu_bimc = branchClockState(s.during.gpu_bimc_gfx);
    if (gpu_bimc != ClockState::On) {
        r.first_blocker = gpu_bimc == ClockState::Off ? "gpu-bimc-gfx-off" : "gpu-bimc-gfx-unknown";
        r.evidence = "read GCC+0x71010 (GPU_BIMC_GFX) while BIMC_GFX is held";
        return r;
    }
    const ClockState cxo = branchClockState(s.during.cxo_cbcr);
    if (cxo != ClockState::On) {
        r.first_blocker = cxo == ClockState::Off ? "cxo-off" : "cxo-unknown";
        r.evidence = "read GPUCC+0x1020 (CXO_CBCR) while GPU_CFG_AHB is on";
        return r;
    }
    if (s.enable_late_on) {
        r.first_blocker = "enable-late-on";
        r.evidence = "re-run with a monotonic deadline; a late on is not a success";
        return r;
    }
    const ClockState bimc = branchClockState(s.during.bimc_gfx);
    if (bimc != ClockState::On) {
        r.first_blocker = "bimc-gfx-not-on";
        r.evidence = "read GCC+0x46040 during the hold; enable poll did not observe on";
        return r;
    }
    if (!s.during.cx_read) {
        r.first_blocker = "cx-read-not-performed";
        r.evidence = "re-run with GPU_CFG_AHB + GPU_BIMC_GFX + CXO observed on";
        return r;
    }

    const CxGdscBits d = decodeCxGdsc({s.during.cx_gdscr, s.during.cx_hw_ctrl});
    if (d.invalid_sentinel) {
        r.first_blocker = "cx-sentinel";
        r.evidence = "read CX GDSCR 0x05066004 and hw_ctrl 0x05066008";
        return r;
    }
    if (d.hw_control != 0U) {
        r.first_blocker = "cx-hw-control";
        r.evidence = "read CX GDSCR 0x05066004 bit1 (HW_CONTROL)";
        return r;
    }
    if (d.sw_override != 0U) {
        r.first_blocker = "cx-sw-override";
        r.evidence = "read CX GDSCR 0x05066004 bit2 (SW_OVERRIDE)";
        return r;
    }
    if (d.pwr_on != 0U) {
        r.first_blocker = "cx-pwr-on";
        r.evidence = "read CX GDSCR 0x05066004 bit31 (PWR_ON)";
        return r;
    }
    if (d.sw_collapse == 0U) {
        r.first_blocker = "cx-sw-collapse-clear";
        r.evidence = "read CX GDSCR 0x05066004 bit0 (SW_COLLAPSE)";
        return r;
    }
    if (d.hw_feedback_pwr_on != 0U) {
        r.first_blocker = "cx-hw-feedback-on";
        r.evidence = "read CX hw_ctrl 0x05066008 bit31";
        return r;
    }

    if (!s.before.cx_read) {
        r.first_blocker = "cx-before-not-read";
        r.evidence = "read CX GDSCR + hw_ctrl before enabling BIMC_GFX";
        return r;
    }
    const CxGdscBits b = decodeCxGdsc({s.before.cx_gdscr, s.before.cx_hw_ctrl});
    if (b.invalid_sentinel || b.hw_control != 0U || b.sw_override != 0U ||
        b.pwr_on != 0U || b.sw_collapse == 0U || b.hw_feedback_pwr_on != 0U) {
        r.first_blocker = "cx-before-not-off-collapsed";
        r.evidence = "compare before/during CX GDSCR + hw_ctrl snapshots";
        return r;
    }
    if (s.recovery == nullptr || strcmp(s.recovery, "restored-off") != 0) {
        r.first_blocker = "bimc-gfx-not-restored";
        r.evidence = "read GCC+0x46040 after release; expected 0x80000000";
        return r;
    }

    r.ready = true;
    r.first_blocker = "none";
    r.evidence = "same-transaction A2a.2 prerequisites satisfied";
    return r;
}

// Live admission while our own BIMC_GFX hold is still applied.  This is the
// same gate set as evaluateCxPrereq() except that it does NOT require the
// post-release recovery to be restored-off (that is a post-release acceptance
// check).  It additionally requires that we are the holder: own_clock_opened,
// an on-time enable poll, no recorded transaction error, and every gate/CX
// state observed valid during the hold.
static inline PrereqResult evaluateCxWriteAdmission(const Summary &s)
{
    PrereqResult r = {false, "none", "none"};
    if (!s.own_clock_opened) {
        r.first_blocker = "bimc-not-held";
        r.evidence = "admission is only valid while this transaction holds BIMC_GFX";
        return r;
    }
    if (s.enable_late_on) {
        r.first_blocker = "enable-late-on";
        r.evidence = "enable poll completed after the deadline; no CX write allowed";
        return r;
    }
    if (s.first_error != nullptr && strcmp(s.first_error, "none") != 0) {
        r.first_blocker = s.first_error;
        r.evidence = "fix the held transaction error before admitting a CX write";
        return r;
    }
    if (s.gpucc_map_failed) {
        r.first_blocker = "gpucc-map-failed";
        r.evidence = "map GPUCC 0x05065000+0x9000 after GPU_CFG_AHB is on";
        return r;
    }
    const ClockState ahb = branchClockState(s.during.gpu_cfg_ahb);
    if (ahb != ClockState::On) {
        r.first_blocker = ahb == ClockState::Off ? "gpucc-access-off" : "gpucc-access-unknown";
        r.evidence = "read GCC+0x71004 (GPU_CFG_AHB) while BIMC_GFX is held";
        return r;
    }
    const ClockState gpu_bimc = branchClockState(s.during.gpu_bimc_gfx);
    if (gpu_bimc != ClockState::On) {
        r.first_blocker = gpu_bimc == ClockState::Off ? "gpu-bimc-gfx-off" : "gpu-bimc-gfx-unknown";
        r.evidence = "read GCC+0x71010 (GPU_BIMC_GFX) while BIMC_GFX is held";
        return r;
    }
    const ClockState cxo = branchClockState(s.during.cxo_cbcr);
    if (cxo != ClockState::On) {
        r.first_blocker = cxo == ClockState::Off ? "cxo-off" : "cxo-unknown";
        r.evidence = "read GPUCC+0x1020 (CXO_CBCR) while GPU_CFG_AHB is on";
        return r;
    }
    const ClockState bimc = branchClockState(s.during.bimc_gfx);
    if (bimc != ClockState::On) {
        r.first_blocker = "bimc-gfx-not-on";
        r.evidence = "read GCC+0x46040 during the hold";
        return r;
    }
    if (!s.during.cx_read) {
        r.first_blocker = "cx-read-not-performed";
        r.evidence = "re-run with GPU_CFG_AHB + GPU_BIMC_GFX + CXO observed on";
        return r;
    }
    const CxGdscBits d = decodeCxGdsc({s.during.cx_gdscr, s.during.cx_hw_ctrl});
    if (d.invalid_sentinel) {
        r.first_blocker = "cx-sentinel";
        r.evidence = "read CX GDSCR 0x05066004 and hw_ctrl 0x05066008";
        return r;
    }
    if (d.hw_control != 0U) {
        r.first_blocker = "cx-hw-control";
        r.evidence = "read CX GDSCR 0x05066004 bit1 (HW_CONTROL)";
        return r;
    }
    if (d.sw_override != 0U) {
        r.first_blocker = "cx-sw-override";
        r.evidence = "read CX GDSCR 0x05066004 bit2 (SW_OVERRIDE)";
        return r;
    }
    if (d.pwr_on != 0U) {
        r.first_blocker = "cx-pwr-on";
        r.evidence = "read CX GDSCR 0x05066004 bit31 (PWR_ON)";
        return r;
    }
    if (d.sw_collapse == 0U) {
        r.first_blocker = "cx-sw-collapse-clear";
        r.evidence = "read CX GDSCR 0x05066004 bit0 (SW_COLLAPSE)";
        return r;
    }
    if (d.hw_feedback_pwr_on != 0U) {
        r.first_blocker = "cx-hw-feedback-on";
        r.evidence = "read CX hw_ctrl 0x05066008 bit31";
        return r;
    }
    if (!s.before.cx_read) {
        r.first_blocker = "cx-before-not-read";
        r.evidence = "read CX GDSCR + hw_ctrl before enabling BIMC_GFX";
        return r;
    }
    const CxGdscBits b = decodeCxGdsc({s.before.cx_gdscr, s.before.cx_hw_ctrl});
    if (b.invalid_sentinel || b.hw_control != 0U || b.sw_override != 0U ||
        b.pwr_on != 0U || b.sw_collapse == 0U || b.hw_feedback_pwr_on != 0U) {
        r.first_blocker = "cx-before-not-off-collapsed";
        r.evidence = "compare before/during CX GDSCR + hw_ctrl snapshots";
        return r;
    }
    r.ready = true;
    r.first_blocker = "none";
    r.evidence = "same-transaction live admission satisfied while holding BIMC_GFX";
    return r;
}

// ---------------------------------------------------------------------------
// Pure model of the future, separately gated CX single-request experiment.
// NOT wired to MMIO in this version.  The order enforced here is:
//   request (clear SW_COLLAPSE) -> bounded hw_ctrl feedback poll ->
//   re-read -> refuse on HW_CONTROL -> withdraw (set SW_COLLAPSE) ->
//   100 us settle -> classify request withdrawal vs hardware feedback.
// The caller may release the BIMC_GFX bit only after this model is Done.
// ---------------------------------------------------------------------------

enum class CxReqPhase : uint8_t {
    Done = 0,
    RequestWrite = 1,
    FeedbackPoll = 2,
    WithdrawRead = 3,
    WithdrawWrite = 4,
    SettleObserve = 5,
};

enum class CxReqAction : uint8_t {
    None = 0,
    WriteRequest = 1,
    PollFeedback = 2,
    ReadBeforeWithdraw = 3,
    WriteWithdraw = 4,
    ReadAfterSettle = 5,
};

// Ownership/withdrawal of our CX request, kept separate from the phase and
// from the hardware feedback so that "clock may be released" never derives
// from a phase transition alone.
enum class CxWithdrawState : uint8_t {
    NotRequested = 0,   // no CX write was issued
    Confirmed = 1,      // settle read saw SW_COLLAPSE=1 and no control conflict
    Uncertain = 2,      // request issued but withdrawal not confirmed / conflict
};

static inline const char *cxWithdrawStateName(CxWithdrawState state)
{
    switch (state) {
    case CxWithdrawState::Confirmed: return "withdrawn-confirmed";
    case CxWithdrawState::Uncertain: return "withdraw-uncertain";
    default: return "not-requested";
    }
}

struct CxRequestMachine {
    CxReqPhase phase;
    CxWithdrawState withdraw_state;
    uint32_t feedback_polls;
    uint32_t writes;
    bool own_request;
    bool late_on;
    uint32_t request_raw;
    uint32_t feedback_raw;
    uint32_t withdraw_read_raw;
    uint32_t withdraw_write_value;
    bool feedback_valid;
    uint32_t settle_raw;
    uint32_t settle_hw_raw;
    const char *first_error;
    const char *recovery;
    const char *retained;
};

static inline void cxReqSetError(CxRequestMachine &m, const char *reason)
{
    if (m.first_error == nullptr) m.first_error = reason;
}

static inline const char *cxReqFirstError(const CxRequestMachine &m)
{
    return m.first_error == nullptr ? "none" : m.first_error;
}

// cxReqBegin only uses the live (holding) admission; the post-release
// restored-off check is NOT part of the admission here (it cannot be, while
// we are still holding the clock).
static inline CxReqAction cxReqBegin(CxRequestMachine &m, const Summary &s)
{
    memset(&m, 0, sizeof(m));
    m.recovery = "not-needed";
    m.retained = "none";
    m.withdraw_state = CxWithdrawState::NotRequested;
    const PrereqResult pr = evaluateCxWriteAdmission(s);
    if (!pr.ready) {
        m.first_error = pr.first_blocker;
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    m.phase = CxReqPhase::RequestWrite;
    return CxReqAction::WriteRequest;
}

static inline CxReqAction cxReqRequestWritten(CxRequestMachine &m, uint32_t written)
{
    if (m.phase != CxReqPhase::RequestWrite) return CxReqAction::None;
    ++m.writes;
    m.own_request = true;
    m.withdraw_state = CxWithdrawState::Uncertain;  // request is active
    m.request_raw = written;
    m.feedback_polls = 0U;
    m.phase = CxReqPhase::FeedbackPoll;
    return CxReqAction::PollFeedback;
}

// Deadline first, state second: an ON observation that arrives after the
// deadline is a "late-on", not a success.  The real value is still recorded.
static inline CxReqAction cxReqFeedbackObserved(CxRequestMachine &m, uint32_t hw_ctrl_raw,
                                                uint64_t elapsed_us)
{
    if (m.phase != CxReqPhase::FeedbackPoll) return CxReqAction::None;
    ++m.feedback_polls;
    m.feedback_raw = hw_ctrl_raw;
    m.feedback_valid = (hw_ctrl_raw != 0xffffffffU);
    if (hw_ctrl_raw == 0xffffffffU) {
        cxReqSetError(m, "cx-feedback-sentinel");
        m.phase = CxReqPhase::WithdrawRead;
        return CxReqAction::ReadBeforeWithdraw;
    }
    const bool on = (hw_ctrl_raw & kCxPwrOnMask) != 0U;
    if (on) {
        // State is real; if it arrived after the deadline it is late-on and
        // must go straight to the safe withdrawal path, never "success".
        if (elapsed_us > kCxFeedbackDeadlineUs) {
            m.late_on = true;
            cxReqSetError(m, "cx-late-on");
        }
        m.phase = CxReqPhase::WithdrawRead;
        return CxReqAction::ReadBeforeWithdraw;
    }
    if (elapsed_us >= kCxFeedbackDeadlineUs ||
        m.feedback_polls >= kMaxCxFeedbackPolls) {
        cxReqSetError(m, "cx-enable-timeout");
        m.phase = CxReqPhase::WithdrawRead;
        return CxReqAction::ReadBeforeWithdraw;
    }
    return CxReqAction::PollFeedback;
}

static inline CxReqAction cxReqWithdrawObserved(CxRequestMachine &m, uint32_t gdscr_raw)
{
    if (m.phase != CxReqPhase::WithdrawRead) return CxReqAction::None;
    m.withdraw_read_raw = gdscr_raw;
    if (gdscr_raw == 0xffffffffU) {
        cxReqSetError(m, "cx-withdraw-read-invalid");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "uncertain-invalid";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    if ((gdscr_raw & kCxHwControlMask) != 0U) {
        cxReqSetError(m, "cx-hw-control");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "blocked-hw-control";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    if ((gdscr_raw & kCxSwOverrideMask) != 0U) {
        cxReqSetError(m, "cx-sw-override");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "blocked-sw-override";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    // A control bit that changed since our request write is also a conflict.
    if (((gdscr_raw ^ m.request_raw) &
         (kCxHwControlMask | kCxSwOverrideMask)) != 0U) {
        cxReqSetError(m, "cx-control-changed");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "blocked-control-change";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    if ((gdscr_raw & kCxSwCollapseMask) != 0U) {
        // Someone (or hardware) already collapsed it: skip the write but still
        // confirm with the settle read before calling the withdrawal Confirmed.
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.phase = CxReqPhase::SettleObserve;
        return CxReqAction::ReadAfterSettle;
    }
    m.phase = CxReqPhase::WithdrawWrite;
    return CxReqAction::WriteWithdraw;
}

static inline CxReqAction cxReqWithdrawWritten(CxRequestMachine &m, uint32_t written)
{
    if (m.phase != CxReqPhase::WithdrawWrite) return CxReqAction::None;
    ++m.writes;
    // Do NOT clear own_request here: the write is only a request to withdraw.
    // Withdrawal becomes Confirmed only after the 100 us settle read shows
    // SW_COLLAPSE=1 with no control-bit conflict.
    m.withdraw_write_value = written;  // keep withdraw_read_raw as the pre-write read
    m.withdraw_state = CxWithdrawState::Uncertain;
    m.phase = CxReqPhase::SettleObserve;
    return CxReqAction::ReadAfterSettle;
}

static inline CxReqAction cxReqSettled(CxRequestMachine &m, uint32_t gdscr_raw,
                                       uint32_t hw_ctrl_raw)
{
    if (m.phase != CxReqPhase::SettleObserve) return CxReqAction::None;
    m.settle_raw = gdscr_raw;
    m.settle_hw_raw = hw_ctrl_raw;
    if (gdscr_raw == 0xffffffffU || hw_ctrl_raw == 0xffffffffU) {
        cxReqSetError(m, "cx-settle-sentinel");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "uncertain-invalid";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    if ((gdscr_raw & (kCxHwControlMask | kCxSwOverrideMask)) != 0U) {
        cxReqSetError(m, "cx-settle-control-conflict");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "uncertain-control";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    if ((gdscr_raw & kCxSwCollapseMask) == 0U) {
        cxReqSetError(m, "cx-withdraw-not-stuck");
        m.withdraw_state = CxWithdrawState::Uncertain;
        m.retained = "cx-domain";
        m.recovery = "withdraw-not-stuck";
        m.phase = CxReqPhase::Done;
        return CxReqAction::None;
    }
    // SW_COLLAPSE=1 proves only that our own request was withdrawn, not that
    // the CX domain lost power.  hw_ctrl bit31 is the hardware feedback.
    m.own_request = false;
    m.withdraw_state = CxWithdrawState::Confirmed;
    m.recovery = (hw_ctrl_raw & kCxPwrOnMask) != 0U
                     ? "released-still-on" : "restored-off";
    m.phase = CxReqPhase::Done;
    return CxReqAction::None;
}

// The BIMC_GFX bit we opened may only be released after our CX request is
// either never issued or confirmed withdrawn.  Uncertain/conflict keeps both
// the CX domain (request may still be asserted) and our BIMC_GFX bit retained.
static inline bool cxReqClockReleaseAllowed(const CxRequestMachine &m)
{
    if (m.own_request) return false;
    if (m.phase != CxReqPhase::Done) return false;
    return m.withdraw_state == CxWithdrawState::NotRequested ||
           m.withdraw_state == CxWithdrawState::Confirmed;
}

}  // namespace cheeseburger_gpu_a2a2