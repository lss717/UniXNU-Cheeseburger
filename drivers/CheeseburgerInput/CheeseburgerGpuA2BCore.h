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

// Pinned GPUCC window (PVT1 qcom,gpucc@5065000 / qcom,gfxcc@5065000) and
// LineageOS 9932c9e3 include/dt-bindings/clock/msm-clocks-hwio-8998.h:
//   +0x1020 GPUCC_CXO_CBCR
//   +0x1070 GPUCC_GFX3D_CMD_RCGR
//   +0x1090 GPU_GX_BCR
//   +0x1094 GPU_GX_GDSCR (clock-gpu-8998.c + PVT1 gdsc_gpu_gx base)
//   +0x1098 GPUCC_GFX3D_CBCR
//   +0x0130 GPUCC_GX_DOMAIN_MISC
//   +0x1004 GPU_CX_GDSCR and +0x1008 CX hw_ctrl (PVT1 gdsc_gpu_cx)
constexpr uint64_t kGpuccBase = 0x05065000ULL;
constexpr uint32_t kGpuccBytes = 0x00009000U;
constexpr uint32_t kGpuccCxoCbcrOffset = 0x00001020U;
constexpr uint32_t kGpuccCxGdscrOffset = 0x00001004U;
constexpr uint32_t kGpuccCxHwCtrlOffset = 0x00001008U;
static_assert(kGpuccBase == cheeseburger_gpu_a2a2::kGpuccBase &&
              kGpuccBytes == cheeseburger_gpu_a2a2::kGpuccBytes &&
              kGpuccCxoCbcrOffset == cheeseburger_gpu_a2a2::kGpuccCxoCbcrOffset &&
              kGpuccCxGdscrOffset == cheeseburger_gpu_a2a2::kGpuccCxGdscrOffset &&
              kGpuccCxHwCtrlOffset == cheeseburger_gpu_a2a2::kGpuccCxHwCtrlOffset,
              "A2b GPUCC aliases differ from the A2a.2 resource plan");
constexpr uint32_t kGpuccGxGdscrOffset = 0x00001094U;      // GPU_GX_GDSCR
constexpr uint32_t kGpuccGfx3dCmdRcgrOffset = 0x00001070U; // GPUCC_GFX3D_CMD_RCGR
constexpr uint32_t kGpuccGfx3dCbcrOffset = 0x00001098U;    // GPUCC_GFX3D_CBCR
constexpr uint32_t kGpuccGxDomainMiscOffset = 0x00000130U; // GPUCC_GX_DOMAIN_MISC
constexpr uint32_t kGpuccGxBcrOffset = 0x00001090U;        // GPU_GX_BCR

static_assert(kGpuccBase == 0x05065000ULL, "GPUCC base mismatch");
static_assert(kGpuccBytes == 0x00009000U, "GPUCC window mismatch");
static_assert(kGpuccBase + kGpuccCxoCbcrOffset == 0x05066020ULL, "CXO CBCR address mismatch");
static_assert(kGpuccBase + kGpuccCxGdscrOffset == 0x05066004ULL, "CX GDSCR address mismatch");
static_assert(kGpuccBase + kGpuccCxHwCtrlOffset == 0x05066008ULL, "CX hw_ctrl address mismatch");
static_assert(kGpuccBase + kGpuccGfx3dCmdRcgrOffset == 0x05066070ULL, "GFX3D RCGR address mismatch");
static_assert(kGpuccBase + kGpuccGxBcrOffset == 0x05066090ULL, "GX BCR address mismatch");
static_assert(kGpuccBase + kGpuccGxGdscrOffset == 0x05066094ULL, "GX GDSCR address mismatch");
static_assert(kGpuccBase + kGpuccGfx3dCbcrOffset == 0x05066098ULL, "GFX3D CBCR address mismatch");
static_assert(kGpuccBase + kGpuccGxDomainMiscOffset == 0x05065130ULL, "GX domain address mismatch");

// gdsc.c constants for the future GX owner.  The simulator below is pure
// host/kernel logic and is NOT wired to MMIO in A2b.
constexpr uint32_t kGxBlockResetMask = 1U << 0U;
constexpr uint32_t kGxGmemClampMask = 1U << 0U;
constexpr uint32_t kGxGmemResetMask = 1U << 4U;
constexpr uint32_t kGdscDefaultTimeoutUs = 100U;
constexpr uint32_t kGdscEnableWaitFieldMask = 0x00fff000U;
constexpr uint32_t kGdscEnableWaitFieldValue = 0x00282000U;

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


// gdsc_probe() clears HW_CONTROL/SW_OVERRIDE and programs the wait fields
// (EN_REST_WAIT=2, EN_FEW_WAIT=8, CLK_DIS_WAIT=2) before a normal request.
// A2b does not write GDSCR, so a future owner must prove that this
// initialization has happened; the bootloader's 0x00222001 must not be
// silently treated as the Linux gdsc_probe state.
static inline bool gxGdscrProbeWaitFieldsConfigured(uint32_t gdscr)
{
    return (gdscr & kGdscEnableWaitFieldMask) == kGdscEnableWaitFieldValue;
}

struct GxPrereq {
    bool transaction_owner;
    bool cx_held_on;
    bool gpucc_access;
    bool pm8005_s1_provider;
    bool gfx_corner_regulator;
    bool gfx_mem_acc_provider;
    bool shared_mx_vote_provider;
    bool root_clock_provider;
    bool gdscr_init_applied;
};

static inline const char *gxAdmissionBlocker(const GxPrereq &p, uint32_t gdscr)
{
    if (!p.transaction_owner) return "gx-owner-missing";
    if (!p.cx_held_on) return "gx-cx-not-on";
    if (!p.gpucc_access) return "gx-gpucc-access-off";
    if (!p.pm8005_s1_provider) return "gx-pm8005-s1-missing";
    if (!p.gfx_corner_regulator) return "gx-cpr4-gfx-corner-missing";
    if (!p.gfx_mem_acc_provider) return "gx-mem-acc-missing";
    if (!p.shared_mx_vote_provider) return "gx-shared-mx-missing";
    if (!p.root_clock_provider) return "gx-root-clock-missing";
    if (!p.gdscr_init_applied) return "gx-gdscr-init-missing";
    if (gdscr == 0xffffffffU) return "gx-gdscr-invalid";
    if ((gdscr & kCxHwControlMask) != 0U) return "gx-hw-control";
    if ((gdscr & kCxSwOverrideMask) != 0U) return "gx-sw-override";
    if ((gdscr & kCxPwrOnMask) != 0U) return "gx-already-pwr-on";
    if ((gdscr & kCxSwCollapseMask) == 0U) return "gx-already-requested";
    if (!gxGdscrProbeWaitFieldsConfigured(gdscr)) return "gx-gdscr-wait-unverified";
    return nullptr;
}

enum class GxStep : uint8_t {
    AcquireGfxCorner = 1,
    AcquireGfxMemAcc,
    AcquireSharedMxVote,
    EnableTempRootClock,
    AssertGxBlockReset,
    DeassertGxBlockReset,
    AssertAonReset,
    DeassertAonReset,
    ClearGmemClamp,
    ReadGxGdscrForEnable,
    ClearSwCollapse,
    PollGxPowerOn,
    DisableTempRootClockAfterEnable,
    HoldGpuClocks,
    ReadGxGdscrForDisable,
    EnableTempRootClockForDisable,
    SetSwCollapse,
    PollGxPowerOff,
    AssertGmemClamp,
    DisableTempRootClockAfterDisable,
    ReleaseGpuClocks,
    ReleaseSharedMxVote,
    ReleaseGfxMemAcc,
    ReleaseGfxCorner,
    RollbackSetSwCollapse,
    RollbackAssertGmemClamp,
    RollbackDisableTempRootClock,
    RollbackReleaseOwnMxVote,
    RollbackReleaseMemAcc,
    RollbackReleaseGfxCorner,
};

static inline const char *gxStepName(GxStep step)
{
    switch (step) {
    case GxStep::AcquireGfxCorner: return "acquire-gfx-corner";
    case GxStep::AcquireGfxMemAcc: return "acquire-mem-acc";
    case GxStep::AcquireSharedMxVote: return "acquire-shared-mx";
    case GxStep::EnableTempRootClock: return "temp-root-clock-on";
    case GxStep::AssertGxBlockReset: return "bcr-assert";
    case GxStep::DeassertGxBlockReset: return "bcr-deassert";
    case GxStep::AssertAonReset: return "aon-reset-assert";
    case GxStep::DeassertAonReset: return "aon-reset-deassert";
    case GxStep::ClearGmemClamp: return "gmem-unclamp";
    case GxStep::ReadGxGdscrForEnable: return "gdscr-read-enable";
    case GxStep::ClearSwCollapse: return "sw-collapse-clear";
    case GxStep::PollGxPowerOn: return "poll-pwr-on";
    case GxStep::DisableTempRootClockAfterEnable: return "temp-root-clock-off-enable";
    case GxStep::HoldGpuClocks: return "hold-gpu-clocks";
    case GxStep::ReadGxGdscrForDisable: return "gdscr-read-disable";
    case GxStep::EnableTempRootClockForDisable: return "temp-root-clock-on-disable";
    case GxStep::SetSwCollapse: return "sw-collapse-set";
    case GxStep::PollGxPowerOff: return "poll-pwr-off";
    case GxStep::AssertGmemClamp: return "gmem-clamp";
    case GxStep::DisableTempRootClockAfterDisable: return "temp-root-clock-off-disable";
    case GxStep::ReleaseGpuClocks: return "release-gpu-clocks";
    case GxStep::ReleaseSharedMxVote: return "release-shared-mx";
    case GxStep::ReleaseGfxMemAcc: return "release-mem-acc";
    case GxStep::ReleaseGfxCorner: return "release-gfx-corner";
    case GxStep::RollbackSetSwCollapse: return "rollback-sw-collapse";
    case GxStep::RollbackAssertGmemClamp: return "rollback-gmem-clamp";
    case GxStep::RollbackDisableTempRootClock: return "rollback-root-clock-off";
    case GxStep::RollbackReleaseOwnMxVote: return "rollback-mx-vote";
    case GxStep::RollbackReleaseMemAcc: return "rollback-mem-acc";
    case GxStep::RollbackReleaseGfxCorner: return "rollback-gfx-corner";
    default: return "unknown";
    }
}

struct GxSimFaults {
    bool block_reset_ok;
    bool aon_reset_ok;
    bool clamp_clear_ok;
    bool pwr_on_after_request;
    bool hw_control_before_request;
    bool hw_control_before_disable;
    bool pwr_off_after_withdraw;
    bool clamp_assert_ok;
};

enum class GxSimOutcome : uint8_t {
    Blocked = 0,
    EnableFailedRolledBack = 1,
    Disabled = 2,
    DisableRefusedRetained = 3,
    DisableTimeoutRetained = 4,
};

constexpr uint32_t kGxSimMaxTrace = 48U;
struct GxSimulation {
    GxSimOutcome outcome;
    const char *blocker;
    const char *retained;
    uint32_t modeled_mmio_writes;
    uint32_t trace_count;
    GxStep trace[kGxSimMaxTrace];
};

static inline void gxTrace(GxSimulation &r, GxStep step)
{
    if (r.trace_count < kGxSimMaxTrace) r.trace[r.trace_count++] = step;
}

static inline void gxTraceWrite(GxSimulation &r, GxStep step)
{
    gxTrace(r, step);
    ++r.modeled_mmio_writes;
}

static inline GxSimulation simulateGxPowerCycle(const GxPrereq &p, uint32_t gdscr,
                                                const GxSimFaults &f)
{
    GxSimulation r;
    memset(&r, 0, sizeof(r));
    r.blocker = "none";
    r.retained = "none";
    const char *blocked = gxAdmissionBlocker(p, gdscr);
    if (blocked != nullptr) {
        r.outcome = GxSimOutcome::Blocked;
        r.blocker = blocked;
        return r;
    }

    gxTrace(r, GxStep::AcquireGfxCorner);
    gxTrace(r, GxStep::AcquireGfxMemAcc);
    gxTrace(r, GxStep::AcquireSharedMxVote);
    gxTrace(r, GxStep::EnableTempRootClock);
    if (!f.block_reset_ok) {
        gxTrace(r, GxStep::RollbackDisableTempRootClock);
        gxTrace(r, GxStep::RollbackReleaseOwnMxVote);
        gxTrace(r, GxStep::RollbackReleaseMemAcc);
        gxTrace(r, GxStep::RollbackReleaseGfxCorner);
        r.outcome = GxSimOutcome::EnableFailedRolledBack;
        r.blocker = "gx-block-reset-failed";
        return r;
    }
    gxTraceWrite(r, GxStep::AssertGxBlockReset);
    gxTraceWrite(r, GxStep::DeassertGxBlockReset);
    if (!f.aon_reset_ok) {
        gxTrace(r, GxStep::RollbackDisableTempRootClock);
        gxTrace(r, GxStep::RollbackReleaseOwnMxVote);
        gxTrace(r, GxStep::RollbackReleaseMemAcc);
        gxTrace(r, GxStep::RollbackReleaseGfxCorner);
        r.outcome = GxSimOutcome::EnableFailedRolledBack;
        r.blocker = "gx-aon-reset-failed";
        return r;
    }
    gxTraceWrite(r, GxStep::AssertAonReset);
    gxTraceWrite(r, GxStep::DeassertAonReset);
    if (!f.clamp_clear_ok) {
        gxTrace(r, GxStep::RollbackDisableTempRootClock);
        gxTrace(r, GxStep::RollbackReleaseOwnMxVote);
        gxTrace(r, GxStep::RollbackReleaseMemAcc);
        gxTrace(r, GxStep::RollbackReleaseGfxCorner);
        r.outcome = GxSimOutcome::EnableFailedRolledBack;
        r.blocker = "gx-clamp-clear-failed";
        return r;
    }
    gxTraceWrite(r, GxStep::ClearGmemClamp);
    gxTrace(r, GxStep::ReadGxGdscrForEnable);
    if (f.hw_control_before_request) {
        gxTraceWrite(r, GxStep::RollbackAssertGmemClamp);
        gxTrace(r, GxStep::RollbackDisableTempRootClock);
        gxTrace(r, GxStep::RollbackReleaseOwnMxVote);
        gxTrace(r, GxStep::RollbackReleaseMemAcc);
        gxTrace(r, GxStep::RollbackReleaseGfxCorner);
        r.outcome = GxSimOutcome::EnableFailedRolledBack;
        r.blocker = "gx-hw-control-before-request";
        return r;
    }
    gxTraceWrite(r, GxStep::ClearSwCollapse);
    gxTrace(r, GxStep::PollGxPowerOn);
    if (!f.pwr_on_after_request) {
        gxTraceWrite(r, GxStep::RollbackSetSwCollapse);
        gxTraceWrite(r, GxStep::RollbackAssertGmemClamp);
        gxTrace(r, GxStep::RollbackDisableTempRootClock);
        gxTrace(r, GxStep::RollbackReleaseOwnMxVote);
        gxTrace(r, GxStep::RollbackReleaseMemAcc);
        gxTrace(r, GxStep::RollbackReleaseGfxCorner);
        r.outcome = GxSimOutcome::EnableFailedRolledBack;
        r.blocker = "gx-power-on-timeout";
        return r;
    }
    gxTrace(r, GxStep::DisableTempRootClockAfterEnable);
    gxTrace(r, GxStep::HoldGpuClocks);

    gxTrace(r, GxStep::ReadGxGdscrForDisable);
    if (f.hw_control_before_disable) {
        r.outcome = GxSimOutcome::DisableRefusedRetained;
        r.blocker = "gx-hw-control-on-disable";
        r.retained = "gpu-clock+mx+mem-acc+gfx-corner";
        return r;
    }
    gxTrace(r, GxStep::EnableTempRootClockForDisable);
    gxTraceWrite(r, GxStep::SetSwCollapse);
    gxTrace(r, GxStep::PollGxPowerOff);
    if (!f.pwr_off_after_withdraw) {
        if (f.clamp_assert_ok) gxTraceWrite(r, GxStep::AssertGmemClamp);
        gxTrace(r, GxStep::DisableTempRootClockAfterDisable);
        r.outcome = GxSimOutcome::DisableTimeoutRetained;
        r.blocker = f.clamp_assert_ok ? "gx-power-off-timeout" : "gx-power-off-timeout+clamp-failed";
        r.retained = "gpu-clock+mx+mem-acc+gfx-corner";
        return r;
    }
    if (!f.clamp_assert_ok) {
        gxTrace(r, GxStep::DisableTempRootClockAfterDisable);
        r.outcome = GxSimOutcome::DisableTimeoutRetained;
        r.blocker = "gx-clamp-assert-failed";
        r.retained = "gpu-clock+mx+mem-acc+gfx-corner";
        return r;
    }
    gxTraceWrite(r, GxStep::AssertGmemClamp);
    gxTrace(r, GxStep::DisableTempRootClockAfterDisable);
    gxTrace(r, GxStep::ReleaseGpuClocks);
    gxTrace(r, GxStep::ReleaseSharedMxVote);
    gxTrace(r, GxStep::ReleaseGfxMemAcc);
    gxTrace(r, GxStep::ReleaseGfxCorner);
    r.outcome = GxSimOutcome::Disabled;
    return r;
}

static inline const char *gxSampleStateName(const GxSample &s)
{
    return s.valid ? gxStateName(s.gx_gdscr) : "not-read";
}

static inline const char *gxSampleClockName(const GxSample &s)
{
    return s.valid ? gfx3dClockName(s.gfx3d_cbcr) : "not-read";
}

static inline const char *gxBlockerCode(const char *blocker)
{
    if (strcmp(blocker, "gx-sw-collapsed") == 0) return "sw-collapsed";
    if (strcmp(blocker, "gx-hw-control") == 0) return "hw-control";
    if (strcmp(blocker, "gx-sw-override") == 0) return "sw-override";
    if (strcmp(blocker, "gx-requested-no-feedback") == 0) return "requested-no-feedback";
    if (strcmp(blocker, "gx-pwr-on") == 0) return "pwr-on";
    if (strcmp(blocker, "gx-pwr-on-collapsed") == 0) return "pwr-on-collapsed";
    if (strcmp(blocker, "gx-gdscr-invalid") == 0) return "gdscr-invalid";
    if (strcmp(blocker, "gx-read-not-performed") == 0) return "not-performed";
    return "unknown";
}

}  // namespace cheeseburger_gpu_a2b