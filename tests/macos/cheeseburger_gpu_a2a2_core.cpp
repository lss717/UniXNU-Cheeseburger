// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2A2Core.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2a2;

static Sample cxSample(uint32_t bimc, uint32_t gpu_bimc, uint32_t ahb, uint32_t cxo,
                       uint32_t gdscr, uint32_t hw_ctrl, bool cx_read = true)
{
    Sample s;
    std::memset(&s, 0, sizeof(s));
    s.bimc_gfx = bimc;
    s.gpu_bimc_gfx = gpu_bimc;
    s.gpu_cfg_ahb = ahb;
    s.cxo_cbcr = cxo;
    s.cx_gdscr = gdscr;
    s.cx_hw_ctrl = hw_ctrl;
    s.gpucc_read = cx_read;
    s.cx_read = cx_read;
    return s;
}

static Summary goodSummary()
{
    Summary s;
    std::memset(&s, 0, sizeof(s));
    s.before = cxSample(0x80000000U, 0x00000001U, 0x20008001U, 0x00000001U,
                        0x00222001U, 0x00005ff4U);
    s.during = cxSample(0x00000001U, 0x00000001U, 0x20008001U, 0x00000001U,
                        0x00222001U, 0x00005ff4U);
    s.after = cxSample(0x80000000U, 0x00000001U, 0x20008001U, 0x00000001U,
                       0x00222001U, 0x00005ff4U);
    s.enable_polls = 1U;
    s.release_polls = 1U;
    s.writes = 2U;
    s.reads = 18U;
    s.enable_elapsed_us = 12U;
    s.release_elapsed_us = 9U;
    s.total_elapsed_us = 30U;
    s.recovery = "restored-off";
    s.first_error = "none";
    s.own_clock_opened = true;
    return s;
}

int main()
{
    // Gate: default off, explicit cb-gpu-a2a2=1 only, exclusive with w1/A1/A2a/A2a.1.
    assert(a2a2Gate(false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2a2Gate(true, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2a2Gate(true, 2U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a2a2Gate(true, 1U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2a2Gate(true, 1U, true, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2a2Gate(true, 1U, true, 1U, false, 0U, false, 0U, false, 0U) == GateDecision::ConflictW1);
    assert(a2a2Gate(true, 1U, false, 0U, true, 1U, false, 0U, false, 0U) == GateDecision::ConflictA1);
    assert(a2a2Gate(true, 1U, false, 0U, true, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a2a2Gate(true, 1U, false, 0U, false, 0U, true, 1U, false, 0U) == GateDecision::ConflictA2A);
    assert(a2a2Gate(true, 1U, false, 0U, false, 0U, false, 0U, true, 1U) == GateDecision::ConflictA2A1);
    assert(a2a2Gate(true, 1U, false, 0U, false, 0U, false, 0U, true, 0U) == GateDecision::Enabled);
    assert(std::strcmp(gateDecisionReason(GateDecision::ConflictA2A1), "a2a1-conflict") == 0);

    OnceGate once = {false};
    assert(once.tryEnter());
    assert(!once.tryEnter());

    // Pinned PVT1/LineageOS resource plan.
    assert(pinnedResourcePlanValid(kPinnedResourcePlan));
    assert(kGccBimcGfxOffset == 0x00046040U);
    assert(kGccGpuCfgAhbOffset == 0x00071004U);
    assert(kGccGpuBimcGfxOffset == 0x00071010U);
    assert(kGpuccBase == 0x05065000ULL);
    assert(kGpuccCxoCbcrOffset == 0x00001020U);
    assert(kGpuccCxGdscrOffset == 0x00001004U);
    assert(kGpuccCxHwCtrlOffset == 0x00001008U);
    assert(kGpuccBase + kGpuccCxGdscrOffset == 0x05066004ULL);
    assert(kGpuccBase + kGpuccCxHwCtrlOffset == 0x05066008ULL);
    assert(kMaxEnablePolls == 500U && kMaxReleasePolls == 500U);
    assert(kEnableDeadlineUs == 2000U && kReleaseDeadlineUs == 2000U);
    assert(kCxWithdrawSettleUs == 100U);
    ResourcePlan bad = kPinnedResourcePlan;
    bad.gpucc_base = 0x05064000ULL;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.cx_gdscr_offset = 0x00009000U;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.enable_deadline_us = 0U;
    assert(!pinnedResourcePlanValid(bad));
    bad = kPinnedResourcePlan;
    bad.max_cx_feedback_polls = 0U;
    assert(!pinnedResourcePlanValid(bad));

    // Happy path: before/during/after samples all consistent.
    {
        Summary s = goodSummary();
        PrereqResult r = evaluateCxPrereq(s);
        assert(r.ready);
        assert(std::strcmp(r.first_blocker, "none") == 0);
    }

    // Every prerequisite has its own first blocker and evidence hint.
    {
        Summary s = goodSummary();
        s.during.gpu_cfg_ahb = 0x80000000U;
        PrereqResult r = evaluateCxPrereq(s);
        assert(!r.ready && std::strcmp(r.first_blocker, "gpucc-access-off") == 0);
        assert(r.evidence != nullptr && r.evidence[0] != 0);
    }
    {
        Summary s = goodSummary();
        s.during.gpu_bimc_gfx = 0x80000000U;
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "gpu-bimc-gfx-off") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cxo_cbcr = 0x80000000U;
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cxo-off") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.bimc_gfx = 0x80000001U;  // bit0 set but halt nibble still 8
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "bimc-gfx-not-on") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_read = false;
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-read-not-performed") == 0);
    }
    {
        Summary s = goodSummary();
        s.gpucc_map_failed = true;
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "gpucc-map-failed") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_gdscr = 0x00222003U;  // HW_CONTROL
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-hw-control") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_gdscr = 0x00222005U;  // SW_OVERRIDE
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-sw-override") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_gdscr = 0x80222001U;  // PWR_ON
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-pwr-on") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_gdscr = 0x00222000U;  // SW_COLLAPSE clear
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-sw-collapse-clear") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_hw_ctrl = 0x80005ff4U;  // hw feedback PWR_ON
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-hw-feedback-on") == 0);
    }
    {
        Summary s = goodSummary();
        s.during.cx_gdscr = 0xffffffffU;
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-sentinel") == 0);
    }
    {
        Summary s = goodSummary();
        s.before.cx_gdscr = 0x00222003U;  // before was not off-collapsed
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "cx-before-not-off-collapsed") == 0);
    }
    {
        Summary s = goodSummary();
        s.recovery = "released-still-on";
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "bimc-gfx-not-restored") == 0);
    }

    // Pure CX single-request model (NOT wired to kernel MMIO in this version).
    {
        Summary s = goodSummary();
        s.enable_late_on = true;  // late-on must never admit a CX write
        assert(std::strcmp(evaluateCxPrereq(s).first_blocker, "enable-late-on") == 0);
        assert(std::strcmp(evaluateCxWriteAdmission(s).first_blocker, "enable-late-on") == 0);
        CxRequestMachine m;
        CxReqAction a = cxReqBegin(m, s);
        assert(a == CxReqAction::None);
        assert(std::strcmp(cxReqFirstError(m), "enable-late-on") == 0);
        assert(m.withdraw_state == CxWithdrawState::NotRequested);
        assert(cxReqClockReleaseAllowed(m));  // no request was ever made
    }

    {
        Summary s = goodSummary();
        CxRequestMachine m;
        CxReqAction a = cxReqBegin(m, s);
        assert(a == CxReqAction::WriteRequest);
        assert(!cxReqClockReleaseAllowed(m));

        // Request write: clear SW_COLLAPSE only (0x00222001 -> 0x00222000).
        a = cxReqRequestWritten(m, 0x00222000U);
        assert(a == CxReqAction::PollFeedback);
        assert(m.writes == 1U && m.own_request && !cxReqClockReleaseAllowed(m));

        // hw_ctrl bit31 still clear: keep polling (bounded).
        a = cxReqFeedbackObserved(m, 0x00005ff4U, 1U);
        assert(a == CxReqAction::PollFeedback && m.feedback_polls == 1U);
        a = cxReqFeedbackObserved(m, 0x80005ff4U, 2U);
        assert(a == CxReqAction::ReadBeforeWithdraw);
        assert(m.phase == CxReqPhase::WithdrawRead);

        // Withdraw read: our SW_COLLAPSE is still clear -> write SW_COLLAPSE=1.
        a = cxReqWithdrawObserved(m, 0x00222000U);
        assert(a == CxReqAction::WriteWithdraw);
        assert(m.own_request && !cxReqClockReleaseAllowed(m));
        a = cxReqWithdrawWritten(m, 0x00222001U);
        assert(a == CxReqAction::ReadAfterSettle);
        assert(m.writes == 2U && m.own_request);
        assert(m.withdraw_state == CxWithdrawState::Uncertain);
        assert(!cxReqClockReleaseAllowed(m));

        // After 100 us settle: SW_COLLAPSE=1, hw_ctrl bit31 clear -> restored-off.
        a = cxReqSettled(m, 0x00222001U, 0x00005ff4U);
        assert(a == CxReqAction::None);
        assert(std::strcmp(m.recovery, "restored-off") == 0);
        assert(std::strcmp(cxReqFirstError(m), "none") == 0);
        assert(m.withdraw_state == CxWithdrawState::Confirmed);
        assert(!m.own_request);
        assert(cxReqClockReleaseAllowed(m));  // now the BIMC_GFX bit may be released
    }

    // Hardware feedback still on after our request was withdrawn: report
    // released-still-on, never claim power-off.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        (void)cxReqFeedbackObserved(m, 0x80005ff4U, 1U);
        (void)cxReqWithdrawObserved(m, 0x00222000U);
        (void)cxReqWithdrawWritten(m, 0x00222001U);
        (void)cxReqSettled(m, 0x00222001U, 0x80005ff4U);
        assert(std::strcmp(m.recovery, "released-still-on") == 0);
    }

    // HW_CONTROL race at withdraw read: never write, stop.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        (void)cxReqFeedbackObserved(m, 0x80005ff4U, 1U);
        CxReqAction a = cxReqWithdrawObserved(m, 0x00222002U);
        assert(a == CxReqAction::None);
        assert(m.writes == 1U);
        assert(std::strcmp(cxReqFirstError(m), "cx-hw-control") == 0);
        assert(std::strcmp(m.recovery, "blocked-hw-control") == 0);
        assert(m.withdraw_state == CxWithdrawState::Uncertain);
        assert(m.own_request);
        assert(std::strcmp(m.retained, "cx-domain") == 0);
        assert(!cxReqClockReleaseAllowed(m));
    }
    // SW_OVERRIDE appearing at withdraw read is also a control conflict.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        (void)cxReqFeedbackObserved(m, 0x80005ff4U, 1U);
        CxReqAction a = cxReqWithdrawObserved(m, 0x00222004U);
        assert(a == CxReqAction::None);
        assert(m.writes == 1U);
        assert(std::strcmp(cxReqFirstError(m), "cx-sw-override") == 0);
        assert(m.withdraw_state == CxWithdrawState::Uncertain);
        assert(!cxReqClockReleaseAllowed(m));
    }

    // Feedback timeout: bounded by count and wall time, then withdraw once.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        CxReqAction a = CxReqAction::PollFeedback;
        for (unsigned i = 0; i < kMaxCxFeedbackPolls; ++i) {
            a = cxReqFeedbackObserved(m, 0x00005ff4U, i);
            if (i + 1U < kMaxCxFeedbackPolls) assert(a == CxReqAction::PollFeedback);
        }
        assert(a == CxReqAction::ReadBeforeWithdraw);
        assert(std::strcmp(cxReqFirstError(m), "cx-enable-timeout") == 0);
        assert(m.feedback_polls == kMaxCxFeedbackPolls);
    }
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        CxReqAction a = cxReqFeedbackObserved(m, 0x00005ff4U, kCxFeedbackDeadlineUs);
        assert(a == CxReqAction::ReadBeforeWithdraw);
        assert(std::strcmp(cxReqFirstError(m), "cx-enable-timeout") == 0);
    }
    // Boundary: ON exactly at the deadline is accepted; one microsecond later
    // is a late-on (state preserved, but no success and no escalation).
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        CxReqAction a = cxReqFeedbackObserved(m, 0x80005ff4U, kCxFeedbackDeadlineUs);
        assert(a == CxReqAction::ReadBeforeWithdraw);
        assert(!m.late_on);
        assert(std::strcmp(cxReqFirstError(m), "none") == 0);
    }
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        CxReqAction a = cxReqFeedbackObserved(m, 0x80005ff4U, kCxFeedbackDeadlineUs + 1U);
        assert(a == CxReqAction::ReadBeforeWithdraw);
        assert(m.late_on);
        assert(std::strcmp(cxReqFirstError(m), "cx-late-on") == 0);
    }

    // Feedback sentinel also leads to withdraw-read, never a retry loop.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        CxReqAction a = cxReqFeedbackObserved(m, 0xffffffffU, 1U);
        assert(a == CxReqAction::ReadBeforeWithdraw);
        assert(std::strcmp(cxReqFirstError(m), "cx-feedback-sentinel") == 0);
    }

    // If someone already collapsed the domain before our withdraw, do not
    // write a second time; just observe the settled state.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        (void)cxReqFeedbackObserved(m, 0x80005ff4U, 1U);
        CxReqAction a = cxReqWithdrawObserved(m, 0x00222001U);
        assert(a == CxReqAction::ReadAfterSettle);
        assert(m.writes == 1U && m.own_request);
        assert(m.withdraw_state == CxWithdrawState::Uncertain);
        (void)cxReqSettled(m, 0x00222001U, 0x00005ff4U);
        assert(std::strcmp(m.recovery, "restored-off") == 0);
        assert(m.withdraw_state == CxWithdrawState::Confirmed);
        assert(!m.own_request);
    }

    // Withdraw write not sticking: reported, no retry.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        (void)cxReqFeedbackObserved(m, 0x80005ff4U, 1U);
        (void)cxReqWithdrawObserved(m, 0x00222000U);
        (void)cxReqWithdrawWritten(m, 0x00222001U);
        (void)cxReqSettled(m, 0x00222000U, 0x00005ff4U);
        assert(std::strcmp(cxReqFirstError(m), "cx-withdraw-not-stuck") == 0);
        assert(std::strcmp(m.recovery, "withdraw-not-stuck") == 0);
        assert(m.writes == 2U);
        assert(m.withdraw_state == CxWithdrawState::Uncertain);
        assert(std::strcmp(m.retained, "cx-domain") == 0);
        assert(!cxReqClockReleaseAllowed(m));
    }

    // Sentinel at settle: uncertain, no retry.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        (void)cxReqRequestWritten(m, 0x00222000U);
        (void)cxReqFeedbackObserved(m, 0x80005ff4U, 1U);
        (void)cxReqWithdrawObserved(m, 0x00222000U);
        (void)cxReqWithdrawWritten(m, 0x00222001U);
        (void)cxReqSettled(m, 0xffffffffU, 0x00005ff4U);
        assert(std::strcmp(cxReqFirstError(m), "cx-settle-sentinel") == 0);
        assert(std::strcmp(m.recovery, "uncertain-invalid") == 0);
        assert(m.withdraw_state == CxWithdrawState::Uncertain);
        assert(!cxReqClockReleaseAllowed(m));
    }

    // Out-of-order calls are ignored.
    {
        Summary s = goodSummary();
        CxRequestMachine m;
        (void)cxReqBegin(m, s);
        assert(cxReqWithdrawObserved(m, 0x00222000U) == CxReqAction::None);
        assert(cxReqSettled(m, 0x00222001U, 0x00005ff4U) == CxReqAction::None);
        assert(m.writes == 0U);
    }

    std::puts("PASS: cheeseburger GPU-A2a.2 CX prerequisite core regressions");
    return 0;
}