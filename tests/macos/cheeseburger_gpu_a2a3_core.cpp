// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2A3Core.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2a3;
namespace a2a2 = cheeseburger_gpu_a2a2;

enum Step : int {
    STEP_NONE = 0,
    STEP_BIMC_ENABLE = 1,
    STEP_CX_REQUEST = 2,
    STEP_CX_WITHDRAW = 3,
    STEP_BIMC_RELEASE = 4,
    STEP_BIMC_RETAINED = 5,
};

struct Scenario {
    uint32_t before_bimc = 0x80000000U;
    uint64_t enable_elapsed_us = 100U;
    uint32_t enable_raw = 0x00000001U;
    bool enable_timeout = false;

    uint32_t during_ahb = 0x20008001U;
    uint32_t during_gpu_bimc = 0x00000001U;
    uint32_t during_cxo = 0x00000001U;
    uint32_t during_gdscr = 0x00222001U;
    uint32_t during_hw = 0x00005ff4U;

    uint32_t recheck_gdscr = 0x00222001U;
    uint32_t recheck_hw = 0x00005ff4U;

    uint32_t feedback_raw = 0x80005ff4U;
    uint64_t feedback_elapsed_us = 10U;

    uint32_t withdraw_read_gdscr = 0x00222000U;
    uint32_t settle_gdscr = 0x00222001U;
    uint32_t settle_hw = 0x00005ff4U;

    bool timer_frozen = false;
    uint64_t hold_before_cx_us = 100U;
    bool settle_wait_short = false;
};

struct Result {
    Step order[16];
    int order_count = 0;
    uint32_t bimc_writes = 0;
    uint32_t cx_writes = 0;
    bool cx_requested = false;
    bool clock_released = false;
    CxWithdrawState withdraw_state = CxWithdrawState::NotRequested;
    const char *blocker = "none";
    const char *recovery = "not-needed";
    bool enable_late_on = false;
};

static Sample makeSample(uint32_t bimc, uint32_t gpu_bimc, uint32_t ahb, uint32_t cxo,
                         uint32_t gdscr, uint32_t hw)
{
    Sample s;
    std::memset(&s, 0, sizeof(s));
    s.bimc_gfx = bimc;
    s.gpu_bimc_gfx = gpu_bimc;
    s.gpu_cfg_ahb = ahb;
    s.cxo_cbcr = cxo;
    s.cx_gdscr = gdscr;
    s.cx_hw_ctrl = hw;
    s.gpucc_read = true;
    s.cx_read = true;
    return s;
}

// Mirrors the kernel adapter order exactly:
//   hold write -> enable poll (deadline) -> during -> admission -> re-read ->
//   CX request write -> feedback poll -> withdraw read -> withdraw write ->
//   100us settle -> release BIMC (only if cxReqClockReleaseAllowed).
static Result simulate(const Scenario &sc)
{
    Result r;
    Summary s;
    std::memset(&s, 0, sizeof(s));
    s.recovery = "not-needed";
    s.first_error = "none";
    s.before = makeSample(sc.before_bimc, 0x00000001U, 0x20008001U, 0x00000001U,
                          0x00222001U, 0x00005ff4U);

    const a2a2::BaselineClass base = a2a2::classifyBaseline(s.before.bimc_gfx);
    if (base != a2a2::BaselineClass::Off) {
        r.blocker = base == a2a2::BaselineClass::AlreadyHeld ? "already-held" :
                    (base == a2a2::BaselineClass::ConflictOn ? "baseline-conflict-on" :
                                                                "baseline-unknown");
        return r;
    }

    // hold write
    s.writes = 1U;
    s.own_clock_opened = true;
    r.bimc_writes = 1U;
    r.order[r.order_count++] = STEP_BIMC_ENABLE;

    // enable poll
    const a2a2::EnableObs eobs = a2a2::classifyEnableObservation(sc.enable_raw);
    s.enable_polls = 1U;
    s.enable_raw = sc.enable_raw;
    s.enable_elapsed_us = sc.enable_elapsed_us;
    if (sc.timer_frozen) {
        s.first_error = "timer-frozen";
    } else if (sc.enable_timeout || eobs == a2a2::EnableObs::StillHalted) {
        s.first_error = "enable-timeout";
    } else if (eobs == a2a2::EnableObs::On) {
        if (sc.enable_elapsed_us > a2a2::kEnableDeadlineUs) {
            s.enable_late_on = true;
            r.enable_late_on = true;
            s.first_error = "enable-late-on";
        }
    } else if (eobs == a2a2::EnableObs::Lost) {
        s.first_error = "enable-bit-lost";
    } else {
        s.first_error = "enable-poll-invalid";
    }
    r.blocker = s.first_error;

    CxRequestMachine cx;
    std::memset(&cx, 0, sizeof(cx));
    cx.withdraw_state = CxWithdrawState::NotRequested;
    cx.recovery = "not-needed";

    if (std::strcmp(s.first_error, "none") == 0 && !s.enable_late_on) {
        s.during = makeSample(0x00000001U, sc.during_gpu_bimc, sc.during_ahb,
                              sc.during_cxo, sc.during_gdscr, sc.during_hw);
        const PrereqResult adm = evaluateCxWriteAdmission(s);
        if (!adm.ready) {
            r.blocker = adm.first_blocker;
        } else if (sc.hold_before_cx_us > a2a2::kEnableDeadlineUs) {
            r.blocker = "hold-late-before-cx-write";
        } else if (sc.recheck_gdscr != s.during.cx_gdscr ||
                   sc.recheck_hw != s.during.cx_hw_ctrl) {
            r.blocker = "cx-concurrent-change-before-write";
        } else if (cxReqBegin(cx, s) != CxReqAction::WriteRequest) {
            r.blocker = cxReqFirstError(cx);
        } else {
            r.cx_requested = true;
            r.order[r.order_count++] = STEP_CX_REQUEST;
            (void)cxReqRequestWritten(cx, cxRequestValue(sc.recheck_gdscr));
            r.cx_writes = cx.writes;

            (void)cxReqFeedbackObserved(cx, sc.feedback_raw, sc.feedback_elapsed_us);
            CxReqAction act = cxReqWithdrawObserved(cx, sc.withdraw_read_gdscr);
            if (act == CxReqAction::WriteWithdraw) {
                (void)cxReqWithdrawWritten(cx, cxWithdrawValue(sc.withdraw_read_gdscr));
                r.order[r.order_count++] = STEP_CX_WITHDRAW;
                r.cx_writes = cx.writes;
                act = CxReqAction::ReadAfterSettle;
            }
            if (act == CxReqAction::ReadAfterSettle) {
                if (sc.settle_wait_short) {
                    cx.withdraw_state = CxWithdrawState::Uncertain;
                    r.blocker = "cx-settle-wait-short";
                } else {
                    (void)cxReqSettled(cx, sc.settle_gdscr, sc.settle_hw);
                }
            }
            if (cx.first_error != nullptr && std::strcmp(r.blocker, "none") == 0 &&
                std::strcmp(r.blocker, "cx-settle-wait-short") != 0) {
                r.blocker = cx.first_error;
            }
        }
    }

    if (cxReqClockReleaseAllowed(cx)) {
        r.order[r.order_count++] = STEP_BIMC_RELEASE;
        r.bimc_writes++;
        r.clock_released = true;
    } else {
        r.order[r.order_count++] = STEP_BIMC_RETAINED;
    }
    r.withdraw_state = cx.withdraw_state;
    r.cx_writes = cx.writes;
    if (cx.first_error != nullptr) r.blocker = cx.first_error;
    if (cx.recovery != nullptr && std::strcmp(cx.recovery, "not-needed") != 0) {
        r.recovery = cx.recovery;
    }
    return r;
}

int main()
{
    // Gate: default off, explicit cb-gpu-a2a3=1 only, exclusive with every
    // other GPU probe.
    assert(a3Gate(false, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a3Gate(true, 0U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(a3Gate(true, 1U, false, 0U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(a3Gate(true, 1U, true, 1U, false, 0U, false, 0U, false, 0U, false, 0U) == GateDecision::ConflictW1);
    assert(a3Gate(true, 1U, false, 0U, true, 1U, false, 0U, false, 0U, false, 0U) == GateDecision::ConflictA1);
    assert(a3Gate(true, 1U, false, 0U, false, 0U, true, 1U, false, 0U, false, 0U) == GateDecision::ConflictA2A);
    assert(a3Gate(true, 1U, false, 0U, false, 0U, false, 0U, true, 1U, false, 0U) == GateDecision::ConflictA2A1);
    assert(a3Gate(true, 1U, false, 0U, false, 0U, false, 0U, false, 0U, true, 1U) == GateDecision::ConflictA2A2);
    assert(std::strcmp(gateDecisionReason(GateDecision::ConflictA2A2), "a2a2-conflict") == 0);

    // Only bit 0 of the CX GDSCR is ever modified.
    assert(cxRequestValue(0x00222001U) == 0x00222000U);
    assert(cxWithdrawValue(0x00222000U) == 0x00222001U);
    assert((cxRequestValue(0x80222001U) | kCxSwCollapseMask) == 0x80222001U);
    assert((cxWithdrawValue(0x00222004U) & ~kCxSwCollapseMask) == 0x00222004U);
    assert(kCxSwCollapseMask == 1U);
    assert(kCxHwControlMask == 2U && kCxSwOverrideMask == 4U);

    // Happy path: complete execution order and real write counts.
    {
        Scenario sc;
        Result r = simulate(sc);
        assert(r.bimc_writes == 2U && r.cx_writes == 2U);
        assert(r.cx_requested && r.clock_released);
        assert(r.withdraw_state == CxWithdrawState::Confirmed);
        assert(std::strcmp(r.recovery, "restored-off") == 0);
        assert(r.order_count == 4);
        assert(r.order[0] == STEP_BIMC_ENABLE);
        assert(r.order[1] == STEP_CX_REQUEST);
        assert(r.order[2] == STEP_CX_WITHDRAW);
        assert(r.order[3] == STEP_BIMC_RELEASE);
        assert(std::strcmp(cxOutcomeName(CxRequestMachine{}) , "not-requested") == 0);
    }

    // Real 20329 us enable sample: the state is ON but it is late-on; it must
    // not admit a CX write and the hold must still be released (2 writes).
    {
        Scenario sc;
        sc.enable_elapsed_us = 20329U;
        Result r = simulate(sc);
        assert(r.enable_late_on);
        assert(std::strcmp(r.blocker, "enable-late-on") == 0);
        assert(r.cx_writes == 0U && !r.cx_requested);
        assert(r.bimc_writes == 2U && r.clock_released);
        assert(r.order_count == 2 && r.order[0] == STEP_BIMC_ENABLE &&
               r.order[1] == STEP_BIMC_RELEASE);
    }

    // Boundary: exactly at the enable deadline is accepted; 1 us over is
    // late-on and issues zero CX writes.
    {
        Scenario sc;
        sc.enable_elapsed_us = kEnableDeadlineUs;
        Result r = simulate(sc);
        assert(!r.enable_late_on && r.cx_writes == 2U);
    }
    {
        Scenario sc;
        sc.enable_elapsed_us = kEnableDeadlineUs + 1U;
        Result r = simulate(sc);
        assert(r.enable_late_on && r.cx_writes == 0U);
    }

    // Enable timeout and already-held baseline: zero CX writes, hold released
    // or never opened.
    {
        Scenario sc;
        sc.enable_timeout = true;
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "enable-timeout") == 0);
        assert(r.cx_writes == 0U && r.bimc_writes == 2U);
    }
    {
        Scenario sc;
        sc.before_bimc = 0x00000001U;  // external holder
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "already-held") == 0);
        assert(r.bimc_writes == 0U && r.cx_writes == 0U);
    }

    // CX feedback is on-time at the deadline, but late-on at 2001 us: state
    // kept, late-on recorded, withdrawal still executed, no escalation.
    {
        Scenario sc;
        sc.feedback_elapsed_us = kCxFeedbackDeadlineUs;
        Result r = simulate(sc);
        assert(r.cx_writes == 2U && r.withdraw_state == CxWithdrawState::Confirmed);
    }
    {
        Scenario sc;
        sc.feedback_elapsed_us = kCxFeedbackDeadlineUs + 1U;
        Result r = simulate(sc);
        assert(r.cx_writes == 2U);
        assert(std::strcmp(r.blocker, "cx-late-on") == 0);
        assert(r.withdraw_state == CxWithdrawState::Confirmed);
    }

    // HW_CONTROL / SW_OVERRIDE race at the withdraw read: no withdraw write,
    // Uncertain, CX domain + our BIMC_GFX bit retained (bimc_writes stays 1).
    {
        Scenario sc;
        sc.withdraw_read_gdscr = 0x00222002U;  // HW_CONTROL set
        Result r = simulate(sc);
        assert(r.cx_writes == 1U);
        assert(r.withdraw_state == CxWithdrawState::Uncertain);
        assert(!r.clock_released && r.bimc_writes == 1U);
        assert(std::strcmp(r.blocker, "cx-hw-control") == 0);
        assert(std::strcmp(retainedResources(CxRequestMachine{}) , "none") == 0);
    }
    {
        Scenario sc;
        sc.withdraw_read_gdscr = 0x00222004U;  // SW_OVERRIDE set
        Result r = simulate(sc);
        assert(r.cx_writes == 1U);
        assert(r.withdraw_state == CxWithdrawState::Uncertain);
        assert(!r.clock_released && r.bimc_writes == 1U);
        assert(std::strcmp(r.blocker, "cx-sw-override") == 0);
    }

    // Withdraw failure (SW_COLLAPSE did not stick): Uncertain, retained, no
    // retry and no BIMC release.
    {
        Scenario sc;
        sc.settle_gdscr = 0x00222000U;
        Result r = simulate(sc);
        assert(r.cx_writes == 2U);
        assert(r.withdraw_state == CxWithdrawState::Uncertain);
        assert(!r.clock_released && r.bimc_writes == 1U);
        assert(std::strcmp(r.blocker, "cx-withdraw-not-stuck") == 0);
        assert(std::strcmp(r.recovery, "withdraw-not-stuck") == 0);
    }

    // Invalid readings: sentinel at feedback still withdraws; sentinel at
    // settle is Uncertain and retains the clock.
    {
        Scenario sc;
        sc.feedback_raw = 0xffffffffU;
        Result r = simulate(sc);
        assert(r.cx_writes == 2U);
        assert(r.withdraw_state == CxWithdrawState::Confirmed);
        assert(std::strcmp(r.blocker, "cx-feedback-sentinel") == 0);
    }
    {
        Scenario sc;
        sc.settle_gdscr = 0xffffffffU;
        Result r = simulate(sc);
        assert(r.withdraw_state == CxWithdrawState::Uncertain);
        assert(!r.clock_released && r.bimc_writes == 1U);
        assert(std::strcmp(r.blocker, "cx-settle-sentinel") == 0);
    }
    {
        Scenario sc;
        sc.withdraw_read_gdscr = 0xffffffffU;
        Result r = simulate(sc);
        assert(r.cx_writes == 1U);
        assert(r.withdraw_state == CxWithdrawState::Uncertain);
        assert(!r.clock_released && r.bimc_writes == 1U);
    }

    // Concurrent change before the CX write: no CX write, clock released.
    {
        Scenario sc;
        sc.recheck_gdscr = 0x00222000U;  // changed between during read and write
        Result r = simulate(sc);
        assert(r.cx_writes == 0U && !r.cx_requested);
        assert(r.bimc_writes == 2U && r.clock_released);
        assert(std::strcmp(r.blocker, "cx-concurrent-change-before-write") == 0);
    }

    // Real 20086/20089 us sample from the A2a.3 run: enable on but late-on,
    // zero CX writes, clock released.
    {
        Scenario sc;
        sc.enable_elapsed_us = 20086U;
        Result r = simulate(sc);
        assert(r.enable_late_on);
        assert(std::strcmp(r.blocker, "enable-late-on") == 0);
        assert(r.cx_writes == 0U && !r.cx_requested && r.bimc_writes == 2U);
    }
    {
        Scenario sc;
        sc.enable_elapsed_us = 20089U;
        Result r = simulate(sc);
        assert(r.enable_late_on && r.cx_writes == 0U);
    }

    // Hold succeeded on time, but by the time of the CX write the current
    // clock says the hold is already older than the deadline: no CX write.
    {
        Scenario sc;
        sc.hold_before_cx_us = a2a2::kEnableDeadlineUs + 1U;
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "hold-late-before-cx-write") == 0);
        assert(r.cx_writes == 0U && r.bimc_writes == 2U && r.clock_released);
    }

    // Frozen monotonic clock: safe path, no CX write, clock released.
    {
        Scenario sc;
        sc.timer_frozen = true;
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "timer-frozen") == 0);
        assert(r.cx_writes == 0U && r.bimc_writes == 2U && r.clock_released);
    }

    // CX feedback timeout: state stays off after the request, but the model
    // still withdraws and confirms; reported as cx-enable-timeout.
    {
        Scenario sc;
        sc.feedback_raw = 0x00005ff4U;  // hw_ctrl bit31 never set
        sc.feedback_elapsed_us = kCxFeedbackDeadlineUs;
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "cx-enable-timeout") == 0);
        assert(r.cx_writes == 2U);
        assert(r.withdraw_state == CxWithdrawState::Confirmed);
        assert(r.clock_released && r.bimc_writes == 2U);
    }

    // Settle wait shorter than 100 us: cannot claim Confirmed; both the CX
    // domain and our BIMC_GFX bit are retained.
    {
        Scenario sc;
        sc.settle_wait_short = true;
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "cx-settle-wait-short") == 0);
        assert(r.withdraw_state == CxWithdrawState::Uncertain);
        assert(r.cx_writes == 2U && r.bimc_writes == 1U && !r.clock_released);
    }

    // Rejected live admission (gate not on during hold): no CX write.
    {
        Scenario sc;
        sc.during_cxo = 0x80000000U;
        Result r = simulate(sc);
        assert(std::strcmp(r.blocker, "cxo-off") == 0);
        assert(r.cx_writes == 0U && r.bimc_writes == 2U);
    }

    std::puts("PASS: cheeseburger GPU-A2a.3 CX single-request core regressions");
    return 0;
}