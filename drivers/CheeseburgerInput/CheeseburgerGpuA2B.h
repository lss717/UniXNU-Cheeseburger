// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b: hold CX (single reversible request) and read-only GX/GFX3D.
//
// Writes: GCC + 0x00046040 bit 0 (own BIMC_GFX hold/release, <= 2) and
// GPUCC + 0x00001004 (CX GDSCR) bit 0 only (request/withdraw, <= 2).
// hw_ctrl 0x05066008 is read-only feedback.  No GX/PLL/CPR/RPM/KGSL/Q6/SMMU/
// PAS/firmware access.  All IOLog during the hold are deferred until after the
// hold has been released (or retained and the transaction is finished).
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA2BCore.h"

namespace cheeseburger_gpu_a2b_io {

using namespace cheeseburger_gpu_a2b;
namespace a2a2 = cheeseburger_gpu_a2a2;

struct PropBytes {
    const uint8_t *bytes;
    size_t length;
};

static inline PropBytes readProperty(IORegistryEntry *entry, const char *key)
{
    PropBytes result = {nullptr, 0U};
    if (entry == nullptr || key == nullptr) return result;
    OSData *data = OSDynamicCast(OSData, entry->getProperty(key));
    if (data == nullptr) return result;
    result.bytes = static_cast<const uint8_t *>(data->getBytesNoCopy());
    result.length = data->getLength();
    if (result.bytes == nullptr) result.length = 0U;
    return result;
}

static inline IOMemoryMap *mapWindow(uint64_t base, uint32_t bytes, bool read_only)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(
        static_cast<IOPhysicalAddress>(base), static_cast<IOPhysicalLength>(bytes));
    if (memory == nullptr) return nullptr;
    const IOOptionBits flags = kIOMapAnywhere | kIOMapInhibitCache |
                               (read_only ? kIOMapReadOnly : 0U);
    IOMemoryMap *mapping = memory->map(flags);
    memory->release();
    if (mapping == nullptr || mapping->getVirtualAddress() == 0 ||
        mapping->getLength() < static_cast<IOByteCount>(bytes)) {
        if (mapping != nullptr) mapping->release();
        return nullptr;
    }
    return mapping;
}

static inline uint32_t readState32(uintptr_t base, uint32_t offset)
{
    const uint32_t value = *reinterpret_cast<volatile uint32_t *>(base + offset);
    __asm__ volatile("dmb oshld" ::: "memory");
    return value;
}

static inline void writeState32(uintptr_t base, uint32_t offset, uint32_t value)
{
    *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
    __asm__ volatile("dmb oshst" ::: "memory");
}

static inline uint64_t elapsedUs(uint64_t start_ticks)
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - start_ticks, &ns);
    return ns / 1000ULL;
}

static inline uint64_t ticksUs(uint64_t delta_ticks)
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(delta_ticks, &ns);
    return ns / 1000ULL;
}

static inline GxSample readGxSample(uintptr_t gpucc)
{
    GxSample g;
    g.gx_gdscr = readState32(gpucc, kGpuccGxGdscrOffset);
    g.gfx3d_cmd_rcgr = readState32(gpucc, kGpuccGfx3dCmdRcgrOffset);
    g.gfx3d_cbcr = readState32(gpucc, kGpuccGfx3dCbcrOffset);
    g.valid = true;
    return g;
}

struct SpinOutcome {
    uint64_t elapsed_us;
    bool reached;
    bool frozen;
    bool overshoot;
};

// Bounded short spin using mach_absolute_time (interrupts and preemption
// remain enabled).  No IODelay/IOPause here: IODelay(5) was measured at
// ~20086 us on this kernel.  If time does not advance or the spin is
// preempted beyond the phase limit, the caller must take the safe path.
static inline SpinOutcome spinForUs(uint32_t target_us, uint32_t max_iters,
                                    uint64_t phase_max_us)
{
    const uint64_t start = mach_absolute_time();
    uint64_t last = start;
    bool advanced = false;
    for (uint32_t i = 0U; i < max_iters; ++i) {
        const uint64_t now = mach_absolute_time();
        if (now != last) advanced = true;
        last = now;
        if (ticksUs(now - start) >= target_us) break;
        __asm__ volatile("yield" ::: "memory");
    }
    SpinOutcome o;
    o.elapsed_us = ticksUs(last - start);
    o.reached = o.elapsed_us >= target_us;
    o.frozen = !advanced && target_us != 0U;
    o.overshoot = o.elapsed_us > phase_max_us;
    return o;
}

static inline void setFirstErr(Summary &s, const char *reason)
{
    if (s.first_error == nullptr || strcmp(s.first_error, "none") == 0) {
        s.first_error = reason;
    }
}

static inline void readGccSample(uintptr_t gcc, const a2a2::ResourcePlan &res,
                                 Sample &out, uint32_t &reads)
{
    memset(&out, 0, sizeof(out));
    out.bimc_gfx = readState32(gcc, res.bimc_gfx_offset);
    out.gpu_bimc_gfx = readState32(gcc, res.gpu_bimc_gfx_offset);
    out.gpu_cfg_ahb = readState32(gcc, res.gpu_cfg_ahb_offset);
    reads += 3U;
}

static inline void readGpuccGated(uintptr_t gpucc, const a2a2::ResourcePlan &res,
                                  Sample &out, uint32_t &reads)
{
    if (gpucc == 0U) return;
    if (branchClockState(out.gpu_cfg_ahb) != ClockState::On) return;
    out.gpucc_read = true;
    out.cxo_cbcr = readState32(gpucc, res.cxo_cbcr_offset);
    ++reads;
    if (branchClockState(out.cxo_cbcr) != ClockState::On) return;
    if (branchClockState(out.gpu_bimc_gfx) != ClockState::On) return;
    out.cx_gdscr = readState32(gpucc, res.cx_gdscr_offset);
    out.cx_hw_ctrl = readState32(gpucc, res.cx_hw_ctrl_offset);
    reads += 2U;
    out.cx_read = true;
}

static inline void logSampleA3(const char *stage, const Sample &s)
{
    IOLog("CB-GA2B %s clocks b=%08x(%s) gb=%08x(%s)\n",
          stage,
          s.bimc_gfx, clockStateName(branchClockState(s.bimc_gfx)),
          s.gpu_bimc_gfx, clockStateName(branchClockState(s.gpu_bimc_gfx)));
    IOLog("CB-GA2B %s clocks ahb=%08x(%s)\n",
          stage, s.gpu_cfg_ahb, clockStateName(branchClockState(s.gpu_cfg_ahb)));
    IOLog("CB-GA2B %s gpucc cxo=%08x(%s) cx=%08x cxhw=%08x cxr=%u\n",
          stage, s.cxo_cbcr, clockStateName(branchClockState(s.cxo_cbcr)),
          s.cx_gdscr, s.cx_hw_ctrl, s.cx_read ? 1U : 0U);
}

static inline void finishA3(const Summary &sum, const CxRequestMachine &cx,
                            const char *blocker, const char *cx_result,
                            const char *retained, uint64_t total_us)
{
    const uint32_t total_writes = sum.writes + cx.writes;
    IOLog("CB-GA2B summary result=%s blocker=%s\n",
          sum.writes > 0U ? "tested" : "observed", blocker);
    IOLog("CB-GA2B summary cx=%s retained=%s\n", cx_result, retained);
    IOLog("CB-GA2B summary before b=%08x gb=%08x ahb=%08x cxo=%08x cx=%08x hw=%08x\n",
          sum.before.bimc_gfx, sum.before.gpu_bimc_gfx, sum.before.gpu_cfg_ahb,
          sum.before.cxo_cbcr, sum.before.cx_gdscr, sum.before.cx_hw_ctrl);
    IOLog("CB-GA2B summary during b=%08x gb=%08x ahb=%08x cxo=%08x cx=%08x hw=%08x\n",
          sum.during.bimc_gfx, sum.during.gpu_bimc_gfx, sum.during.gpu_cfg_ahb,
          sum.during.cxo_cbcr, sum.during.cx_gdscr, sum.during.cx_hw_ctrl);
    IOLog("CB-GA2B summary after b=%08x gb=%08x ahb=%08x cxo=%08x cx=%08x hw=%08x\n",
          sum.after.bimc_gfx, sum.after.gpu_bimc_gfx, sum.after.gpu_cfg_ahb,
          sum.after.cxo_cbcr, sum.after.cx_gdscr, sum.after.cx_hw_ctrl);
    IOLog("CB-GA2B summary writes b=%u c=%u t=%u reads=%u en_p=%u rel_p=%u fb_p=%u\n",
          sum.writes, cx.writes, total_writes, sum.reads,
          sum.enable_polls, sum.release_polls, cx.feedback_polls);
    IOLog("CB-GA2B summary time en=%llu rel=%llu total=%llu late=%u rel_late=%u\n",
          (unsigned long long)sum.enable_elapsed_us,
          (unsigned long long)sum.release_elapsed_us,
          (unsigned long long)total_us,
          sum.enable_late_on ? 1U : 0U, sum.release_late ? 1U : 0U);
    IOLog("CB-GA2B summary state wd=%s first=%s cxe=%s\n",
          cxWithdrawStateName(cx.withdraw_state),
          sum.first_error == nullptr ? "none" : sum.first_error,
          cxReqFirstError(cx));
    IOLog("CB-GA2B stage=done result=%s cx=%s\n",
          sum.writes > 0U ? "tested" : "observed", cx_result);
    IOLog("CB-GA2B done retained=%s writes=%u\n", retained, total_writes);
    IOLog("CB-GA2B done reads=%u elapsed_us=%llu\n",
          sum.reads, (unsigned long long)total_us);
    IOLog("CB-GA2B done first_error=%s\n",
          sum.first_error == nullptr ? "none" : sum.first_error);
}

static inline void finishSkipA3(const char *stage, const char *reason, uint32_t reads)
{
    IOLog("CB-GA2B stage=%s result=skip reason=%s\n", stage, reason);
    IOLog("CB-GA2B stage=done result=skip reason=%s\n", reason);
    IOLog("CB-GA2B done reads=%u writes=0 recovery=not-needed\n", reads);
    IOLog("CB-GA2B done first_error=%s\n", reason);
}

static inline void runGpuA2BOnce(void)
{
    uint32_t requested = 0U;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2b", &requested, sizeof(requested)) != 0;
    if (!requested_present || requested != 1U) return;

    static OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA2B stage=gate source=bootarg arg=1 mode=cx-gx-readonly result=open\n");

    uint32_t w1 = 0U, a1 = 0U, a2a = 0U, a2a1 = 0U, a2a2 = 0U, a2a3 = 0U;
    const bool w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    const bool a1_present = PE_parse_boot_argn("cb-gpu-a1", &a1, sizeof(a1)) != 0;
    const bool a2a_present = PE_parse_boot_argn("cb-gpu-a2a", &a2a, sizeof(a2a)) != 0;
    const bool a2a1_present = PE_parse_boot_argn("cb-gpu-a2a1", &a2a1, sizeof(a2a1)) != 0;
    const bool a2a2_present = PE_parse_boot_argn("cb-gpu-a2a2", &a2a2, sizeof(a2a2)) != 0;
    const bool a2a3_present = PE_parse_boot_argn("cb-gpu-a2a3", &a2a3, sizeof(a2a3)) != 0;
    const GateDecision gate = a2bGate(
        requested_present, requested, w1_present, w1, a1_present, a1,
        a2a_present, a2a, a2a1_present, a2a1, a2a2_present, a2a2,
        a2a3_present, a2a3);
    if (gate != GateDecision::Enabled) {
        IOLog("CB-GA2B stage=gate source=conflict result=skip reason=%s\n",
              gateDecisionReason(gate));
        finishSkipA3("gate", gateDecisionReason(gate), 0U);
        return;
    }

    IORegistryEntry *log_node = IORegistryEntry::fromPath(
        "/chosen/unixnu-log", gIODTPlane);
    const PropBytes debug = readProperty(log_node, "debug");
    const PropBytes sinks = readProperty(log_node, "sinks");
    const PropBytes serial = readProperty(log_node, "serial");
    const LogPolicy policy = parseExactDebugLogPolicy(
        log_node != nullptr, debug.bytes, debug.length,
        sinks.bytes, sinks.length, serial.bytes, serial.length);
    if (log_node != nullptr) log_node->release();
    if (policy.state != LogPolicyState::Enabled) {
        IOLog("CB-GA2B stage=gate source=log-policy reason=%s result=skip\n",
              logPolicyReason(policy.state));
        finishSkipA3("gate", logPolicyReason(policy.state), 0U);
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropBytes board_id = readProperty(root, "unixnu,board-id");
    const PropBytes compatible = readProperty(root, "compatible");
    const bool board_ok = boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    if (!board_ok) {
        finishSkipA3("board", "wrong-board", 0U);
        return;
    }
    IOLog("CB-GA2B stage=board source=adt id=oneplus,cheeseburger result=ok\n");

    const a2a2::ResourcePlan &res = a2a2::kPinnedResourcePlan;
    if (!a2a2::pinnedResourcePlanValid(res)) {
        finishSkipA3("resource", "resource-plan-invalid", 0U);
        return;
    }
    IOLog("CB-GA2B stage=resource source=20g81-vendor-dtb+lineage-9932c9e3 result=ok\n");
    IOLog("CB-GA2B resource gcc=%x+%x gpucc=%x+%x\n",
          static_cast<unsigned>(res.gcc_base), static_cast<unsigned>(res.gcc_bytes),
          static_cast<unsigned>(res.gpucc_base), static_cast<unsigned>(res.gpucc_bytes));
    IOLog("CB-GA2B resource bimc_off=%x cx=%x cxhw=%x\n",
          res.bimc_gfx_offset, res.cx_gdscr_offset, res.cx_hw_ctrl_offset);
    IOLog("CB-GA2B limits en_max=%u en_us=%llu fb_max=%u fb_us=%llu cx_settle=%u\n",
          res.max_enable_polls, (unsigned long long)res.enable_deadline_us,
          res.max_cx_feedback_polls, (unsigned long long)res.cx_feedback_deadline_us,
          res.cx_withdraw_settle_us);

    IOMemoryMap *gcc_map = mapWindow(res.gcc_base, res.gcc_bytes, false);
    IOMemoryMap *gpucc_map = mapWindow(res.gpucc_base, res.gpucc_bytes, false);
    if (gcc_map == nullptr || gpucc_map == nullptr) {
        if (gpucc_map != nullptr) gpucc_map->release();
        if (gcc_map != nullptr) gcc_map->release();
        finishSkipA3("mmio", "map-failed", 0U);
        return;
    }
    const uintptr_t gcc = static_cast<uintptr_t>(gcc_map->getVirtualAddress());
    const uintptr_t gpucc = static_cast<uintptr_t>(gpucc_map->getVirtualAddress());

    const uint64_t t0 = mach_absolute_time();
    Summary sum;
    memset(&sum, 0, sizeof(sum));
    sum.recovery = "not-needed";
    sum.first_error = "none";
    CxRequestMachine cx;
    memset(&cx, 0, sizeof(cx));
    cx.withdraw_state = CxWithdrawState::NotRequested;
    cx.recovery = "not-needed";

    const char *blocker = "none";
    const char *retained = "none";
    uint64_t total_us = 0;

    // ---- before ----
    readGccSample(gcc, res, sum.before, sum.reads);
    readGpuccGated(gpucc, res, sum.before, sum.reads);
    GxSample gx_pre;
    memset(&gx_pre, 0, sizeof(gx_pre));
    if (sum.before.gpucc_read) {
        gx_pre = readGxSample(gpucc);
        sum.reads += 3U;
    }
    logSampleA3("before", sum.before);

    const a2a2::BaselineClass base = a2a2::classifyBaseline(sum.before.bimc_gfx);
    if (base != a2a2::BaselineClass::Off) {
        blocker = base == a2a2::BaselineClass::AlreadyHeld ? "already-held" :
                  (base == a2a2::BaselineClass::ConflictOn ? "baseline-conflict-on" :
                                                       "baseline-unknown");
        setFirstErr(sum, blocker);
        total_us = elapsedUs(t0);
        finishA3(sum, cx, blocker, "not-requested", retained, total_us);
        gpucc_map->release();
        gcc_map->release();
        return;
    }

    // ---- hold BIMC_GFX ----
    const uint32_t recheck = readState32(gcc, res.bimc_gfx_offset);
    ++sum.reads;
    if (recheck != sum.before.bimc_gfx) {
        blocker = "concurrent-change-before-enable";
        setFirstErr(sum, blocker);
        total_us = elapsedUs(t0);
        finishA3(sum, cx, blocker, "not-requested", retained, total_us);
        gpucc_map->release();
        gcc_map->release();
        return;
    }

    const uint32_t enable_value = a2a2::enableWriteValue(recheck);
    const uint64_t t_hold = mach_absolute_time();
    writeState32(gcc, res.bimc_gfx_offset, enable_value);
    sum.writes = 1U;
    sum.own_clock_opened = true;

    uint32_t epolls = 0U;
    uint32_t eraw = recheck;
    a2a2::EnableObs eobs = a2a2::EnableObs::StillHalted;
    bool timer_failed = false;
    for (;;) {
        if (epolls == 0U) sum.enable_delay_start_us = elapsedUs(t_hold);
        const uint32_t wait_us = epolls == 0U ? res.enable_pre_delay_us : res.poll_delay_us;
        const SpinOutcome sp = spinForUs(
            wait_us, epolls == 0U ? kSpinMaxItersPreDelay : kSpinMaxItersShort,
            res.enable_deadline_us);
        if (epolls == 0U) sum.enable_delay_end_us = elapsedUs(t_hold);
        if (!sp.reached) {
            setFirstErr(sum, sp.frozen ? "timer-frozen" :
                              (sp.overshoot ? "spin-overshoot" : "spin-short"));
            timer_failed = true;
            break;
        }
        eraw = readState32(gcc, res.bimc_gfx_offset);
        ++sum.reads;
        ++epolls;
        if (epolls == 1U) sum.enable_first_read_us = elapsedUs(t_hold);
        eobs = a2a2::classifyEnableObservation(eraw);
        const uint64_t eus = elapsedUs(t_hold);
        if (eobs == a2a2::EnableObs::On) {
            if (eus > res.enable_deadline_us) {
                sum.enable_late_on = true;
                setFirstErr(sum, "enable-late-on");
            }
            break;
        }
        if (eobs != a2a2::EnableObs::StillHalted) break;
        if (epolls >= res.max_enable_polls) { setFirstErr(sum, "enable-timeout"); break; }
        if (eus > res.enable_deadline_us) { setFirstErr(sum, "enable-timeout"); break; }
    }
    sum.enable_polls = epolls;
    sum.enable_elapsed_us = elapsedUs(t_hold);
    sum.enable_raw = eraw;
    if (!timer_failed) {
        if (eobs == a2a2::EnableObs::StillHalted) setFirstErr(sum, "enable-timeout");
        else if (eobs == a2a2::EnableObs::Lost) setFirstErr(sum, "enable-bit-lost");
        else if (eobs == a2a2::EnableObs::Invalid) setFirstErr(sum, "enable-poll-invalid");
    }
    if (strcmp(sum.first_error, "none") != 0) blocker = sum.first_error;

    int cx_attempt = 0;   // 0 = not attempted, 1 = attempted
    GxSample gx_on;
    memset(&gx_on, 0, sizeof(gx_on));
    bool gx_probed = false;
    uint64_t hold_before_cx_us = 0U;
    uint64_t cx_fb_us = 0U;
    uint64_t cx_settle_us = 0U;
    if (strcmp(sum.first_error, "none") == 0 && !sum.enable_late_on) {
        // ---- during ----
        readGccSample(gcc, res, sum.during, sum.reads);
        readGpuccGated(gpucc, res, sum.during, sum.reads);

        const PrereqResult adm = evaluateCxWriteAdmission(sum);
        if (!adm.ready) {
            blocker = adm.first_blocker;
        } else {
            // Current-time hold check (not the old enable poll elapsed) and
            // immediate control-ownership re-check before any CX write.
            hold_before_cx_us = elapsedUs(t_hold);
            if (hold_before_cx_us > res.enable_deadline_us) {
                blocker = "hold-late-before-cx-write";
            } else {
                const uint32_t own_raw = readState32(gcc, res.bimc_gfx_offset);
                ++sum.reads;
                const uint32_t gdscr_re = readState32(gpucc, res.cx_gdscr_offset);
                const uint32_t hw_re = readState32(gpucc, res.cx_hw_ctrl_offset);
                sum.reads += 2U;
                if (branchClockState(own_raw) != ClockState::On) {
                    blocker = "hold-lost-before-cx-write";
                } else if (gdscr_re != sum.during.cx_gdscr ||
                           hw_re != sum.during.cx_hw_ctrl) {
                    blocker = "cx-concurrent-change-before-write";
                } else {
                    CxReqAction act = cxReqBegin(cx, sum);
                    if (act != CxReqAction::WriteRequest) {
                        blocker = cxReqFirstError(cx);
                    } else {
                        cx_attempt = 1;
                        const uint32_t cx_req = cxRequestValue(gdscr_re);
                        const uint64_t t_cx = mach_absolute_time();  // before the write
                        writeState32(gpucc, res.cx_gdscr_offset, cx_req);
                        act = cxReqRequestWritten(cx, cx_req);
                        uint32_t fraw = 0U;
                        bool fb_timer_failed = false;
                        for (;;) {
                            const SpinOutcome fsp = spinForUs(
                                res.poll_delay_us, kSpinMaxItersShort,
                                res.cx_feedback_deadline_us);
                            if (!fsp.reached) {
                                fb_timer_failed = true;
                                blocker = fsp.frozen ? "cx-timer-frozen"
                                          : (fsp.overshoot ? "cx-spin-overshoot"
                                                           : "cx-spin-short");
                                break;
                            }
                            fraw = readState32(gpucc, res.cx_hw_ctrl_offset);
                            ++sum.reads;
                            const uint64_t fus = elapsedUs(t_cx);
                            cx_fb_us = fus;
                            act = cxReqFeedbackObserved(cx, fraw, fus);
                            if (act != CxReqAction::PollFeedback) break;
                        }
                        if (!fb_timer_failed) {
                            cx_fb_us = elapsedUs(t_cx);
                            // Read-only GX/GFX3D sample only while the CX
                            // feedback bit is ON and the transaction is on
                            // time and error-free.  Never a write permit.
                            if (cx.feedback_valid &&
                                (cx.feedback_raw & kCxPwrOnMask) != 0U &&
                                cx.first_error == nullptr && !cx.late_on) {
                                gx_on = readGxSample(gpucc);
                                sum.reads += 3U;
                                gx_probed = true;
                            }
                            // withdraw check (fresh GDSCR read)
                            const uint32_t gdscr_w = readState32(gpucc, res.cx_gdscr_offset);
                            ++sum.reads;
                            act = cxReqWithdrawObserved(cx, gdscr_w);
                            if (act == CxReqAction::WriteWithdraw) {
                                const uint32_t cx_wd = cxWithdrawValue(gdscr_w);
                                writeState32(gpucc, res.cx_gdscr_offset, cx_wd);
                                act = cxReqWithdrawWritten(cx, cx_wd);
                            }
                            if (act == CxReqAction::ReadAfterSettle) {
                                const SpinOutcome ssp = spinForUs(
                                    res.cx_withdraw_settle_us, kSpinMaxItersSettle,
                                    kSpinSettleMaxUs);
                                cx_settle_us = ssp.elapsed_us;
                                if (!ssp.reached || ssp.frozen || ssp.overshoot) {
                                    // Insufficient settle: never claim Confirmed.
                                    cx.withdraw_state = CxWithdrawState::Uncertain;
                                    blocker = ssp.frozen ? "cx-settle-timer-frozen" :
                                              (ssp.overshoot ? "cx-settle-overshoot"
                                                             : "cx-settle-wait-short");
                                } else {
                                    const uint32_t gdscr_s =
                                        readState32(gpucc, res.cx_gdscr_offset);
                                    const uint32_t hw_s =
                                        readState32(gpucc, res.cx_hw_ctrl_offset);
                                    sum.reads += 2U;
                                    (void)cxReqSettled(cx, gdscr_s, hw_s);
                                }
                            }
                            if (cx.withdraw_state != CxWithdrawState::Confirmed &&
                                strcmp(blocker, "none") == 0) {
                                blocker = cxReqFirstError(cx);
                            }
                        }
                    }
                }
            }
        }
    }

    // ---- release BIMC_GFX only when the CX model allows it ----
    if (cxReqClockReleaseAllowed(cx)) {
        const uint32_t rel_read = readState32(gcc, res.bimc_gfx_offset);
        ++sum.reads;
        sum.release_read_raw = rel_read;
        if (rel_read == 0xffffffffU) {
            setFirstErr(sum, "release-read-invalid");
            sum.recovery = "uncertain-invalid";
        } else if ((rel_read & 1U) == 0U) {
            const a2a2::ReleaseObs robs0 = a2a2::classifyReleaseObservation(rel_read);
            sum.recovery = a2a2::releaseRecoveryName(robs0);
            if (robs0 == a2a2::ReleaseObs::Invalid) setFirstErr(sum, "release-read-unknown");
        } else {
            const uint32_t rel_value = a2a2::releaseWriteValue(rel_read);
            sum.release_write_value = rel_value;
            const uint64_t t_rel = mach_absolute_time();   // before the write
            writeState32(gcc, res.bimc_gfx_offset, rel_value);
            ++sum.writes;
            sum.own_clock_opened = false;
            uint32_t rpolls = 0U;
            uint32_t rraw = rel_value;
            a2a2::ReleaseObs robs = a2a2::ReleaseObs::StillOn;
            for (;;) {
                const SpinOutcome rsp = spinForUs(res.poll_delay_us, kSpinMaxItersShort,
                                                  res.release_deadline_us);
                if (!rsp.reached) {
                    setFirstErr(sum, rsp.frozen ? "release-timer-frozen" : "release-spin-short");
                    // Still read once to classify the actual release state.
                }
                rraw = readState32(gcc, res.bimc_gfx_offset);
                ++sum.reads;
                ++rpolls;
                robs = a2a2::classifyReleaseObservation(rraw);
                if (robs != a2a2::ReleaseObs::StillOn) break;
                if (!rsp.reached) break;
                if (rpolls >= res.max_release_polls) break;
                if (elapsedUs(t_rel) > res.release_deadline_us) break;
            }
            sum.release_polls = rpolls;
            sum.release_elapsed_us = elapsedUs(t_rel);
            sum.release_poll_raw = rraw;
            sum.release_late = sum.release_elapsed_us > res.release_deadline_us;
            sum.recovery = a2a2::releaseRecoveryName(robs);
            if (robs == a2a2::ReleaseObs::NotStuck) setFirstErr(sum, "release-write-not-stuck");
            else if (robs == a2a2::ReleaseObs::Invalid) setFirstErr(sum, "release-poll-invalid");
        }
    } else {
        // Retain our BIMC_GFX hold: withdrawal is uncertain/conflicted.
        retained = retainedResources(cx);
    }

    // ---- after ----
    readGccSample(gcc, res, sum.after, sum.reads);
    readGpuccGated(gpucc, res, sum.after, sum.reads);
    GxSample gx_post;
    memset(&gx_post, 0, sizeof(gx_post));
    if (sum.after.gpucc_read) {
        gx_post = readGxSample(gpucc);
        sum.reads += 3U;
    }
    logSampleA3("after", sum.after);

    total_us = elapsedUs(t0);

    // ---- deferred logging of the hold (clock already released or retained) ----
    IOLog("CB-GA2B stage=enable-write reg=bimc_gfx before=%08x write=%08x writes=1 result=ok\n",
          recheck, enable_value);
    IOLog("CB-GA2B enable-poll raw=%08x polls=%u late=%u res=%s\n",
          sum.enable_raw, sum.enable_polls, sum.enable_late_on ? 1U : 0U,
          sum.enable_late_on ? "late-on" :
              (a2a2::classifyEnableObservation(sum.enable_raw) == a2a2::EnableObs::On ? "on" : "not-on"));
    IOLog("CB-GA2B enable-poll state=%s elapsed_us=%llu\n",
          a2a2::enableObsName(a2a2::classifyEnableObservation(sum.enable_raw)),
          (unsigned long long)sum.enable_elapsed_us);
    IOLog("CB-GA2B enable-wait d0=%llu d1=%llu first=%llu\n",
          (unsigned long long)sum.enable_delay_start_us,
          (unsigned long long)sum.enable_delay_end_us,
          (unsigned long long)sum.enable_first_read_us);
    if (sum.during.cx_read) logSampleA3("during", sum.during);
    if (cx_attempt) {
        IOLog("CB-GA2B cxreq wr_bit0=0 cx_writes=%u wd=%s fb_polls=%u\n",
              cx.writes, cxWithdrawStateName(cx.withdraw_state), cx.feedback_polls);
        IOLog("CB-GA2B cxreq fb_valid=%u on_hw=%08x first_error=%s\n",
              cx.feedback_valid ? 1U : 0U, cx.feedback_raw, cxReqFirstError(cx));
    }
    if (cx.withdraw_state == CxWithdrawState::Confirmed) {
        IOLog("CB-GA2B cxwithdraw cx_writes=%u pre_gdscr=%08x wr=%08x\n",
              cx.writes, cx.withdraw_read_raw, cx.withdraw_write_value);
        IOLog("CB-GA2B cxwithdraw settle_raw=%08x settle_hw=%08x rec=%s\n",
              cx.settle_raw, cx.settle_hw_raw,
              cx.recovery == nullptr ? "not-needed" : cx.recovery);
    } else if (cx.withdraw_state == CxWithdrawState::Uncertain) {
        IOLog("CB-GA2B cxwithdraw result=uncertain retained=cx-domain wd=%s\n",
              cxWithdrawStateName(cx.withdraw_state));
        IOLog("CB-GA2B cxwithdraw first_error=%s\n", cxReqFirstError(cx));
    }
    if (sum.release_read_raw != 0U) {
        IOLog("CB-GA2B release-write before=%08x write=%08x writes=%u\n",
              sum.release_read_raw, sum.release_write_value, sum.writes);
    }
    if (sum.release_polls > 0U) {
        IOLog("CB-GA2B release-poll raw=%08x state=%s polls=%u elapsed_us=%llu\n",
              sum.release_poll_raw,
              a2a2::releaseRecoveryName(a2a2::classifyReleaseObservation(sum.release_poll_raw)),
              sum.release_polls, (unsigned long long)sum.release_elapsed_us);
        IOLog("CB-GA2B release recovery=%s\n", sum.recovery);
    }

    if (strcmp(blocker, "none") == 0 && sum.first_error != nullptr &&
        strcmp(sum.first_error, "none") != 0) {
        blocker = sum.first_error;
    }
    if (strcmp(blocker, "none") == 0 && strcmp(cxReqFirstError(cx), "none") != 0) {
        blocker = cxReqFirstError(cx);
    }
    IOLog("CB-GA2B stage=result blocker=%s cx_first_error=%s\n",
          blocker, cxReqFirstError(cx));
    IOLog("CB-GA2B result pre_hw=%08x on_hw=%08x on_hw_valid=%u\n",
          sum.during.cx_read ? sum.during.cx_hw_ctrl : sum.before.cx_hw_ctrl,
          cx.feedback_raw, cx.feedback_valid ? 1U : 0U);
    IOLog("CB-GA2B result withdraw_pre=%08x withdraw_write=%08x settle_hw=%08x\n",
          cx.withdraw_read_raw, cx.withdraw_write_value, cx.settle_hw_raw);
    IOLog("CB-GA2B result bimc_writes=%u cx_writes=%u withdraw=%s retained=%s\n",
          sum.writes, cx.writes, cxWithdrawStateName(cx.withdraw_state), retained);
    IOLog("CB-GA2B result late_on=%u release_late=%u\n",
          sum.enable_late_on ? 1U : 0U, sum.release_late ? 1U : 0U);
    IOLog("CB-GA2B timing hold_us=%llu enable_us=%llu cx_fb_us=%llu\n",
          (unsigned long long)(hold_before_cx_us != 0U ? hold_before_cx_us
                                                       : sum.enable_elapsed_us),
          (unsigned long long)sum.enable_elapsed_us, (unsigned long long)cx_fb_us);
    IOLog("CB-GA2B timing cx_settle_us=%llu release_us=%llu total_us=%llu\n",
          (unsigned long long)cx_settle_us,
          (unsigned long long)sum.release_elapsed_us,
          (unsigned long long)total_us);

    const char *gx_blocker = gx_probed ? gxFirstBlocker(gx_on) : "gx-read-not-performed";
    if (gx_pre.valid) {
        IOLog("CB-GA2B gxpre v=1 gdscr=%08x(%s) rcgr=%08x cbcr=%08x(%s)\n",
              gx_pre.gx_gdscr, gxSampleStateName(gx_pre), gx_pre.gfx3d_cmd_rcgr,
              gx_pre.gfx3d_cbcr, gxSampleClockName(gx_pre));
    } else {
        IOLog("CB-GA2B gxpre v=0 result=not-read\n");
    }
    if (gx_on.valid) {
        IOLog("CB-GA2B gxon v=1 gdscr=%08x(%s) rcgr=%08x cbcr=%08x(%s)\n",
              gx_on.gx_gdscr, gxSampleStateName(gx_on), gx_on.gfx3d_cmd_rcgr,
              gx_on.gfx3d_cbcr, gxSampleClockName(gx_on));
    } else {
        IOLog("CB-GA2B gxon v=0 result=not-read\n");
    }
    if (gx_post.valid) {
        IOLog("CB-GA2B gxpost v=1 gdscr=%08x(%s) rcgr=%08x cbcr=%08x(%s)\n",
              gx_post.gx_gdscr, gxSampleStateName(gx_post), gx_post.gfx3d_cmd_rcgr,
              gx_post.gfx3d_cbcr, gxSampleClockName(gx_post));
    } else {
        IOLog("CB-GA2B gxpost v=0 result=not-read\n");
    }
    IOLog("CB-GA2B gxresult probed=%u blocker=%s code=%s\n",
          gx_probed ? 1U : 0U, gx_blocker, gxBlockerCode(gx_blocker));
    const char *cx_result = cxOutcomeName(cx);
    finishA3(sum, cx, blocker, cx_result, retained, total_us);
    gpucc_map->release();
    gcc_map->release();
}

}  // namespace cheeseburger_gpu_a2b_io