// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2a.2: one-transaction CX prerequisite sample while briefly holding
// gcc_bimc_gfx_clk.  Default off; runs only with cb-gpu-a2a2=1, the exact
// debug log policy, the cheeseburger ADT identity and the pinned PVT1 plan.
//
// The only MMIO write in this version is GCC + 0x00046040 (gcc_bimc_gfx_clk
// CBCR bit 0: set for our own hold and cleared again from a fresh read).
// GPUCC and CX GDSCR / hw_ctrl are READ ONLY here; no CX write path exists in
// this adapter.
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA2A2Core.h"

namespace cheeseburger_gpu_a2a2_io {

using namespace cheeseburger_gpu_a2a2;

struct PropertyBytes {
    const uint8_t *bytes;
    size_t length;
};

static inline PropertyBytes readProperty(IORegistryEntry *entry, const char *key)
{
    PropertyBytes result = {nullptr, 0U};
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

static inline void setFirst(Summary &s, const char *reason)
{
    if (s.first_error == nullptr || strcmp(s.first_error, "none") == 0) {
        s.first_error = reason;
    }
}

static inline void readGccSample(uintptr_t gcc, const ResourcePlan &res, Sample &out,
                                 uint32_t &reads)
{
    memset(&out, 0, sizeof(out));
    out.bimc_gfx = readState32(gcc, res.bimc_gfx_offset);
    out.gpu_bimc_gfx = readState32(gcc, res.gpu_bimc_gfx_offset);
    out.gpu_cfg_ahb = readState32(gcc, res.gpu_cfg_ahb_offset);
    reads += 3U;
}

static inline void readGpuccGated(uintptr_t gpucc, const ResourcePlan &res, Sample &out,
                                  uint32_t &reads)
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

static inline void logSample(const char *stage, const Sample &s)
{
    IOLog("CB-GA22 stage=%s bimc_gfx=%08x(%s) gpu_bimc_gfx=%08x(%s) "
          "gpu_cfg_ahb=%08x(%s) gpucc_read=%u cxo=%08x(%s) "
          "cx_gdscr=%08x(%s) cx_hw_ctrl=%08x cx_read=%u\n",
          stage,
          s.bimc_gfx, clockStateName(branchClockState(s.bimc_gfx)),
          s.gpu_bimc_gfx, clockStateName(branchClockState(s.gpu_bimc_gfx)),
          s.gpu_cfg_ahb, clockStateName(branchClockState(s.gpu_cfg_ahb)),
          s.gpucc_read ? 1U : 0U,
          s.cxo_cbcr, clockStateName(branchClockState(s.cxo_cbcr)),
          s.cx_gdscr, cxStateName(decodeCxGdsc({s.cx_gdscr, s.cx_hw_ctrl})),
          s.cx_hw_ctrl, s.cx_read ? 1U : 0U);
}

static inline void logSummary(const Summary &s, const char *result)
{
    IOLog("CB-GA22 stage=summary result=%s "
          "before[bimc=%08x gpu_bimc=%08x ahb=%08x cxo=%08x cx=%08x cxhw=%08x cxread=%u] "
          "during[bimc=%08x gpu_bimc=%08x ahb=%08x cxo=%08x cx=%08x cxhw=%08x cxread=%u] "
          "after[bimc=%08x gpu_bimc=%08x ahb=%08x cxo=%08x cx=%08x cxhw=%08x cxread=%u] "
          "enable_polls=%u release_polls=%u writes=%u reads=%u "
          "enable_us=%llu release_us=%llu elapsed_us=%llu recovery=%s first_error=%s\n",
          result,
          s.before.bimc_gfx, s.before.gpu_bimc_gfx, s.before.gpu_cfg_ahb,
          s.before.cxo_cbcr, s.before.cx_gdscr, s.before.cx_hw_ctrl,
          s.before.cx_read ? 1U : 0U,
          s.during.bimc_gfx, s.during.gpu_bimc_gfx, s.during.gpu_cfg_ahb,
          s.during.cxo_cbcr, s.during.cx_gdscr, s.during.cx_hw_ctrl,
          s.during.cx_read ? 1U : 0U,
          s.after.bimc_gfx, s.after.gpu_bimc_gfx, s.after.gpu_cfg_ahb,
          s.after.cxo_cbcr, s.after.cx_gdscr, s.after.cx_hw_ctrl,
          s.after.cx_read ? 1U : 0U,
          s.enable_polls, s.release_polls, s.writes, s.reads,
          (unsigned long long)s.enable_elapsed_us,
          (unsigned long long)s.release_elapsed_us,
          (unsigned long long)s.total_elapsed_us,
          s.recovery == nullptr ? "not-needed" : s.recovery,
          s.first_error == nullptr ? "none" : s.first_error);
}

static inline void finishSkip(const char *stage, const char *reason, uint32_t reads)
{
    IOLog("CB-GA22 stage=%s result=skip reason=%s\n", stage, reason);
    IOLog("CB-GA22 stage=done result=skip reason=%s mmio_reads=%u writes=0 "
          "recovery=not-needed first_error=%s\n", reason, reads, reason);
}

static inline void runGpuA2A2Once(void)
{
    uint32_t requested = 0U;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2a2", &requested, sizeof(requested)) != 0;
    if (!requested_present || requested != 1U) return;

    static OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA22 stage=gate source=bootarg arg=1 mode=cx-prereq result=open\n");

    uint32_t w1 = 0U;
    const bool w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    uint32_t a1 = 0U;
    const bool a1_present = PE_parse_boot_argn("cb-gpu-a1", &a1, sizeof(a1)) != 0;
    uint32_t a2a = 0U;
    const bool a2a_present = PE_parse_boot_argn("cb-gpu-a2a", &a2a, sizeof(a2a)) != 0;
    uint32_t a2a1 = 0U;
    const bool a2a1_present = PE_parse_boot_argn("cb-gpu-a2a1", &a2a1, sizeof(a2a1)) != 0;
    const GateDecision gate = a2a2Gate(
        requested_present, requested, w1_present, w1, a1_present, a1,
        a2a_present, a2a, a2a1_present, a2a1);
    if (gate != GateDecision::Enabled) {
        IOLog("CB-GA22 stage=gate source=conflict w1=%u a1=%u a2a=%u a2a1=%u "
              "result=skip reason=%s\n",
              w1_present ? w1 : 0U, a1_present ? a1 : 0U,
              a2a_present ? a2a : 0U, a2a1_present ? a2a1 : 0U,
              gateDecisionReason(gate));
        finishSkip("gate", gateDecisionReason(gate), 0U);
        return;
    }

    IORegistryEntry *log_node = IORegistryEntry::fromPath(
        "/chosen/unixnu-log", gIODTPlane);
    const PropertyBytes debug = readProperty(log_node, "debug");
    const PropertyBytes sinks = readProperty(log_node, "sinks");
    const PropertyBytes serial = readProperty(log_node, "serial");
    const LogPolicy policy = parseExactDebugLogPolicy(
        log_node != nullptr, debug.bytes, debug.length,
        sinks.bytes, sinks.length, serial.bytes, serial.length);
    if (log_node != nullptr) log_node->release();
    if (policy.state != LogPolicyState::Enabled) {
        IOLog("CB-GA22 stage=gate source=log-policy reason=%s result=skip\n",
              logPolicyReason(policy.state));
        finishSkip("gate", logPolicyReason(policy.state), 0U);
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropertyBytes board_id = readProperty(root, "unixnu,board-id");
    const PropertyBytes compatible = readProperty(root, "compatible");
    const bool board_ok = boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    if (!board_ok) {
        finishSkip("board", "wrong-board", 0U);
        return;
    }
    IOLog("CB-GA22 stage=board source=adt id=oneplus,cheeseburger result=ok\n");

    const ResourcePlan &res = kPinnedResourcePlan;
    if (!pinnedResourcePlanValid(res)) {
        finishSkip("resource", "resource-plan-invalid", 0U);
        return;
    }
    IOLog("CB-GA22 stage=resource source=20g81-vendor-dtb+lineage-9932c9e3 "
          "gcc=%x+%x gpucc=%x+%x bimc_gfx_off=%x ahb_off=%x gpu_bimc_off=%x "
          "cxo_off=%x cx_gdscr=%x cx_hw_ctrl=%x "
          "enable_max=%u enable_deadline_us=%llu release_max=%u "
          "release_deadline_us=%llu cx_settle_us=%u result=ok\n",
          static_cast<unsigned>(res.gcc_base), static_cast<unsigned>(res.gcc_bytes),
          static_cast<unsigned>(res.gpucc_base), static_cast<unsigned>(res.gpucc_bytes),
          res.bimc_gfx_offset, res.gpu_cfg_ahb_offset, res.gpu_bimc_gfx_offset,
          res.cxo_cbcr_offset, res.cx_gdscr_offset, res.cx_hw_ctrl_offset,
          res.max_enable_polls, (unsigned long long)res.enable_deadline_us,
          res.max_release_polls, (unsigned long long)res.release_deadline_us,
          res.cx_withdraw_settle_us);

    IOMemoryMap *gcc_map = mapWindow(res.gcc_base, res.gcc_bytes, false);
    if (gcc_map == nullptr) {
        finishSkip("mmio", "gcc-map-failed", 0U);
        return;
    }
    const uintptr_t gcc = static_cast<uintptr_t>(gcc_map->getVirtualAddress());

    const uint64_t t0 = mach_absolute_time();
    Summary sum;
    memset(&sum, 0, sizeof(sum));
    sum.recovery = "not-needed";
    sum.first_error = "none";

    IOMemoryMap *gpucc_map = nullptr;
    uintptr_t gpucc = 0;

    // ---- before the hold ----
    readGccSample(gcc, res, sum.before, sum.reads);
    if (branchClockState(sum.before.gpu_cfg_ahb) == ClockState::On) {
        gpucc_map = mapWindow(res.gpucc_base, res.gpucc_bytes, true);
        if (gpucc_map != nullptr) {
            gpucc = static_cast<uintptr_t>(gpucc_map->getVirtualAddress());
            readGpuccGated(gpucc, res, sum.before, sum.reads);
        } else {
            sum.gpucc_map_failed = true;
        }
    }
    logSample("before", sum.before);

    // Baseline must be our own clean off state.  An existing holder (bit 0
    // already set), an on-nibble without bit 0, or any unknown value stops
    // the transaction before any write.
    const BaselineClass base = classifyBaseline(sum.before.bimc_gfx);
    if (base != BaselineClass::Off) {
        const char *reason = base == BaselineClass::AlreadyHeld ? "already-held" :
                             (base == BaselineClass::ConflictOn ? "baseline-conflict-on" :
                                                                  "baseline-unknown");
        setFirst(sum, reason);
        sum.recovery = "not-needed";
        sum.total_elapsed_us = elapsedUs(t0);
        IOLog("CB-GA22 stage=cx-prereq result=blocked first_blocker=%s "
              "evidence=read GCC+0x46040 baseline (bit0/nibble)\n", reason);
        logSummary(sum, "observed");
        IOLog("CB-GA22 stage=done result=observed reason=%s mmio_reads=%u writes=0 "
              "recovery=not-needed first_error=%s elapsed_us=%llu\n",
              reason, sum.reads, reason, (unsigned long long)sum.total_elapsed_us);
        if (gpucc_map != nullptr) gpucc_map->release();
        gcc_map->release();
        return;
    }

    // ---- enable write: re-read immediately before writing ----
    const uint32_t recheck = readState32(gcc, res.bimc_gfx_offset);
    ++sum.reads;
    if (recheck != sum.before.bimc_gfx) {
        IOLog("CB-GA22 stage=enable-recheck reg=bimc_gfx raw=%08x expected=%08x "
              "result=changed\n", recheck, sum.before.bimc_gfx);
        setFirst(sum, "concurrent-change-before-enable");
        sum.recovery = "not-needed";
        sum.total_elapsed_us = elapsedUs(t0);
        IOLog("CB-GA22 stage=cx-prereq result=blocked "
              "first_blocker=concurrent-change-before-enable "
              "evidence=re-read GCC+0x46040 just before the enable write\n");
        logSummary(sum, "observed");
        IOLog("CB-GA22 stage=done result=observed reason=concurrent-change-before-enable "
              "mmio_reads=%u writes=0 recovery=not-needed first_error=concurrent-change-before-enable "
              "elapsed_us=%llu\n",
              sum.reads, (unsigned long long)sum.total_elapsed_us);
        if (gpucc_map != nullptr) gpucc_map->release();
        gcc_map->release();
        return;
    }

    const uint32_t enable_value = enableWriteValue(recheck);
    const uint64_t t_hold = mach_absolute_time();  // reference point: just before the write
    writeState32(gcc, res.bimc_gfx_offset, enable_value);
    sum.writes = 1U;
    sum.own_clock_opened = true;

    // Bounded enable poll.  Deadline first, state second: an ON observation
    // that arrives after the monotonic deadline is "late-on" - a real state
    // reading, not a success - and forces the safe rollback path.  No IOLog
    // is emitted while the clock is held.
    uint32_t epolls = 0U;
    uint32_t eraw = recheck;
    EnableObs eobs = EnableObs::StillHalted;
    for (;;) {
        if (epolls == 0U) sum.enable_delay_start_us = elapsedUs(t_hold);
        IODelay(epolls == 0U ? res.enable_pre_delay_us : res.poll_delay_us);
        if (epolls == 0U) sum.enable_delay_end_us = elapsedUs(t_hold);
        eraw = readState32(gcc, res.bimc_gfx_offset);
        ++sum.reads;
        ++epolls;
        if (epolls == 1U) sum.enable_first_read_us = elapsedUs(t_hold);
        eobs = classifyEnableObservation(eraw);
        const uint64_t eus = elapsedUs(t_hold);
        if (eobs == EnableObs::On) {
            if (eus > res.enable_deadline_us) {
                sum.enable_late_on = true;
                setFirst(sum, "enable-late-on");
            }
            break;
        }
        if (eobs != EnableObs::StillHalted) break;
        if (epolls >= res.max_enable_polls) {
            setFirst(sum, "enable-timeout");
            break;
        }
        if (eus > res.enable_deadline_us) {
            setFirst(sum, "enable-timeout");
            break;
        }
    }
    sum.enable_polls = epolls;
    sum.enable_elapsed_us = elapsedUs(t_hold);
    sum.enable_raw = eraw;
    if (eobs == EnableObs::StillHalted) {
        setFirst(sum, "enable-timeout");
    } else if (eobs == EnableObs::Lost) {
        setFirst(sum, "enable-bit-lost");
    } else if (eobs == EnableObs::Invalid) {
        setFirst(sum, "enable-poll-invalid");
    }

    // ---- during the hold: sample GCC + GPUCC + CX (gated); no logging yet ----
    readGccSample(gcc, res, sum.during, sum.reads);
    if (gpucc_map == nullptr && !sum.gpucc_map_failed &&
        branchClockState(sum.during.gpu_cfg_ahb) == ClockState::On) {
        gpucc_map = mapWindow(res.gpucc_base, res.gpucc_bytes, true);
        if (gpucc_map != nullptr) {
            gpucc = static_cast<uintptr_t>(gpucc_map->getVirtualAddress());
        } else {
            sum.gpucc_map_failed = true;
        }
    }
    readGpuccGated(gpucc, res, sum.during, sum.reads);

    // ---- release: fresh read, clear only our own bit 0 ----
    const uint32_t rel_read = readState32(gcc, res.bimc_gfx_offset);
    ++sum.reads;
    sum.release_read_raw = rel_read;
    if (rel_read == 0xffffffffU) {
        setFirst(sum, "release-read-invalid");
        sum.recovery = "uncertain-invalid";
    } else if ((rel_read & 1U) == 0U) {
        const ReleaseObs robs0 = classifyReleaseObservation(rel_read);
        sum.recovery = releaseRecoveryName(robs0);
        if (robs0 == ReleaseObs::Invalid) setFirst(sum, "release-read-unknown");
    } else {
        const uint32_t rel_value = releaseWriteValue(rel_read);
        sum.release_write_value = rel_value;
        writeState32(gcc, res.bimc_gfx_offset, rel_value);
        ++sum.writes;
        sum.own_clock_opened = false;

        const uint64_t r0 = mach_absolute_time();
        uint32_t rpolls = 0U;
        uint32_t rraw = rel_value;
        ReleaseObs robs = ReleaseObs::StillOn;
        for (;;) {
            IODelay(res.poll_delay_us);
            rraw = readState32(gcc, res.bimc_gfx_offset);
            ++sum.reads;
            ++rpolls;
            robs = classifyReleaseObservation(rraw);
            if (robs != ReleaseObs::StillOn) break;
            if (rpolls >= res.max_release_polls) break;
            if (elapsedUs(r0) > res.release_deadline_us) break;
        }
        sum.release_polls = rpolls;
        sum.release_elapsed_us = elapsedUs(r0);
        sum.release_poll_raw = rraw;
        sum.recovery = releaseRecoveryName(robs);
        if (robs == ReleaseObs::NotStuck) setFirst(sum, "release-write-not-stuck");
        else if (robs == ReleaseObs::Invalid) setFirst(sum, "release-poll-invalid");
    }

    // ---- after the release ----
    readGccSample(gcc, res, sum.after, sum.reads);
    readGpuccGated(gpucc, res, sum.after, sum.reads);

    // ---- deferred logging: everything about the hold is emitted only after
    // the clock has been released again ----
    IOLog("CB-GA22 stage=enable-write reg=bimc_gfx before=%08x write=%08x "
          "writes=1 result=ok\n", recheck, enable_value);
    IOLog("CB-GA22 stage=enable-poll reg=bimc_gfx raw=%08x state=%s polls=%u "
          "elapsed_us=%llu late_on=%u delay_start_us=%llu delay_end_us=%llu "
          "first_read_us=%llu result=%s\n",
          sum.enable_raw, enableObsName(classifyEnableObservation(sum.enable_raw)),
          sum.enable_polls, (unsigned long long)sum.enable_elapsed_us,
          sum.enable_late_on ? 1U : 0U,
          (unsigned long long)sum.enable_delay_start_us,
          (unsigned long long)sum.enable_delay_end_us,
          (unsigned long long)sum.enable_first_read_us,
          sum.enable_late_on ? "late-on" :
              (classifyEnableObservation(sum.enable_raw) == EnableObs::On ? "on" : "not-on"));
    logSample("during", sum.during);
    if (sum.release_read_raw == 0xffffffffU) {
        IOLog("CB-GA22 stage=release-read reg=bimc_gfx raw=%08x result=invalid\n",
              sum.release_read_raw);
    } else if ((sum.release_read_raw & 1U) == 0U) {
        IOLog("CB-GA22 stage=release-read reg=bimc_gfx raw=%08x result=already-clear "
              "recovery=%s\n", sum.release_read_raw, sum.recovery);
    } else {
        IOLog("CB-GA22 stage=release-write reg=bimc_gfx before=%08x write=%08x "
              "writes=%u result=ok\n",
              sum.release_read_raw, sum.release_write_value, sum.writes);
        IOLog("CB-GA22 stage=release-poll reg=bimc_gfx raw=%08x state=%s polls=%u "
              "elapsed_us=%llu recovery=%s\n",
              sum.release_poll_raw,
              releaseRecoveryName(classifyReleaseObservation(sum.release_poll_raw)),
              sum.release_polls, (unsigned long long)sum.release_elapsed_us,
              sum.recovery);
    }
    logSample("after", sum.after);

    sum.total_elapsed_us = elapsedUs(t0);

    const PrereqResult pr = evaluateCxPrereq(sum);
    const char *result = sum.writes == 0U ? "observed" : "tested";
    IOLog("CB-GA22 stage=cx-prereq result=%s first_blocker=%s evidence=%s\n",
          pr.ready ? "ready" : "blocked", pr.first_blocker, pr.evidence);
    logSummary(sum, result);
    IOLog("CB-GA22 stage=done result=%s reason=%s mmio_reads=%u writes=%u "
          "recovery=%s first_error=%s elapsed_us=%llu cx_prereq=%s "
          "first_blocker=%s\n",
          result,
          pr.ready ? "cx-prereq-ready" : pr.first_blocker,
          sum.reads, sum.writes,
          sum.recovery == nullptr ? "not-needed" : sum.recovery,
          sum.first_error == nullptr ? "none" : sum.first_error,
          (unsigned long long)sum.total_elapsed_us,
          pr.ready ? "ready" : "blocked", pr.first_blocker);

    if (gpucc_map != nullptr) gpucc_map->release();
    gcc_map->release();
}

}  // namespace cheeseburger_gpu_a2a2_io