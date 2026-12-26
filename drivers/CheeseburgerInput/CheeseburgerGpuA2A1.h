// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2a.1: bounded, reversible GCC BIMC_GFX branch-clock experiment.
//
// Default off; runs only with cb-gpu-a2a1=1, the exact debug log policy, the
// cheeseburger ADT identity and the pinned PVT1 GCC window.  It never maps or
// touches GPUCC, GFXCC, CX/GX GDSC, GFX3D, CPR, RPM, SMMU, KGSL, Q6, PAS,
// firmware or command submission.  The only MMIO write target is
// GCC+0x00046040 (gcc_bimc_gfx_clk CBCR).
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA2A1Core.h"

namespace cheeseburger_gpu_a2a1_io {

using namespace cheeseburger_gpu_a2a1;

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

// The GCC window is mapped writable only after the gate, log policy, board
// identity and pinned resource plan have all passed.  No other window is ever
// mapped by this diagnostic.
static inline IOMemoryMap *mapGccRwWindow(uint64_t base, uint32_t bytes)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(
        static_cast<IOPhysicalAddress>(base), static_cast<IOPhysicalLength>(bytes));
    if (memory == nullptr) return nullptr;
    IOMemoryMap *mapping = memory->map(kIOMapAnywhere | kIOMapInhibitCache);
    memory->release();
    if (mapping == nullptr || mapping->getVirtualAddress() == 0 ||
        mapping->getLength() < static_cast<IOByteCount>(bytes)) {
        if (mapping != nullptr) mapping->release();
        return nullptr;
    }
    return mapping;
}

static inline uint32_t readGccState32(uintptr_t base, uint32_t offset)
{
    const uint32_t value = *reinterpret_cast<volatile uint32_t *>(base + offset);
    __asm__ volatile("dmb oshld" ::: "memory");
    return value;
}

static inline void writeGccState32(uintptr_t base, uint32_t offset, uint32_t value)
{
    *reinterpret_cast<volatile uint32_t *>(base + offset) = value;
    __asm__ volatile("dmb oshst" ::: "memory");
}

static inline void finishSkip(const char *stage, const char *reason, uint32_t reads)
{
    IOLog("CB-GA21 stage=%s result=skip reason=%s\n", stage, reason);
    IOLog("CB-GA21 stage=done result=skip reason=%s mmio_reads=%u writes=0 "
          "recovery=not-needed first_error=%s\n",
          reason, reads, reason);
}

static inline void runGpuA2A1Once(void)
{
    uint32_t requested = 0U;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2a1", &requested, sizeof(requested)) != 0;
    if (!requested_present || requested != 1U) return;

    static OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA21 stage=gate source=bootarg arg=1 mode=bimc-gfx-bounded result=open\n");

    uint32_t w1 = 0U;
    const bool w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    uint32_t a1 = 0U;
    const bool a1_present = PE_parse_boot_argn("cb-gpu-a1", &a1, sizeof(a1)) != 0;
    uint32_t a2a = 0U;
    const bool a2a_present = PE_parse_boot_argn("cb-gpu-a2a", &a2a, sizeof(a2a)) != 0;
    const GateDecision gate = a2a1Gate(
        requested_present, requested, w1_present, w1, a1_present, a1,
        a2a_present, a2a);
    if (gate != GateDecision::Enabled) {
        IOLog("CB-GA21 stage=gate source=conflict w1=%u a1=%u a2a=%u result=skip reason=%s\n",
              w1_present ? w1 : 0U, a1_present ? a1 : 0U,
              a2a_present ? a2a : 0U, gateDecisionReason(gate));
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
        IOLog("CB-GA21 stage=gate source=log-policy reason=%s result=skip\n",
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
    IOLog("CB-GA21 stage=board source=adt id=oneplus,cheeseburger result=ok\n");

    const ResourcePlan &res = kPinnedResourcePlan;
    if (!pinnedResourcePlanValid(res)) {
        finishSkip("resource", "resource-plan-invalid", 0U);
        return;
    }
    IOLog("CB-GA21 stage=resource source=20g81-vendor-dtb+lineage-9932c9e3 "
          "gcc=%x+%x bimc_gfx_off=%x enable_bit=1 halt_max=%u "
          "pre_delay_us=%u poll_us=%u settle_max=%u result=ok\n",
          static_cast<unsigned>(res.gcc_base), static_cast<unsigned>(res.gcc_bytes),
          res.bimc_gfx_offset, res.max_enable_polls, res.enable_pre_delay_us,
          res.poll_delay_us, res.max_release_polls);
    IOLog("CB-GA21 stage=contract scope=gcc-bimc-gfx-only writes_max=2 "
          "release=clear-own-bit baseline=off-required result=qualified\n");

    IOMemoryMap *gcc_map = mapGccRwWindow(res.gcc_base, res.gcc_bytes);
    if (gcc_map == nullptr) {
        finishSkip("mmio", "gcc-map-failed", 0U);
        return;
    }
    const uintptr_t gcc = static_cast<uintptr_t>(gcc_map->getVirtualAddress());
    IOLog("CB-GA21 stage=mmio source=gcc window=%x+%x result=ok\n",
          static_cast<unsigned>(res.gcc_base), static_cast<unsigned>(res.gcc_bytes));

    Machine m;
    Action action = machineBegin(m);
    while (action != Action::None) {
        switch (action) {
        case Action::ReadBaseline: {
            const uint32_t raw = readGccState32(gcc, res.bimc_gfx_offset);
            action = machineBaselineObserved(m, raw);
            IOLog("CB-GA21 stage=baseline reg=bimc_gfx raw=%08x state=%s result=%s\n",
                  raw, baselineClassName(classifyBaseline(raw)),
                  action == Action::WriteEnable ? "proceed" : "skip");
            break;
        }
        case Action::WriteEnable: {
            const uint32_t value = enableWriteValue(m.baseline_raw);
            writeGccState32(gcc, res.bimc_gfx_offset, value);
            action = machineEnableWritten(m, value);
            IOLog("CB-GA21 stage=enable-write reg=bimc_gfx before=%08x write=%08x "
                  "writes=%u result=ok\n",
                  m.baseline_raw, value, m.writes);
            break;
        }
        case Action::PollEnable: {
            // branch_clk_enable(): no_halt_check_on_disable adds a 5 us delay
            // before the first halt poll; each retry uses udelay(1).
            IODelay(m.enable_polls == 0U ? res.enable_pre_delay_us
                                         : res.poll_delay_us);
            const uint32_t raw = readGccState32(gcc, res.bimc_gfx_offset);
            action = machineEnablePolled(m, raw);
            // No IOLog inside the poll loop: log only the terminating poll so
            // the 5 us + N x 1 us budget is not stretched by serial logging.
            if (action != Action::PollEnable) {
                IOLog("CB-GA21 stage=enable-poll reg=bimc_gfx raw=%08x state=%s "
                      "polls=%u result=done\n",
                      raw, enableObsName(classifyEnableObservation(raw)),
                      m.enable_polls);
            }
            break;
        }
        case Action::ReadRelease: {
            const uint32_t raw = readGccState32(gcc, res.bimc_gfx_offset);
            action = machineReleaseRead(m, raw);
            IOLog("CB-GA21 stage=release-read reg=bimc_gfx raw=%08x next=%s result=ok\n",
                  raw, action == Action::WriteRelease ? "release-write" : "no-write");
            break;
        }
        case Action::WriteRelease: {
            const uint32_t value = releaseWriteValue(m.release_base_raw);
            writeGccState32(gcc, res.bimc_gfx_offset, value);
            action = machineReleaseWritten(m);
            IOLog("CB-GA21 stage=release-write reg=bimc_gfx before=%08x write=%08x "
                  "writes=%u result=ok\n",
                  m.release_base_raw, value, m.writes);
            break;
        }
        case Action::PollRelease: {
            IODelay(res.poll_delay_us);
            const uint32_t raw = readGccState32(gcc, res.bimc_gfx_offset);
            action = machineReleasePolled(m, raw);
            if (action != Action::PollRelease) {
                IOLog("CB-GA21 stage=release-poll reg=bimc_gfx raw=%08x state=%s "
                      "polls=%u recovery=%s\n",
                      raw,
                      releaseRecoveryName(classifyReleaseObservation(raw)),
                      m.release_polls, m.recovery);
            }
            break;
        }
        default:
            action = Action::None;
            break;
        }
    }
    gcc_map->release();

    const char *reason = (m.writes == 0U) ? machineFirstError(m) : m.recovery;
    IOLog("CB-GA21 stage=done result=%s reason=%s mmio_reads=%u writes=%u "
          "recovery=%s first_error=%s\n",
          machineResult(m), reason, m.reads, m.writes, m.recovery,
          machineFirstError(m));
}

}  // namespace cheeseburger_gpu_a2a1_io