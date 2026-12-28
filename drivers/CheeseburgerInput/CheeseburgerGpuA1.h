// SPDX-License-Identifier: BSD-2-Clause-Patent
// One-shot, read-only GPU-A1 state probe for the OnePlus 5 debug image.
//
// This adapter may map the always-on GCC window and, only after
// GCC_GPU_CFG_AHB_CBCR proves the GPUCC access branch on, the GPUCC window.
// It never maps KGSL, SMMU, RPM/SMEM or firmware.  There are no writes, polls,
// timeouts, resets, power votes, service publications or queue submissions.
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA1Core.h"

namespace cheeseburger_gpu_a1_io {

using namespace cheeseburger_gpu_a1;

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

static inline IOMemoryMap *mapReadOnlyWindow(uint64_t base, uint32_t bytes)
{
    IODeviceMemory *memory = IODeviceMemory::withRange(
        static_cast<IOPhysicalAddress>(base), static_cast<IOPhysicalLength>(bytes));
    if (memory == nullptr) return nullptr;
    IOMemoryMap *mapping = memory->map(
        kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache);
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

static inline void finishSkip(const char *source, const char *reason, uint32_t reads)
{
    IOLog("CB-GA1 stage=%s result=skip reason=%s\n", source, reason);
    IOLog("CB-GA1 stage=done result=skip reason=%s mmio_reads=%u writes=0 services=0\n",
          reason, reads);
}

static inline void runGpuA1Once(void)
{
    uint32_t requested = 0U;
    const bool parsed = PE_parse_boot_argn(
        "cb-gpu-a1", &requested, sizeof(requested)) != 0;
    if (!gpuA1Requested(parsed, requested)) return;

    static OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA1 stage=gate source=bootarg arg=1 result=open\n");

    // Exact debug=true, serial=true, sinks=usb triple, identical to the
    // /chosen/unixnu-log contract used by the USB diagnostic transport.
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
        IOLog("CB-GA1 stage=gate source=log-policy reason=%s result=skip\n",
              logPolicyReason(policy.state));
        finishSkip("gate", logPolicyReason(policy.state), 0U);
        return;
    }
    IOLog("CB-GA1 stage=gate source=log-policy result=ok\n");

    // Board identity comes from the generated ADT before any fixed address is
    // mapped.  The resource plan below is a compile-time pin to the PVT1 DTB.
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
    IOLog("CB-GA1 stage=board source=adt id=oneplus,cheeseburger result=ok\n");

    const ResourcePlan &plan = kPinnedResourcePlan;
    if (!pinnedResourcePlanValid(plan)) {
        finishSkip("resource", "resource-plan-invalid", 0U);
        return;
    }
    IOLog("CB-GA1 stage=resource source=20g81-vendor-dtb+lineage-9932c9e3 "
          "gcc=%x+%x gpucc=%x+%x kgsl=%x+%x cx=%x gx=%x result=ok\n",
          static_cast<unsigned>(plan.gcc_base), static_cast<unsigned>(plan.gcc_bytes),
          static_cast<unsigned>(plan.gpucc_base), static_cast<unsigned>(plan.gpucc_bytes),
          static_cast<unsigned>(plan.kgsl_base), static_cast<unsigned>(plan.kgsl_bytes),
          static_cast<unsigned>(plan.gpu_cx_gdsc), static_cast<unsigned>(plan.gpu_gx_gdsc));

    IOMemoryMap *gcc_map = mapReadOnlyWindow(plan.gcc_base, plan.gcc_bytes);
    if (gcc_map == nullptr) {
        finishSkip("gcc-map", "gcc-map-failed", 0U);
        return;
    }
    const uintptr_t gcc = static_cast<uintptr_t>(gcc_map->getVirtualAddress());

    GccObservation gcc_observed = {};
    gcc_observed.raw[kGccBimcGfx] = readState32(
        gcc, plan.gcc_bimc_gfx_offset);
    gcc_observed.state[kGccBimcGfx] = branchClockState(gcc_observed.raw[kGccBimcGfx]);
    gcc_observed.raw[kGccGpuBimcGfx] = readState32(
        gcc, plan.gcc_gpu_bimc_gfx_offset);
    gcc_observed.state[kGccGpuBimcGfx] =
        branchClockState(gcc_observed.raw[kGccGpuBimcGfx]);
    gcc_observed.raw[kGccGpuCfgAhb] = readState32(
        gcc, plan.gcc_gpu_cfg_ahb_offset);
    gcc_observed.state[kGccGpuCfgAhb] =
        branchClockState(gcc_observed.raw[kGccGpuCfgAhb]);

    const char *gcc_names[kGccReadCount] = {"bimc_gfx", "gpu_bimc_gfx", "gpu_cfg_ahb"};
    for (uint32_t i = 0U; i < kGccReadCount; ++i) {
        IOLog("CB-GA1 stage=gcc-read source=lineage-9932c9e3 reg=%s raw=%08x state=%s\n",
              gcc_names[i], gcc_observed.raw[i], clockStateName(gcc_observed.state[i]));
    }

    const GpuccBusGate gate = gpuccBusGate(gcc_observed);
    if (gate != GpuccBusGate::Allowed) {
        IOLog("CB-GA1 stage=gpucc-gate source=gcc state=%s result=skip\n",
              gpuccBusGateReason(gate));
        gcc_map->release();
        finishSkip("gpucc-gate", gpuccBusGateReason(gate), kGccReadCount);
        return;
    }

    IOMemoryMap *gpucc_map = mapReadOnlyWindow(plan.gpucc_base, plan.gpucc_bytes);
    if (gpucc_map == nullptr) {
        gcc_map->release();
        finishSkip("gpucc-map", "gpucc-map-failed", kGccReadCount);
        return;
    }
    const uintptr_t gpucc = static_cast<uintptr_t>(gpucc_map->getVirtualAddress());

    GpuccObservation observed = {};
    observed.cxo_cbcr = readState32(gpucc, plan.gpucc_cxo_cbcr_offset);
    observed.cxo_state = branchClockState(observed.cxo_cbcr);
    observed.gfx3d_rcgr = readState32(gpucc, plan.gpucc_gfx3d_rcgr_offset);
    observed.gfx3d_rcgr_state = rcgClockState(observed.gfx3d_rcgr);
    observed.gfx3d_cbcr = readState32(gpucc, plan.gpucc_gfx3d_cbcr_offset);
    observed.gfx3d_cbcr_state = branchClockState(observed.gfx3d_cbcr);
    observed.cx_gdscr = readState32(gpucc, plan.gpucc_cx_gdscr_offset);
    observed.cx_power = gpuPowerDomainState(observed.cx_gdscr);
    observed.gx_gdscr = readState32(gpucc, plan.gpucc_gx_gdscr_offset);
    observed.gx_power = gpuPowerDomainState(observed.gx_gdscr);

    IOLog("CB-GA1 stage=gpucc-read source=lineage-9932c9e3 reg=cxo_cbcr raw=%08x state=%s\n",
          observed.cxo_cbcr, clockStateName(observed.cxo_state));
    IOLog("CB-GA1 stage=gpucc-read source=lineage-9932c9e3 reg=gfx3d_rcgr raw=%08x state=%s\n",
          observed.gfx3d_rcgr, clockStateName(observed.gfx3d_rcgr_state));
    IOLog("CB-GA1 stage=gpucc-read source=lineage-9932c9e3 reg=gfx3d_cbcr raw=%08x state=%s\n",
          observed.gfx3d_cbcr, clockStateName(observed.gfx3d_cbcr_state));
    IOLog("CB-GA1 stage=gpucc-read source=lineage-9932c9e3 reg=gpu_cx_gdscr raw=%08x state=%s\n",
          observed.cx_gdscr, powerStateName(observed.cx_power));
    IOLog("CB-GA1 stage=gpucc-read source=lineage-9932c9e3 reg=gpu_gx_gdscr raw=%08x state=%s\n",
          observed.gx_gdscr, powerStateName(observed.gx_power));

    gpucc_map->release();
    gcc_map->release();

    const CoreDecision decision = classifyCoreState(gcc_observed, observed);
    const char *reason = coreDecisionReason(decision);
    IOLog("CB-GA1 stage=core source=state result=skip reason=%s\n", reason);
    IOLog("CB-GA1 stage=done result=observed reason=%s mmio_reads=%u writes=0 services=0\n",
          reason, kGccReadCount + kGpuccReadCount);
}

}  // namespace cheeseburger_gpu_a1_io
