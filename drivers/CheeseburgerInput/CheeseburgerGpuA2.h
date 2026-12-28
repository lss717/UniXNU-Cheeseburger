// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2a read-only CX-GDSC dependency audit for the cheeseburger debug image.
//
// This adapter contains no MMIO write path.  It reads the allowed GCC/GPUCC
// state, including the PVT1 CX hw_ctrl_addr feedback word, and refuses a
// future write unless a qualified owner/upstream/rollback contract exists.
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA2Core.h"

namespace cheeseburger_gpu_a2_io {

using namespace cheeseburger_gpu_a2;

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

static inline void finishSkip(const char *root_stage, const char *reason,
                              uint32_t reads)
{
    IOLog("CB-GA2 stage=%s result=skip reason=%s\n", root_stage, reason);
    IOLog("CB-GA2 stage=done result=skip reason=%s mmio_reads=%u writes=0 "
          "recovery=not-needed first_error=%s\n",
          reason, reads, reason);
}

static inline void runGpuA2AOnce(void)
{
    uint32_t requested = 0U;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2a", &requested, sizeof(requested)) != 0;
    if (!requested_present || requested != 1U) return;

    static OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA2 stage=gate source=bootarg arg=1 mode=zero-write result=open\n");

    // w1 is mainline's shared RPM/MSS diagnostic.  Never run A2a beside it.
    uint32_t w1 = 0U;
    const bool w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    uint32_t a1 = 0U;
    const bool a1_present = PE_parse_boot_argn("cb-gpu-a1", &a1, sizeof(a1)) != 0;
    const GateDecision gate = gpuA2aGate(
        requested_present, requested, w1_present, w1, a1_present, a1);
    if (gate != GateDecision::Enabled) {
        IOLog("CB-GA2 stage=gate source=conflict w1=%u a1=%u result=skip reason=%s\n",
              w1_present ? w1 : 0U, a1_present ? a1 : 0U, gateDecisionReason(gate));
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
        IOLog("CB-GA2 stage=gate source=log-policy reason=%s result=skip\n",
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
    IOLog("CB-GA2 stage=board source=adt id=oneplus,cheeseburger result=ok\n");

    const A2aResourcePlan &res = kPinnedA2aResourcePlan;
    if (!pinnedA2aResourcePlanValid(res)) {
        finishSkip("resource", "resource-plan-invalid", 0U);
        return;
    }
    IOLog("CB-GA2 stage=resource source=20g81-vendor-dtb+lineage-9932c9e3 "
          "gcc=%x+%x gpucc=%x+%x cx_base=%x cx_hw_ctrl=%x "
          "gds_timeout=%u poll_us=%u disable_settle_us=%u "
          "no_status_check_disable=1 result=ok\n",
          static_cast<unsigned>(res.gcc_base), static_cast<unsigned>(res.gcc_bytes),
          static_cast<unsigned>(res.gpucc_base), static_cast<unsigned>(res.gpucc_bytes),
          static_cast<unsigned>(res.cx_gdsc_base),
          static_cast<unsigned>(res.cx_gdsc_hw_ctrl), res.gds_timeout_polls,
          kEnablePollDelayUs, res.disable_settle_us);

    IOMemoryMap *gcc_map = mapReadOnlyWindow(res.gcc_base, res.gcc_bytes);
    if (gcc_map == nullptr) {
        finishSkip("gcc-map", "gcc-map-failed", 0U);
        return;
    }
    const uintptr_t gcc = static_cast<uintptr_t>(gcc_map->getVirtualAddress());
    const uint32_t gcc_bimc_raw = readState32(gcc, res.gcc_bimc_gfx_offset);
    const uint32_t gcc_gpu_bimc_raw = readState32(gcc, res.gcc_gpu_bimc_gfx_offset);
    const uint32_t gcc_ahb_raw = readState32(gcc, res.gcc_gpu_cfg_ahb_offset);
    const ClockState gcc_bimc_state = branchClockState(gcc_bimc_raw);
    const ClockState gcc_gpu_bimc_state = branchClockState(gcc_gpu_bimc_raw);
    const ClockState gcc_ahb_state = branchClockState(gcc_ahb_raw);

    IOLog("CB-GA2 stage=gcc-read source=lineage-9932c9e3 reg=bimc_gfx raw=%08x state=%s\n",
          gcc_bimc_raw, clockStateName(gcc_bimc_state));
    IOLog("CB-GA2 stage=gcc-read source=lineage-9932c9e3 reg=gpu_bimc_gfx raw=%08x state=%s\n",
          gcc_gpu_bimc_raw, clockStateName(gcc_gpu_bimc_state));
    IOLog("CB-GA2 stage=gcc-read source=lineage-9932c9e3 reg=gpu_cfg_ahb raw=%08x state=%s\n",
          gcc_ahb_raw, clockStateName(gcc_ahb_state));

    if (gcc_ahb_state != ClockState::On) {
        const char *reason = gcc_ahb_state == ClockState::Off
                                 ? "gpucc-access-off" : "gpucc-access-unknown";
        gcc_map->release();
        finishSkip("access-gate", reason, kGccReadCount);
        return;
    }

    IOMemoryMap *gpucc_map = mapReadOnlyWindow(res.gpucc_base, res.gpucc_bytes);
    if (gpucc_map == nullptr) {
        gcc_map->release();
        finishSkip("gpucc-map", "gpucc-map-failed", kGccReadCount);
        return;
    }
    const uintptr_t gpucc = static_cast<uintptr_t>(gpucc_map->getVirtualAddress());

    const uint32_t cxo_raw = readState32(gpucc, res.gpucc_cxo_cbcr_offset);
    const CxGdscObservation cx_raw = {
        readState32(gpucc, res.gpucc_cx_gdsc_offset),
        readState32(gpucc, res.gpucc_cx_hw_ctrl_offset),
    };
    gpucc_map->release();
    gcc_map->release();

    const ClockState cxo_state = branchClockState(cxo_raw);
    const CxGdscBits cx_bits = decodeCxGdsc(cx_raw);
    IOLog("CB-GA2 stage=gpucc-read source=lineage-9932c9e3 reg=cxo_cbcr raw=%08x state=%s\n",
          cxo_raw, clockStateName(cxo_state));
    IOLog("CB-GA2 stage=cx-read source=lineage-9932c9e3 reg=cx_gdscr raw=%08x "
          "sw_collapse=%u hw_control=%u sw_override=%u pwr_on=%u\n",
          cx_raw.base_raw, cx_bits.sw_collapse, cx_bits.hw_control,
          cx_bits.sw_override, cx_bits.pwr_on);
    IOLog("CB-GA2 stage=cx-read source=lineage-9932c9e3 reg=cx_hw_ctrl raw=%08x "
          "hw_feedback_pwr_on=%u\n",
          cx_raw.hw_ctrl_raw, cx_bits.hw_feedback_pwr_on);

    const Dependencies deps = {gcc_ahb_state, gcc_bimc_state,
                               gcc_gpu_bimc_state, cxo_state};
    const CxPlan plan = evaluateCxPlan(deps, cx_raw, kCurrentWriteContract);
    const Admissions adm = evaluateAdmissions(deps, plan);
    IOLog("CB-GA2 stage=cx-state state=%s holder=%s holder_basis=register-observation "
          "own_vote=0 result=%s\n",
          cxStateName(plan.cx_state), cxHolderName(plan.cx_state),
          plan.write_allowed ? "ready" : "skip");
    IOLog("CB-GA2 stage=bus-check gpucc_access=%s bimc_gfx=%s "
          "gpu_bimc_gfx=%s core_bus=%s cxo=%s\n",
          clockStateName(gcc_ahb_state), clockStateName(gcc_bimc_state),
          clockStateName(gcc_gpu_bimc_state), coreBusStateName(plan.core_bus),
          clockStateName(cxo_state));
    IOLog("CB-GA2 stage=admission gpucc_access=%s bimc_bus=%s cx_op=%s "
          "core_access=%s\n",
          admissionName(adm.gpucc_access), admissionName(adm.bimc_bus),
          admissionName(adm.cx_operation), admissionName(adm.core_access));
    IOLog("CB-GA2 stage=write-contract result=skip reason=%s write_path=%s "
          "owner=%s vdd_dig=%s rollback=%s core_bus=%s core_bus_ok=%u\n",
          plan.reason, plan.write_path_enabled ? "enabled" : "disabled",
          evidenceStateName(plan.owner), evidenceStateName(plan.upstream),
          evidenceStateName(plan.rollback), coreBusStateName(plan.core_bus),
          plan.core_bus_ok ? 1U : 0U);
    IOLog("CB-GA2 stage=blockers unproven=owner_exclusive,vdd_dig,rollback,"
          "write_path observed_cx_state=%s observed_holder_class=%s "
          "core_access=blocked\n",
          cxStateName(plan.cx_state), cxHolderName(plan.cx_state));
    IOLog("CB-GA2 stage=cx-action result=skip reason=%s writes=0 recovery=not-needed\n",
          plan.reason);
    IOLog("CB-GA2 stage=done result=observed reason=%s mmio_reads=%u writes=0 "
          "recovery=not-needed first_error=%s\n",
          plan.reason, kTotalReadCount, plan.reason);
}

}  // namespace cheeseburger_gpu_a2_io
