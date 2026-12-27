// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.7: default-off, one-shot, read-only five-row CPR4 fuse probe.
// This adapter maps only the pinned 4 KiB QFPROM fuse page, performs five
// aligned 64-bit reads, and never writes MMIO/SPMI/RPM or changes power,
// clocks, resets, SMMU, firmware, KGSL or any GPU service.
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "CheeseburgerGpuA2B7Core.h"

namespace cheeseburger_gpu_a2b7_io {

using namespace cheeseburger_gpu_a2b7;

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

static inline ProbeArg parseProbeArg(const char *name)
{
    uint32_t value = 0U;
    const bool present = PE_parse_boot_argn(name, &value, sizeof(value)) != 0;
    return probeArg(present, value);
}

static inline IOMemoryMap *mapFusePageReadOnly(uint64_t base, uint32_t bytes)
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

static inline uint64_t readFuse64(uintptr_t base, uint32_t offset)
{
    const uint64_t value = *reinterpret_cast<volatile uint64_t *>(base + offset);
    __asm__ volatile("dmb oshld" ::: "memory");
    return value;
}

static inline void finishA2B7(const char *result, uint32_t reads)
{
    IOLog("CB-GA2B7 stage=done result=%s reads=%u writes=0\n",
          result, reads);
}

static inline void runGpuA2B7Once(void)
{
    GateInputs inputs = {};
    inputs.requested = parseProbeArg("cb-gpu-a2b7");
    if (!inputs.requested.present || inputs.requested.value != 1U) return;

    static cheeseburger_gpu_a1::OnceGate once = {false};
    if (!once.tryEnter()) return;

    inputs.w1 = parseProbeArg("w1");
    inputs.a1 = parseProbeArg("cb-gpu-a1");
    inputs.a2a = parseProbeArg("cb-gpu-a2a");
    inputs.a2a1 = parseProbeArg("cb-gpu-a2a1");
    inputs.a2a2 = parseProbeArg("cb-gpu-a2a2");
    inputs.a2a3 = parseProbeArg("cb-gpu-a2a3");
    inputs.a2b = parseProbeArg("cb-gpu-a2b");
    inputs.a2b3 = parseProbeArg("cb-gpu-a2b3");
    inputs.a2b4 = parseProbeArg("cb-gpu-a2b4");

    IOLog("CB-GA2B7 stage=gate source=bootarg arg=1 result=open\n");
    const GateDecision gate = a2b7Gate(inputs);
    if (gate != GateDecision::Enabled) {
        IOLog("CB-GA2B7 stage=gate result=skip reason=%s\n",
              gateDecisionReason(gate));
        finishA2B7("skip", 0U);
        return;
    }
    IORegistryEntry *log_node = IORegistryEntry::fromPath(
        "/chosen/unixnu-log", gIODTPlane);
    const PropertyBytes debug = readProperty(log_node, "debug");
    const PropertyBytes sinks = readProperty(log_node, "sinks");
    const PropertyBytes serial = readProperty(log_node, "serial");
    const cheeseburger_gpu_a1::LogPolicy log_policy =
        cheeseburger_gpu_a1::parseExactDebugLogPolicy(
            log_node != nullptr, debug.bytes, debug.length,
            sinks.bytes, sinks.length, serial.bytes, serial.length);
    if (log_node != nullptr) log_node->release();
    const bool log_ok =
        log_policy.state == cheeseburger_gpu_a1::LogPolicyState::Enabled;

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropertyBytes board_id = readProperty(root, "unixnu,board-id");
    const PropertyBytes compatible = readProperty(root, "compatible");
    const bool board_ok = cheeseburger_gpu_a1::boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();

    IORegistryEntry *cpr = IORegistryEntry::fromPath(
        "/soc/cpr4-ctrl@5061000", gIODTPlane);
    const PropertyBytes cpr_compatible = readProperty(cpr, "compatible");
    const bool cpr_ok = cpr4CompatibleMatches(
        cpr_compatible.bytes, cpr_compatible.length);
    if (cpr != nullptr) cpr->release();

    if (!log_ok) {
        IOLog("CB-GA2B7 stage=gate source=log-policy result=skip reason=%s\n",
              cheeseburger_gpu_a1::logPolicyReason(log_policy.state));
        finishA2B7("skip", 0U);
        return;
    }
    IOLog("CB-GA2B7 stage=board ok=%u result=%s\n",
          board_ok && cpr_ok ? 1U : 0U,
          precheckReason(gate, log_ok, board_ok, cpr_ok));
    if (!board_ok || !cpr_ok) {
        finishA2B7("skip", 0U);
        return;
    }

    const FuseReadPlan &plan = kPinnedFuseReadPlan;
    if (!fuseReadPlanValid(plan)) {
        IOLog("CB-GA2B7 stage=resource result=skip reason=invalid-plan\n");
        finishA2B7("skip", 0U);
        return;
    }
    IOLog("CB-GA2B7 stage=resource base=%llx size=%x rows=%u result=ok\n",
          static_cast<unsigned long long>(plan.base), plan.size,
          kFuseRowCount);

    IOMemoryMap *mapping = mapFusePageReadOnly(plan.base, plan.size);
    if (mapping == nullptr) {
        IOLog("CB-GA2B7 stage=map result=skip reason=map-failed\n");
        finishA2B7("skip", 0U);
        return;
    }
    const uintptr_t virtual_base = static_cast<uintptr_t>(
        mapping->getVirtualAddress());
    RowWords rows = {};
    rows.row39 = readFuse64(virtual_base, plan.offset[0]);
    rows.row41 = readFuse64(virtual_base, plan.offset[1]);
    rows.row65 = readFuse64(virtual_base, plan.offset[2]);
    rows.row66 = readFuse64(virtual_base, plan.offset[3]);
    rows.row100 = readFuse64(virtual_base, plan.offset[4]);
    mapping->release();

    const CaptureResult result = evaluateFuseRows(rows);
    const char *status = captureStatusName(result.status);
    IOLog("CB-GA2B7 stage=fuse rev=%u lim=%u force=%u result=%s\n",
          result.fields.fusing_rev, result.fields.limitation,
          result.fields.force_highest_corner, status);
    IOLog("CB-GA2B7 stage=init raw=%u/%u/%u/%u\n",
          result.fields.init_voltage[0], result.fields.init_voltage[1],
          result.fields.init_voltage[2], result.fields.init_voltage[3]);
    IOLog("CB-GA2B7 stage=offset raw=%x/%x/%x/%x uv=%d/%d/%d/%d\n",
          result.fields.offset_voltage[0], result.fields.offset_voltage[1],
          result.fields.offset_voltage[2], result.fields.offset_voltage[3],
          result.fields.offset_voltage_uv[0], result.fields.offset_voltage_uv[1],
          result.fields.offset_voltage_uv[2], result.fields.offset_voltage_uv[3]);
    IOLog("CB-GA2B7 stage=aging raw=%02x diff=%d\n",
          result.fields.aging_init_quot_diff_raw,
          result.fields.aging_init_quot_diff);
    IOLog("CB-GA2B7 stage=summary result=%s reads=%u writes=0 zero=%u\n",
          status, kReadCount, result.offset_zero_candidate ? 1U : 0U);
    finishA2B7(status, kReadCount);
}

}  // namespace cheeseburger_gpu_a2b7_io
