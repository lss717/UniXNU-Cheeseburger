// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.30: default-off, single-shot, read-only same-boot capture replay.
// It reads only /chosen and the device tree; there is no MMIO, RPM queue,
// GPU, SMMU, PMIC, clock, reset or firmware operation in this path.
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stddef.h>
#include <stdint.h>

#include "CheeseburgerGpuA2Core.h"
#include "CheeseburgerGpuA2B26Core.h"
#include "CheeseburgerGpuA2B30Core.h"

namespace cheeseburger_gpu_a2b30_io {

using namespace cheeseburger_gpu_a2b26;
using namespace cheeseburger_gpu_a2b30;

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

static inline bool otherProbeSelected()
{
    const char *const names[] = {
        "cb-gpu-a1", "cb-gpu-a2a", "cb-gpu-a2a1", "cb-gpu-a2a2",
        "cb-gpu-a2a3", "cb-gpu-a2b", "cb-gpu-a2b3", "cb-gpu-a2b4",
        "cb-gpu-a2b7", "cb-gpu-a2b14", "cb-gpu-a2b24", "cb-gpu-a2b26",
        "cb-rpm-toc", "cb-rpm-desc", "cb-rpm-bundle", "cb-rebs",
        "cb-dbgcal", "cb-usbdiag", "cb-tp", "cb-ts",
        "cb-bt-b2", "cb-bt-b3a", "cb-bt-b3b", "cb-bt-b3b2",
        "cb-bt-b4-status",
    };
    uint32_t ignored = 0U;
    for (const char *name : names) {
        if (PE_parse_boot_argn(name, &ignored, sizeof(ignored)) != 0)
            return true;
    }
    return false;
}

static inline void finishA2b30(const char *result)
{
    IOLog("CB-GA2B30 done result=%s fdt=1 mmio=0 writes=0 vote=0\n", result);
}

static inline void runGpuA2B30Once()
{
    uint32_t requested = 0U;
    uint32_t w1 = 0U;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2b30", &requested, sizeof(requested)) != 0;
    if (!requested_present) return;

    const bool w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    const RuntimeGateInputs inputs = {
        true, requested, w1_present, w1, otherProbeSelected()};
    const RuntimeGateDecision gate = evaluateRuntimeGate(inputs);
    IOLog("CB-GA2B30 gate=%s requested=%u w1p=%u w1=%u other=%u\n",
          runtimeGateDecisionName(gate), requested, unsigned(w1_present), w1,
          unsigned(inputs.other_probe_present));
    if (gate != RuntimeGateDecision::Run) {
        finishA2b30("skip");
        return;
    }

    static cheeseburger_gpu_a2::OnceGate once = {false};
    if (!once.tryEnter()) return;

    IORegistryEntry *log_node = IORegistryEntry::fromPath(
        "/chosen/unixnu-log", gIODTPlane);
    const PropertyBytes debug = readProperty(log_node, "debug");
    const PropertyBytes sinks = readProperty(log_node, "sinks");
    const PropertyBytes serial = readProperty(log_node, "serial");
    const cheeseburger_gpu_a2::LogPolicy policy =
        cheeseburger_gpu_a2::parseExactDebugLogPolicy(
            log_node != nullptr, debug.bytes, debug.length,
            sinks.bytes, sinks.length, serial.bytes, serial.length);
    if (log_node != nullptr) log_node->release();
    if (policy.state != cheeseburger_gpu_a2::LogPolicyState::Enabled) {
        IOLog("CB-GA2B30 gate=skip reason=%s\n",
              cheeseburger_gpu_a2::logPolicyReason(policy.state));
        finishA2b30("skip");
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropertyBytes board_id = readProperty(root, "unixnu,board-id");
    const PropertyBytes compatible = readProperty(root, "compatible");
    const bool board_ok = cheeseburger_gpu_a2::boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    if (!board_ok) {
        finishA2b30("wrong-board");
        return;
    }

    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    const PropertyBytes raw = readProperty(
        chosen, "unixnu,rpm-boot-observation-v1");
    if (chosen != nullptr) chosen->release();

    CorrelatedObservation observation = {};
    const uint32_t raw_length = raw.length > 0xffffffffU
        ? 0xffffffffU : static_cast<uint32_t>(raw.length);
    const CorrelatedParseResult parsed = parseCorrelatedObservation(
        raw.bytes, raw_length, observation);
    if (parsed != CorrelatedParseResult::Ok) {
        IOLog("CB-GA2B30 corr result=%s len=%u\n",
              correlatedParseResultName(parsed), raw_length);
        IOLog("CB-GA2B30 assess capture=0 sameboot=unverified owner=0 pred=0 global=0\n");
        finishA2b30("rejected");
        return;
    }

    const CaptureAssessment capture = assessCapture(parsed, &observation);
    const uint64_t tag = observation.boot_tag;
    IOLog("CB-GA2B30 corr result=ok ver=2 taglo=%08x taghi=%08x crc=%08x desc=%u matches=%u overflow=%u exact=%u cover=%u flags=%u\n",
          static_cast<unsigned>(tag), static_cast<unsigned>(tag >> 32),
          observation.stored_crc32, observation.observation.descriptor_count,
          observation.observation.match_count, observation.observation.overflow,
          unsigned(capture.exact_descriptor_observed),
          unsigned(capture.covers_descriptor_observed),
          observation.tag_flags);
    IOLog("CB-GA2B30 assess capture=%u exact=%u cover=%u pair=unavailable owner=0 pred=0 global=0 blocker=ownership-not-proven\n",
          unsigned(capture.record_ok && capture.captured),
          unsigned(capture.exact_descriptor_observed),
          unsigned(capture.covers_descriptor_observed));
    finishA2b30(capture.captured && capture.exact_descriptor_observed
                    ? "observed" : "rejected");
}

}  // namespace cheeseburger_gpu_a2b30_io

