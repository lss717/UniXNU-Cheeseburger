// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.26: default-off, read-only replay of the UEFI RPM memory-map
// observation placed under /chosen by UniXNU UEFI.  This path reads only the
// device tree; it maps no MMIO, opens no RPM queue, and never submits a vote.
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

namespace cheeseburger_gpu_a2b26_io {

using namespace cheeseburger_gpu_a2b26;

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
        "cb-gpu-a2b7", "cb-gpu-a2b14", "cb-gpu-a2b24", "cb-gpu-a2b30",
    };
    uint32_t ignored = 0U;
    for (const char *name : names) {
        if (PE_parse_boot_argn(name, &ignored, sizeof(ignored)) != 0)
            return true;
    }
    return false;
}

static inline void finishA2b26(const char *result)
{
    IOLog("CB-GA2B26 done result=%s fdt=1 mmio=0 writes=0 vote=0\n", result);
}

static inline void runGpuA2B26Once()
{
    uint32_t requested = 0U;
    uint32_t w1 = 0U;
    const bool requested_present = PE_parse_boot_argn(
        "cb-gpu-a2b26", &requested, sizeof(requested)) != 0;
    if (!requested_present) return;

    const bool w1_present = PE_parse_boot_argn(
        "w1", &w1, sizeof(w1)) != 0;
    RuntimeGateInputs inputs = {
        true, requested, w1_present, w1, otherProbeSelected()};
    const RuntimeGateDecision gate = evaluateRuntimeGate(inputs);
    IOLog("CB-GA2B26 gate=%s requested=%u w1p=%u w1=%u other=%u\n",
          runtimeGateDecisionName(gate), requested, unsigned(w1_present), w1,
          unsigned(inputs.other_probe_present));
    if (gate != RuntimeGateDecision::Run) {
        finishA2b26("skip");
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
        IOLog("CB-GA2B26 gate=skip reason=%s\n",
              cheeseburger_gpu_a2::logPolicyReason(policy.state));
        finishA2b26("skip");
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropertyBytes board_id = readProperty(root, "unixnu,board-id");
    const PropertyBytes compatible = readProperty(root, "compatible");
    const bool board_ok = cheeseburger_gpu_a2::boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    if (!board_ok) {
        finishA2b26("wrong-board");
        return;
    }

    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    const PropertyBytes raw = readProperty(
        chosen, "unixnu,rpm-boot-observation-v1");
    if (chosen != nullptr) chosen->release();

    Observation observation = {};
    const uint32_t raw_length = raw.length > 0xffffffffU
        ? 0xffffffffU : static_cast<uint32_t>(raw.length);
    const ParseResult parsed = parseObservation(raw.bytes, raw_length, observation);
    if (parsed != ParseResult::Ok) {
        IOLog("CB-GA2B26 obs result=invalid reason=%s len=%u\n",
              parseResultName(parsed), raw_length);
        IOLog("CB-GA2B26 assess pred=0 global=0 blocker=%s\n",
              firstBlockerName(kBlockerUefiObservationInvalid));
        finishA2b26("observed-invalid");
        return;
    }

    HandoffInputs handoff = {};
    handoff.same_boot = true;
    handoff.parse_result = parsed;
    handoff.observation = &observation;
    handoff.same_fifo_layout_observed = false;
    handoff.predecessor_release_observed = false;
    handoff.predecessor_quiescent_observed = false;
    handoff.firmware_enumeration_complete = false;
    handoff.single_owner_grant_observed = false;
    handoff.firmware_client_state = FirmwareClientState::Unknown;
    const HandoffAssessment assessment = assessHandoff(handoff);

    uint32_t first_type = 0U;
    uint32_t first_flags = 0U;
    if (observation.match_count != 0U) {
        first_type = observation.matches[0].type;
        first_flags = observation.matches[0].flags;
    }
    IOLog("CB-GA2B26 obs result=%s desc=%u matches=%u overflow=%u exact=%u type=%x flags=%u\n",
          observationStatusName(observation.status),
          observation.descriptor_count, observation.match_count,
          observation.overflow, unsigned(assessment.exact_descriptor_observed),
          first_type, first_flags);
    IOLog("CB-GA2B26 assess pred=%u global=%u block=%s\n",
          unsigned(assessment.predecessor_handoff_proven),
          unsigned(assessment.firmware_global_exclusion_proven),
          firstBlockerName(assessment.blockers));
    finishA2b26(observation.status == ObservationStatus::Captured
                    ? "ok" : "observed-non-captured");
}

}  // namespace cheeseburger_gpu_a2b26_io
