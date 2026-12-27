// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.13: pure encoding and one-transaction gate for the PM8005 S1
// COMMON2 voltage pair.  It accepts only S1 0x40/0x41 as one two-byte
// EXT_WRITEL transaction behind the existing shared SPMI owner/lock/lane.
// This header implements no MMIO and exposes no production write endpoint.
#pragma once

#include <stdint.h>

#include "CheeseburgerPmicCore.h"
#include "CheeseburgerRpmOwnerCore.h"

namespace cheeseburger_pmic8005_spmi {

using cheeseburger_pmic::SpmiLane;
using cheeseburger_pmic::spmiApidAllowed;
using cheeseburger_pmic::spmiExtWriteLCommand;
using cheeseburger_pmic::spmiLaneBegin;
using cheeseburger_pmic::spmiLaneComplete;
using cheeseburger_pmic::spmiLaneTimeout;
using cheeseburger_rpm_owner::RpmOwnerAssessment;
using cheeseburger_rpm_owner::RpmOwnerBlocker;
using cheeseburger_rpm_owner::RpmOwnerEvidence;
using cheeseburger_rpm_owner::assessRpmOwner;
using cheeseburger_rpm_owner::rpmOwnerBlockerName;
using cheeseburger_rpm_owner::rpmOwnerReady;

constexpr uint8_t kPm8005S1Sid = 5U;
constexpr uint16_t kPm8005S1Ppid = 0x0514U;
constexpr uint8_t kPm8005S1Ee = 0U;
constexpr uint8_t kPm8005S1VoltageLsb = 0x40U;
constexpr uint8_t kPm8005S1VoltageLength = 2U;
constexpr uint32_t kPm8005S1RpmResourceBlock = 0U;  // S1 is SPMI, not RPM

struct Pm8005SpmiOwnerGate {
    bool shared_spmi_owner_ready;
    bool shared_lock_held;
    bool dedicated_observer_lane_owned;
    bool unique_ppid_514_ee0_mapping;
    bool write_owner_ee0;
    uint32_t mapped_apid;
    // The existing A2b.10/A2b.11 boundary is reused so a W1 raw diagnostic or
    // a second RPM reader/writer is a hard conflict for this experiment too.
    RpmOwnerEvidence rpm_owner;
};

enum class Pm8005SpmiBlocker : uint8_t {
    None = 0,
    SharedOwnerMissing,
    SharedLockNotHeld,
    DedicatedLaneMissing,
    UniqueMappingMissing,
    WriteOwnerNotEe0,
    MappedApidInvalid,
    RpmOwnerBlocked,
};

static inline const char *spmiBlockerName(Pm8005SpmiBlocker blocker)
{
    switch (blocker) {
    case Pm8005SpmiBlocker::None: return "none";
    case Pm8005SpmiBlocker::SharedOwnerMissing: return "spmi-shared-owner-missing";
    case Pm8005SpmiBlocker::SharedLockNotHeld: return "spmi-shared-lock-not-held";
    case Pm8005SpmiBlocker::DedicatedLaneMissing: return "spmi-dedicated-lane-missing";
    case Pm8005SpmiBlocker::UniqueMappingMissing: return "spmi-unique-ppid-mapping-missing";
    case Pm8005SpmiBlocker::WriteOwnerNotEe0: return "spmi-write-owner-not-ee0";
    case Pm8005SpmiBlocker::MappedApidInvalid: return "spmi-mapped-apid-invalid";
    case Pm8005SpmiBlocker::RpmOwnerBlocked: return "rpm-owner-or-w1-conflict";
    default: return "invalid";
    }
}

struct Pm8005SpmiAssessment {
    Pm8005SpmiBlocker first_blocker;
    uint32_t blocker_mask;
};

static inline Pm8005SpmiAssessment assessPm8005SpmiGate(const Pm8005SpmiOwnerGate &gate)
{
    uint32_t mask = 0U;
    Pm8005SpmiBlocker first = Pm8005SpmiBlocker::None;
    auto add = [&](bool blocked, Pm8005SpmiBlocker blocker, uint32_t bit) {
        if (!blocked) return;
        if (first == Pm8005SpmiBlocker::None) first = blocker;
        mask |= bit;
    };
    add(!gate.shared_spmi_owner_ready, Pm8005SpmiBlocker::SharedOwnerMissing, 1U << 0U);
    add(!gate.shared_lock_held, Pm8005SpmiBlocker::SharedLockNotHeld, 1U << 1U);
    add(!gate.dedicated_observer_lane_owned, Pm8005SpmiBlocker::DedicatedLaneMissing,
        1U << 2U);
    add(!gate.unique_ppid_514_ee0_mapping, Pm8005SpmiBlocker::UniqueMappingMissing,
        1U << 3U);
    add(!gate.write_owner_ee0, Pm8005SpmiBlocker::WriteOwnerNotEe0, 1U << 4U);
    add(!spmiApidAllowed(gate.mapped_apid), Pm8005SpmiBlocker::MappedApidInvalid,
        1U << 5U);
    const RpmOwnerAssessment rpm = assessRpmOwner(gate.rpm_owner);
    add(!rpmOwnerReady(rpm), Pm8005SpmiBlocker::RpmOwnerBlocked, 1U << 6U);
    return {first, mask};
}

struct Pm8005SpmiCommand {
    uint8_t sid;
    uint16_t ppid;
    uint8_t ee;
    uint8_t offset;
    uint8_t length;
    uint32_t mapped_apid;
    uint32_t command;
    uint32_t data;
};

// Only one contiguous two-byte transaction at S1 COMMON2 0x40 is representable.
// A request for 0x40/len=1 or 0x41/len=1 (a split pair) is rejected.
static inline bool encodePm8005S1VoltageWrite(uint8_t offset, uint8_t length,
                                               uint8_t lsb, uint8_t msb,
                                               Pm8005SpmiCommand *out)
{
    if (out == nullptr || offset != kPm8005S1VoltageLsb ||
        length != kPm8005S1VoltageLength)
        return false;
    out->sid = kPm8005S1Sid;
    out->ppid = kPm8005S1Ppid;
    out->ee = kPm8005S1Ee;
    out->offset = offset;
    out->length = length;
    out->mapped_apid = 0xffffffffU;
    out->command = spmiExtWriteLCommand(offset, length);
    out->data = static_cast<uint32_t>(lsb) | (static_cast<uint32_t>(msb) << 8U);
    return true;
}

enum class Pm8005SpmiEmitOutcome : uint8_t {
    Completed = 0,
    Rejected,
    Unknown,
};

enum class Pm8005SpmiWriteOutcome : uint8_t {
    Completed = 0,
    Rejected,
    Unknown,
    Blocked,
    LaneUnavailable,
    InvalidCallback,
    InvalidCommand,
};

static inline const char *spmiWriteOutcomeName(Pm8005SpmiWriteOutcome outcome)
{
    switch (outcome) {
    case Pm8005SpmiWriteOutcome::Completed: return "completed";
    case Pm8005SpmiWriteOutcome::Rejected: return "rejected";
    case Pm8005SpmiWriteOutcome::Unknown: return "unknown";
    case Pm8005SpmiWriteOutcome::Blocked: return "blocked";
    case Pm8005SpmiWriteOutcome::LaneUnavailable: return "lane-unavailable";
    case Pm8005SpmiWriteOutcome::InvalidCallback: return "invalid-callback";
    case Pm8005SpmiWriteOutcome::InvalidCommand: return "invalid-command";
    default: return "invalid";
    }
}

using Pm8005SpmiEmitFn = Pm8005SpmiEmitOutcome (*)(void *context,
                                                  const Pm8005SpmiCommand *command);

struct Pm8005SpmiWriteResult {
    Pm8005SpmiWriteOutcome outcome;
    Pm8005SpmiBlocker gate_blocker;
    uint32_t blocker_mask;
    uint32_t generation;
    bool lane_poisoned;
    uint32_t emit_calls;
};

// Caller owns the shared lock and has already acquired the dedicated lane
// capability; this pure core validates those facts and performs one lane
// generation around exactly one two-byte command callback.  No callback is
// supplied by this repository, so there is no production write entry.
static inline Pm8005SpmiWriteResult writePm8005S1VoltagePair(
    const Pm8005SpmiOwnerGate &gate, SpmiLane *lane,
    uint8_t lsb, uint8_t msb, Pm8005SpmiEmitFn emit, void *context)
{
    Pm8005SpmiWriteResult result = {};
    const Pm8005SpmiAssessment assessment = assessPm8005SpmiGate(gate);
    result.gate_blocker = assessment.first_blocker;
    result.blocker_mask = assessment.blocker_mask;
    if (assessment.first_blocker != Pm8005SpmiBlocker::None) {
        result.outcome = Pm8005SpmiWriteOutcome::Blocked;
        return result;
    }
    if (emit == nullptr) {
        result.outcome = Pm8005SpmiWriteOutcome::InvalidCallback;
        return result;
    }
    Pm8005SpmiCommand command = {};
    if (!encodePm8005S1VoltageWrite(kPm8005S1VoltageLsb,
                                    kPm8005S1VoltageLength, lsb, msb,
                                    &command)) {
        result.outcome = Pm8005SpmiWriteOutcome::InvalidCommand;
        return result;
    }
    command.mapped_apid = gate.mapped_apid;
    if (!spmiLaneBegin(lane)) {
        result.outcome = Pm8005SpmiWriteOutcome::LaneUnavailable;
        return result;
    }
    result.generation = lane->generation;
    result.emit_calls = 1U;
    const Pm8005SpmiEmitOutcome emitted = emit(context, &command);
    if (emitted == Pm8005SpmiEmitOutcome::Completed) {
        if (!spmiLaneComplete(lane, result.generation)) {
            result.outcome = Pm8005SpmiWriteOutcome::LaneUnavailable;
            return result;
        }
        result.outcome = Pm8005SpmiWriteOutcome::Completed;
        return result;
    }
    if (emitted == Pm8005SpmiEmitOutcome::Rejected) {
        if (!spmiLaneComplete(lane, result.generation)) {
            result.outcome = Pm8005SpmiWriteOutcome::LaneUnavailable;
            return result;
        }
        result.outcome = Pm8005SpmiWriteOutcome::Rejected;
        return result;
    }
    (void)spmiLaneTimeout(lane, result.generation);
    result.lane_poisoned = lane != nullptr && lane->poisoned;
    result.outcome = Pm8005SpmiWriteOutcome::Unknown;
    return result;
}

}  // namespace cheeseburger_pmic8005_spmi
