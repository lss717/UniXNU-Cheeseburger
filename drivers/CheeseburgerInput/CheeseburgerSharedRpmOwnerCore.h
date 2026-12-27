// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.11: one-owner, one-reader hand-off core for the shared MX client.
// This is an integration boundary, not an RPM driver.  It owns exactly one
// RpmSingleReaderChannel and exposes it at most once, only after the A2b.10
// global owner evidence is complete and W1 raw diagnostics have never run.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmOwnerCore.h"

namespace cheeseburger_shared_rpm_owner {

using cheeseburger_rpm_mx::RpmSingleReaderChannel;
using cheeseburger_rpm_mx::RpmTransport;
using cheeseburger_rpm_owner::RpmOwnerAssessment;
using cheeseburger_rpm_owner::RpmOwnerBlocker;
using cheeseburger_rpm_owner::RpmOwnerEvidence;
using cheeseburger_rpm_owner::assessRpmOwner;
using cheeseburger_rpm_owner::rpmOwnerReady;

enum class OwnerState : uint8_t {
    Unbound = 0,
    ProductionArmed,
    W1RawDiagnostic,
    Quarantined,
};

static inline const char *ownerStateName(OwnerState state)
{
    switch (state) {
    case OwnerState::Unbound: return "unbound";
    case OwnerState::ProductionArmed: return "production-armed";
    case OwnerState::W1RawDiagnostic: return "w1-raw-diagnostic";
    case OwnerState::Quarantined: return "quarantined";
    default: return "invalid";
    }
}

// The constructor receives the already-existing transport.  The transport
// pointer is never exposed again; callers can only acquire the single MX
// channel once.  This object does not create a transport, map MMIO, claim an
// interrupt, or implement a receive loop.
class SharedRpmOwner {
public:
    explicit SharedRpmOwner(RpmTransport *transport)
        : channel_(transport), transport_present_(transport != nullptr),
          state_(OwnerState::Unbound), evidence_(), mx_channel_acquired_(false)
    {
    }

    SharedRpmOwner(const SharedRpmOwner &) = delete;
    SharedRpmOwner &operator=(const SharedRpmOwner &) = delete;

    // Install production ownership once.  Missing evidence leaves the owner
    // unbound so a later authoritative observation may be supplied.  A W1 raw
    // diagnostic selection/ring touch or any second reader/writer is a
    // persistent conflict and quarantines this boot; it cannot be cleared by
    // passing a later optimistic evidence structure.
    bool installProduction(const RpmOwnerEvidence &evidence)
    {
        if (state_ != OwnerState::Unbound) return false;
        evidence_ = evidence;
        if (!transport_present_) {
            evidence_.transport_bound_to_owner = false;
            return false;
        }
        if (evidence.w1_raw_diagnostic_selected || evidence.w1_raw_ring_touched) {
            state_ = OwnerState::Quarantined;
            return false;
        }
        if (evidence.other_reader_or_writer_present) {
            state_ = OwnerState::Quarantined;
            return false;
        }
        if (!rpmOwnerReady(assessRpmOwner(evidence_))) return false;
        state_ = OwnerState::ProductionArmed;
        return true;
    }

    // Reserve the boot for the raw W1 diagnostic before production is armed.
    // The diagnostic itself remains a separate legacy path; this call only
    // records its ownership conflict so a production MX hand-off is impossible.
    bool selectW1RawDiagnostic()
    {
        if (state_ != OwnerState::Unbound) return false;
        evidence_ = {};
        evidence_.w1_raw_diagnostic_selected = true;
        state_ = OwnerState::W1RawDiagnostic;
        return true;
    }

    bool noteW1RawRingTouched()
    {
        if (state_ != OwnerState::W1RawDiagnostic) return false;
        evidence_.w1_raw_ring_touched = true;
        return true;
    }

    // Hand the sole channel to MxVoteManager.  The caller must construct the
    // manager with this reference; the manager's claim() then succeeds at most
    // once.  Repeated calls return null even if the manager was destroyed.
    RpmSingleReaderChannel *acquireMxChannel()
    {
        if (state_ != OwnerState::ProductionArmed || mx_channel_acquired_) return nullptr;
        if (!transport_present_ || !rpmOwnerReady(assessRpmOwner(evidence_))) return nullptr;
        mx_channel_acquired_ = true;
        return &channel_;
    }

    OwnerState state() const { return state_; }
    bool productionArmed() const { return state_ == OwnerState::ProductionArmed; }
    bool w1RawDiagnosticOwned() const { return state_ == OwnerState::W1RawDiagnostic; }
    bool w1RawRingTouched() const { return evidence_.w1_raw_ring_touched; }
    bool mxChannelAcquired() const { return mx_channel_acquired_; }
    RpmOwnerAssessment assessment() const { return assessRpmOwner(evidence_); }

private:
    RpmSingleReaderChannel channel_;
    bool transport_present_;
    OwnerState state_;
    RpmOwnerEvidence evidence_;
    bool mx_channel_acquired_;
};

}  // namespace cheeseburger_shared_rpm_owner
