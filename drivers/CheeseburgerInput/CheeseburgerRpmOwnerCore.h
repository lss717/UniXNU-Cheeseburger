// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.10: shared RPM ownership admission for the GPU supply lease.
// This header is pure policy/evidence code.  It does not map RPM message RAM,
// claim an interrupt, or implement a transport.  It exists so a production
// MxVoteManager cannot be wired to a private reader while the W1 raw diagnostic
// or another RPM consumer also owns the shared rings.
#pragma once

#include <stdint.h>

namespace cheeseburger_rpm_owner {

constexpr uint32_t kRpmOwnerBlockerNone = 0U;
constexpr uint32_t kRpmOwnerBlockerProductionOwnerMissing = 1U << 0U;
constexpr uint32_t kRpmOwnerBlockerOwnerIdentityUnverified = 1U << 1U;
constexpr uint32_t kRpmOwnerBlockerSingleReaderUnproven = 1U << 2U;
constexpr uint32_t kRpmOwnerBlockerSingleWriterUnproven = 1U << 3U;
constexpr uint32_t kRpmOwnerBlockerTransportBindingUnproven = 1U << 4U;
constexpr uint32_t kRpmOwnerBlockerRxDispatchOwnerMissing = 1U << 5U;
constexpr uint32_t kRpmOwnerBlockerQueuesNotQuiescent = 1U << 6U;
constexpr uint32_t kRpmOwnerBlockerW1DiagnosticSelected = 1U << 7U;
constexpr uint32_t kRpmOwnerBlockerW1StateUnreconciled = 1U << 8U;
constexpr uint32_t kRpmOwnerBlockerSecondReaderOrWriter = 1U << 9U;

enum class RpmOwnerBlocker : uint8_t {
    None = 0,
    ProductionOwnerMissing,
    OwnerIdentityUnverified,
    SingleReaderUnproven,
    SingleWriterUnproven,
    TransportBindingUnproven,
    RxDispatchOwnerMissing,
    QueuesNotQuiescent,
    W1DiagnosticSelected,
    W1StateUnreconciled,
    SecondReaderOrWriter,
};

static inline const char *rpmOwnerBlockerName(RpmOwnerBlocker blocker)
{
    switch (blocker) {
    case RpmOwnerBlocker::None: return "none";
    case RpmOwnerBlocker::ProductionOwnerMissing: return "rpm-production-owner-missing";
    case RpmOwnerBlocker::OwnerIdentityUnverified: return "rpm-owner-identity-unverified";
    case RpmOwnerBlocker::SingleReaderUnproven: return "rpm-single-reader-unproven";
    case RpmOwnerBlocker::SingleWriterUnproven: return "rpm-single-writer-unproven";
    case RpmOwnerBlocker::TransportBindingUnproven: return "rpm-transport-owner-binding-unproven";
    case RpmOwnerBlocker::RxDispatchOwnerMissing: return "rpm-rx-dispatch-owner-missing";
    case RpmOwnerBlocker::QueuesNotQuiescent: return "rpm-queues-not-quiescent";
    case RpmOwnerBlocker::W1DiagnosticSelected: return "rpm-w1-raw-diagnostic-selected";
    case RpmOwnerBlocker::W1StateUnreconciled: return "rpm-w1-raw-state-unreconciled";
    case RpmOwnerBlocker::SecondReaderOrWriter: return "rpm-second-reader-or-writer";
    default: return "invalid";
    }
}

// Every field is an evidence claim, not an observed hardware state by itself.
// In particular, production_owner_ready alone is not enough: the owner must
// also identify itself, prove global single-reader/single-writer ownership,
// bind the one transport object, own RX dispatch, and present quiescent rings.
// w1_raw_diagnostic_selected and w1_raw_ring_touched are persistent conflicts;
// a completed W1 run does not erase the fact that its raw path touched the
// shared rings.  Such a boot must not silently hand the rings to MxVoteManager.
// This is communication/transport ownership evidence only.  It is not a
// PMIC/GPU regulator baseline; those baselines live in PowerLeaseBaseline,
// GpuSupplyInputs::shared_mx_baseline_known, and the GPU fresh-read state.
// Do not infer this evidence from later VERSION/OPEN or supply readbacks.
struct RpmOwnerEvidence {
    bool production_owner_ready;
    bool owner_identity_verified;
    bool global_single_reader_proven;
    bool global_single_writer_proven;
    bool transport_bound_to_owner;
    bool rx_dispatch_owner_ready;
    bool queues_quiescent;
    bool w1_raw_diagnostic_selected;
    bool w1_raw_ring_touched;
    bool other_reader_or_writer_present;
};

struct RpmOwnerAssessment {
    RpmOwnerBlocker first_blocker;
    uint32_t blocker_mask;
};

static inline bool rpmOwnerReady(const RpmOwnerAssessment &assessment)
{
    return assessment.first_blocker == RpmOwnerBlocker::None &&
           assessment.blocker_mask == kRpmOwnerBlockerNone;
}

static inline RpmOwnerAssessment assessRpmOwner(const RpmOwnerEvidence &evidence)
{
    uint32_t mask = kRpmOwnerBlockerNone;
    RpmOwnerBlocker first = RpmOwnerBlocker::None;
    auto add = [&](bool blocked, RpmOwnerBlocker blocker, uint32_t bit) {
        if (!blocked) return;
        if (first == RpmOwnerBlocker::None) first = blocker;
        mask |= bit;
    };

    // Raw diagnostics are checked first because they directly violate the
    // single-transport invariant even if the production-owner metadata looks
    // complete.  A ring that was touched remains unreconciled for this check.
    add(evidence.w1_raw_diagnostic_selected, RpmOwnerBlocker::W1DiagnosticSelected,
        kRpmOwnerBlockerW1DiagnosticSelected);
    add(evidence.w1_raw_ring_touched, RpmOwnerBlocker::W1StateUnreconciled,
        kRpmOwnerBlockerW1StateUnreconciled);
    add(evidence.other_reader_or_writer_present, RpmOwnerBlocker::SecondReaderOrWriter,
        kRpmOwnerBlockerSecondReaderOrWriter);
    add(!evidence.production_owner_ready, RpmOwnerBlocker::ProductionOwnerMissing,
        kRpmOwnerBlockerProductionOwnerMissing);
    add(!evidence.owner_identity_verified, RpmOwnerBlocker::OwnerIdentityUnverified,
        kRpmOwnerBlockerOwnerIdentityUnverified);
    add(!evidence.global_single_reader_proven, RpmOwnerBlocker::SingleReaderUnproven,
        kRpmOwnerBlockerSingleReaderUnproven);
    add(!evidence.global_single_writer_proven, RpmOwnerBlocker::SingleWriterUnproven,
        kRpmOwnerBlockerSingleWriterUnproven);
    add(!evidence.transport_bound_to_owner, RpmOwnerBlocker::TransportBindingUnproven,
        kRpmOwnerBlockerTransportBindingUnproven);
    add(!evidence.rx_dispatch_owner_ready, RpmOwnerBlocker::RxDispatchOwnerMissing,
        kRpmOwnerBlockerRxDispatchOwnerMissing);
    add(!evidence.queues_quiescent, RpmOwnerBlocker::QueuesNotQuiescent,
        kRpmOwnerBlockerQueuesNotQuiescent);

    return {first, mask};
}

}  // namespace cheeseburger_rpm_owner
