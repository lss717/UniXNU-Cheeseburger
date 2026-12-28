// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmOwnerCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_rpm_owner;

static RpmOwnerEvidence ready_evidence()
{
    RpmOwnerEvidence e = {};
    e.production_owner_ready = true;
    e.owner_identity_verified = true;
    e.global_single_reader_proven = true;
    e.global_single_writer_proven = true;
    e.transport_bound_to_owner = true;
    e.rx_dispatch_owner_ready = true;
    e.queues_quiescent = true;
    return e;
}

int main()
{
    {
        const RpmOwnerAssessment a = assessRpmOwner(ready_evidence());
        assert(a.first_blocker == RpmOwnerBlocker::None);
        assert(a.blocker_mask == kRpmOwnerBlockerNone);
        assert(rpmOwnerReady(a));
        assert(std::strcmp(rpmOwnerBlockerName(a.first_blocker), "none") == 0);
    }

    // No evidence at all is a hard block, not a permissive default.
    {
        RpmOwnerEvidence e = {};
        const RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::ProductionOwnerMissing);
        assert(a.blocker_mask & kRpmOwnerBlockerProductionOwnerMissing);
        assert(a.blocker_mask & kRpmOwnerBlockerOwnerIdentityUnverified);
        assert(a.blocker_mask & kRpmOwnerBlockerSingleReaderUnproven);
        assert(a.blocker_mask & kRpmOwnerBlockerSingleWriterUnproven);
        assert(a.blocker_mask & kRpmOwnerBlockerTransportBindingUnproven);
        assert(a.blocker_mask & kRpmOwnerBlockerRxDispatchOwnerMissing);
        assert(a.blocker_mask & kRpmOwnerBlockerQueuesNotQuiescent);
        assert(!rpmOwnerReady(a));
    }

    // W1 raw probes own the rings directly and cannot coexist with the
    // production MxVoteManager transport, even if all owner metadata is set.
    {
        RpmOwnerEvidence e = ready_evidence();
        e.w1_raw_diagnostic_selected = true;
        const RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::W1DiagnosticSelected);
        assert(a.blocker_mask == kRpmOwnerBlockerW1DiagnosticSelected);
        assert(std::strcmp(rpmOwnerBlockerName(a.first_blocker),
                           "rpm-w1-raw-diagnostic-selected") == 0);
    }

    // A completed W1 run, empty ring pair or probe latch is not a hand-off
    // proof; the raw state remains unreconciled until an explicit owner action.
    {
        RpmOwnerEvidence e = ready_evidence();
        e.w1_raw_ring_touched = true;
        const RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::W1StateUnreconciled);
        assert(a.blocker_mask == kRpmOwnerBlockerW1StateUnreconciled);
        assert(std::strcmp(rpmOwnerBlockerName(a.first_blocker),
                           "rpm-w1-raw-state-unreconciled") == 0);
    }

    // Any second reader/writer is a direct conflict.
    {
        RpmOwnerEvidence e = ready_evidence();
        e.other_reader_or_writer_present = true;
        const RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::SecondReaderOrWriter);
        assert(a.blocker_mask == kRpmOwnerBlockerSecondReaderOrWriter);
    }

    // A local object claim is not a global single-reader proof.  Check every
    // remaining admission fact independently so no boolean can be inferred
    // from a neighboring one.
    {
        RpmOwnerEvidence e = ready_evidence();
        e.production_owner_ready = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::ProductionOwnerMissing);
        assert(a.blocker_mask == kRpmOwnerBlockerProductionOwnerMissing);
    }
    {
        RpmOwnerEvidence e = ready_evidence();
        e.owner_identity_verified = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::OwnerIdentityUnverified);
        assert(a.blocker_mask == kRpmOwnerBlockerOwnerIdentityUnverified);
    }
    {
        RpmOwnerEvidence e = ready_evidence();
        e.global_single_reader_proven = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::SingleReaderUnproven);
        assert(a.blocker_mask == kRpmOwnerBlockerSingleReaderUnproven);
    }
    {
        RpmOwnerEvidence e = ready_evidence();
        e.global_single_writer_proven = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::SingleWriterUnproven);
        assert(a.blocker_mask == kRpmOwnerBlockerSingleWriterUnproven);
    }
    {
        RpmOwnerEvidence e = ready_evidence();
        e.transport_bound_to_owner = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::TransportBindingUnproven);
        assert(a.blocker_mask == kRpmOwnerBlockerTransportBindingUnproven);
    }
    {
        RpmOwnerEvidence e = ready_evidence();
        e.rx_dispatch_owner_ready = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::RxDispatchOwnerMissing);
        assert(a.blocker_mask == kRpmOwnerBlockerRxDispatchOwnerMissing);
    }
    {
        RpmOwnerEvidence e = ready_evidence();
        e.queues_quiescent = false;
        RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::QueuesNotQuiescent);
        assert(a.blocker_mask == kRpmOwnerBlockerQueuesNotQuiescent);
    }

    // Multiple failures are retained in one mask; the first blocker remains
    // deterministic for short serial diagnostics.
    {
        RpmOwnerEvidence e = {};
        e.w1_raw_diagnostic_selected = true;
        e.w1_raw_ring_touched = true;
        e.other_reader_or_writer_present = true;
        const RpmOwnerAssessment a = assessRpmOwner(e);
        assert(a.first_blocker == RpmOwnerBlocker::W1DiagnosticSelected);
        assert(a.blocker_mask & kRpmOwnerBlockerW1DiagnosticSelected);
        assert(a.blocker_mask & kRpmOwnerBlockerW1StateUnreconciled);
        assert(a.blocker_mask & kRpmOwnerBlockerSecondReaderOrWriter);
        assert(a.blocker_mask & kRpmOwnerBlockerProductionOwnerMissing);
    }

    std::puts("PASS: GPU-A2b.10 shared RPM owner admission regressions");
    return 0;
}
