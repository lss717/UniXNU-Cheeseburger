// Host regression for the main-tree B3i RPM session arbiter.
// This is a pure admission/lease test; it never maps or touches RPM MMIO.
#include <atomic>
#include <cassert>
#include <cstdio>
#include <thread>
#include <vector>
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmOwnerSessionCore.h"

using namespace cheeseburger_rpm_session;

static RpmOwnerEvidence completeEvidence()
{
    RpmOwnerEvidence evidence = {};
    evidence.production_owner_ready = true;
    evidence.owner_identity_verified = true;
    evidence.global_single_reader_proven = true;
    evidence.global_single_writer_proven = true;
    evidence.transport_bound_to_owner = true;
    evidence.rx_dispatch_owner_ready = true;
    evidence.queues_quiescent = true;
    evidence.owner_baseline_verified = true;
    evidence.other_reader_or_writer_present = false;
    return evidence;
}

static void testProductionDefaultsClosed()
{
    // Importing the shared transport must not arm a second RPM writer.
    cheeseburger_rpm_owner_session::RpmOwnerSessionCore transport;
    assert(!transport.exclusiveAccessClaimed());
    assert(!transport.productionEnabled());
    assert(!transport.resourceSubmitEnabled());
    assert(!transport.productionTransport().valid());

    RpmSessionArbiter arbiter;
    RpmSessionBlocker blocker = RpmSessionBlocker::None;
    RpmTransportLease lease = arbiter.acquireProduction(&blocker);
    assert(!lease.valid());
    assert(blocker == RpmSessionBlocker::ProductionBackendDisabled);
    assert(arbiter.activeRole() == RpmSessionRole::None);
    assert(arbiter.acquisitionAttempts() == 1u);

    RpmSessionPolicy enabled = {};
    enabled.production_backend_enabled = true;
    RpmSessionArbiter missing_evidence(enabled);
    lease = missing_evidence.acquireProduction(&blocker);
    assert(!lease.valid());
    assert(blocker == RpmSessionBlocker::OwnerEvidenceMissing);
    enabled.evidence = completeEvidence();
    enabled.evidence.other_reader_or_writer_present = true;
    RpmSessionArbiter conflicting_owner(enabled);
    lease = conflicting_owner.acquireProduction(&blocker);
    assert(!lease.valid());
    assert(blocker == RpmSessionBlocker::OtherReaderOrWriter);
}

static void testEveryProductionEvidenceFieldIsRequired()
{
    // 0x00100000/0x00200000/0x00400000 in RpmEbsCapture.h are diagnostic
    // "unobserved" bits.  These assertions exercise the separate, real
    // production admission bundle in RpmSessionArbiter.h: every field except
    // the negative other_reader_or_writer_present bit must be true.
    for (unsigned bit = 0u; bit < 8u; ++bit) {
        RpmSessionPolicy policy = {};
        policy.production_backend_enabled = true;
        policy.evidence = completeEvidence();
        switch (bit) {
        case 0u: policy.evidence.production_owner_ready = false; break;
        case 1u: policy.evidence.owner_identity_verified = false; break;
        case 2u: policy.evidence.global_single_reader_proven = false; break;
        case 3u: policy.evidence.global_single_writer_proven = false; break;
        case 4u: policy.evidence.transport_bound_to_owner = false; break;
        case 5u: policy.evidence.rx_dispatch_owner_ready = false; break;
        case 6u: policy.evidence.queues_quiescent = false; break;
        case 7u: policy.evidence.owner_baseline_verified = false; break;
        default: assert(false);
        }
        RpmSessionArbiter arbiter(policy);
        RpmSessionBlocker blocker = RpmSessionBlocker::None;
        RpmTransportLease lease = arbiter.acquireProduction(&blocker);
        assert(!lease.valid());
        assert(blocker == RpmSessionBlocker::OwnerEvidenceMissing);
        assert(arbiter.activeRole() == RpmSessionRole::None);
    }

    RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = completeEvidence();
    policy.evidence.other_reader_or_writer_present = true;
    RpmSessionArbiter conflict(policy);
    RpmSessionBlocker blocker = RpmSessionBlocker::None;
    assert(!conflict.acquireProduction(&blocker).valid());
    assert(blocker == RpmSessionBlocker::OtherReaderOrWriter);

    policy.evidence = completeEvidence();
    RpmSessionArbiter ready(policy);
    RpmTransportLease lease = ready.acquireProduction(&blocker);
    assert(lease.valid());
    assert(blocker == RpmSessionBlocker::None);
    assert(lease.release());
}

static void testW1OwnsOnlyLeaseAndBlocksProductionForBoot()
{
    RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = completeEvidence();
    RpmSessionArbiter arbiter(policy);
    RpmSessionBlocker blocker = RpmSessionBlocker::None;
    RpmTransportLease w1 = arbiter.acquireDiagnostic(&blocker);
    assert(w1.valid());
    assert(blocker == RpmSessionBlocker::None);
    assert(w1.role() == RpmSessionRole::W1Diagnostic);
    assert(w1.ownerGeneration() != 0u);
    assert(w1.bindingEpoch() != 0u);
    assert(w1.flushEpoch() != 0u);
    assert(arbiter.activeRole() == RpmSessionRole::W1Diagnostic);
    assert(arbiter.w1Selected());
    assert(!arbiter.w1RingTouched());

    RpmTransportLease second = arbiter.acquireDiagnostic(&blocker);
    assert(!second.valid());
    assert(blocker == RpmSessionBlocker::Contended);
    assert(arbiter.contentionCount() == 1u);

    RpmTransportLease production = arbiter.acquireProduction(&blocker);
    assert(!production.valid());
    assert(blocker == RpmSessionBlocker::W1DiagnosticSelected);

    assert(w1.markDiagnosticRingTouched());
    assert(arbiter.w1RingTouched());
    assert(w1.release());
    assert(!w1.valid());
    assert(arbiter.activeRole() == RpmSessionRole::None);

    // Even with every production claim present, W1 selection/touch persists for
    // this boot and prevents a silent handoff.
    production = arbiter.acquireProduction(&blocker);
    assert(!production.valid());
    assert(blocker == RpmSessionBlocker::W1DiagnosticSelected);
    assert(arbiter.activeRole() == RpmSessionRole::None);
}

static void testProductionAndW1ShareOneLease()
{
    RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = completeEvidence();
    RpmSessionArbiter arbiter(policy);
    RpmSessionBlocker blocker = RpmSessionBlocker::None;

    RpmTransportLease production = arbiter.acquireProduction(&blocker);
    assert(production.valid());
    assert(production.role() == RpmSessionRole::Production);
    RpmTransportLease w1 = arbiter.acquireDiagnostic(&blocker);
    assert(!w1.valid());
    assert(blocker == RpmSessionBlocker::Contended);
    assert(!arbiter.w1Selected());
    assert(production.release());

    w1 = arbiter.acquireDiagnostic(&blocker);
    assert(w1.valid());
    assert(w1.release());
    production = arbiter.acquireProduction(&blocker);
    assert(!production.valid());
    assert(blocker == RpmSessionBlocker::W1DiagnosticSelected);
}

static void testGenerationBindingAndFlushEpochInvalidateOldLeases()
{
    RpmSessionArbiter arbiter;
    RpmSessionBlocker blocker = RpmSessionBlocker::None;
    RpmTransportLease first = arbiter.acquireDiagnostic(&blocker);
    assert(first.valid());
    RpmTransportLease stale = first;
    const uint32_t first_generation = first.ownerGeneration();
    const uint32_t first_binding = first.bindingEpoch();
    const uint32_t first_flush = first.flushEpoch();

    uint32_t advanced = 0u;
    assert(first.advanceFlushEpoch(&advanced));
    assert(advanced != first_flush);
    assert(first.flushEpoch() == advanced);
    assert(first.valid());

    assert(first.release());
    assert(!stale.valid());
    assert(!stale.markDiagnosticRingTouched());
    assert(!stale.release());

    RpmTransportLease second = arbiter.acquireDiagnostic(&blocker);
    assert(second.valid());
    assert(second.ownerGeneration() != first_generation);
    assert(second.bindingEpoch() != first_binding);
    assert(second.flushEpoch() != advanced);
    assert(!stale.valid());
    assert(second.release());
    assert(!arbiter.w1RingTouched());
}

static void testConcurrentAcquireHasAtMostOneOwner()
{
    RpmSessionArbiter arbiter;
    std::atomic<unsigned> inside(0u);
    std::atomic<unsigned> successes(0u);
    std::atomic<unsigned> violations(0u);
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < 4u; ++t) {
        threads.emplace_back([&]() {
            for (unsigned i = 0; i < 2000u; ++i) {
                RpmTransportLease lease = arbiter.acquireDiagnostic();
                if (!lease.valid())
                    continue;
                if (inside.fetch_add(1u, std::memory_order_acq_rel) != 0u)
                    violations.fetch_add(1u, std::memory_order_relaxed);
                std::this_thread::yield();
                inside.fetch_sub(1u, std::memory_order_acq_rel);
                successes.fetch_add(1u, std::memory_order_relaxed);
                assert(lease.release());
            }
        });
    }
    for (std::thread &thread : threads)
        thread.join();
    assert(violations.load() == 0u);
    assert(successes.load() > 0u);
    assert(arbiter.activeRole() == RpmSessionRole::None);
    assert(arbiter.acquisitionAttempts() == 8000u);
    assert(arbiter.contentionCount() > 0u);
}

int main()
{
    testProductionDefaultsClosed();
    testEveryProductionEvidenceFieldIsRequired();
    testW1OwnsOnlyLeaseAndBlocksProductionForBoot();
    testProductionAndW1ShareOneLease();
    testGenerationBindingAndFlushEpochInvalidateOldLeases();
    testConcurrentAcquireHasAtMostOneOwner();
    std::puts("rpm-session-arbiter: PASS");
    return 0;
}
