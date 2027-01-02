// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Host regression for the main-tree B3i role-aware RPM session slot.
//
// This drives the same rpmslot::RpmSessionSlot / rpmslot::rpmSessionWrite logic that
// NativeCheeseburgerInput.cpp uses, together with the real
// rpmsession::RpmOwnerSessionCore, the CheeseburgerGpuA2B24Core handshake runner and the
// fake RPM ring transport.  It proves role ownership, refusal with zero extra
// I/O, a normal handshake, failure cleanup and stale lease/flush epoch
// invalidation.  It never maps real MMIO.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

#include "CheeseburgerGpuA2B24Core.h"
#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmSessionSlot.h"

namespace rpmslot = cheeseburger_rpm_session;
using namespace cheeseburger_rpm_ring;
namespace rpmsession = cheeseburger_rpm_owner_session;
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_rx;
using namespace cheeseburger_rpm_test;
namespace a2b24 = cheeseburger_gpu_a2b24;

// R2.64: the Native slot must be constant-initialized.  Post-EBS sampling
// runs before native_cheeseburger_input_static_init(), so relying on the
// translation unit's dynamic constructor leaves arbiter_ unset.
static rpmslot::RpmSessionArbiter gR264ConstantInitArbiter;
[[maybe_unused]] static constexpr rpmslot::RpmSessionSlot
    gR264ConstantInitSlot(&gR264ConstantInitArbiter);

static rpmslot::RpmOwnerEvidence completeEvidence()
{
    rpmslot::RpmOwnerEvidence evidence = {};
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

// Test-only policy: shipped Native keeps the default constructor (production
// disabled) and never installs this evidence.  The policy exists only so the
// host test can exercise the ownership checks that run behind the gate.
static rpmslot::RpmSessionPolicy openPolicy()
{
    rpmslot::RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = completeEvidence();
    return policy;
}

struct WriteCounter {
    uint32_t calls = 0u;
    uintptr_t base = 0u;
    uint32_t offset = 0u;
    uint32_t value = 0u;
};

static bool countedWrite(WriteCounter *counter, uintptr_t base,
                         uint32_t offset, uint32_t value)
{
    ++counter->calls;
    counter->base = base;
    counter->offset = offset;
    counter->value = value;
    return true;
}

static std::vector<uint32_t> openFrame(uint32_t rcid, const char *name,
                                       uint32_t name_length)
{
    const uint32_t bytes = 8u + ((name_length + 7u) & ~7u);
    std::vector<uint32_t> words(bytes / 4u, 0u);
    words[0] = (rcid << 16u) | 2u;
    words[1] = name_length;
    for (uint32_t i = 0u; i < name_length; ++i) {
        words[2u + i / 4u] |= static_cast<uint32_t>(
            static_cast<uint8_t>(name[i])) << ((i & 3u) * 8u);
    }
    return words;
}

static void push(FakeRpmRing &fake, const std::vector<uint32_t> &words)
{
    fake.pushRx(words.data(), static_cast<uint32_t>(words.size()));
}

static void consumeTx(FakeRpmRing &fake)
{
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
}

struct HandshakeFixture {
    FakeRpmRing fake;
    rpmslot::RpmSessionSlot *slot = nullptr;
    uint32_t open_calls = 0u;
    uint32_t close_calls = 0u;
    uint32_t read_calls = 0u;
    uint32_t write_calls = 0u;
    uint32_t denied_writes = 0u;
    uint32_t irq_calls = 0u;
    bool fail_open = false;
};

static bool fixtureOpen(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    ++fixture->open_calls;
    return !fixture->fail_open;
}

static uint32_t fixtureRead32(void *context, uint32_t offset)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    ++fixture->read_calls;
    return FakeRpmRing::read32(&fixture->fake, offset);
}

// Mirrors Native's w1RpmWrite32 -> w1RpmLeaseWrite -> rpmslot::rpmSessionWrite path:
// a denied role never reaches the transport.
static void fixtureWrite32(void *context, uint32_t offset, uint32_t value)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    const bool allowed = rpmslot::rpmSessionWrite(
        *fixture->slot, rpmslot::RpmSessionRole::Production, 0u, offset, value,
        [fixture](uintptr_t, uint32_t o, uint32_t v) {
            FakeRpmRing::write32(&fixture->fake, o, v);
        });
    if (allowed)
        ++fixture->write_calls;
    else
        ++fixture->denied_writes;
}

static void fixtureBarrier(void *)
{
}

static bool fixtureNotifyIrq(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    if (!fixture->slot->validFor(rpmslot::RpmSessionRole::Production)) {
        ++fixture->denied_writes;
        return false;
    }
    ++fixture->irq_calls;
    return FakeRpmRing::notifyIrq(&fixture->fake);
}

static RpmRingOps fixtureOps(void *context)
{
    return {context, &fixtureRead32, &fixtureWrite32,
            &fixtureBarrier, &fixtureNotifyIrq};
}

static cb_smem::RpmLayout fixtureLayout(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    return fixture->fake.layout;
}

static void fixtureClose(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    ++fixture->close_calls;
}

static a2b24::HandshakePort makeFixturePort(HandshakeFixture &fixture)
{
    return {&fixture, &fixtureOpen, &fixtureOps, &fixtureLayout, &fixtureClose};
}

static void testProductionGateStaysClosedAndWrongRoleWritesZero()
{
    // Default constructor: production backend disabled and every evidence
    // bit false, exactly as shipped in NativeCheeseburgerInput.cpp.
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(!slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::ProductionBackendDisabled);
    assert(!slot.valid());
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);

    WriteCounter counter;
    assert(!rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 0x11u,
        [&counter](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&counter, b, o, v);
        }));
    assert(counter.calls == 0u);
    assert(!rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::Production, 0x1000u, 0x40u, 0x11u,
        [&counter](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&counter, b, o, v);
        }));
    assert(counter.calls == 0u);
}

static void testW1CannotBorrowOrReleaseProduction()
{
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::W1Diagnostic);

    WriteCounter w1_counter;
    assert(rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 0x1234u,
        [&w1_counter](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&w1_counter, b, o, v);
        }));
    assert(w1_counter.calls == 1u && w1_counter.offset == 0x40u);
    assert(arbiter.w1RingTouched());

    // A Production-role write while the slot holds W1 must not reach I/O.
    WriteCounter production_counter;
    assert(!rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::Production, 0x1000u, 0x44u, 0x5678u,
        [&production_counter](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&production_counter, b, o, v);
        }));
    assert(production_counter.calls == 0u);

    // A2b24's release attempt must not release W1's lease.
    assert(!slot.releaseOwned(rpmslot::RpmSessionRole::Production));
    assert(slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::W1Diagnostic);

    // A2b24's ensure attempt is refused without touching the arbiter or I/O.
    const uint32_t attempts_before = arbiter.acquisitionAttempts();
    assert(!slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::Contended);
    assert(arbiter.acquisitionAttempts() == attempts_before);
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::W1Diagnostic);

    rpmslot::RpmTransportLease old = slot.lease();
    assert(slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(!old.valid());
    assert(!old.release());
    assert(!old.markDiagnosticRingTouched());

    // The slot is single-attempt per role; after W1 was released, a Production
    // request is denied by the arbiter's boot-long W1 selection flag.
    assert(!slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(!slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::W1DiagnosticSelected);
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

static void testA2b24CannotBorrowOrReleaseW1()
{
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
    assert(slot.validFor(rpmslot::RpmSessionRole::Production));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::Production);

    // W1's ensure attempt is refused and does not select W1.
    assert(!slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::Contended);
    assert(!arbiter.w1Selected());
    assert(!arbiter.w1RingTouched());
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::Production);

    WriteCounter denied;
    assert(!rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 1u,
        [&denied](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&denied, b, o, v);
        }));
    assert(denied.calls == 0u);

    // W1's end/release must not release the Production lease.
    assert(!slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(slot.validFor(rpmslot::RpmSessionRole::Production));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::Production);

    // The role owner itself can still write and release.
    WriteCounter allowed;
    assert(rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::Production, 0x1000u, 0x40u, 2u,
        [&allowed](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&allowed, b, o, v);
        }));
    assert(allowed.calls == 1u);
    assert(arbiter.w1RingTouched() == false);
    assert(slot.releaseOwned(rpmslot::RpmSessionRole::Production));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);

    // The slot remembers the Production attempt for this boot.
    assert(!slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::Contended);
}

static void testHandshakeThroughGatedFakeTransportSucceeds()
{
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));

    HandshakeFixture fixture;
    fixture.slot = &slot;
    rpmsession::RpmOwnerSessionCore session;
    a2b24::RpmHandshakeOnlyRunner runner(
        session, makeFixturePort(fixture), 1000000u);

    assert(runner.start(1000u));
    assert(runner.stage() == a2b24::HandshakeStage::VersionSent);
    assert(session.bound());
    assert(session.role() == rpmsession::RpmSessionRole::ProductionHandshake);
    assert(!session.productionTransport().valid());
    assert(session.exclusiveAccessClaimed());
    assert(fixture.write_calls > 0u);
    assert(fixture.denied_writes == 0u);
    assert(slot.validFor(rpmslot::RpmSessionRole::Production));

    // The peer consumes the VERSION TX and returns its own handshake frames.
    consumeTx(fixture.fake);
    uint32_t peer_version[2] = {};
    buildRpmVersionRequest(peer_version);
    fixture.fake.pushRx(peer_version, 2u);
    uint32_t peer_version_ack[2] = {};
    buildRpmVersionAck(peer_version_ack);
    fixture.fake.pushRx(peer_version_ack, 2u);
    std::vector<uint32_t> peer_open = openFrame(3u, "rpm_requests", 13u);
    push(fixture.fake, peer_open);
    std::vector<uint32_t> unrelated_open = openFrame(4u, "glink_ssr", 10u);
    push(fixture.fake, unrelated_open);
    assert(runner.poll(2000u) == a2b24::HandshakeStage::OpenSent);
    assert(runner.peerVersionRequestSeen());
    assert(runner.peerVersionAckSeen());
    assert(runner.peerOpenRequestSeen());
    assert(!runner.peerOpenAckSeen());
    assert(runner.localOpenSent());
    consumeTx(fixture.fake);

    uint32_t open_ack[2] = {};
    buildRpmOpenAck(1u, open_ack);
    fixture.fake.pushRx(open_ack, 2u);
    assert(runner.poll(3000u) == a2b24::HandshakeStage::Ready);
    assert(runner.peerOpenAckSeen());
    assert(runner.readyObserved());
    assert(session.openReady());

    // Even after READY there is no resource-submit transport.
    assert(!session.productionTransport().valid());
    assert(!session.resourceSubmitEnabled());

    assert(runner.finish());
    assert(!session.bound());
    assert(!session.productionEnabled());
    assert(!session.exclusiveAccessClaimed());
    assert(fixture.close_calls == 1u);
    assert(fixture.denied_writes == 0u);

    assert(slot.releaseOwned(rpmslot::RpmSessionRole::Production));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(!slot.valid());
    assert(fixture.write_calls > 0u);
}

static void testHandshakeRefusedWhileW1HoldsTheSlot()
{
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    assert(slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic));

    HandshakeFixture fixture;
    fixture.slot = &slot;

    // Native calls the Production ensure first and returns before the runner
    // is constructed.  With W1 holding the slot this must be refused with
    // zero open/read/write callbacks.
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(!slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::Contended);
    assert(fixture.open_calls == 0u);
    assert(fixture.read_calls == 0u);
    assert(fixture.write_calls == 0u);
    assert(fixture.irq_calls == 0u);
    assert(fixture.denied_writes == 0u);
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::W1Diagnostic);

    // A gated Production write also refuses without touching the fake ring.
    assert(!rpmslot::rpmSessionWrite(
        slot, rpmslot::RpmSessionRole::Production, 0u, 0x200u, 8u,
        [&fixture](uintptr_t, uint32_t o, uint32_t v) {
            FakeRpmRing::write32(&fixture.fake, o, v);
            ++fixture.write_calls;
        }));
    assert(fixture.write_calls == 0u);

    assert(slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

static void testHandshakeFailureCleanupReleasesProductionRole()
{
    // Dirty queue: the runner refuses before any TX write, closes its port and
    // releases the session claim.  The Production slot lease is then released
    // by its owning path.
    {
        rpmslot::RpmSessionArbiter arbiter(openPolicy());
        rpmslot::RpmSessionSlot slot(&arbiter);
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));

        HandshakeFixture fixture;
        fixture.slot = &slot;
        fixture.fake.put(fixture.fake.layout.tx + 4u, 8u);
        rpmsession::RpmOwnerSessionCore session;
        a2b24::RpmHandshakeOnlyRunner runner(
            session, makeFixturePort(fixture), 1000000u);
        assert(!runner.start(1000u));
        assert(runner.stage() == a2b24::HandshakeStage::DirtyQueue);
        assert(fixture.write_calls == 0u);
        assert(fixture.denied_writes == 0u);
        assert(fixture.open_calls == 1u);
        assert(fixture.close_calls == 1u);
        assert(!session.bound());
        assert(!session.productionEnabled());
        assert(!session.exclusiveAccessClaimed());

        assert(slot.releaseOwned(rpmslot::RpmSessionRole::Production));
        assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    }

    // Timeout after a published VERSION leaves the queue non-empty: finish
    // reports the retained fault and still clears the session claim.
    {
        rpmslot::RpmSessionArbiter arbiter(openPolicy());
        rpmslot::RpmSessionSlot slot(&arbiter);
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));

        HandshakeFixture fixture;
        fixture.slot = &slot;
        rpmsession::RpmOwnerSessionCore session;
        a2b24::RpmHandshakeOnlyRunner runner(
            session, makeFixturePort(fixture), 1000000u);
        assert(runner.start(1000u));
        const uint32_t reads = fixture.fake.read_calls;
        assert(runner.poll(1001000u) == a2b24::HandshakeStage::TimedOut);
        assert(fixture.fake.read_calls == reads);
        assert(!runner.finish());
        assert(runner.finishBlocker() == rpmsession::RpmGenerationBlocker::QueueNonEmpty);
        assert(session.faulted());
        assert(!session.bound());
        assert(!session.exclusiveAccessClaimed());
        assert(fixture.close_calls == 1u);

        assert(slot.releaseOwned(rpmslot::RpmSessionRole::Production));
        assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
        assert(!slot.validFor(rpmslot::RpmSessionRole::Production));
    }
}

static void testOldLeaseAndFlushEpochInvalidation()
{
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot first(&arbiter);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(first.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    const uint32_t generation = first.ownerGeneration();
    const uint32_t binding = first.bindingEpoch();
    const uint32_t flush = first.flushEpoch();
    rpmslot::RpmTransportLease old = first.lease();
    assert(old.valid());

    uint32_t advanced = 0u;
    assert(first.advanceFlushEpoch(rpmslot::RpmSessionRole::W1Diagnostic, &advanced));
    assert(advanced != flush);
    assert(first.flushEpoch() == advanced);
    // The wrong role cannot advance the W1 diagnostic's flush epoch.
    uint32_t unchanged = 0u;
    assert(!first.advanceFlushEpoch(rpmslot::RpmSessionRole::Production, &unchanged));
    assert(first.flushEpoch() == advanced);

    assert(first.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(!old.valid());
    assert(!old.release());
    assert(!old.advanceFlushEpoch(&unchanged));
    assert(!old.markDiagnosticRingTouched());

    // A fresh slot on the same arbiter gets a new generation, binding epoch
    // and flush epoch; the stale lease copy stays invalid.
    rpmslot::RpmSessionSlot second(&arbiter);
    assert(second.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(second.ownerGeneration() != generation);
    assert(second.bindingEpoch() != binding);
    assert(second.flushEpoch() != advanced);
    assert(!old.valid());
    WriteCounter counter;
    assert(rpmslot::rpmSessionWrite(
        second, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 3u,
        [&counter](uintptr_t b, uint32_t o, uint32_t v) {
            (void)countedWrite(&counter, b, o, v);
        }));
    assert(counter.calls == 1u);
    assert(second.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

static void testExclusiveGrantTokenIsolation()
{
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    uint32_t token = 0u;
    assert(slot.ensureExclusive(rpmslot::RpmSessionRole::Production, &token,
                                &blocker));
    assert(token != 0u && blocker == rpmslot::RpmSessionBlocker::None);
    assert(slot.validForGrant(rpmslot::RpmSessionRole::Production, token));
    assert(!slot.validForGrant(rpmslot::RpmSessionRole::Production,
                               token ^ 1u));
    assert(!slot.validForGrant(rpmslot::RpmSessionRole::W1Diagnostic,
                               token));

    // A second exclusive acquire on the same slot never reuses the first
    // grant and does not modify it.
    uint32_t second = 0xdeadbeefu;
    assert(!slot.ensureExclusive(rpmslot::RpmSessionRole::Production, &second,
                                 &blocker));
    assert(second == 0u &&
           blocker == rpmslot::RpmSessionBlocker::Contended);
    assert(slot.validForGrant(rpmslot::RpmSessionRole::Production, token));

    // Wrong token cannot release; the right token releases exactly once.
    assert(!slot.releaseGrant(rpmslot::RpmSessionRole::Production,
                              token ^ 1u));
    assert(slot.releaseGrant(rpmslot::RpmSessionRole::Production, token));
    assert(!slot.valid());
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(!slot.releaseGrant(rpmslot::RpmSessionRole::Production, token));

    // The slot records the attempt; a fresh slot on the same arbiter gets a
    // new token and rejects the old one.
    assert(!slot.ensureExclusive(rpmslot::RpmSessionRole::Production, &second,
                                 &blocker));
    rpmslot::RpmSessionSlot fresh(&arbiter);
    uint32_t third = 0u;
    assert(fresh.ensureExclusive(rpmslot::RpmSessionRole::Production, &third,
                                 &blocker));
    assert(third != 0u);
    // Grant tokens are scoped to their slot instance: the released old slot
    // no longer accepts its old token, and a fresh slot accepts only its own.
    assert(!slot.validForGrant(rpmslot::RpmSessionRole::Production, token));
    assert(fresh.validForGrant(rpmslot::RpmSessionRole::Production, third));
    assert(fresh.releaseGrant(rpmslot::RpmSessionRole::Production, third));
    assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

static void testR264DescriptorLeaseSpansThreePhases()
{
    // Mirrors Native's postebs -> first -> prelocal descriptor diagnostic:
    // one W1Diagnostic arbitration and one lease generation, three short
    // per-phase local claims, no ring access, then exactly one release.
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmsession::RpmOwnerSessionCore session;
    FakeRpmRing fake;

    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    const uint32_t generation = slot.ownerGeneration();
    const uint32_t binding = slot.bindingEpoch();
    const uint32_t flush = slot.flushEpoch();
    const uint32_t attempts = arbiter.acquisitionAttempts();
    assert(generation != 0u && binding != 0u && flush != 0u);
    assert(attempts == 1u);

    // postebs (before static init of the owner-session object): the slot
    // lease is the persistent identity, while a local owner-session claim is
    // not required until the input thread is running.
    assert(slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));

    // first: acquire and release only the per-phase local claim.
    assert(session.claimExclusiveAccess());
    assert(session.releaseExclusiveAccess());
    assert(slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));

    // A concurrent local claimant may make the next sample miss its window,
    // but that failure must not release the shared W1 lease or the other
    // claimant, and it must not allocate another arbiter generation.
    assert(session.claimExclusiveAccess());
    assert(slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::None);
    assert(arbiter.acquisitionAttempts() == attempts);
    assert(!session.claimExclusiveAccess());
    assert(!slot.releaseOwned(rpmslot::RpmSessionRole::Production));
    assert(slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(session.exclusiveAccessClaimed());
    assert(slot.ownerGeneration() == generation);
    assert(slot.bindingEpoch() == binding);
    assert(slot.flushEpoch() == flush);
    assert(session.releaseExclusiveAccess());

    // prelocal: a later phase can still take the same lease.
    assert(session.claimExclusiveAccess());
    assert(session.releaseExclusiveAccess());
    assert(slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(arbiter.acquisitionAttempts() == attempts);

    // No phase bound or touched the RPM ring.
    assert(fake.read_calls == 0u);
    assert(fake.write_calls == 0u);
    assert(fake.irq_calls == 0u);

    // One normal release, then no duplicate release or same-role re-entry.
    assert(slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(!slot.valid());
    assert(!session.exclusiveAccessClaimed());
    assert(!slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(!slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::Contended);
    assert(arbiter.acquisitionAttempts() == attempts);
}

int main()
{
    testProductionGateStaysClosedAndWrongRoleWritesZero();
    testW1CannotBorrowOrReleaseProduction();
    testA2b24CannotBorrowOrReleaseW1();
    testHandshakeThroughGatedFakeTransportSucceeds();
    testHandshakeRefusedWhileW1HoldsTheSlot();
    testHandshakeFailureCleanupReleasesProductionRole();
    testExclusiveGrantTokenIsolation();
    testOldLeaseAndFlushEpochInvalidation();
    testR264DescriptorLeaseSpansThreePhases();
    std::puts("PASS: main RPM session slot role ownership regressions");
    return 0;
}
