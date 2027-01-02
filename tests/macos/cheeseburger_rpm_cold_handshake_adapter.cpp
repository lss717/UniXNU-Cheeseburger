// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.88 host regression: default-off, handshake-only admission of a v3 cold
// handoff through the single RpmSharedEntry/slot/session path.  Prequeued
// VERSION_ACKs are never accepted as responses to a later local VERSION.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "CheeseburgerRpmColdHandshakeAdapter.h"
#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"

using namespace cheeseburger_rpm_cold_handshake;
using namespace cheeseburger_rpm_test;

namespace rpmslot = cheeseburger_rpm_session;
namespace rpmshared = cheeseburger_rpm_shared_entry;

static ColdHandoffRecord coldRecord()
{
    return ColdHandoffRecord{1u, 40u, 7u, 0x7000u,
                             0x200u, 0x6f8u, 0x900u, 0x6f8u,
                             2u, 0u};
}

static RpmReadOnlyOps readOnly(FakeRpmRing &fake)
{
    return RpmReadOnlyOps{&fake, &FakeRpmRing::read32};
}

static void pushVersion(FakeRpmRing &fake, bool ack, uint32_t features)
{
    const uint32_t words[2] = {(1u << 16u) | (ack ? 1u : 0u), features};
    fake.pushRx(words, 2u);
}

static rpmslot::RpmSessionPolicy openPolicy()
{
    rpmslot::RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence.production_owner_ready = true;
    policy.evidence.owner_identity_verified = true;
    policy.evidence.global_single_reader_proven = true;
    policy.evidence.global_single_writer_proven = true;
    policy.evidence.transport_bound_to_owner = true;
    policy.evidence.rx_dispatch_owner_ready = true;
    policy.evidence.queues_quiescent = true;
    policy.evidence.owner_baseline_verified = true;
    policy.evidence.other_reader_or_writer_present = false;
    return policy;
}

struct Fixture {
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot;
    cheeseburger_rpm_owner_session::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry;
    FakeRpmRing fake;

    Fixture()
        : arbiter(openPolicy()), slot(&arbiter), entry(&slot, &session)
    {
    }
};

static Policy enabledPolicy()
{
    return Policy{true, OriginEvidence::VerifiedSameBootByCaller};
}

static void consumeTx(FakeRpmRing &fake)
{
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
}

static bool submitMx(rpmshared::RpmSharedEntry &entry, uint32_t id)
{
    uint32_t request[cheeseburger_rpm_mx::kRpmRequestWordCount] = {};
    if (!cheeseburger_rpm_mx::buildMxRequest(
            id, cheeseburger_rpm_mx::MxSet::Active,
            cheeseburger_rpm_mx::MxKey::Level, 128u, request))
        return false;
    return entry.submit(rpmshared::RpmConsumer::Wifi, request,
                        cheeseburger_rpm_mx::kRpmRequestWordCount);
}

static void test_default_disabled_and_source_unverified(void)
{
    Fixture off;
    assert(off.fake.read_calls == 0u && off.fake.write_calls == 0u);
    ColdHandshakeAdapter disabled(&off.entry, Policy{});
    assert(!disabled.preflight(readOnly(off.fake), coldRecord()));
    assert(disabled.state().stage == Stage::Disabled);
    assert(disabled.state().blocker == Blocker::Disabled);
    assert(off.fake.read_calls == 0u && off.fake.write_calls == 0u);
    assert(off.fake.irq_calls == 0u && !off.slot.valid());

    Fixture unverified;
    pushVersion(unverified.fake, false, 0x01020304u);
    ColdHandshakeAdapter adapter(&unverified.entry,
                                 Policy{true, OriginEvidence::Unverified});
    assert(!adapter.preflight(readOnly(unverified.fake), coldRecord()));
    assert(adapter.state().stage == Stage::Stopped);
    assert(adapter.state().blocker == Blocker::SourceNotVerified);
    assert(adapter.state().format_valid && adapter.state().session_fresh);
    assert(adapter.state().initial_version_requests == 1u);
    assert(adapter.state().initial_version_acks == 0u);
    assert(adapter.state().local_fence_verified && adapter.state().rx_preserved);
    assert(unverified.fake.raw(unverified.fake.layout.rx) == 0u);
    assert(unverified.fake.raw(unverified.fake.layout.rx + 4u) == 8u);
    assert(unverified.fake.write_calls == 0u && unverified.fake.irq_calls == 0u);
    assert(!unverified.entry.acquireProduction(unverified.fake.ops(),
                                                unverified.fake.layout));
    assert(unverified.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::QueueNotEmpty);
}

static void test_versions_only_then_fresh_ack(void)
{
    Fixture f;
    pushVersion(f.fake, false, 0u);
    pushVersion(f.fake, false, 0xaabbccddu);
    const uint32_t head_before = f.fake.raw(f.fake.layout.rx + 4u);

    ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
    assert(adapter.preflight(readOnly(f.fake), coldRecord()));
    assert(adapter.state().stage == Stage::Verified);
    assert(adapter.state().format_valid && adapter.state().session_fresh);
    assert(adapter.state().initial_version_requests == 2u);
    assert(adapter.state().initial_version_acks == 0u);
    assert(adapter.state().rx_preserved && adapter.state().local_fence_verified);
    assert(adapter.state().tx_tail == 0u && adapter.state().tx_head == 0u);
    assert(adapter.state().rx_tail == 0u && adapter.state().rx_head == 16u);
    assert(f.fake.raw(f.fake.layout.rx + 4u) == head_before);
    assert(f.fake.write_calls == 0u && f.fake.irq_calls == 0u);

    assert(adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
    assert(adapter.state().stage == Stage::Bound);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Acquired);
    assert(f.session.productionHandshakeOnly());
    assert(!f.session.resourceSubmitEnabled());
    assert(!adapter.resourceSubmissionsAllowed());
    assert(f.fake.write_calls == 0u && f.fake.irq_calls == 0u);

    assert(adapter.sendLocalVersion());
    assert(adapter.state().stage == Stage::VersionSent);
    assert(f.fake.irq_calls == 1u);
    consumeTx(f.fake);

    assert(adapter.pollVersion() == Step::VersionRequestHandled);
    assert(adapter.state().stage == Stage::VersionSent);
    assert(f.fake.raw(f.fake.layout.rx) == 8u);
    consumeTx(f.fake);
    assert(adapter.pollVersion() == Step::VersionRequestHandled);
    assert(adapter.state().stage == Stage::VersionSent);
    assert(f.fake.raw(f.fake.layout.rx) == 16u);
    consumeTx(f.fake);
    assert(adapter.pollVersion() == Step::NoFrame);

    // The next VERSION_ACK is fresh: it was not present in the preflight
    // snapshot and arrives only after local VERSION was published.
    pushVersion(f.fake, true, 0u);
    assert(adapter.pollVersion() == Step::Versioned);
    assert(adapter.state().stage == Stage::Versioned);
    assert(adapter.state().session_fresh);
    assert(!adapter.state().publish_atomicity_proven);
    assert(!adapter.state().hardware_admission_allowed);
    assert(f.fake.raw(f.fake.layout.rx) == 24u);
    assert(!f.session.resourceSubmitEnabled());
    assert(!adapter.resourceSubmissionsAllowed());

    // No resource vote is possible through this handshake-only admission.
    const uint32_t writes = f.fake.write_calls;
    const uint32_t irqs = f.fake.irq_calls;
    assert(!submitMx(f.entry, 7u));
    assert(f.fake.write_calls == writes && f.fake.irq_calls == irqs);
    assert(adapter.abandon());
    assert(!f.slot.valid());
}

static void expect_prequeued_ack_rejected(bool duplicate, bool mixed,
                                          bool ack_first)
{
    Fixture f;
    if (mixed) {
        if (ack_first) {
            pushVersion(f.fake, true, 0u);
            pushVersion(f.fake, false, 0u);
        } else {
            pushVersion(f.fake, false, 0u);
            pushVersion(f.fake, true, 0u);
        }
    } else {
        pushVersion(f.fake, true, 0u);
        if (duplicate) pushVersion(f.fake, true, 0u);
    }
    const uint32_t rx_tail = f.fake.raw(f.fake.layout.rx);
    const uint32_t rx_head = f.fake.raw(f.fake.layout.rx + 4u);

    ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
    assert(!adapter.preflight(readOnly(f.fake), coldRecord()));
    assert(adapter.state().stage == Stage::Stopped);
    assert(adapter.state().blocker == Blocker::PrequeuedVersionAck);
    assert(adapter.state().format_valid);
    assert(!adapter.state().session_fresh);
    assert(adapter.state().initial_version_acks != 0u);
    assert(f.fake.raw(f.fake.layout.rx) == rx_tail);
    assert(f.fake.raw(f.fake.layout.rx + 4u) == rx_head);
    assert(f.fake.write_calls == 0u && f.fake.irq_calls == 0u);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Closed);
    assert(!f.slot.valid());

    const uint32_t reads = f.fake.read_calls;
    assert(!adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
    assert(f.fake.read_calls == reads && f.fake.write_calls == 0u);
    assert(f.fake.irq_calls == 0u);
}

static void test_prequeued_ack_variants(void)
{
    expect_prequeued_ack_rejected(false, false, false); // isolated ACK
    expect_prequeued_ack_rejected(true, false, false);  // duplicate ACK
    expect_prequeued_ack_rejected(false, true, true);   // ACK then VERSION
    expect_prequeued_ack_rejected(false, true, false);  // VERSION then ACK
}

static void test_change_between_preflight_and_bind(void)
{
    // Index change: another VERSION request arrives after preflight.
    {
        Fixture f;
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        pushVersion(f.fake, false, 0u);
        const uint32_t writes = f.fake.write_calls;
        assert(!adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        assert(adapter.state().stage == Stage::Stopped);
        assert(adapter.state().blocker == Blocker::SnapshotChanged);
        assert(f.fake.write_calls == writes && f.fake.write_calls == 0u);
        assert(f.fake.irq_calls == 0u);
        assert(f.fake.raw(f.fake.layout.rx) == 0u);
        assert(f.fake.raw(f.fake.layout.rx + 4u) == 16u);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Stopped);
        assert(!f.slot.valid());
    }

    // Content change with identical indices: VERSION becomes an old ACK.
    {
        Fixture f;
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        const uint32_t ack[2] = {(1u << 16u) | 1u, 0u};
        f.fake.put(f.fake.layout.rx + 8u, ack[0]);
        f.fake.put(f.fake.layout.rx + 12u, ack[1]);
        assert(!adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        assert(adapter.state().stage == Stage::Stopped);
        assert(adapter.state().blocker == Blocker::SnapshotChanged);
        assert(f.fake.write_calls == 0u && f.fake.irq_calls == 0u);
        assert(f.fake.raw(f.fake.layout.rx) == 0u);
        assert(f.fake.raw(f.fake.layout.rx + 4u) == 8u);
        assert(f.fake.raw(f.fake.layout.rx + 8u) == ack[0]);
        assert(f.fake.raw(f.fake.layout.rx + 12u) == ack[1]);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Stopped);
        assert(!f.slot.valid());
    }
}

static void test_owner_generation_and_w1_contention(void)
{
    // W1 already owns the single slot.  Cold admission is refused with no
    // port/session access and W1 remains the owner.
    {
        Fixture f;
        rpmslot::RpmSessionSlot w1(&f.arbiter);
        rpmslot::RpmSessionBlocker w1_blocker = rpmslot::RpmSessionBlocker::None;
        assert(w1.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &w1_blocker));
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        const uint32_t reads = f.fake.read_calls;
        assert(!adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        assert(adapter.state().blocker == Blocker::SlotRefused);
        assert(f.fake.read_calls == reads && f.fake.write_calls == 0u);
        assert(f.fake.irq_calls == 0u);
        assert(w1.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
        assert(!f.slot.valid());
        assert(w1.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    }

    // Revoke the exclusive Production grant after bind.  The next local
    // VERSION attempt must fail without touching the ring; abandon uses the
    // no-I/O invalidation path.
    {
        Fixture f;
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        assert(adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        const uint32_t writes = f.fake.write_calls;
        const uint32_t reads = f.fake.read_calls;
        const uint32_t irqs = f.fake.irq_calls;
        assert(f.slot.releaseGrant(rpmslot::RpmSessionRole::Production,
                                   f.entry.exclusiveGrant()));
        assert(!adapter.sendLocalVersion());
        assert(adapter.state().stage == Stage::Stopped);
        assert(adapter.state().blocker == Blocker::OwnerLost);
        assert(f.fake.write_calls == writes && f.fake.irq_calls == irqs);
        assert(f.fake.read_calls == reads);
        assert(!f.slot.valid());
        assert(f.session.faulted());
    }
}


static void test_bind_to_send_revalidation(void)
{
    // An old ACK inserted after bind but before sendLocalVersion must be
    // rejected before any TX/IRQ, and the queue remains intact.
    {
        Fixture f;
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        assert(adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        pushVersion(f.fake, true, 0u);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t irqs = f.fake.irq_calls;
        assert(!adapter.sendLocalVersion());
        assert(adapter.state().stage == Stage::Stopped);
        assert(adapter.state().blocker == Blocker::PrequeuedVersionAck);
        assert(f.fake.write_calls == writes && f.fake.irq_calls == irqs);
        assert(f.fake.raw(f.fake.layout.rx) == 0u);
        assert(f.fake.raw(f.fake.layout.rx + 4u) == 16u);
        assert(!f.slot.valid());
        assert(!adapter.state().publish_atomicity_proven);
        assert(!adapter.state().hardware_admission_allowed);
    }

    // Content changed at the same indices from VERSION to old ACK.
    {
        Fixture f;
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        assert(adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        const uint32_t ack[2] = {(1u << 16u) | 1u, 0u};
        f.fake.put(f.fake.layout.rx + 8u, ack[0]);
        f.fake.put(f.fake.layout.rx + 12u, ack[1]);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t irqs = f.fake.irq_calls;
        assert(!adapter.sendLocalVersion());
        assert(adapter.state().stage == Stage::Stopped);
        assert(adapter.state().blocker == Blocker::PrequeuedVersionAck);
        assert(f.fake.write_calls == writes && f.fake.irq_calls == irqs);
        assert(f.fake.raw(f.fake.layout.rx + 4u) == 8u);
        assert(f.fake.raw(f.fake.layout.rx + 8u) == ack[0]);
        assert(!f.slot.valid());
    }

    // Another VERSION request arriving after bind changes indices; reject as
    // SnapshotChanged with zero write and no queue reset.
    {
        Fixture f;
        pushVersion(f.fake, false, 0u);
        ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
        assert(adapter.preflight(readOnly(f.fake), coldRecord()));
        assert(adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
        pushVersion(f.fake, false, 0u);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t irqs = f.fake.irq_calls;
        assert(!adapter.sendLocalVersion());
        assert(adapter.state().stage == Stage::Stopped);
        assert(adapter.state().blocker == Blocker::SnapshotChanged);
        assert(f.fake.write_calls == writes && f.fake.irq_calls == irqs);
        assert(f.fake.raw(f.fake.layout.rx) == 0u);
        assert(f.fake.raw(f.fake.layout.rx + 4u) == 16u);
        assert(!f.slot.valid());
    }
}

static void test_handshake_failure_isolation(void)
{
    Fixture f;
    pushVersion(f.fake, false, 0u);
    ColdHandshakeAdapter adapter(&f.entry, enabledPolicy());
    assert(adapter.preflight(readOnly(f.fake), coldRecord()));
    assert(adapter.authorizeAndBind(f.fake.ops(), f.fake.layout));
    assert(adapter.sendLocalVersion());
    consumeTx(f.fake);
    assert(adapter.pollVersion() == Step::VersionRequestHandled);
    consumeTx(f.fake);
    assert(adapter.pollVersion() == Step::NoFrame);

    // Invalid version frame after the local VERSION was published: the
    // dispatch quarantines, the adapter releases its own grant, and no reset,
    // resource vote, or retry is attempted.
    const uint32_t bad_version[2] = {(2u << 16u) | 1u, 0u};
    f.fake.pushRx(bad_version, 2u);
    const uint32_t writes = f.fake.write_calls;
    const uint32_t irqs = f.fake.irq_calls;
    assert(adapter.pollVersion() == Step::Failed);
    assert(adapter.state().stage == Stage::Stopped);
    assert(adapter.state().blocker == Blocker::EntryStopped);
    assert(f.fake.write_calls == writes && f.fake.irq_calls == irqs);
    assert(f.fake.raw(f.fake.layout.rx) == 8u); // bad frame preserved
    assert(f.fake.raw(f.fake.layout.rx + 4u) == 16u);
    assert(!f.slot.valid());
    assert(f.session.faulted());
    assert(!adapter.resourceSubmissionsAllowed());
}

int main()
{
    test_default_disabled_and_source_unverified();
    test_versions_only_then_fresh_ack();
    test_prequeued_ack_variants();
    test_change_between_preflight_and_bind();
    test_owner_generation_and_w1_contention();
    test_bind_to_send_revalidation();
    test_handshake_failure_isolation();
    std::puts("PASS: R2.88 cold handoff handshake admission");
    return 0;
}
