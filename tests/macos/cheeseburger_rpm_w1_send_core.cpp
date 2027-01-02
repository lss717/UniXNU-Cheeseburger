// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.25 restricted W1 diagnostic send entry and actual RpmTxResult judgement.
#include "CheeseburgerRpmW1SendCore.h"
#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_rpm_w1;
using namespace cheeseburger_rpm_owner_session;
using namespace cheeseburger_rpm_ring;
using namespace cheeseburger_rpm_test;
namespace rpmarbiter = cheeseburger_rpm_session;
using rpmarbiter::RpmSessionSlot;
using rpmarbiter::RpmSessionArbiter;
using rpmarbiter::RpmSessionBlocker;
using rpmarbiter::RpmSessionPolicy;
using rpmarbiter::RpmOwnerEvidence;

struct TestW1Io {
    FakeRpmRing *ring = nullptr;
    RpmSessionSlot *slot = nullptr;
    bool write_refused = false;
    bool revoke_on_first_write = false;
    bool revoke_on_irq = false;
    bool first_write_seen = false;
    uint32_t applied_writes = 0u;
    uint32_t applied_irqs = 0u;
};

static uint32_t testRead32(void *context, uint32_t offset)
{
    TestW1Io *io = static_cast<TestW1Io *>(context);
    assert(io != nullptr && io->ring != nullptr);
    return FakeRpmRing::read32(io->ring, offset);
}

static void testWrite32(void *context, uint32_t offset, uint32_t value)
{
    TestW1Io *io = static_cast<TestW1Io *>(context);
    assert(io != nullptr && io->slot != nullptr && io->ring != nullptr);
    if (io->write_refused) return;
    if (io->revoke_on_first_write && !io->first_write_seen) {
        io->first_write_seen = true;
        assert(io->slot->releaseOwned(rpmarbiter::RpmSessionRole::W1Diagnostic));
    }
    bool applied = false;
    if (!cheeseburger_rpm_session::rpmSessionWrite(
            *io->slot, rpmarbiter::RpmSessionRole::W1Diagnostic, 0u, offset, value,
            [io, &applied](uintptr_t, uint32_t o, uint32_t v) {
                FakeRpmRing::write32(io->ring, o, v);
                ++io->applied_writes;
                applied = true;
            })) {
        io->write_refused = true;
        return;
    }
    assert(applied);
}

static void testBarrier(void *)
{
}

static bool testIrq(void *context)
{
    TestW1Io *io = static_cast<TestW1Io *>(context);
    assert(io != nullptr && io->slot != nullptr && io->ring != nullptr);
    if (io->write_refused) return false;
    bool irq_ok = false;
    if (!cheeseburger_rpm_session::rpmSessionWrite(
            *io->slot, rpmarbiter::RpmSessionRole::W1Diagnostic, 0u, 0u, 0x8000u,
            [io, &irq_ok](uintptr_t, uint32_t, uint32_t) {
                irq_ok = FakeRpmRing::notifyIrq(io->ring);
                ++io->applied_irqs;
            })) {
        io->write_refused = true;
        return false;
    }
    if (io->revoke_on_irq) {
        io->revoke_on_irq = false;
        (void)io->slot->releaseOwned(rpmarbiter::RpmSessionRole::W1Diagnostic);
    }
    return irq_ok;
}

static RpmRingOps makeTestOps(TestW1Io *io)
{
    return {io, &testRead32, &testWrite32, &testBarrier, &testIrq};
}

static std::vector<uint32_t> w1Frame(uint32_t message_id, uint32_t state,
                                     uint32_t type, uint32_t resource_id,
                                     uint32_t key, uint32_t value)
{
    return {
        0x00010009u, 0u, 40u, 0u,
        0x00716572u, 32u, message_id, state,
        type, resource_id, 12u,
        key, 4u, value
    };
}

static std::vector<uint32_t> requestProbeFrame()
{
    return {
        0x00010009u, 0u, 40u, 0u,
        0x00716572u, 32u, 1u, 0u,
        0x7a7a7a7au, 0u, 12u,
        0x6c766c76u, 4u, 0u
    };
}

static std::vector<uint32_t> cxProbeFrame()
{
    return w1Frame(1u, 0u, 0x78637772u, 0u, 0x6c766c76u, 384u);
}

static std::vector<uint32_t> ackPayload(uint32_t message_id,
                                        const char *error_text = nullptr)
{
    std::vector<uint32_t> words;
    words.push_back(0x00716572u);
    uint32_t request_len = error_text == nullptr ? 12u : 44u;
    words.push_back(request_len);
    words.push_back(0x2367736du);
    words.push_back(4u);
    words.push_back(message_id);
    if (error_text != nullptr) {
        const uint32_t length = static_cast<uint32_t>(
            std::strlen(error_text) + 1u);
        words.push_back(0x00727265u);
        words.push_back(length);
        const uint32_t padded = (length + 3u) & ~3u;
        const uint32_t start = static_cast<uint32_t>(words.size());
        words.resize(start + padded / 4u, 0u);
        for (uint32_t i = 0u; i < length; ++i) {
            words[start + i / 4u] |= static_cast<uint32_t>(
                static_cast<unsigned char>(error_text[i]))
                << ((i & 3u) * 8u);
        }
    }
    return words;
}

struct Fixture {
    FakeRpmRing fake;
    RpmOwnerSessionCore session;
    RpmSessionArbiter arbiter;
    RpmSessionSlot slot;
    RpmW1RequestCorrelator correlator;
    TestW1Io io;

    Fixture()
        : slot(&arbiter)
    {
        io.ring = &fake;
        io.slot = &slot;
    }

    bool acquireW1()
    {
        return slot.ensure(rpmarbiter::RpmSessionRole::W1Diagnostic);
    }

    RpmW1OwnerIdentity identity() const
    {
        RpmW1OwnerIdentity id = {};
        id.role = slot.validFor(rpmarbiter::RpmSessionRole::W1Diagnostic)
                      ? rpmarbiter::RpmSessionRole::W1Diagnostic
                      : rpmarbiter::RpmSessionRole::None;
        id.session = slot.ownerGeneration();
        id.owner_generation = session.ownerGeneration();
        id.binding_epoch = session.bindingEpoch();
        return id;
    }

    RpmW1SendResult send(uint32_t expected_id, const std::vector<uint32_t> &f)
    {
        return sendW1ProbeRequest(correlator, slot, session, io, fake.layout,
                                  &makeTestOps, expected_id, f.data(),
                                  static_cast<uint32_t>(f.size() * 4u));
    }
};

static void test_validation_allowlist_and_mismatches()
{
    // Public production ID contract is untouched.
    assert(!cheeseburger_rpm_v0::isValidWireMessageId(1u));
    cheeseburger_rpm_v0::RpmV0WireIdAllocator allocator;
    assert(!allocator.reserveFresh(1u));

    // Exact W1 frames for legacy ids 1..9 are all accepted when the expected
    // id matches the actual frame word.
    const std::vector<uint32_t> frames[] = {
        requestProbeFrame(),
        cxProbeFrame(),
        w1Frame(2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u),
        w1Frame(3u, 0u, 0x78637772u, 0u, 0x0000616du, 100u),
        w1Frame(4u, 0u, 0x78637772u, 0u, 0x6e657773u, 1u),
        w1Frame(5u, 0u, 0x786d7772u, 0u, 0x6e657773u, 1u),
        w1Frame(6u, 0u, 0x306b6c63u, 0u, 0x62616e45u, 1u),
        w1Frame(7u, 1u, 0x306b6c63u, 0u, 0x62616e45u, 1u),
        w1Frame(8u, 0u, 0x306b6c63u, 1u, 0x54415453u, 2147484u),
        w1Frame(9u, 1u, 0x306b6c63u, 1u, 0x54415453u, 2147484u),
    };
    for (const auto &frame : frames) {
        const uint32_t id = frame[6];
        assert(validateW1RequestFrame(frame.data(),
                                      static_cast<uint32_t>(frame.size() * 4u),
                                      id) == RpmW1FrameReject::Ok);
    }

    // Null/truncated/header/command/channel mismatches are rejected before
    // registration or any I/O.
    Fixture f;
    assert(f.acquireW1());
    std::vector<uint32_t> frame = cxProbeFrame();
    RpmW1SendResult r = sendW1ProbeRequest(
        f.correlator, f.slot, f.session, f.io, f.fake.layout, &makeTestOps,
        1u, nullptr, 0u);
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::NullFrame);
    r = f.send(1u, std::vector<uint32_t>(frame.begin(), frame.end() - 1));
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::WrongByteLength);
    std::vector<uint32_t> bad = frame;
    bad[0] = 0x00010008u;  // wrong command
    r = f.send(1u, bad);
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::WrongGlkHeader);
    bad = frame;
    bad[0] = 0x00020009u;  // wrong lcid
    r = f.send(1u, bad);
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::WrongGlkHeader);
    bad = frame;
    bad[4] = 0x00716573u;  // wrong RPM magic
    r = f.send(1u, bad);
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::WrongRpmHeader);
    bad = frame;
    bad[10] = 16u;  // unsupported data_len
    r = f.send(1u, bad);
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::WrongRpmHeader);
    r = f.send(2u, frame);  // expected id does not match frame word 6
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::MessageIdMismatch);
    bad = frame;
    bad[11] = 0xdeadbeefu;  // structurally valid, not an existing W1 probe
    r = f.send(1u, bad);
    assert(r.outcome == RpmW1SendOutcome::Rejected &&
           r.frame_status == RpmW1FrameReject::UnsupportedProbe);
    assert(f.fake.read_calls == 0u && f.fake.write_calls == 0u &&
           f.fake.irq_calls == 0u && f.correlator.recordsUsed() == 0u &&
           f.correlator.activeLedgerCount() == 0u);
}

static void test_valid_send_matches_frame_and_isolates_production()
{
    Fixture f;
    assert(f.acquireW1());
    assert(!f.session.resourceSubmitEnabled());
    const uint32_t prod_next = f.session.nextWireMessageId();
    const uint32_t prod_active = f.session.activeWireTransactions();
    RpmW1SendResult r = f.send(1u, requestProbeFrame());
    assert(r.outcome == RpmW1SendOutcome::Published);
    assert(r.frame_status == RpmW1FrameReject::Ok);
    assert(r.correlation_status == RpmW1CorrelationStatus::Ok);
    assert(r.request_registered && r.frame_published && !r.possible_publish);
    assert(r.tx.reason == RpmTxReason::Published);
    assert(r.tx.head_published && r.tx.irq_ok && r.tx.irq_attempted);
    assert(r.local_request_id != 0u);
    assert(r.ledger_key >= kInternalLedgerKeyFirst);
    assert(f.fake.irq_calls == 1u && f.fake.write_calls > 0u);
    assert(!f.session.bound());
    assert(f.slot.validFor(rpmarbiter::RpmSessionRole::W1Diagnostic));

    uint32_t sent[64] = {};
    uint32_t sent_words = 0u;
    assert(f.fake.readTxTailFrame(sent, 64u, &sent_words));
    const std::vector<uint32_t> expected = requestProbeFrame();
    assert(sent_words == expected.size());
    for (uint32_t i = 0u; i < sent_words; ++i)
        assert(sent[i] == expected[i]);

    // W1 uses its own correlation ledger only; production allocator/ledger
    // must remain completely untouched.
    assert(f.session.nextWireMessageId() == prod_next);
    assert(f.session.activeWireTransactions() == prod_active);
    assert(!f.session.resourceSubmitEnabled());
    assert(f.correlator.findByLegacy(1u) != nullptr);
    assert(f.correlator.findByLegacy(1u)->ledger_key >= kInternalLedgerKeyFirst);

    // The reply can be correlated using the same owner but a later binding
    // epoch (send/poll are separate bindings in Native W1).
    RpmW1OwnerIdentity reply_identity = f.identity();
    assert(reply_identity.binding_epoch > 0u);
    const std::vector<uint32_t> ack = ackPayload(1u);
    const RpmW1ReplyResult reply = f.correlator.observeReplyExpected(
        ack.data(), static_cast<uint32_t>(ack.size() * 4u), 1u,
        reply_identity);
    assert(reply.valid && reply.matched && !reply.remote_error);
    assert(reply.status == RpmW1CorrelationStatus::MatchedAck);

    // A second send with the same legacy id is refused with zero additional
    // I/O even after the first transaction resolved.
    const uint32_t write_before = f.fake.write_calls;
    const uint32_t irq_before = f.fake.irq_calls;
    RpmW1SendResult again = f.send(1u, requestProbeFrame());
    assert(again.outcome == RpmW1SendOutcome::CorrelatorRejected);
    assert(again.correlation_status ==
           RpmW1CorrelationStatus::LegacyWireMessageIdAlreadyUsed);
    assert(f.fake.write_calls == write_before && f.fake.irq_calls == irq_before);
}

static void test_role_bind_and_binding_conflicts_have_zero_io()
{
    // No W1Diagnostic role: reject before bind/registration/I/O.
    {
        Fixture f;
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::RoleConflict);
        assert(f.fake.read_calls == 0u && f.fake.write_calls == 0u &&
               f.fake.irq_calls == 0u && f.correlator.recordsUsed() == 0u);
    }
    // Exclusive W1 grant is not the legacy W1Diagnostic entry and must be
    // rejected without I/O.
    {
        Fixture f;
        uint32_t token = 0u;
        assert(f.slot.ensureExclusive(rpmarbiter::RpmSessionRole::W1Diagnostic, &token));
        assert(!f.slot.validFor(rpmarbiter::RpmSessionRole::W1Diagnostic));
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::RoleConflict);
        assert(f.fake.read_calls == 0u && f.fake.write_calls == 0u &&
               f.fake.irq_calls == 0u && f.correlator.recordsUsed() == 0u);
        assert(f.slot.releaseGrant(rpmarbiter::RpmSessionRole::W1Diagnostic, token));
    }
    // A pre-existing binding/re-entry conflict fails before registration/I/O.
    {
        Fixture f;
        assert(f.acquireW1());
        assert(f.session.bind(f.fake.ops(), f.fake.layout));
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::SessionBindFailed);
        assert(f.fake.read_calls == 0u && f.fake.write_calls == 0u &&
               f.fake.irq_calls == 0u && f.correlator.recordsUsed() == 0u);
        f.session.unbind();
    }
    // Revocation between bind and first write: the role-checked W1 write gate
    // refuses the first write and the frame never reaches the backend/IRQ.
    {
        Fixture f;
        assert(f.acquireW1());
        f.io.revoke_on_first_write = true;
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::RoleConflict ||
               r.outcome == RpmW1SendOutcome::Unpublished);
        assert(f.fake.write_calls == 0u && f.fake.irq_calls == 0u);
        assert(!f.correlator.hasUnresolvedRequest() ||
               f.correlator.unresolvedCount() == 1u);
        // A revoked role cannot make the next vote proceed.
        RpmW1SendResult next = f.send(2u,
            w1Frame(2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u));
        assert(next.outcome != RpmW1SendOutcome::Published);
        assert(f.fake.write_calls == 0u && f.fake.irq_calls == 0u);
    }
}

static void test_irq_publish_unknown_and_post_publish_revocation()
{
    // IRQ failure: head was published, so the frame may have reached RPM.  It
    // is PossiblyPublished, never a clean retry, and the next vote is blocked.
    {
        Fixture f;
        assert(f.acquireW1());
        f.fake.irq_ok = false;
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::PossiblyPublished);
        assert(r.tx.reason == RpmTxReason::PublishedIrqFailed);
        assert(r.tx.head_published && !r.tx.irq_ok);
        assert(r.frame_published == false && r.possible_publish == true);
        assert(r.correlation_status == RpmW1CorrelationStatus::Ok);
        assert(f.fake.write_calls > 0u && f.fake.irq_calls == 1u);
        assert(f.correlator.unresolvedCount() == 1u);
        const uint32_t writes = f.fake.write_calls;
        RpmW1SendResult next = f.send(2u,
            w1Frame(2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u));
        assert(next.outcome == RpmW1SendOutcome::CorrelatorRejected);
        assert(next.correlation_status ==
               RpmW1CorrelationStatus::UnresolvedRequestPresent);
        assert(f.fake.write_calls == writes && f.fake.irq_calls == 1u);
    }
    // Publish readback failure: publish_unknown, so again PossiblyPublished
    // and the next vote is blocked.
    {
        Fixture f;
        assert(f.acquireW1());
        f.fake.fail_tx_head_readback = true;
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::PossiblyPublished);
        assert(r.tx.reason == RpmTxReason::PublishReadbackFailed);
        assert(r.tx.publish_unknown && r.possible_publish);
        assert(!r.frame_published);
        assert(f.correlator.unresolvedCount() == 1u);
        assert(f.fake.irq_calls == 0u);
        const uint32_t writes = f.fake.write_calls;
        RpmW1SendResult next = f.send(2u,
            w1Frame(2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u));
        assert(next.outcome == RpmW1SendOutcome::CorrelatorRejected);
        assert(f.fake.write_calls == writes);
    }
    // Known unpublished: write verification failed before the head write.
    // No IRQ, record is closed as unpublished, and no duplicate retry is made.
    {
        Fixture f;
        assert(f.acquireW1());
        f.fake.fail_tx_fifo_verify = true;
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.outcome == RpmW1SendOutcome::Unpublished);
        assert(r.tx.reason == RpmTxReason::WriteVerifyFailed);
        assert(!r.tx.head_attempted && !r.frame_published &&
               !r.possible_publish);
        assert(f.fake.irq_calls == 0u);
        assert(!f.correlator.hasUnresolvedRequest());
        assert(f.correlator.findByLegacy(1u)->state ==
               RpmW1RequestState::SendRefused);
    }
    // Published frame, then authority revoked during IRQ before returning:
    // the frame is already on the wire but cannot be correlated.  This is
    // PublishedUncorrelated, unresolved and never safe to retry.
    {
        Fixture f;
        assert(f.acquireW1());
        f.io.revoke_on_irq = true;
        RpmW1SendResult r = f.send(1u, cxProbeFrame());
        assert(r.tx.reason == RpmTxReason::Published);
        assert(r.frame_published);
        assert(r.outcome == RpmW1SendOutcome::PublishedUncorrelated);
        assert(r.correlation_status == RpmW1CorrelationStatus::RoleConflict);
        assert(f.correlator.unresolvedCount() == 1u);
        assert(f.correlator.findByLegacy(1u)->state ==
               RpmW1RequestState::Prepared);
        const uint32_t writes = f.fake.write_calls;
        RpmW1SendResult next = f.send(2u,
            w1Frame(2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u));
        assert(next.outcome == RpmW1SendOutcome::RoleConflict ||
               next.outcome == RpmW1SendOutcome::CorrelatorRejected);
        assert(f.fake.write_calls == writes);
    }
}

static void test_production_role_conflict_does_not_touch_production_ledger()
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
    RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = evidence;
    RpmSessionArbiter arbiter(policy);
    RpmSessionSlot slot(&arbiter);
    assert(slot.ensure(rpmarbiter::RpmSessionRole::Production));

    FakeRpmRing fake;
    RpmOwnerSessionCore session;
    session.enableProduction(true);
    assert(session.bindProduction(fake.ops(), fake.layout));
    session.unbind();
    fake.read_calls = 0u;
    fake.write_calls = 0u;
    fake.irq_calls = 0u;
    RpmW1RequestCorrelator correlator;
    TestW1Io io = {};
    io.ring = &fake;
    io.slot = &slot;
    const std::vector<uint32_t> frame = cxProbeFrame();
    const RpmW1SendResult r = sendW1ProbeRequest(
        correlator, slot, session, io, fake.layout, &makeTestOps, 1u,
        frame.data(), static_cast<uint32_t>(frame.size() * 4u));
    assert(r.outcome == RpmW1SendOutcome::RoleConflict);
    assert(fake.read_calls == 0u && fake.write_calls == 0u &&
           fake.irq_calls == 0u);
    assert(correlator.recordsUsed() == 0u &&
           correlator.activeLedgerCount() == 0u);
    assert(session.activeWireTransactions() == 0u);
    assert(session.nextWireMessageId() == 2u);
}

int main()
{
    test_validation_allowlist_and_mismatches();
    test_valid_send_matches_frame_and_isolates_production();
    test_role_bind_and_binding_conflicts_have_zero_io();
    test_irq_publish_unknown_and_post_publish_revocation();
    test_production_role_conflict_does_not_touch_production_ledger();
    printf("PASS: R2.25 restricted W1 send and actual RpmTxResult regressions\n");
    return 0;
}
