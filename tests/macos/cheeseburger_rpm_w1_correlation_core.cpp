// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.24: W1 legacy wire-id compatibility and non-production correlation.
#include "CheeseburgerRpmW1CorrelationCore.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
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
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_v0;
namespace rpmarbiter = cheeseburger_rpm_session;

static void appendByte(std::vector<uint8_t> &out, uint8_t value)
{
    out.push_back(value);
}

static void appendWordBytes(std::vector<uint8_t> &out, uint32_t word)
{
    for (uint32_t i = 0u; i < 4u; ++i)
        appendByte(out, static_cast<uint8_t>((word >> (8u * i)) & 0xffu));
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

static std::vector<uint8_t> innerReply(uint32_t message_id,
                                       const char *error_text = nullptr)
{
    std::vector<uint8_t> out;
    const bool has_error = error_text != nullptr;
    appendWordBytes(out, kReplyMagic);
    appendWordBytes(out, has_error ? 44u : 12u);
    appendWordBytes(out, kReplyMsgIdType);
    appendWordBytes(out, 4u);
    appendWordBytes(out, message_id);
    if (has_error) {
        const uint32_t length = static_cast<uint32_t>(
            std::strlen(error_text) + 1u);
        appendWordBytes(out, kReplyErrorType);
        appendWordBytes(out, length);
        const uint32_t padded = (length + 3u) & ~3u;
        for (uint32_t i = 0u; i < padded; ++i) {
            appendByte(out, i < length
                               ? static_cast<uint8_t>(error_text[i]) : 0u);
        }
    }
    return out;
}

static std::vector<uint32_t> dataFrame(uint32_t rcid, uint32_t intent,
                                       uint32_t cmd, const uint8_t *payload,
                                       uint32_t chunk, uint32_t left)
{
    const uint32_t padded = (chunk + 7u) & ~7u;
    std::vector<uint32_t> words(4u + padded / 4u, 0u);
    words[0] = (rcid << 16u) | cmd;
    words[1] = intent;
    words[2] = chunk;
    words[3] = left;
    for (uint32_t i = 0u; i < chunk; ++i) {
        words[4u + i / 4u] |= static_cast<uint32_t>(payload[i])
                              << ((i & 3u) * 8u);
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

static void establishOpenAndUnbind(FakeRpmRing &fake,
                                   RpmOwnerSessionCore &session)
{
    assert(session.bind(fake.ops(), fake.layout));
    session.markVersionRequestSent();
    uint32_t version[2] = {};
    buildRpmVersionRequest(version);
    fake.pushRx(version, 2u);
    RpmSessionPollResult r = session.pollOne();
    assert(r.status == RpmSessionPollStatus::Committed);

    const std::vector<uint32_t> open = openFrame(3u, "rpm_requests", 13u);
    push(fake, open);
    r = session.pollOne();
    assert(r.status == RpmSessionPollStatus::Committed);
    assert(session.markLocalOpenSent());

    uint32_t open_ack[2] = {};
    buildRpmOpenAck(1u, open_ack);
    fake.pushRx(open_ack, 2u);
    r = session.pollOne();
    assert(r.status == RpmSessionPollStatus::Committed && session.openReady());
    session.unbind();
    consumeTx(fake);
}

struct LegacyFrame {
    uint32_t message_id;
    uint32_t state;
    uint32_t type;
    uint32_t resource_id;
    uint32_t key;
    uint32_t value;
};

// Exact 14-word request layout used by NativeCheeseburgerInput.cpp for the
// W1 request/vote/proxy paths.  The message_id field is the real legacy wire
// message id (1..9), not the private ledger key.
static std::vector<uint32_t> w1LegacyFrame(const LegacyFrame &spec)
{
    return {
        0x00010009u, 0u, 40u, 0u,
        0x00716572u, 32u, spec.message_id, spec.state,
        spec.type, spec.resource_id, 12u,
        spec.key, 4u, spec.value
    };
}

// Native w1RpmRequest (probe 19) uses msgId=1 with type zzzz and value 0.
static std::vector<uint32_t> w1RequestProbeFrame()
{
    return {
        0x00010009u, 0u, 40u, 0u,
        0x00716572u, 32u, 1u, 0u,
        0x7a7a7a7au, 0u, 12u,
        0x6c766c76u, 4u, 0u
    };
}

static void sendThroughMailbox(FakeRpmRing &fake,
                               RpmOwnerSessionCore &session,
                               const std::vector<uint32_t> &frame)
{
    assert(session.bind(fake.ops(), fake.layout));
    const RpmTxResult tx =
        session.sendFrame(frame.data(), static_cast<uint32_t>(frame.size() * 4u));
    assert(tx.reason == RpmTxReason::Published && tx.legacy_code == 3u);
    session.unbind();
    consumeTx(fake);
}

static RpmReplyJudgement receiveReplyThroughMailbox(
    FakeRpmRing &fake, RpmOwnerSessionCore &session, uint32_t rcid,
    uint32_t message_id, const char *error_text,
    uint32_t *observed_binding_epoch = nullptr)
{
    assert(session.bind(fake.ops(), fake.layout));
    if (observed_binding_epoch != nullptr)
        *observed_binding_epoch = session.bindingEpoch();
    const std::vector<uint8_t> payload = innerReply(message_id, error_text);
    const std::vector<uint32_t> frame =
        dataFrame(rcid, 0u, 9u, payload.data(),
                  static_cast<uint32_t>(payload.size()), 0u);
    push(fake, frame);
    RpmSessionPollResult r = session.pollOne();
    assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
    const RpmReplyJudgement judged =
        judgeRpmV0Reply(words, count * 4u, message_id);
    session.unbind();
    return judged;
}

static void test_wire_contract_and_exact_frames()
{
    // Public production contract is not widened: 1 remains the vendor
    // unsent sentinel and the generic allocator still starts at 2.
    assert(!isValidWireMessageId(1u));
    assert(isValidWireMessageId(2u));
    RpmV0WireIdAllocator allocator;
    assert(!allocator.reserveFresh(1u));
    assert(allocator.next() == 2u);

    // The W1 frame builder emits the exact 14-word legacy layout; internal
    // ledger keys never replace the on-wire message_id.
    const LegacyFrame cx = {1u, 0u, 0x78637772u, 0u, 0x6c766c76u, 384u};
    assert(w1LegacyFrame(cx)[6] == 1u);
    assert(w1RequestProbeFrame()[6] == 1u);
    assert(w1RequestProbeFrame()[8] == 0x7a7a7a7au);
    const LegacyFrame proxy4 = {9u, 1u, 0x306b6c63u, 1u, 0x54415453u, 2147484u};
    assert(w1LegacyFrame(proxy4)[6] == 9u);
}

static void test_id1_request_ack_and_error_via_mailbox()
{
    // w1RpmRequest exact frame, ID=1, ACK.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpenAndUnbind(fake, session);
        const uint32_t generation_before = session.ownerGeneration();
        const uint32_t bind_before = session.bindingEpoch();
        sendThroughMailbox(fake, session, w1RequestProbeFrame());
        uint32_t reply_bind = 0u;
        const RpmReplyJudgement judged =
            receiveReplyThroughMailbox(fake, session, 3u, 1u, nullptr,
                                       &reply_bind);
        assert(session.ownerGeneration() == generation_before);
        assert(reply_bind > bind_before);
        assert(judged.valid && judged.matched && !judged.remote_error);
    }
    // First CX (w1RpmVote) exact frame, ID=1, remote error.  ID 1 is accepted
    // by the mailbox parser even though production isValidWireMessageId(1) is
    // deliberately false.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpenAndUnbind(fake, session);
        const LegacyFrame cx = {1u, 0u, 0x78637772u, 0u, 0x6c766c76u, 384u};
        sendThroughMailbox(fake, session, w1LegacyFrame(cx));
        const RpmReplyJudgement judged =
            receiveReplyThroughMailbox(fake, session, 3u, 1u,
                                       "resource does not exist");
        assert(judged.valid && judged.matched && judged.remote_error);
        assert(std::strcmp(judged.error_text, "resource does not exist") == 0);
    }
}

static void test_ids_2_through_9_via_mailbox_with_rebind_epochs()
{
    FakeRpmRing fake;
    RpmOwnerSessionCore session;
    establishOpenAndUnbind(fake, session);
    const uint32_t owner_generation = session.ownerGeneration();

    const LegacyFrame specs[] = {
        {2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u},
        {3u, 0u, 0x78637772u, 0u, 0x0000616du, 100u},
        {4u, 0u, 0x78637772u, 0u, 0x6e657773u, 1u},
        {5u, 0u, 0x786d7772u, 0u, 0x6e657773u, 1u},
        {6u, 0u, 0x306b6c63u, 0u, 0x62616e45u, 1u},
        {7u, 1u, 0x306b6c63u, 0u, 0x62616e45u, 1u},
        {8u, 0u, 0x306b6c63u, 1u, 0x54415453u, 2147484u},
        {9u, 1u, 0x306b6c63u, 1u, 0x54415453u, 2147484u},
    };
    uint32_t previous_bind = session.bindingEpoch();
    for (const LegacyFrame &spec : specs) {
        sendThroughMailbox(fake, session, w1LegacyFrame(spec));
        assert(session.ownerGeneration() == owner_generation);
        uint32_t reply_bind = 0u;
        const RpmReplyJudgement judged =
            receiveReplyThroughMailbox(fake, session, 3u, spec.message_id,
                                       nullptr, &reply_bind);
        assert(judged.valid && judged.matched && !judged.remote_error);
        assert(session.ownerGeneration() == owner_generation);
        assert(reply_bind > previous_bind);
        previous_bind = session.bindingEpoch();
    }
}

static RpmW1OwnerIdentity identity(uint32_t session_id,
                                   uint32_t owner_generation,
                                   uint32_t binding_epoch)
{
    RpmW1OwnerIdentity out = {};
    out.role = rpmarbiter::RpmSessionRole::W1Diagnostic;
    out.session = session_id;
    out.owner_generation = owner_generation;
    out.binding_epoch = binding_epoch;
    return out;
}

static void test_correlation_lifecycle_and_rebind_compatibility()
{
    RpmW1RequestCorrelator c;
    const RpmW1OwnerIdentity send_identity = identity(0x1111u, 7u, 3u);

    const RpmW1BeginResult begin = c.begin(1u, send_identity);
    assert(begin.status == RpmW1CorrelationStatus::Ok);
    assert(begin.local_request_id != 0u);
    assert(begin.legacy_wire_message_id == 1u);
    assert(c.findByLegacy(1u) != nullptr);
    assert(c.recordsUsed() == 1u);
    assert(c.activeLedgerCount() == 0u);

    // One in-flight request per owner: a second request is refused in both
    // status and zero I/O/ledger state.
    const RpmW1BeginResult second = c.begin(2u, send_identity);
    assert(second.status ==
           RpmW1CorrelationStatus::UnresolvedRequestPresent);
    assert(c.recordsUsed() == 1u && c.activeLedgerCount() == 0u);

    // Send and reply happen in different bindings (binding_epoch advances).
    const RpmW1OwnerIdentity published_identity =
        identity(0x1111u, 7u, 5u);
    assert(c.markPublished(begin.local_request_id, published_identity) ==
           RpmW1CorrelationStatus::Ok);
    assert(c.findByLegacy(1u)->ledger_key >= kInternalLedgerKeyFirst);
    assert(c.findByLegacy(1u)->ledger_key != 1u);
    assert(c.findByLegacy(1u)->legacy_wire_message_id == 1u);
    assert(c.activeLedgerCount() == 1u);
    assert(c.unresolvedCount() == 1u);

    const RpmW1OwnerIdentity reply_identity =
        identity(0x1111u, 7u, 9u);
    const uint32_t ack1[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 1u};
    const RpmW1ReplyResult ack =
        c.observeReplyExpected(ack1, sizeof(ack1), 1u, reply_identity);
    assert(ack.valid && ack.matched && !ack.remote_error);
    assert(ack.status == RpmW1CorrelationStatus::MatchedAck);
    assert(ack.local_request_id == begin.local_request_id);
    assert(c.activeLedgerCount() == 0u && c.unresolvedCount() == 0u);
    assert(c.findByLegacy(1u)->state == RpmW1RequestState::Acked);

    // A duplicate ACK for the just-retired transaction is never a match.
    const RpmW1ReplyResult duplicate =
        c.observeReplyExpected(ack1, sizeof(ack1), 1u, reply_identity);
    assert(duplicate.valid && !duplicate.matched);
    assert(duplicate.status == RpmW1CorrelationStatus::LateOrDuplicateReply);

    // Legacy id 1 cannot be reused in the same correlator/boot: a late ACK
    // could not be distinguished from the new transaction's ACK.
    const RpmW1BeginResult reuse = c.begin(1u, reply_identity);
    assert(reuse.status ==
           RpmW1CorrelationStatus::LegacyWireMessageIdAlreadyUsed);

    // A different legacy id is allowed after the prior transaction resolved.
    const RpmW1BeginResult next = c.begin(2u, reply_identity);
    assert(next.status == RpmW1CorrelationStatus::Ok);
    assert(next.local_request_id != begin.local_request_id);
    assert(c.markPublished(next.local_request_id,
                           identity(0x1111u, 7u, 10u)) ==
           RpmW1CorrelationStatus::Ok);

    // A reply for wrong/old id must not resolve the pending id 2.
    const uint32_t ack1_again[5] = {kReplyMagic, 12u,
                                    kReplyMsgIdType, 4u, 1u};
    const RpmW1ReplyResult old = c.observeReplyExpected(
        ack1_again, sizeof(ack1_again), 2u, identity(0x1111u, 7u, 11u));
    assert(old.valid && !old.matched);
    assert(old.status == RpmW1CorrelationStatus::UnexpectedWireMessageId ||
           old.status == RpmW1CorrelationStatus::LateOrDuplicateReply);
    assert(c.findByLegacy(2u)->state == RpmW1RequestState::Published);

    // Cross-binding/owner changes are rejected before any ledger mutation.
    const uint32_t ack2[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 2u};
    const RpmW1ReplyResult wrong_owner = c.observeReplyExpected(
        ack2, sizeof(ack2), 2u, identity(0x2222u, 7u, 12u));
    assert(wrong_owner.valid && !wrong_owner.matched);
    assert(wrong_owner.status == RpmW1CorrelationStatus::OwnerMismatch);

    RpmW1OwnerIdentity production =
        identity(0x1111u, 7u, 12u);
    production.role = rpmarbiter::RpmSessionRole::Production;
    const RpmW1ReplyResult role_conflict = c.observeReplyExpected(
        ack2, sizeof(ack2), 2u, production);
    assert(role_conflict.valid && !role_conflict.matched);
    assert(role_conflict.status == RpmW1CorrelationStatus::RoleConflict);

    const RpmW1ReplyResult regressed = c.observeReplyExpected(
        ack2, sizeof(ack2), 2u, identity(0x1111u, 7u, 4u));
    assert(regressed.valid && !regressed.matched);
    assert(regressed.status == RpmW1CorrelationStatus::BindingEpochRegressed);
    assert(c.findByLegacy(2u)->state == RpmW1RequestState::Published);

    const RpmW1ReplyResult good =
        c.observeReplyExpected(ack2, sizeof(ack2), 2u,
                               identity(0x1111u, 7u, 12u));
    assert(good.valid && good.matched && !good.remote_error);
    assert(good.status == RpmW1CorrelationStatus::MatchedAck);
    assert(c.unresolvedCount() == 0u);
}

static void test_nack_uncertain_timeout_and_refusal()
{
    // Valid remote error is a matched NACK, never an ACK success.
    {
        RpmW1RequestCorrelator c;
        const auto id = identity(0x33u, 2u, 1u);
        const RpmW1BeginResult b = c.begin(1u, id);
        assert(b.status == RpmW1CorrelationStatus::Ok);
        assert(c.markPublished(b.local_request_id, identity(0x33u, 2u, 2u)) ==
               RpmW1CorrelationStatus::Ok);
        std::vector<uint8_t> payload = innerReply(1u, "resource does not exist");
        const RpmW1ReplyResult r = c.observeReplyExpected(
            reinterpret_cast<const uint32_t *>(payload.data()),
            static_cast<uint32_t>(payload.size()), 1u,
            identity(0x33u, 2u, 4u));
        assert(r.valid && r.matched && r.remote_error);
        assert(r.status == RpmW1CorrelationStatus::MatchedNack);
        assert(std::strcmp(r.error_text, "resource does not exist") == 0);
        assert(c.unresolvedCount() == 0u);
    }

    // Known send refusal: no wire frame can exist, so the request is closed
    // and cannot be answered, but the legacy id remains consumed.
    {
        RpmW1RequestCorrelator c;
        const auto id = identity(0x44u, 2u, 1u);
        const RpmW1BeginResult b = c.begin(1u, id);
        assert(b.status == RpmW1CorrelationStatus::Ok);
        assert(c.markSendRefused(b.local_request_id, id) ==
               RpmW1CorrelationStatus::Ok);
        assert(!c.hasUnresolvedRequest());
        assert(c.findByLegacy(1u)->state == RpmW1RequestState::SendRefused);
        const uint32_t ack1[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 1u};
        const RpmW1ReplyResult r = c.observeReplyExpected(
            ack1, sizeof(ack1), 1u, id);
        assert(r.valid && !r.matched);
        assert(r.status == RpmW1CorrelationStatus::ReplyForUnpublishedRequest);
        assert(c.begin(1u, id).status ==
               RpmW1CorrelationStatus::LegacyWireMessageIdAlreadyUsed);
        assert(c.begin(2u, id).status == RpmW1CorrelationStatus::Ok);
    }

    // Uncertain send keeps the transaction unresolved and blocks the next id.
    {
        RpmW1RequestCorrelator c;
        const auto id = identity(0x55u, 3u, 1u);
        const RpmW1BeginResult b = c.begin(1u, id);
        assert(b.status == RpmW1CorrelationStatus::Ok);
        assert(c.markSendUncertain(b.local_request_id, id) ==
               RpmW1CorrelationStatus::Ok);
        assert(c.unresolvedCount() == 1u);
        assert(c.begin(2u, id).status ==
               RpmW1CorrelationStatus::UnresolvedRequestPresent);
        const uint32_t ack1[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 1u};
        const RpmW1ReplyResult r = c.observeReplyExpected(
            ack1, sizeof(ack1), 1u, identity(0x55u, 3u, 4u));
        assert(r.valid && !r.matched);
        assert(r.status == RpmW1CorrelationStatus::ReplyForUncertainRequest);
        assert(c.unresolvedCount() == 1u);
        assert(c.begin(2u, id).status ==
               RpmW1CorrelationStatus::UnresolvedRequestPresent);
    }

    // Timeout leaves the published entry unresolved; a late reply is not
    // allowed to advance the next vote, and the next id stays blocked.
    {
        RpmW1RequestCorrelator c;
        const auto id = identity(0x66u, 4u, 1u);
        const RpmW1BeginResult b = c.begin(1u, id);
        assert(b.status == RpmW1CorrelationStatus::Ok);
        assert(c.markPublished(b.local_request_id, id) ==
               RpmW1CorrelationStatus::Ok);
        assert(c.markTimedOut(b.local_request_id, id) ==
               RpmW1CorrelationStatus::Ok);
        assert(c.unresolvedCount() == 1u && c.activeLedgerCount() == 1u);
        assert(c.begin(2u, id).status ==
               RpmW1CorrelationStatus::UnresolvedRequestPresent);
        const uint32_t ack1[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 1u};
        const RpmW1ReplyResult late = c.observeReplyExpected(
            ack1, sizeof(ack1), 1u, identity(0x66u, 4u, 5u));
        assert(late.valid && !late.matched);
        assert(late.status == RpmW1CorrelationStatus::LateOrDuplicateReply);
        assert(c.findByLegacy(1u)->state == RpmW1RequestState::TimedOut);
        assert(c.begin(2u, id).status ==
               RpmW1CorrelationStatus::UnresolvedRequestPresent);
    }
}

static void test_role_conflict_and_disconnect_no_io()
{
    rpmarbiter::RpmSessionArbiter arbiter;
    rpmarbiter::RpmSessionSlot slot(&arbiter);
    assert(slot.ensure(rpmarbiter::RpmSessionRole::W1Diagnostic));
    RpmW1RequestCorrelator c;
    RpmW1OwnerIdentity diag = {};
    diag.role = rpmarbiter::RpmSessionRole::W1Diagnostic;
    diag.session = slot.ownerGeneration();
    diag.owner_generation = 1u;
    diag.binding_epoch = 1u;

    RpmW1OwnerIdentity prod = diag;
    prod.role = rpmarbiter::RpmSessionRole::Production;
    assert(c.begin(1u, prod).status == RpmW1CorrelationStatus::RoleConflict);
    const RpmW1BeginResult ok = c.begin(2u, diag);
    assert(ok.status == RpmW1CorrelationStatus::Ok);
    assert(c.markPublished(ok.local_request_id, diag) ==
           RpmW1CorrelationStatus::Ok);
    const uint32_t ack2[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 2u};
    const RpmW1ReplyResult role_reply =
        c.observeReplyExpected(ack2, sizeof(ack2), 2u, prod);
    assert(!role_reply.matched &&
           role_reply.status == RpmW1CorrelationStatus::RoleConflict);

    // Actual single-slot conflict: W1 holds the only admission token and
    // Production cannot borrow it.
    rpmarbiter::RpmSessionBlocker blocker = rpmarbiter::RpmSessionBlocker::None;
    assert(!slot.ensure(rpmarbiter::RpmSessionRole::Production, &blocker));
    assert(blocker == rpmarbiter::RpmSessionBlocker::Contended);
    assert(slot.validFor(rpmarbiter::RpmSessionRole::W1Diagnostic));
    assert(slot.releaseOwned(rpmarbiter::RpmSessionRole::W1Diagnostic));

    // Disconnected owner: send/poll both fail closed with zero backend I/O.
    FakeRpmRing fake;
    RpmOwnerSessionCore session;
    establishOpenAndUnbind(fake, session);
    const uint32_t reads_before = fake.read_calls;
    const uint32_t writes_before = fake.write_calls;
    const uint32_t irqs_before = fake.irq_calls;
    const std::vector<uint32_t> frame =
        w1LegacyFrame({2u, 0u, 0x786d7772u, 0u, 0x6c766c76u, 384u});
    const RpmTxResult tx =
        session.sendFrame(frame.data(), static_cast<uint32_t>(frame.size() * 4u));
    assert(tx.reason == RpmTxReason::Stopped);
    const RpmSessionPollResult poll = session.pollOne();
    assert(poll.status == RpmSessionPollStatus::Stopped);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(session.receiveReply(words, 64u, &count) ==
           RpmReceiveStatus::TransportError);
    assert(fake.read_calls == reads_before);
    assert(fake.write_calls == writes_before);
    assert(fake.irq_calls == irqs_before);
}

int main()
{
    test_wire_contract_and_exact_frames();
    test_id1_request_ack_and_error_via_mailbox();
    test_ids_2_through_9_via_mailbox_with_rebind_epochs();
    test_correlation_lifecycle_and_rebind_compatibility();
    test_nack_uncertain_timeout_and_refusal();
    test_role_conflict_and_disconnect_no_io();
    printf("PASS: R2.24 W1 legacy wire-id and non-production correlation regressions\n");
    return 0;
}
