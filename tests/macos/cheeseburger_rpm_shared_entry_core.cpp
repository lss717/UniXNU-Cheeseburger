// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Host regression for the R2 shared RPM entry.  It drives the real
// RpmSessionArbiter / RpmSessionSlot / RpmOwnerSessionCore through the
// RpmSharedEntry facade and a fake RPM ring.  The replay sequence follows the
// sanitized A2b.23 on-device log (indices and frame metadata only; payload
// bytes are synthetic).  No real MMIO is mapped.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

#include "CheeseburgerGpuA2B24Core.h"
#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"
#include "CheeseburgerRpmSharedEntryCore.h"

namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmslot = cheeseburger_rpm_session;
namespace rpmsession = cheeseburger_rpm_owner_session;
using namespace cheeseburger_rpm_ring;
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_rx;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_test;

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

// Host-only policy: the shipped Native arbiter keeps the default constructor
// (production disabled, all evidence false).  This test-only policy exists to
// exercise the checks behind that gate.
static rpmslot::RpmSessionPolicy openPolicy()
{
    rpmslot::RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = completeEvidence();
    return policy;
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

static std::vector<uint8_t> innerReply(uint32_t message_id)
{
    std::vector<uint8_t> out;
    const uint32_t words[5] = {kRpmReplyMagic, 12u, kRpmReplyMsgIdType, 4u,
                               message_id};
    for (uint32_t w = 0u; w < 5u; ++w) {
        for (uint32_t i = 0u; i < 4u; ++i)
            out.push_back(static_cast<uint8_t>(
                (words[w] >> (8u * i)) & 0xffu));
    }
    return out;
}

static std::vector<uint8_t> innerErrorReply(uint32_t message_id,
                                            const char *text)
{
    const char default_text[] = "resource does not exist";
    if (text == nullptr) text = default_text;
    const uint32_t text_len = static_cast<uint32_t>(std::strlen(text));
    const uint32_t padded = (text_len + 3u) & ~3u;
    const uint32_t inner_len = 20u + padded;
    std::vector<uint32_t> words(7u + padded / 4u, 0u);
    words[0] = kRpmReplyMagic;
    words[1] = inner_len;
    words[2] = kRpmReplyMsgIdType;
    words[3] = 4u;
    words[4] = message_id;
    words[5] = kRpmReplyErrorType;
    words[6] = text_len;
    for (uint32_t i = 0u; i < text_len; ++i) {
        words[7u + i / 4u] |= static_cast<uint32_t>(
            static_cast<uint8_t>(text[i])) << ((i & 3u) * 8u);
    }
    std::vector<uint8_t> out;
    out.reserve(words.size() * 4u);
    for (uint32_t word : words) {
        for (uint32_t i = 0u; i < 4u; ++i)
            out.push_back(static_cast<uint8_t>((word >> (8u * i)) & 0xffu));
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

struct Fixture {
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot;
    rpmsession::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry;
    FakeRpmRing fake;

    explicit Fixture(bool open)
        : arbiter(open ? openPolicy() : rpmslot::RpmSessionPolicy{}),
          slot(&arbiter),
          entry(&slot, &session)
    {
    }
};

// Drive the sanitized A2b.23 handshake from an already acquired entry.
static void openLinkFromAcquiredParts(rpmshared::RpmSharedEntry &entry,
                                     rpmsession::RpmOwnerSessionCore &session,
                                     FakeRpmRing &fake)
{
    const uint32_t tx_tail = fake.raw(fake.layout.tx);
    const uint32_t tx_head = fake.raw(fake.layout.tx + 4u);
    assert(tx_tail == tx_head);
    assert(entry.sendVersionRequest());
    assert(fake.raw(fake.layout.tx) == tx_tail &&
           fake.raw(fake.layout.tx + 4u) ==
               wrapOffset(tx_head, 8u, fake.layout.txBytes));
    consumeTx(fake);

    uint32_t version_request[2] = {};
    buildRpmVersionRequest(version_request);
    uint32_t version_ack[2] = {};
    buildRpmVersionAck(version_ack);
    fake.pushRx(version_request, 2u);
    fake.pushRx(version_ack, 2u);
    rpmshared::RpmSharedPollResult r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed &&
           r.event == rpmshared::RpmSharedEvent::HandshakeControl &&
           r.ack_sent);
    consumeTx(fake);
    r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    consumeTx(fake);

    push(fake, openFrame(3u, "rpm_requests", 13u));
    push(fake, openFrame(4u, "glink_ssr", 10u));
    r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed &&
           r.ack_sent);
    assert(entry.stage() == rpmshared::RpmSharedStage::LocalOpenSent);
    // The entry sent OPEN_ACK and then the local rpm_requests OPEN.
    consumeTx(fake);

    r = entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::UnknownControl &&
           r.other_rcid == 4u && r.frame_committed);
    assert(entry.unknownControlCount() == 1u);
    assert(!session.openReady());

    uint32_t own_ack[2] = {};
    buildRpmOpenAck(1u, own_ack);
    fake.pushRx(own_ack, 2u);
    r = entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::LinkOpen);
    assert(entry.stage() == rpmshared::RpmSharedStage::Open);
    assert(session.openReady());
}

static void openLinkFromAcquired(Fixture &f)
{
    openLinkFromAcquiredParts(f.entry, f.session, f.fake);
}

static void openLink(Fixture &f)
{
    assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
    assert(f.fake.write_calls == 0u);
    openLinkFromAcquired(f);
}

static bool submitMxTo(rpmshared::RpmSharedEntry &entry,
                       rpmshared::RpmConsumer consumer,
                       uint32_t message_id)
{
    uint32_t request[kRpmRequestWordCount] = {};
    if (!buildMxRequest(message_id, MxSet::Active, MxKey::Level, 128u,
                        request))
        return false;
    return entry.submit(consumer, request, kRpmRequestWordCount);
}

static bool submitMx(Fixture &f, rpmshared::RpmConsumer consumer,
                     uint32_t message_id)
{
    return submitMxTo(f.entry, consumer, message_id);
}

static bool submitMxMode(Fixture &f, rpmshared::RpmConsumer consumer,
                         uint32_t message_id,
                         cheeseburger_rpm_v0::RpmV0WaitMode mode,
                         uint32_t reservation_token = 0u)
{
    uint32_t request[kRpmRequestWordCount] = {};
    if (!buildMxRequest(message_id, MxSet::Active, MxKey::Level, 128u,
                        request))
        return false;
    return f.entry.submitV0WithPolicy(
        consumer, request, kRpmRequestWordCount, mode,
        &cheeseburger_rpm_owner_transport::isValidOwnerMxRequest,
        reservation_token);
}

static void test_default_policy_is_closed()
{
    Fixture f(false);
    assert(!f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::SlotRefused);
    assert(f.entry.lastSlotBlocker() ==
           rpmslot::RpmSessionBlocker::ProductionBackendDisabled);
    assert(f.entry.stopped());
    assert(f.fake.write_calls == 0u && f.fake.read_calls == 0u);
    assert(!f.slot.valid());
}

static void test_replay_capture_and_reply_routing()
{
    Fixture f(true);
    openLink(f);

    // Sanitized CB-WV metadata: the peer's glink_ssr OPEN (rcid 4) was
    // ignored without ACK during openLink; rpm_requests uses rcid 3.
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
    assert(f.session.remoteRcid() == 3u);
    assert(f.entry.unknownControlCount() == 1u);

    // Wifi submits; Bluetooth cannot submit concurrently or steal the reply.
    assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 7u));
    assert(f.entry.hasPending());
    assert(f.entry.pendingConsumer() == rpmshared::RpmConsumer::Wifi);
    assert(f.entry.pendingMessageId() == 7u);
    assert(f.entry.pendingLocalRequestId() == 1u);
    assert(f.entry.nextWireMessageId() == 8u);
    assert(!submitMx(f, rpmshared::RpmConsumer::Bluetooth, 8u));
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::ConsumerPending);
    consumeTx(f.fake);

    const std::vector<uint8_t> expected = innerReply(7u);
    push(f.fake, dataFrame(3u, 0u, 9u, expected.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
           r.reply_consumer == rpmshared::RpmConsumer::Wifi &&
           r.reply_message_id == 7u);
    uint32_t words[64] = {};
    uint32_t count = 99u;
    assert(!f.entry.receive(rpmshared::RpmConsumer::Bluetooth, words, 64u,
                            &count));
    assert(count == 0u &&
           f.entry.lastBlocker() ==
               rpmshared::RpmSharedBlocker::ConsumerMismatch);
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));
    assert(count == 5u && words[4] == 7u);
    assert(!f.entry.hasPending() && !f.entry.replyReady());
    assert(f.entry.submits(rpmshared::RpmConsumer::Wifi) == 1u);
    assert(f.entry.repliesDelivered() == 1u);
    consumeTx(f.fake);

    // GPU submits and the peer answers with a reply whose message id is not
    // the outstanding request.  That is a stale/old frame: the entry stops
    // and does not expose the payload to any consumer.
    assert(submitMx(f, rpmshared::RpmConsumer::Gpu, 10u));
    consumeTx(f.fake);
    const std::vector<uint8_t> stale = innerReply(99u);
    push(f.fake, dataFrame(3u, 0u, 9u, stale.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::UnmatchedReply);
    assert(r.blocker == rpmshared::RpmSharedBlocker::UnmatchedReply);
    assert(f.entry.stopped());
    assert(!f.entry.receive(rpmshared::RpmConsumer::Gpu, words, 64u, &count));
    assert(!submitMx(f, rpmshared::RpmConsumer::Gpu, 11u));
}

static void test_wire_message_ids_are_session_monotonic()
{
    Fixture f(true);
    openLink(f);

    // Wifi completes id 7.  A second consumer must not be allowed to reuse
    // that wire id: the peer's reply carries only msg_id, so a late duplicate
    // would otherwise be indistinguishable from the new transaction's reply.
    assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 7u));
    consumeTx(f.fake);
    const std::vector<uint8_t> reply7 = innerReply(7u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply7.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
           r.reply_consumer == rpmshared::RpmConsumer::Wifi);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));
    assert(count == 5u && words[4] == 7u);
    consumeTx(f.fake);

    const uint32_t writes = f.fake.write_calls;
    assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 7u));
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::RequestInvalid);
    assert(!submitMx(f, rpmshared::RpmConsumer::Gpu, 7u));
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::RequestInvalid);
    assert(f.fake.write_calls == writes);
    assert(!f.entry.hasPending() && !f.entry.replyReady());

    // A fresh id is accepted, but the stale duplicate for 7 is still rejected
    // and never delivered to the new GPU transaction.
    assert(submitMx(f, rpmshared::RpmConsumer::Gpu, 8u));
    consumeTx(f.fake);
    push(f.fake, dataFrame(3u, 0u, 9u, reply7.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::DuplicateReply);
    assert(r.blocker == rpmshared::RpmSharedBlocker::UnmatchedReply);
    assert(f.entry.stopped());
    assert(!f.entry.receive(rpmshared::RpmConsumer::Gpu, words, 64u, &count));
}

static void test_wire_ids_persist_across_entry_rebuilds_and_fail_closed()
{
    // A clean release resets the local protocol generation, but it must not
    // reset the one session-wide wire-id namespace.  A rebuilt entry starts
    // a new handshake and still cannot reuse id 20 from the previous owner.
    {
        Fixture f(true);
        openLink(f);
        assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 20u));
        consumeTx(f.fake);
        const std::vector<uint8_t> reply20 = innerReply(20u);
        push(f.fake, dataFrame(3u, 0u, 9u, reply20.data(), 20u, 0u));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::ReplyReady);
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u,
                               &count));
        consumeTx(f.fake);
        assert(f.entry.nextWireMessageId() == 21u);
        assert(f.entry.release());

        rpmslot::RpmSessionSlot slot2(&f.arbiter);
        rpmshared::RpmSharedEntry rebuilt(&slot2, &f.session);
        assert(rebuilt.acquireProduction(f.fake.ops(), f.fake.layout));
        openLinkFromAcquiredParts(rebuilt, f.session, f.fake);
        assert(rebuilt.nextWireMessageId() == 21u);

        const uint32_t writes = f.fake.write_calls;
        const uint32_t reads = f.fake.read_calls;
        assert(!submitMxTo(rebuilt, rpmshared::RpmConsumer::Gpu, 20u));
        assert(rebuilt.lastBlocker() ==
               rpmshared::RpmSharedBlocker::RequestInvalid);
        assert(f.fake.write_calls == writes && f.fake.read_calls == reads);
        assert(rebuilt.nextWireMessageId() == 21u);

        assert(submitMxTo(rebuilt, rpmshared::RpmConsumer::Gpu, 21u));
        assert(rebuilt.pendingMessageId() == 21u);
        consumeTx(f.fake);
        push(f.fake, dataFrame(3u, 0u, 9u, reply20.data(), 20u, 0u));
        r = rebuilt.poll();
        assert(r.event == rpmshared::RpmSharedEvent::DuplicateReply);
        assert(r.blocker == rpmshared::RpmSharedBlocker::UnmatchedReply);
        assert(rebuilt.stopped());
        assert(!rebuilt.receive(rpmshared::RpmConsumer::Gpu, words, 64u,
                                &count));
    }

    // A partial/failed transport submission still consumes its id.  The
    // stopped entry cannot retry the same wire id, and the session floor has
    // advanced even though no pending reply exists.
    {
        Fixture f(true);
        openLink(f);
        f.fake.irq_ok = false;
        assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 40u));
        assert(f.entry.lastBlocker() ==
               rpmshared::RpmSharedBlocker::TransportRefused);
        assert(!f.entry.hasPending() && !f.entry.replyReady());
        assert(f.entry.nextWireMessageId() == 41u);
        const uint32_t writes = f.fake.write_calls;
        assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 40u));
        assert(f.fake.write_calls == writes);
    }

    // abandon() with an unresolved request leaves the session faulted.  A
    // rebuilt entry cannot reach the ring and the old id remains consumed.
    {
        Fixture f(true);
        openLink(f);
        assert(submitMx(f, rpmshared::RpmConsumer::Bluetooth, 50u));
        consumeTx(f.fake);
        assert(f.entry.abandon());
        assert(f.entry.nextWireMessageId() == 51u);

        rpmslot::RpmSessionSlot slot2(&f.arbiter);
        rpmshared::RpmSharedEntry rebuilt(&slot2, &f.session);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t reads = f.fake.read_calls;
        assert(!rebuilt.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.fake.write_calls == writes && f.fake.read_calls == reads);
        assert(!submitMxTo(rebuilt, rpmshared::RpmConsumer::Wifi, 50u));
        assert(rebuilt.nextWireMessageId() == 51u);
    }

    // UINT32_MAX is a terminal reservation.  After that transaction is
    // retired, no later request can reuse it or any lower id.
    {
        Fixture f(true);
        openLink(f);
        assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 0xffffffffu));
        consumeTx(f.fake);
        const std::vector<uint8_t> last_reply = innerReply(0xffffffffu);
        push(f.fake, dataFrame(3u, 0u, 9u, last_reply.data(), 20u, 0u));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::ReplyReady);
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u,
                               &count));
        consumeTx(f.fake);
        assert(f.entry.nextWireMessageId() == 0u);
        const uint32_t writes = f.fake.write_calls;
        assert(!submitMx(f, rpmshared::RpmConsumer::Gpu, 0xffffffffu));
        assert(!submitMx(f, rpmshared::RpmConsumer::Gpu, 2u));
        assert(f.fake.write_calls == writes && !f.entry.hasPending());
    }
}

static void test_no_wait_late_reply_and_duplicate_isolation()
{
    Fixture f(true);
    openLink(f);

    // Publish a NoWait id 20; it must not occupy the WaitAck slot.  The next
    // WaitAck id 21 may be submitted immediately.
    assert(submitMxMode(f, rpmshared::RpmConsumer::Bluetooth, 20u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::NoWait));
    assert(!f.entry.hasPending() && !f.entry.replyReady());
    assert(f.entry.noWaitSubmits() == 1u);
    consumeTx(f.fake);
    assert(f.entry.nextWireMessageId() == 21u);
    assert(submitMxMode(f, rpmshared::RpmConsumer::Wifi, 21u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck));
    assert(f.entry.hasPending() && f.entry.pendingMessageId() == 21u);
    consumeTx(f.fake);

    // Known late NoWait reply arrives while id 21 is pending: consume it,
    // do not deliver it to Wifi, and leave id 21 pending.
    const std::vector<uint8_t> late20 = innerReply(20u);
    push(f.fake, dataFrame(3u, 0u, 9u, late20.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::NoWaitReplyIgnored);
    assert(!f.entry.stopped() && f.entry.hasPending());
    assert(f.entry.pendingMessageId() == 21u && !f.entry.replyReady());
    assert(f.entry.lateNoWaitReplies() == 1u);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(!f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));

    const std::vector<uint8_t> reply21 = innerReply(21u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply21.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
           r.reply_consumer == rpmshared::RpmConsumer::Wifi);
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));
    assert(count == 5u && words[4] == 21u);

    // A second copy of the delivered WaitAck is a known duplicate, not a new
    // transaction and not an unknown id.  It must stop without delivery.
    push(f.fake, dataFrame(3u, 0u, 9u, reply21.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::DuplicateReply);
    assert(r.blocker == rpmshared::RpmSharedBlocker::UnmatchedReply);
    assert(f.entry.stopped());
    assert(!f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u,
                            &count));
}

static void test_no_wait_reply_without_pending_and_duplicate()
{
    Fixture f(true);
    openLink(f);
    assert(submitMxMode(f, rpmshared::RpmConsumer::Bluetooth, 70u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::NoWait));
    consumeTx(f.fake);
    const std::vector<uint8_t> reply70 = innerReply(70u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply70.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::NoWaitReplyIgnored);
    assert(!f.entry.stopped() && !f.entry.hasPending() &&
           !f.entry.replyReady());
    assert(f.entry.lateNoWaitReplies() == 1u);
    assert(f.entry.nextWireMessageId() == 71u);

    // The late NoWait reply did not consume the next transaction's slot.
    assert(submitMxMode(f, rpmshared::RpmConsumer::Wifi, 71u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck));
    consumeTx(f.fake);
    const std::vector<uint8_t> reply71 = innerReply(71u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply71.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
           r.reply_consumer == rpmshared::RpmConsumer::Wifi);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));

    // A duplicate of the already-handled NoWait reply is known but never
    // silently swallowed or delivered; it becomes an explicit duplicate stop.
    push(f.fake, dataFrame(3u, 0u, 9u, reply70.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::DuplicateReply);
    assert(f.entry.stopped());
}

static void test_no_wait_nack_is_observed_not_delivered()
{
    Fixture f(true);
    openLink(f);
    assert(submitMxMode(f, rpmshared::RpmConsumer::Bluetooth, 30u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::NoWait));
    consumeTx(f.fake);
    assert(submitMxMode(f, rpmshared::RpmConsumer::Wifi, 31u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck));
    consumeTx(f.fake);

    const std::vector<uint8_t> nack30 = innerErrorReply(30u, nullptr);
    push(f.fake, dataFrame(3u, 0u, 9u, nack30.data(),
                           static_cast<uint32_t>(nack30.size()), 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::NoWaitNackObserved);
    assert(!f.entry.stopped() && f.entry.hasPending());
    assert(f.entry.pendingMessageId() == 31u && !f.entry.replyReady());
    assert(f.entry.noWaitNacks() == 1u);

    const std::vector<uint8_t> reply31 = innerReply(31u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply31.data(), 20u, 0u));
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));
    assert(count == 5u && words[4] == 31u);
}

static void test_stale_no_wait_reply_after_rebuild()
{
    Fixture f(true);
    openLink(f);
    assert(submitMxMode(f, rpmshared::RpmConsumer::Bluetooth, 40u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::NoWait));
    consumeTx(f.fake);
    assert(f.entry.release());

    rpmslot::RpmSessionSlot slot2(&f.arbiter);
    rpmshared::RpmSharedEntry rebuilt(&slot2, &f.session);
    assert(rebuilt.acquireProduction(f.fake.ops(), f.fake.layout));
    openLinkFromAcquiredParts(rebuilt, f.session, f.fake);
    assert(rebuilt.nextWireMessageId() == 41u);

    // The same session ledger remembers id 40 across the local generation
    // change.  It is a stale NoWait reply: consume without delivery and keep
    // the rebuilt owner usable.
    const std::vector<uint8_t> late40 = innerReply(40u);
    push(f.fake, dataFrame(3u, 0u, 9u, late40.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = rebuilt.poll();
    assert(r.event == rpmshared::RpmSharedEvent::StaleNoWaitReplyIgnored);
    assert(!rebuilt.stopped() && !rebuilt.hasPending());
    assert(rebuilt.staleNoWaitReplies() == 1u);

    assert(submitMxTo(rebuilt, rpmshared::RpmConsumer::Gpu, 41u));
    consumeTx(f.fake);
    const std::vector<uint8_t> reply41 = innerReply(41u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply41.data(), 20u, 0u));
    r = rebuilt.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(rebuilt.receive(rpmshared::RpmConsumer::Gpu, words, 64u, &count));
    assert(count == 5u && words[4] == 41u);
}

static void test_wait_nack_is_delivered_to_waiting_consumer()
{
    Fixture f(true);
    openLink(f);
    assert(submitMxTo(f.entry, rpmshared::RpmConsumer::Wifi, 50u));
    consumeTx(f.fake);
    const std::vector<uint8_t> nack50 = innerErrorReply(50u, nullptr);
    push(f.fake, dataFrame(3u, 0u, 9u, nack50.data(),
                           static_cast<uint32_t>(nack50.size()), 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
           r.reply_consumer == rpmshared::RpmConsumer::Wifi);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));
    const RpmReply parsed = parseRpmReply(words, count);
    assert(parsed.status == RpmReplyParseStatus::Ok &&
           parsed.remote_error && parsed.message_id == 50u);
}

static void test_other_channel_data_is_not_consumed()
{
    Fixture f(true);
    openLink(f);

    // glink_ssr OPEN was handled as OtherControlIgnored (committed, no ACK);
    // it must be distinguished from data on that channel.
    assert(f.entry.unknownControlCount() == 1u);
    assert(!f.entry.stopped());

    const uint32_t writes = f.fake.write_calls;
    const uint32_t tx_head = f.fake.raw(f.fake.layout.tx + 4u);
    const uint32_t rx_tail = f.fake.raw(f.fake.layout.rx);
    const std::vector<uint8_t> stray = innerReply(1u);
    push(f.fake, dataFrame(4u, 0u, 9u, stray.data(), 20u, 0u));
    const uint32_t rx_head = f.fake.raw(f.fake.layout.rx + 4u);

    // There is no legitimate route for rcid 4 data.  The entry must report
    // it and stop without committing RX tail (the frame is preserved).
    const rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::UnknownChannelData);
    assert(r.other_rcid == 4u);
    assert(!r.frame_committed);
    assert(r.blocker == rpmshared::RpmSharedBlocker::UnroutableChannel);
    assert(f.entry.stopped());
    assert(f.entry.unknownChannelDataCount() == 1u);
    assert(f.fake.write_calls == writes);
    assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head);
    assert(f.fake.raw(f.fake.layout.rx) == rx_tail);
    assert(f.fake.raw(f.fake.layout.rx + 4u) == rx_head);
    assert(!f.session.replyPending() && !f.session.reassemblyActive());
    assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 1u));
    assert(f.entry.abandon());
}

static void test_session_isolation_between_entries()
{
    // (1) Same slot and session while A is Acquired: B must not reuse A's
    // slot lease, must not release it, and must not clean up A's session.
    // A then completes the handshake, one request/reply, and releases.
    {
        Fixture f(true);
        assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.slot.holdsRole(rpmslot::RpmSessionRole::Production));
        rpmshared::RpmSharedEntry b(&f.slot, &f.session);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t reads = f.fake.read_calls;
        assert(!b.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(b.lastBlocker() == rpmshared::RpmSharedBlocker::SlotRefused);
        assert(b.lastSlotBlocker() == rpmslot::RpmSessionBlocker::Contended);
        assert(!b.abandon());
        assert(!b.release());
        assert(f.fake.write_calls == writes && f.fake.read_calls == reads);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Acquired);
        assert(f.slot.holdsRole(rpmslot::RpmSessionRole::Production));
        assert(f.session.exclusiveAccessClaimed());

        openLinkFromAcquired(f);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
        assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 2u));
        consumeTx(f.fake);
        const std::vector<uint8_t> reply = innerReply(2u);
        push(f.fake, dataFrame(3u, 0u, 9u, reply.data(), 20u, 0u));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
               r.reply_consumer == rpmshared::RpmConsumer::Wifi);
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u,
                               &count));
        assert(count == 5u && words[4] == 2u);
        consumeTx(f.fake);
        assert(f.entry.release());
        assert(!f.slot.valid());
        assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);

        // Stale A object after release: all operations/cleanup are refused.
        const uint32_t after = f.fake.write_calls;
        assert(!f.entry.abandon());
        assert(!f.entry.release());
        assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 2u));
        assert(f.entry.poll().event == rpmshared::RpmSharedEvent::Stopped);
        assert(f.fake.write_calls == after);
    }

    // (2) Same slot, different session: B must be refused and must leave both
    // A's lease and A's session untouched.
    {
        Fixture f(true);
        openLink(f);
        rpmsession::RpmOwnerSessionCore other;
        rpmshared::RpmSharedEntry b(&f.slot, &other);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t reads = f.fake.read_calls;
        assert(!b.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(!b.abandon());
        assert(f.fake.write_calls == writes && f.fake.read_calls == reads);
        assert(f.slot.holdsRole(rpmslot::RpmSessionRole::Production));
        assert(f.session.bound() && f.session.exclusiveAccessClaimed());
        assert(!other.bound() && !other.exclusiveAccessClaimed());
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
        assert(f.entry.abandon());
    }

    // (3) Different slot/arbiter, same session: B acquires its own slot lease
    // but cannot claim A's session.  Its cleanup may release only its own slot
    // lease; B.abandon must not unbind or release A's session.
    {
        Fixture f(true);
        openLink(f);
        rpmslot::RpmSessionArbiter arbiter2(openPolicy());
        rpmslot::RpmSessionSlot slot2(&arbiter2);
        rpmshared::RpmSharedEntry b(&slot2, &f.session);
        const uint32_t writes = f.fake.write_calls;
        const uint32_t reads = f.fake.read_calls;
        assert(!b.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(b.lastBlocker() ==
               rpmshared::RpmSharedBlocker::ExclusiveAccessBusy);
        assert(!b.abandon());
        assert(!slot2.valid());
        assert(f.slot.holdsRole(rpmslot::RpmSessionRole::Production));
        assert(f.session.bound() && f.session.exclusiveAccessClaimed());
        assert(f.fake.write_calls == writes && f.fake.read_calls == reads);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
        assert(f.entry.abandon());
    }

    // (4) Old entry after a new owner acquires the same session through a
    // fresh slot: the old object cannot poll, submit, release or abandon.
    {
        Fixture f(true);
        openLink(f);
        assert(f.entry.release());
        rpmslot::RpmSessionSlot slot2(&f.arbiter);
        rpmshared::RpmSharedEntry c(&slot2, &f.session);
        assert(c.acquireProduction(f.fake.ops(), f.fake.layout));
        const uint32_t writes = f.fake.write_calls;
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(!f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u,
                                &count));
        assert(!f.entry.abandon());
        assert(!f.entry.release());
        assert(f.entry.poll().event == rpmshared::RpmSharedEvent::Stopped);
        assert(f.fake.write_calls == writes);
        assert(slot2.holdsRole(rpmslot::RpmSessionRole::Production));
        assert(f.session.exclusiveAccessClaimed());
        assert(c.abandon());
    }
}

struct LegacyA2b24Port {
    uint32_t open_calls = 0u;
    uint32_t close_calls = 0u;
};

static bool legacyA2b24Open(void *context)
{
    ++static_cast<LegacyA2b24Port *>(context)->open_calls;
    return false;
}

static cheeseburger_rpm_ring::RpmRingOps legacyA2b24Ops(void *)
{
    return {};
}

static cb_smem::RpmLayout legacyA2b24Layout(void *)
{
    return {};
}

static void legacyA2b24Close(void *context)
{
    ++static_cast<LegacyA2b24Port *>(context)->close_calls;
}

struct GrantedTransport {
    FakeRpmRing *ring = nullptr;
    rpmshared::RpmSharedEntry *entry = nullptr;
    uint32_t writes_ok = 0u;
    uint32_t writes_rejected = 0u;
    uint32_t reads = 0u;

    static uint32_t read32(void *context, uint32_t offset)
    {
        GrantedTransport *t = static_cast<GrantedTransport *>(context);
        ++t->reads;
        return FakeRpmRing::read32(t->ring, offset);
    }

    static void write32(void *context, uint32_t offset, uint32_t value)
    {
        GrantedTransport *t = static_cast<GrantedTransport *>(context);
        const bool ok = t->entry != nullptr &&
            t->entry->writeGranted(
                reinterpret_cast<uintptr_t>(t->ring), offset, value,
                [t](uintptr_t, uint32_t o, uint32_t v) {
                    FakeRpmRing::write32(t->ring, o, v);
                });
        if (ok) ++t->writes_ok;
        else ++t->writes_rejected;
    }

    static void barrier(void *context) { (void)context; }

    static bool notifyIrq(void *context)
    {
        GrantedTransport *t = static_cast<GrantedTransport *>(context);
        const bool ok = t->entry != nullptr &&
            t->entry->writeGranted(0u, 0u, 1u,
                                   [](uintptr_t, uint32_t, uint32_t) {});
        if (!ok) return false;
        return FakeRpmRing::notifyIrq(t->ring);
    }

    cheeseburger_rpm_ring::RpmRingOps ops()
    {
        return {this, &read32, &write32, &barrier, &notifyIrq};
    }
};

static void test_granted_fake_transport_boundary()
{
    Fixture f(true);
    GrantedTransport tr;
    tr.ring = &f.fake;
    tr.entry = &f.entry;

    // The fake Native transport routes every ring write/IRQ through the
    // entry's credential-carrying gate.
    assert(f.entry.acquireProduction(tr.ops(), f.fake.layout));
    assert(tr.writes_ok == 0u && tr.writes_rejected == 0u);
    openLinkFromAcquired(f);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
    assert(tr.writes_ok > 0u && tr.writes_rejected == 0u);
    assert(f.fake.write_calls == tr.writes_ok);

    assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 12u));
    consumeTx(f.fake);
    const std::vector<uint8_t> reply = innerReply(12u);
    push(f.fake, dataFrame(3u, 0u, 9u, reply.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::ReplyReady);
    uint32_t words[64] = {};
    uint32_t count = 0u;
    assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u, &count));
    assert(count == 5u && words[4] == 12u);
    consumeTx(f.fake);
    assert(tr.writes_rejected == 0u);
    assert(f.entry.release());

    // After release the old credential can no longer write; the fake ring
    // must not see the rejected write.
    const uint32_t writes_before = f.fake.write_calls;
    tr.write32(&tr, 0x1234u, 0x55u);
    assert(tr.writes_rejected == 1u);
    assert(f.fake.write_calls == writes_before);
    assert(!tr.notifyIrq(&tr));
    uint32_t legacy_callbacks = 0u;
    assert(!rpmslot::rpmSessionWrite(
        f.slot, rpmslot::RpmSessionRole::Production, 0x1000u, 0x40u, 3u,
        [&legacy_callbacks](uintptr_t, uint32_t, uint32_t) {
            ++legacy_callbacks;
        }));
    assert(legacy_callbacks == 0u);
}

static void test_cross_mode_slot_isolation()
{
    // (1) A holds the SharedEntry exclusive grant.  The old untokenized
    // Native A2b24 path (slot.ensure / validFor / rpmSessionWrite /
    // releaseOwned and the handshake-only runner) must all be refused with
    // zero I/O, and A must still complete the handshake and release.
    {
        Fixture f(true);
        assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.slot.valid() &&
               f.slot.role() == rpmslot::RpmSessionRole::Production);

        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(!f.slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
        assert(blocker == rpmslot::RpmSessionBlocker::Contended);
        assert(!f.slot.validFor(rpmslot::RpmSessionRole::Production));

        uint32_t callbacks = 0u;
        assert(!rpmslot::rpmSessionWrite(
            f.slot, rpmslot::RpmSessionRole::Production, 0x1000u, 0x40u, 7u,
            [&callbacks](uintptr_t, uint32_t, uint32_t) { ++callbacks; }));
        assert(callbacks == 0u);

        assert(!f.slot.releaseOwned(rpmslot::RpmSessionRole::Production));
        assert(f.slot.role() == rpmslot::RpmSessionRole::Production);
        assert(f.session.exclusiveAccessClaimed() && f.session.bound());

        // Actual old Native A2b24 handshake runner: refuses before opening
        // the port or touching any ring register.
        LegacyA2b24Port port;
        const cheeseburger_gpu_a2b24::HandshakePort hp = {
            &port, &legacyA2b24Open, &legacyA2b24Ops, &legacyA2b24Layout,
            &legacyA2b24Close,
        };
        const uint32_t reads = f.fake.read_calls;
        const uint32_t writes = f.fake.write_calls;
        cheeseburger_gpu_a2b24::RpmHandshakeOnlyRunner runner(f.session, hp,
                                                             5000000ull);
        assert(!runner.start(0u));
        assert(runner.stage() ==
               cheeseburger_gpu_a2b24::HandshakeStage::OwnerBusy);
        assert(port.open_calls == 0u && port.close_calls == 0u);
        assert(f.fake.read_calls == reads && f.fake.write_calls == writes);

        openLinkFromAcquired(f);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
        assert(f.entry.release());
        assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    }

    // (2) Reverse: a legacy Production lease acquired through ensure() is
    // not a token grant.  SharedEntry must refuse with zero I/O, and the
    // legacy owner can still write and release.
    {
        rpmslot::RpmSessionArbiter arbiter(openPolicy());
        rpmslot::RpmSessionSlot slot(&arbiter);
        rpmsession::RpmOwnerSessionCore session;
        FakeRpmRing fake;
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(slot.ensure(rpmslot::RpmSessionRole::Production, &blocker));
        assert(slot.validFor(rpmslot::RpmSessionRole::Production));
        assert(!slot.validForGrant(rpmslot::RpmSessionRole::Production, 1u));

        rpmshared::RpmSharedEntry b(&slot, &session);
        const uint32_t writes = fake.write_calls;
        const uint32_t reads = fake.read_calls;
        assert(!b.acquireProduction(fake.ops(), fake.layout));
        assert(b.lastBlocker() == rpmshared::RpmSharedBlocker::SlotRefused);
        assert(!b.abandon());
        assert(fake.write_calls == writes && fake.read_calls == reads);

        uint32_t callbacks = 0u;
        assert(rpmslot::rpmSessionWrite(
            slot, rpmslot::RpmSessionRole::Production, 0x1000u, 0x40u, 9u,
            [&callbacks](uintptr_t, uint32_t, uint32_t) { ++callbacks; }));
        assert(callbacks == 1u);
        assert(slot.releaseOwned(rpmslot::RpmSessionRole::Production));
        assert(arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    }

    // (3) W1 legacy compatibility is unchanged; an exclusive W1 grant (test
    // only) refuses the legacy role-only write/release path.
    {
        rpmslot::RpmSessionArbiter arbiter(openPolicy());
        rpmslot::RpmSessionSlot legacy(&arbiter);
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(legacy.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
        assert(legacy.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
        uint32_t callbacks = 0u;
        assert(rpmslot::rpmSessionWrite(
            legacy, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 1u,
            [&callbacks](uintptr_t, uint32_t, uint32_t) { ++callbacks; }));
        assert(callbacks == 1u);
        assert(legacy.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));

        rpmslot::RpmSessionSlot exclusive(&arbiter);
        uint32_t token = 0u;
        assert(exclusive.ensureExclusive(rpmslot::RpmSessionRole::W1Diagnostic,
                                         &token, &blocker));
        assert(token != 0u);
        assert(exclusive.validForGrant(rpmslot::RpmSessionRole::W1Diagnostic,
                                       token));
        assert(!exclusive.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
        assert(!exclusive.ensure(rpmslot::RpmSessionRole::W1Diagnostic,
                                 &blocker));
        callbacks = 0u;
        assert(!rpmslot::rpmSessionWrite(
            exclusive, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 2u,
            [&callbacks](uintptr_t, uint32_t, uint32_t) { ++callbacks; }));
        assert(callbacks == 0u);
        assert(!exclusive.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
        assert(exclusive.validForGrant(rpmslot::RpmSessionRole::W1Diagnostic,
                                       token));
        assert(exclusive.releaseGrant(rpmslot::RpmSessionRole::W1Diagnostic,
                                      token));
    }
}

static void test_old_session_and_index_anomalies()
{
    // A non-empty queue is a previous/active session.  Acquire must refuse
    // with zero writes and must not reset either index.
    {
        Fixture f(true);
        f.fake.put(f.fake.layout.tx + 4u, 8u);       // TX pending
        f.fake.put(f.fake.layout.rx + 4u, 0x10u);    // RX pending
        assert(!f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.entry.lastBlocker() ==
               rpmshared::RpmSharedBlocker::QueueNotEmpty);
        assert(f.fake.write_calls == 0u);
        assert(f.fake.raw(f.fake.layout.tx + 4u) == 8u);
        assert(f.fake.raw(f.fake.layout.rx + 4u) == 0x10u);
        assert(f.fake.irq_calls == 0u);
        assert(!f.slot.valid());
    }

    // Unstable pair between the two reads: report RingChanged, no writes and
    // the entry is not latched stopped.
    {
        Fixture f(true);
        openLink(f);
        const uint32_t writes_before = f.fake.write_calls;
        const uint32_t tx_tail = f.fake.raw(f.fake.layout.tx);
        f.fake.tx_head_override = true;
        f.fake.tx_head_override_value = 0x10u;
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::RingChanged);
        assert(f.entry.ringChangedCount() == 1u);
        assert(!f.entry.stopped());
        assert(f.fake.write_calls == writes_before);
        assert(f.fake.raw(f.fake.layout.tx) == tx_tail);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
    }

    // Out-of-range / unaligned peer index: PeerIndexAnomaly, stop, no write.
    {
        Fixture f(true);
        openLink(f);
        const uint32_t writes_before = f.fake.write_calls;
        const uint32_t tail_before = f.fake.raw(f.fake.layout.rx);
        f.fake.put(f.fake.layout.rx + 4u, f.fake.layout.rxBytes + 8u);
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::PeerIndexAnomaly);
        assert(f.entry.stopped());
        assert(f.fake.write_calls == writes_before);
        assert(f.fake.raw(f.fake.layout.rx) == tail_before);
        assert(!submitMx(f, rpmshared::RpmConsumer::Bluetooth, 1u));
    }

    // A data frame before the peer opened rpm_requests (rcid unknown) is a
    // stale reply, not another channel: stop without committing it.
    {
        Fixture f(true);
        assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.entry.sendVersionRequest());
        consumeTx(f.fake);
        const std::vector<uint8_t> early = innerReply(1u);
        push(f.fake, dataFrame(3u, 0u, 9u, early.data(), 20u, 0u));
        const uint32_t writes_before = f.fake.write_calls;
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::Rejected);
        assert(f.entry.stopped());
        assert(f.fake.write_calls == writes_before);
        assert(f.fake.raw(f.fake.layout.rx) == 0u);
    }
}

static void test_cross_generation_and_duplicate_open()
{
    // OPEN_ACK before this generation sends its own OPEN is a cross-generation
    // ack: rejected, stop, nothing written.
    {
        Fixture f(true);
        assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.entry.sendVersionRequest());
        consumeTx(f.fake);
        uint32_t own_ack[2] = {};
        buildRpmOpenAck(1u, own_ack);
        f.fake.pushRx(own_ack, 2u);
        const uint32_t writes_before = f.fake.write_calls;
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::Rejected);
        assert(f.entry.stopped());
        assert(f.fake.write_calls == writes_before);
    }

    // Duplicate rpm_requests OPEN with the same rcid: committed, no second
    // ACK.  A conflicting rcid: rejected and stopped.
    {
        Fixture f(true);
        openLink(f);
        const uint32_t tx_head = f.fake.raw(f.fake.layout.tx + 4u);
        const uint32_t writes_before = f.fake.write_calls;
        push(f.fake, openFrame(3u, "rpm_requests", 13u));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::HandshakeControl &&
               r.session_status == rpmsession::RpmSessionPollStatus::Committed);
        assert(!r.ack_sent);
        assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head);
        assert(f.fake.write_calls == writes_before + 1u);  // RX tail only
        assert(!f.entry.stopped());
    }
    {
        Fixture f(true);
        openLink(f);
        const uint32_t writes_before = f.fake.write_calls;
        push(f.fake, openFrame(5u, "rpm_requests", 13u));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::Rejected);
        assert(f.entry.stopped());
        assert(f.fake.write_calls == writes_before);
    }
}

static void test_reservation_owner_lifecycle_and_rebuild()
{
    Fixture f(true);
    openLink(f);

    // A reservation is pure unused-capacity state.  Releasing the owner must
    // drop it without requiring a caller-side releaseWireGroup(), otherwise
    // a rebuilt entry is denied capacity forever.  The old facade must not
    // be able to release the new owner's token.
    uint32_t first_token = 0u;
    assert(f.entry.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                    8u, 2u, &first_token));
    assert(first_token != 0u);
    assert(f.entry.activeWireTransactions() == 0u &&
           f.entry.reservedWireSlots() == 8u &&
           f.entry.availableWireSlots() == 56u);
    assert(f.entry.release());
    assert(f.entry.activeWireTransactions() == 0u &&
           f.entry.reservedWireSlots() == 0u &&
           f.entry.availableWireSlots() == 64u);

    rpmslot::RpmSessionSlot slot2(&f.arbiter);
    rpmshared::RpmSharedEntry second(&slot2, &f.session);
    assert(second.acquireProduction(f.fake.ops(), f.fake.layout));
    openLinkFromAcquiredParts(second, f.session, f.fake);
    uint32_t second_token = 0u;
    assert(second.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                   8u, 2u, &second_token));
    assert(second_token != 0u && second_token != first_token);
    assert(second.reservedWireSlots() == 8u);

    // Stale facade and wrong-consumer release are both zero-state.
    assert(!f.entry.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                     second_token));
    assert(!second.releaseWireGroup(rpmshared::RpmConsumer::Wifi,
                                    second_token));
    assert(second.reservedWireSlots() == 8u);
    assert(second.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                   second_token));
    assert(second.reservedWireSlots() == 0u);
    assert(second.release());

    // Repeat the same-session rebuild a second time: old objects from both
    // generations remain unable to release the current group.
    rpmslot::RpmSessionSlot slot3(&f.arbiter);
    rpmshared::RpmSharedEntry third(&slot3, &f.session);
    assert(third.acquireProduction(f.fake.ops(), f.fake.layout));
    openLinkFromAcquiredParts(third, f.session, f.fake);
    uint32_t third_token = 0u;
    assert(third.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                  8u, 2u, &third_token));
    assert(!f.entry.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                     third_token));
    assert(!second.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                    third_token));
    assert(third.reservedWireSlots() == 8u);
    assert(third.release());
}

static void test_reservation_partial_publish_cleanup_and_late_reply()
{
    Fixture f(true);
    openLink(f);
    uint32_t token = 0u;
    assert(f.entry.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                    8u, 2u, &token));

    // A token minted for Bluetooth cannot authorize Wifi publication or be
    // released through the wrong consumer.  The refusal happens before any
    // transport write or wire-id claim.
    const uint32_t next_before_refusal = f.entry.nextWireMessageId();
    const uint32_t writes_before_refusal = f.fake.write_calls;
    assert(!submitMxMode(f, rpmshared::RpmConsumer::Wifi,
                         next_before_refusal,
                         cheeseburger_rpm_v0::RpmV0WaitMode::NoWait, token));
    assert(f.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::ReservationInvalid);
    assert(f.entry.nextWireMessageId() == next_before_refusal);
    assert(f.fake.write_calls == writes_before_refusal);
    assert(!f.entry.releaseWireGroup(rpmshared::RpmConsumer::Wifi, token));
    assert(f.entry.reservedWireSlots() == 8u);

    // Publish three NoWait transactions from the reserved group.  They are
    // real unretired ledger entries, so cleanup must drop only the five
    // unused reserved slots and must not erase those published requests.
    for (uint32_t i = 0u; i < 3u; ++i) {
        assert(submitMxMode(f, rpmshared::RpmConsumer::Bluetooth,
                            next_before_refusal + i,
                            cheeseburger_rpm_v0::RpmV0WaitMode::NoWait,
                            token));
        consumeTx(f.fake);
    }
    assert(f.entry.activeWireTransactions() == 3u);
    assert(f.entry.reservedWireSlots() == 5u);
    assert(f.entry.availableWireSlots() == 56u);
    assert(f.entry.abandon());
    assert(f.entry.activeWireTransactions() == 3u);
    assert(f.entry.reservedWireSlots() == 0u);
    assert(f.entry.availableWireSlots() == 61u);
    assert(f.entry.nextWireMessageId() == next_before_refusal + 3u);
    assert(f.session.findWireTransaction(next_before_refusal) != nullptr);

    // Rebuilt owner has fresh capacity.  A late reply for an old published
    // NoWait entry retires only that old ledger entry; the new reservation is
    // untouched and cannot be released by the abandoned facade.
    rpmslot::RpmSessionSlot slot2(&f.arbiter);
    rpmshared::RpmSharedEntry rebuilt(&slot2, &f.session);
    assert(rebuilt.acquireProduction(f.fake.ops(), f.fake.layout));
    openLinkFromAcquiredParts(rebuilt, f.session, f.fake);
    uint32_t new_token = 0u;
    assert(rebuilt.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                    8u, 2u, &new_token));
    assert(rebuilt.reservedWireSlots() == 8u);

    const std::vector<uint8_t> late =
        innerReply(next_before_refusal);
    push(f.fake, dataFrame(3u, 0u, 9u, late.data(), 20u, 0u));
    rpmshared::RpmSharedPollResult r = rebuilt.poll();
    assert(r.event == rpmshared::RpmSharedEvent::StaleNoWaitReplyIgnored);
    assert(!rebuilt.stopped());
    assert(rebuilt.activeWireTransactions() == 2u);
    assert(rebuilt.reservedWireSlots() == 8u);
    assert(rebuilt.availableWireSlots() == 54u);
    assert(!f.entry.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                     new_token));
    assert(rebuilt.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                    new_token));
    assert(rebuilt.reservedWireSlots() == 0u);
    assert(rebuilt.activeWireTransactions() == 2u);
}

static void test_reservation_revocation_cleanup_is_zero_io()
{
    Fixture f(true);
    openLink(f);
    uint32_t token = 0u;
    assert(f.entry.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth,
                                    8u, 2u, &token));
    assert(submitMxMode(f, rpmshared::RpmConsumer::Bluetooth, 2u,
                        cheeseburger_rpm_v0::RpmV0WaitMode::NoWait, token));
    consumeTx(f.fake);
    assert(f.entry.activeWireTransactions() == 1u);
    assert(f.entry.reservedWireSlots() == 7u);

    const uint32_t reads = f.fake.read_calls;
    const uint32_t writes = f.fake.write_calls;
    const uint32_t irqs = f.fake.irq_calls;
    assert(f.slot.releaseGrant(rpmslot::RpmSessionRole::Production,
                               f.entry.exclusiveGrant()));
    assert(f.entry.abandon());
    assert(f.fake.read_calls == reads);
    assert(f.fake.write_calls == writes);
    assert(f.fake.irq_calls == irqs);
    assert(f.entry.activeWireTransactions() == 1u);
    assert(f.entry.reservedWireSlots() == 0u);
    assert(f.entry.nextWireMessageId() == 3u);
    assert(f.session.findWireTransaction(2u) != nullptr);
    assert(f.session.faulted());
}

static void test_role_conflict_and_timeout_release()
{
    // W1 holds the single slot: shared production admission is refused
    // without borrowing the W1 lease and without any ring access.
    {
        Fixture f(true);
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(f.slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
        assert(!f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.entry.lastSlotBlocker() ==
               rpmslot::RpmSessionBlocker::Contended);
        assert(f.fake.write_calls == 0u && f.fake.read_calls == 0u);
        assert(f.slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
        assert(f.slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
        assert(!f.slot.releaseOwned(rpmslot::RpmSessionRole::Production));
    }

    // Submit with no reply, time out via abandon: the lease is dropped, the
    // session is never reset, and the role cannot be re-acquired this boot.
    {
        Fixture f(true);
        openLink(f);
        assert(submitMx(f, rpmshared::RpmConsumer::Bluetooth, 42u));
        consumeTx(f.fake);
        const uint32_t tx_head_before = f.fake.raw(f.fake.layout.tx + 4u);
        const uint32_t rx_tail_before = f.fake.raw(f.fake.layout.rx);
        assert(f.entry.abandon());
        assert(!f.slot.valid());
        assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Released);
        assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head_before);
        assert(f.fake.raw(f.fake.layout.rx) == rx_tail_before);
        const uint32_t writes_after = f.fake.write_calls;
        assert(!f.entry.abandon());
        assert(!f.entry.abandon());
        assert(f.fake.write_calls == writes_after);
        assert(!f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
        assert(f.entry.lastBlocker() ==
               rpmshared::RpmSharedBlocker::AlreadyAttempted);
        assert(f.fake.write_calls == writes_after);
        assert(!submitMx(f, rpmshared::RpmConsumer::Bluetooth, 43u));
    }

    // Clean release with no pending request keeps both queue indices intact.
    {
        Fixture f(true);
        openLink(f);
        const uint32_t tx_tail = f.fake.raw(f.fake.layout.tx);
        const uint32_t tx_head = f.fake.raw(f.fake.layout.tx + 4u);
        const uint32_t rx_tail = f.fake.raw(f.fake.layout.rx);
        const uint32_t writes_before = f.fake.write_calls;
        assert(f.entry.release());
        assert(!f.slot.valid());
        assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Released);
        assert(f.fake.raw(f.fake.layout.tx) == tx_tail);
        assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head);
        assert(f.fake.raw(f.fake.layout.rx) == rx_tail);
        assert(f.fake.write_calls == writes_before);
    }
}

int main()
{
    test_default_policy_is_closed();
    test_replay_capture_and_reply_routing();
    test_wire_message_ids_are_session_monotonic();
    test_wire_ids_persist_across_entry_rebuilds_and_fail_closed();
    test_no_wait_late_reply_and_duplicate_isolation();
    test_no_wait_reply_without_pending_and_duplicate();
    test_no_wait_nack_is_observed_not_delivered();
    test_stale_no_wait_reply_after_rebuild();
    test_wait_nack_is_delivered_to_waiting_consumer();
    test_other_channel_data_is_not_consumed();
    test_session_isolation_between_entries();
    test_cross_mode_slot_isolation();
    test_reservation_owner_lifecycle_and_rebuild();
    test_reservation_partial_publish_cleanup_and_late_reply();
    test_reservation_revocation_cleanup_is_zero_io();
    test_granted_fake_transport_boundary();
    test_old_session_and_index_anomalies();
    test_cross_generation_and_duplicate_open();
    test_role_conflict_and_timeout_release();
    std::printf("PASS: cheeseburger RPM shared entry regressions\n");
    return 0;
}

