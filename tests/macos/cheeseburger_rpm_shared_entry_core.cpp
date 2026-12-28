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
static void openLinkFromAcquired(Fixture &f)
{
    assert(f.entry.sendVersionRequest());
    assert(f.fake.raw(f.fake.layout.tx) == 0u &&
           f.fake.raw(f.fake.layout.tx + 4u) == 8u);
    consumeTx(f.fake);

    uint32_t version_request[2] = {};
    buildRpmVersionRequest(version_request);
    uint32_t version_ack[2] = {};
    buildRpmVersionAck(version_ack);
    f.fake.pushRx(version_request, 2u);
    f.fake.pushRx(version_ack, 2u);
    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed &&
           r.event == rpmshared::RpmSharedEvent::HandshakeControl &&
           r.ack_sent);
    consumeTx(f.fake);
    r = f.entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    consumeTx(f.fake);

    push(f.fake, openFrame(3u, "rpm_requests", 13u));
    push(f.fake, openFrame(4u, "glink_ssr", 10u));
    r = f.entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed &&
           r.ack_sent);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::LocalOpenSent);
    // The entry sent OPEN_ACK and then the local rpm_requests OPEN.
    consumeTx(f.fake);

    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::UnknownControl &&
           r.other_rcid == 4u && r.frame_committed);
    assert(f.entry.unknownControlCount() == 1u);
    assert(!f.session.openReady());

    uint32_t own_ack[2] = {};
    buildRpmOpenAck(1u, own_ack);
    f.fake.pushRx(own_ack, 2u);
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::LinkOpen);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
    assert(f.session.openReady());
}

static void openLink(Fixture &f)
{
    assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
    assert(f.fake.write_calls == 0u);
    openLinkFromAcquired(f);
}

static bool submitMx(Fixture &f, rpmshared::RpmConsumer consumer,
                     uint32_t message_id)
{
    uint32_t request[kRpmRequestWordCount] = {};
    if (!buildMxRequest(message_id, MxSet::Active, MxKey::Level, 128u,
                        request))
        return false;
    return f.entry.submit(consumer, request, kRpmRequestWordCount);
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
    assert(f.entry.hasPending() &&
           f.entry.pendingConsumer() == rpmshared::RpmConsumer::Wifi &&
           f.entry.pendingMessageId() == 7u);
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
        assert(f.slot.validFor(rpmslot::RpmSessionRole::Production));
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
        assert(f.slot.validFor(rpmslot::RpmSessionRole::Production));
        assert(f.session.exclusiveAccessClaimed());

        openLinkFromAcquired(f);
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
        assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 1u));
        consumeTx(f.fake);
        const std::vector<uint8_t> reply = innerReply(1u);
        push(f.fake, dataFrame(3u, 0u, 9u, reply.data(), 20u, 0u));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::ReplyReady &&
               r.reply_consumer == rpmshared::RpmConsumer::Wifi);
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(f.entry.receive(rpmshared::RpmConsumer::Wifi, words, 64u,
                               &count));
        assert(count == 5u && words[4] == 1u);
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
        assert(f.slot.validFor(rpmslot::RpmSessionRole::Production));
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
        assert(f.slot.validFor(rpmslot::RpmSessionRole::Production));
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
        assert(slot2.validFor(rpmslot::RpmSessionRole::Production));
        assert(f.session.exclusiveAccessClaimed());
        assert(c.abandon());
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
    test_other_channel_data_is_not_consumed();
    test_session_isolation_between_entries();
    test_old_session_and_index_anomalies();
    test_cross_generation_and_duplicate_open();
    test_role_conflict_and_timeout_release();
    std::printf("PASS: cheeseburger RPM shared entry regressions\n");
    return 0;
}

