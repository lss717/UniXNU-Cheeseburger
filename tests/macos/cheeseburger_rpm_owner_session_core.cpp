// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmFakeMmio.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace cheeseburger_rpm_ring;
using namespace cheeseburger_rpm_test;
using namespace cheeseburger_rpm_owner_session;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_rx;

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
    appendWordBytes(out, kRpmReplyMagic);
    appendWordBytes(out, has_error ? 44u : 12u);
    appendWordBytes(out, kRpmReplyMsgIdType);
    appendWordBytes(out, 4u);
    appendWordBytes(out, message_id);
    if (has_error) {
        const uint32_t length = static_cast<uint32_t>(std::strlen(error_text) + 1u);
        appendWordBytes(out, kRpmReplyErrorType);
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
    for (uint32_t i = 0u; i < chunk; ++i)
        words[4u + i / 4u] |= static_cast<uint32_t>(payload[i])
                             << ((i & 3u) * 8u);
    return words;
}

static void push(FakeRpmRing &fake, const std::vector<uint32_t> &words)
{
    fake.pushRx(words.data(), static_cast<uint32_t>(words.size()));
}

static RpmSessionPollResult poll(FakeRpmRing &fake,
                                 RpmOwnerSessionCore &session)
{
    (void)fake;
    return session.pollOne();
}

static void establishOpen(FakeRpmRing &fake, RpmOwnerSessionCore &session,
                          uint32_t rcid = 3u, bool production = false)
{
    if (production) {
        assert(session.enableProduction(true));
        assert(session.bindProduction(fake.ops(), fake.layout));
    } else {
        assert(session.bind(fake.ops(), fake.layout));
    }
    session.markVersionRequestSent();

    uint32_t version[2] = {};
    buildRpmVersionRequest(version);
    fake.pushRx(version, 2u);
    RpmSessionPollResult r = poll(fake, session);
    assert(r.status == RpmSessionPollStatus::Committed);
    assert(r.has_ack && r.ack_marked_sent &&
           r.ack_tx.reason == RpmTxReason::Published);

    const std::vector<uint32_t> open =
        openFrame(rcid, "rpm_requests", 13u);
    push(fake, open);
    r = poll(fake, session);
    assert(r.status == RpmSessionPollStatus::Committed);
    assert(r.has_ack && r.ack_marked_sent && r.ack_tx.reason == RpmTxReason::Published);
    assert(session.markLocalOpenSent());

    uint32_t open_ack[2] = {};
    buildRpmOpenAck(1u, open_ack);
    fake.pushRx(open_ack, 2u);
    r = poll(fake, session);
    assert(r.status == RpmSessionPollStatus::Committed);
    assert(session.openReady());
}

int main()
{
    // Replay of the recorded W1 COM sequence wifi-w-persist/com.txt lines
    // 5022-5025, 5767-5778, 6250-6258.  The COM log records indices, lengths,
    // cmd/p1/p2/chunk/left and the error text.  Payload words not printed in
    // the log are reconstructed below (synthetic bytes, observed metadata).
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.bind(fake.ops(), fake.layout));
        assert(!session.productionTransport().valid());

        uint32_t version_request[2] = {};
        buildRpmVersionRequest(version_request);
        RpmTxResult tx = session.sendFrame(version_request, sizeof(version_request), 0u);
        assert(tx.reason == RpmTxReason::Published);
        session.markVersionRequestSent();
        assert(fake.raw(fake.layout.tx) == 0u &&
               fake.raw(fake.layout.tx + 4u) == 8u);

        // The remote consumed the version request before sample 3.
        fake.put(fake.layout.tx, 8u);
        fake.put(fake.layout.tx + 4u, 8u);

        uint32_t version_ack[2] = {};
        buildRpmVersionAck(version_ack);
        const std::vector<uint32_t> peer_open =
            openFrame(3u, "rpm_requests", 13u);
        const std::vector<uint32_t> other_open =
            openFrame(4u, "glink_ssr", 10u);
        fake.pushRx(version_request, 2u);
        fake.pushRx(version_ack, 2u);
        push(fake, peer_open);
        push(fake, other_open);
        assert(fake.raw(fake.layout.rx + 4u) == 0x40u);

        RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed &&
               r.has_ack && r.ack_marked_sent);
        assert(session.lastDispatch().action ==
               RpmOwnerDispatchAction::SendVersionAck);
        assert(fake.raw(fake.layout.rx) == 8u);

        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && !r.has_ack);
        assert(fake.raw(fake.layout.rx) == 16u);

        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed &&
               r.has_ack && r.ack_marked_sent);
        assert(session.lastDispatch().action ==
               RpmOwnerDispatchAction::SendOpenAck);
        assert(session.lastDispatch().ack_rcid == 3u);
        assert(fake.raw(fake.layout.rx) == 40u);

        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && !r.has_ack);
        assert(session.lastDispatch().action ==
               RpmOwnerDispatchAction::OtherControlIgnored);
        assert(session.lastClassified().reject == RpmRxReject::OpenNameMismatch);
        assert(fake.raw(fake.layout.rx) == 0x40u);

        assert(session.markLocalOpenSent());
        uint32_t local_open[6] = {
            0x00010002u, 13u, 0x5f6d7072u, 0x75716572u, 0x73747365u, 0u
        };
        tx = session.sendFrame(local_open, sizeof(local_open));
        assert(tx.reason == RpmTxReason::Published);
        // Remote consumed the two ACKs and left the local open pending, exactly
        // matching CB-WV n=3 after tx=18/30 rx=40/40 in the recorded log.
        fake.put(fake.layout.tx, 0x18u);
        assert(fake.raw(fake.layout.tx + 4u) == 0x30u);

        uint32_t own_ack[2] = {};
        buildRpmOpenAck(1u, own_ack);
        fake.pushRx(own_ack, 2u);
        assert(fake.raw(fake.layout.rx + 4u) == 0x48u);
        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && session.openReady());
        assert(fake.raw(fake.layout.rx) == 0x48u);
        // The remote consumed the local open before CB-WX.
        fake.put(fake.layout.tx, 0x30u);
        fake.put(fake.layout.tx + 4u, 0x30u);

        const uint32_t request[14] = {
            0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 1u, 0u,
            0x7a7a7a7au, 0u, 12u, 0x6c766c76u, 4u, 0u
        };
        tx = session.sendFrame(request, sizeof(request));
        assert(tx.reason == RpmTxReason::Published);
        assert(fake.raw(fake.layout.tx + 4u) == 0x68u);
        fake.put(fake.layout.tx, 0x68u);

        const std::vector<uint8_t> payload =
            innerReply(1u, "resource does not exist");
        assert(payload.size() == 52u);
        const std::vector<uint32_t> reply =
            dataFrame(3u, 0u, 9u, payload.data(),
                      static_cast<uint32_t>(payload.size()), 0u);
        assert(reply.size() == 18u);
        push(fake, reply);
        assert(fake.raw(fake.layout.rx + 4u) == 0x90u);

        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed &&
               r.reply_queued && r.frame_committed);
        assert(session.lastFrame().cmd == 9u &&
               session.lastFrame().p1 == 3u &&
               session.lastFrame().chunk == 52u &&
               session.lastFrame().left == 0u);
        assert(session.lastDispatch().frame.reply.status ==
                   RpmReplyParseStatus::Ok &&
               session.lastDispatch().frame.reply.message_id == 1u &&
               session.lastDispatch().frame.reply.remote_error);
        assert(std::strcmp(session.lastDispatch().frame.reply.error_text,
                           "resource does not exist") == 0);
        assert(fake.raw(fake.layout.rx) == 0x90u);

        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 13u && words[4] == 1u);
        assert(poll(fake, session).status == RpmSessionPollStatus::NoFrame);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::NoFrame);
    }

    // A full mailbox leaves the next valid frame in the ring.  After the
    // stale/occupied reply is drained, the same ring frame is delivered once;
    // the following poll sees no duplicate and the tail changes exactly once.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session);
        const std::vector<uint8_t> first = innerReply(10u);
        const std::vector<uint8_t> second = innerReply(11u);
        push(fake, dataFrame(3u, 0u, 9u, first.data(), 20u, 0u));
        RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        const uint32_t tail_after_first = fake.raw(fake.layout.rx);

        push(fake, dataFrame(3u, 0u, 9u, second.data(), 20u, 0u));
        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::MailboxBusy && r.needs_drain);
        assert(!r.frame_committed);
        assert(fake.raw(fake.layout.rx) == tail_after_first);

        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 5u && words[4] == 10u);

        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 5u && words[4] == 11u);
        const uint32_t tail_after_second = fake.raw(fake.layout.rx);
        assert(tail_after_second != tail_after_first);
        assert(poll(fake, session).status == RpmSessionPollStatus::NoFrame);
        assert(fake.raw(fake.layout.rx) == tail_after_second);
    }

    // Multi-chunk reassembly is not started while the mailbox is full.  After
    // draining the old reply, both chunks are read again and complete once.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session);
        const std::vector<uint8_t> old = innerReply(21u);
        push(fake, dataFrame(3u, 0u, 9u, old.data(), 20u, 0u));
        assert(poll(fake, session).status == RpmSessionPollStatus::Committed);
        const uint32_t tail_before_chunks = fake.raw(fake.layout.rx);

        const std::vector<uint8_t> reply = innerReply(22u);
        push(fake, dataFrame(3u, 7u, 9u, reply.data(), 7u, 13u));
        push(fake, dataFrame(3u, 7u, 12u, reply.data() + 7u, 13u, 0u));
        RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::MailboxBusy);
        assert(fake.raw(fake.layout.rx) == tail_before_chunks);
        assert(!session.reassemblyActive());

        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(words[4] == 21u);

        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed &&
               !r.reply_queued && session.reassemblyActive());
        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(!session.reassemblyActive());
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 5u && words[4] == 22u);
        assert(poll(fake, session).status == RpmSessionPollStatus::NoFrame);
    }

    // A stale reply followed immediately by the expected reply is consumed in
    // order; only the matching id is visible to the consumer in this test.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session);
        const std::vector<uint8_t> stale = innerReply(99u);
        const std::vector<uint8_t> valid = innerReply(7u);
        push(fake, dataFrame(3u, 0u, 9u, stale.data(), 20u, 0u));
        push(fake, dataFrame(3u, 0u, 9u, valid.data(), 20u, 0u));
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(poll(fake, session).status == RpmSessionPollStatus::Committed);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(words[4] == 99u);
        assert(poll(fake, session).status == RpmSessionPollStatus::Committed);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(words[4] == 7u);
        assert(poll(fake, session).status == RpmSessionPollStatus::NoFrame);
    }

    // ACK send failures are reported from the real TX boundary.  A published
    // head with failed IRQ or failed publish readback commits the RX frame once
    // and then latches stopped; a definitely-full TX leaves the RX frame in
    // place and still stops rather than resending the same ACK blindly.
    {
        FakeRpmRing fake;
        fake.irq_ok = false;
        RpmOwnerSessionCore session;
        assert(session.bind(fake.ops(), fake.layout));
        session.markVersionRequestSent();
        uint32_t version[2] = {};
        buildRpmVersionRequest(version);
        fake.pushRx(version, 2u);
        const RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::AckFailed);
        assert(r.has_ack && !r.ack_marked_sent);
        assert(r.ack_tx.reason == RpmTxReason::PublishedIrqFailed &&
               r.ack_tx.legacy_code == 4u);
        assert(r.ack_tx.head_published && r.frame_committed);
        assert(session.faulted() && session.quarantined());
        const uint32_t writes = fake.write_calls;
        assert(poll(fake, session).status == RpmSessionPollStatus::Stopped);
        assert(fake.write_calls == writes);
        assert(session.sendFrame(version, sizeof(version)).reason ==
               RpmTxReason::Stopped);
        assert(fake.write_calls == writes);
    }
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.bind(fake.ops(), fake.layout));
        session.markVersionRequestSent();
        fake.put(fake.layout.tx, 0u);
        fake.put(fake.layout.tx + 4u, 0x6f0u);
        uint32_t version[2] = {};
        buildRpmVersionRequest(version);
        fake.pushRx(version, 2u);
        const RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::AckFailed);
        assert(r.ack_tx.reason == RpmTxReason::Full);
        assert(!r.frame_committed && fake.raw(fake.layout.rx) == 0u);
        assert(session.faulted());
        const uint32_t writes = fake.write_calls;
        assert(poll(fake, session).status == RpmSessionPollStatus::Stopped);
        assert(fake.write_calls == writes);
    }
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.bind(fake.ops(), fake.layout));
        session.markVersionRequestSent();
        fake.fail_tx_head_readback = true;
        uint32_t version[2] = {};
        buildRpmVersionRequest(version);
        fake.pushRx(version, 2u);
        const RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::AckFailed);
        assert(r.ack_tx.reason == RpmTxReason::PublishReadbackFailed &&
               r.ack_tx.publish_unknown);
        assert(r.frame_committed && fake.raw(fake.layout.rx) == 8u);
        assert(session.faulted());
    }

    // RX tail publish readback failure is an unknown consumption outcome: the
    // queued reply is still available once, but the session stops and never
    // rereads/duplicates the frame or retries TX.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session);
        const std::vector<uint8_t> reply = innerReply(33u);
        push(fake, dataFrame(3u, 0u, 9u, reply.data(), 20u, 0u));
        fake.fail_rx_tail_readback = true;
        const RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::CommitUnknown);
        assert(r.reply_queued && !r.frame_committed);
        assert(r.commit.status == RpmRxCommitStatus::ReadbackFailed);
        assert(r.commit.tail_attempted && r.commit.tail_unknown);
        assert(session.faulted());
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(words[4] == 33u);
        const uint32_t writes = fake.write_calls;
        assert(poll(fake, session).status == RpmSessionPollStatus::Stopped);
        assert(fake.write_calls == writes);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::NoFrame);
    }

    // Production transport is explicitly disconnected by default.  Once bound
    // and deliberately enabled, its raw submit reaches the very same ring
    // boundary as diagnostics; it does not create a second reader.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        RpmTransportLease lease = session.productionTransport();
        assert(lease.valid());

        // Model the remote consuming the diagnostic ACK frames before the
        // production request so the TX tail contains only this request.
        fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(1u, MxSet::Active, MxKey::Enable, 1u, request));
        const uint32_t old_head = fake.raw(fake.layout.tx + 4u);
        assert(lease.submit(request, kRpmRequestWordCount));
        assert(fake.raw(fake.layout.tx + 4u) ==
               wrapOffset(old_head, sizeof(request), fake.layout.txBytes));
        uint32_t copied[kRpmRequestWordCount] = {};
        for (uint32_t i = 0u; i < kRpmRequestWordCount; ++i) {
            const uint32_t at = wrapOffset(old_head, i * 4u, fake.layout.txBytes);
            copied[i] = fake.raw(fake.layout.tx + 8u + at);
        }
        assert(std::memcmp(copied, request, sizeof(request)) == 0);
        uint32_t reply_count = 0u;
        assert(session.receiveReply(copied, kRpmRequestWordCount, &reply_count) ==
               RpmReceiveStatus::NoFrame);
    }

    // Mapping lifetime: unbind invalidates the old transport lease and leaves
    // no callable MMIO context.  Re-binding the same logical ring preserves
    // protocol state but advances the binding epoch; a new owner generation
    // resets protocol state and rejects both old leases.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        assert(session.bound() && session.role() == RpmSessionRole::Production);
        RpmTransportLease before = session.productionTransport();
        assert(before.valid());
        const uint32_t generation = session.ownerGeneration();
        const uint32_t binding = session.bindingEpoch();
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(2u, MxSet::Active, MxKey::Level, 128u, request));
        uint32_t words[64] = {};
        uint32_t count = 0u;

        session.unbind();
        assert(!session.bound());
        assert(!before.valid());
        const uint32_t writes_after_unbind = fake.write_calls;
        assert(!before.submit(request, kRpmRequestWordCount));
        assert(before.receive(words, 64u, &count) ==
               RpmReceiveStatus::TransportError);
        assert(count == 0u && fake.write_calls == writes_after_unbind);

        assert(session.bindProduction(fake.ops(), fake.layout));
        assert(session.ownerGeneration() == generation);
        assert(session.bindingEpoch() > binding);
        assert(session.openReady());
        assert(!before.valid());
        RpmTransportLease after = session.productionTransport();
        assert(after.valid());
        assert(!session.bindProduction(fake.ops(), fake.layout));
        assert(!session.bind(fake.ops(), fake.layout));
        assert(after.submit(request, kRpmRequestWordCount));
        session.unbind();
        assert(session.resetForNewOwner());
        assert(session.ownerGeneration() > generation);
        assert(!session.productionEnabled());
        assert(!session.openReady());
        assert(!before.valid() && !after.valid());
        assert(!session.bindProduction(fake.ops(), fake.layout));
        assert(session.enableProduction(true));
        assert(session.bindProduction(fake.ops(), fake.layout));
        RpmTransportLease fresh = session.productionTransport();
        assert(fresh.valid());
        assert(!before.valid() && !after.valid());
        assert(!session.openReady());
        session.unbind();
    }

    // Re-entry and W1/production mutual exclusion are both explicit.  A W1
    // session can never later enable production until resetForNewOwner().
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.bind(fake.ops(), fake.layout));
        assert(session.role() == RpmSessionRole::W1Diagnostic);
        assert(session.w1Selected());
        assert(!session.bind(fake.ops(), fake.layout));
        assert(!session.enableProduction(true));
        assert(!session.bindProduction(fake.ops(), fake.layout));
        session.unbind();
        assert(session.bind(fake.ops(), fake.layout));
        assert(!session.enableProduction(true));
        session.unbind();
        assert(session.resetForNewOwner());
        assert(session.enableProduction(true));
        assert(!session.bind(fake.ops(), fake.layout));
        assert(session.bindProduction(fake.ops(), fake.layout));
        assert(!session.bind(fake.ops(), fake.layout));
        session.unbind();
    }

    std::puts("PASS: GPU-A2b.21 RPM owner session regressions");
    std::puts("PASS: GPU-A2b.22 RPM session lifetime and generation regressions");
    return 0;
}