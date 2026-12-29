// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerGpuA2B24Core.h"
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
namespace a2b24 = cheeseburger_gpu_a2b24;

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

static void consumeTx(FakeRpmRing &fake)
{
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
}

static RpmSessionPollResult poll(FakeRpmRing &fake,
                                 RpmOwnerSessionCore &session)
{
    (void)fake;
    return session.pollOne();
}

struct DiagnosticIo {
    FakeRpmRing *ring;
};

static uint32_t diagnosticRead32(void *context, uint32_t offset)
{
    DiagnosticIo *io = static_cast<DiagnosticIo *>(context);
    if (io == nullptr || io->ring == nullptr) return 0u;
    return FakeRpmRing::read32(io->ring, offset);
}

static void diagnosticWrite32(void *context, uint32_t offset, uint32_t value)
{
    DiagnosticIo *io = static_cast<DiagnosticIo *>(context);
    if (io == nullptr || io->ring == nullptr) return;
    FakeRpmRing::write32(io->ring, offset, value);
}

static void diagnosticBarrier(void *)
{
}

static bool diagnosticNotifyIrq(void *context)
{
    DiagnosticIo *io = static_cast<DiagnosticIo *>(context);
    if (io == nullptr || io->ring == nullptr) return false;
    return FakeRpmRing::notifyIrq(io->ring);
}

static RpmRingOps makeDiagnosticOps(DiagnosticIo *io)
{
    return {io, &diagnosticRead32, &diagnosticWrite32,
            &diagnosticBarrier, &diagnosticNotifyIrq};
}

struct HandshakeFixture {
    FakeRpmRing fake;
    uint32_t open_calls = 0u;
    uint32_t close_calls = 0u;
    bool fail_open = false;
};

static bool handshakePortOpen(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    ++fixture->open_calls;
    return !fixture->fail_open;
}

static RpmRingOps handshakePortOps(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    return fixture->fake.ops();
}

static cb_smem::RpmLayout handshakePortLayout(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    return fixture->fake.layout;
}

static void handshakePortClose(void *context)
{
    HandshakeFixture *fixture = static_cast<HandshakeFixture *>(context);
    ++fixture->close_calls;
}

static a2b24::HandshakePort makeHandshakePort(HandshakeFixture &fixture)
{
    return {&fixture, &handshakePortOpen, &handshakePortOps,
            &handshakePortLayout, &handshakePortClose};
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
            0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 2u, 0u,
            0x7a7a7a7au, 0u, 12u, 0x6c766c76u, 4u, 0u
        };
        tx = session.sendFrame(request, sizeof(request));
        assert(tx.reason == RpmTxReason::Published);
        assert(fake.raw(fake.layout.tx + 4u) == 0x68u);
        fake.put(fake.layout.tx, 0x68u);

        const std::vector<uint8_t> payload =
            innerReply(2u, "resource does not exist");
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
               session.lastDispatch().frame.reply.message_id == 2u &&
               session.lastDispatch().frame.reply.remote_error);
        assert(std::strcmp(session.lastDispatch().frame.reply.error_text,
                           "resource does not exist") == 0);
        assert(fake.raw(fake.layout.rx) == 0x90u);

        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 13u && words[4] == 2u);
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
        assert(buildMxRequest(2u, MxSet::Active, MxKey::Enable, 1u, request));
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

    // Mapping lifetime: a same-generation temporary remap preserves the
    // protocol state and invalidates only the old binding lease.  A pending
    // resource transaction, however, must block both reset and a real
    // generation change until an explicit new object is created.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        assert(session.bound() && session.role() == RpmSessionRole::Production);
        RpmTransportLease before = session.productionTransport();
        assert(before.valid());
        const uint32_t generation = session.ownerGeneration();
        const uint32_t binding = session.bindingEpoch();
        consumeTx(fake);

        session.unbind();
        assert(!session.bound());
        assert(!before.valid());
        const uint32_t writes_after_unbind = fake.write_calls;
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(!before.submit(reinterpret_cast<const uint32_t *>(words), 1u));
        assert(before.receive(words, 64u, &count) ==
               RpmReceiveStatus::TransportError);
        assert(count == 0u && fake.write_calls == writes_after_unbind);
        assert(session.handoffBlocker() == RpmGenerationBlocker::None);
        assert(session.openReady());

        // Temporary remap of the same owner generation keeps old ready state.
        assert(session.bindProduction(fake.ops(), fake.layout));
        assert(session.ownerGeneration() == generation);
        assert(session.bindingEpoch() > binding);
        assert(session.openReady());
        RpmTransportLease after = session.productionTransport();
        assert(after.valid());
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(2u, MxSet::Active, MxKey::Level, 128u, request));
        assert(after.submit(request, kRpmRequestWordCount));
        // Peer consumed the request, but no reply was observed.  The queue is
        // empty while the transaction is still unresolved.
        consumeTx(fake);
        session.unbind();
        assert(session.handoffBlocker() ==
               RpmGenerationBlocker::UnresolvedRequest);
        assert(!session.enableProduction(false));
        assert(session.productionEnabled());
        assert(session.faulted());
        assert(session.lastTransitionBlocker() ==
               RpmGenerationBlocker::UnresolvedRequest);
        assert(!session.resetForNewOwner());
        assert(session.ownerGeneration() == generation);
        assert(!after.valid());
    }

    // A clean unbind followed by a true generation transition must clear old
    // open state.  The new generation cannot reuse an old OPEN_ACK before its
    // own local OPEN was sent.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        consumeTx(fake);
        RpmTransportLease old_lease = session.productionTransport();
        assert(old_lease.valid());
        const uint32_t generation = session.ownerGeneration();
        session.unbind();
        assert(session.openReady());
        assert(session.handoffBlocker() == RpmGenerationBlocker::None);
        assert(session.enableProduction(false));
        assert(session.ownerGeneration() > generation);
        assert(!session.productionEnabled());
        assert(!session.openReady());
        assert(!session.faulted());
        const uint32_t disabled_generation = session.ownerGeneration();
        assert(session.enableProduction(true));
        assert(session.ownerGeneration() > disabled_generation);
        assert(session.bindProduction(fake.ops(), fake.layout));
        RpmTransportLease fresh = session.productionTransport();
        assert(fresh.valid());
        assert(!old_lease.valid());
        assert(!session.openReady());
        assert(!session.quarantined());

        uint32_t stale_ack[2] = {};
        buildRpmOpenAck(1u, stale_ack);
        fake.pushRx(stale_ack, 2u);
        const RpmSessionPollResult stale = session.pollOne();
        assert(stale.status == RpmSessionPollStatus::Rejected);
        assert(session.quarantined());
        assert(session.faulted());
        assert(!session.openReady());
        session.unbind();
        assert(!session.resetForNewOwner());
    }

    // Stale VERSION_ACK before the new generation's own VERSION request is
    // likewise rejected, not retained as old handshake state.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.enableProduction(true));
        assert(session.bindProduction(fake.ops(), fake.layout));
        uint32_t stale[2] = {};
        buildRpmVersionAck(stale);
        fake.pushRx(stale, 2u);
        const RpmSessionPollResult r = session.pollOne();
        assert(r.status == RpmSessionPollStatus::Rejected);
        assert(session.quarantined());
        assert(session.faulted());
        session.unbind();
    }

    // Queue non-empty at the last live observation prevents a true generation
    // handoff; no blind reset clears it.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        assert(fake.raw(fake.layout.tx) != fake.raw(fake.layout.tx + 4u));
        session.unbind();
        assert(session.handoffBlocker() ==
               RpmGenerationBlocker::QueueNonEmpty);
        assert(!session.enableProduction(false));
        assert(session.faulted());
        assert(session.lastTransitionBlocker() ==
               RpmGenerationBlocker::QueueNonEmpty);
        assert(!session.resetForNewOwner());
        assert(session.faulted());
    }

    // A queued mailbox reply and an active half-reassembled reply are both
    // unresolved transactions and block a real generation handoff.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        consumeTx(fake);
        const std::vector<uint8_t> reply = innerReply(77u);
        push(fake, dataFrame(3u, 0u, 9u, reply.data(), 20u, 0u));
        const RpmSessionPollResult r = session.pollOne();
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(session.replyPending());
        session.unbind();
        assert(session.handoffBlocker() ==
               RpmGenerationBlocker::ReplyPending);
        assert(!session.enableProduction(false));
        assert(session.replyPending());
        assert(session.faulted());
    }
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session, 3u, true);
        consumeTx(fake);
        const std::vector<uint8_t> reply = innerReply(78u);
        push(fake, dataFrame(3u, 7u, 9u, reply.data(), 7u, 13u));
        const RpmSessionPollResult r = session.pollOne();
        assert(r.status == RpmSessionPollStatus::Committed &&
               session.reassemblyActive());
        session.unbind();
        assert(session.handoffBlocker() ==
               RpmGenerationBlocker::ReassemblyActive);
        assert(!session.enableProduction(false));
        assert(session.reassemblyActive());
        assert(session.faulted());
    }

    // An unknown TX publish result is a preserved fault, not something a
    // generation transition may reset away.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.enableProduction(true));
        assert(session.bindProduction(fake.ops(), fake.layout));
        uint32_t version[2] = {};
        buildRpmVersionRequest(version);
        fake.fail_tx_head_readback = true;
        const RpmTxResult tx = session.sendFrame(version, sizeof(version));
        assert(tx.publish_unknown);
        assert(tx.reason == RpmTxReason::PublishReadbackFailed);
        assert(session.faulted());
        session.unbind();
        assert(session.handoffBlocker() ==
               RpmGenerationBlocker::PublishUnknown);
        assert(!session.enableProduction(false));
        assert(session.faulted());
        assert(!session.resetForNewOwner());
    }

    // a2b24 handshake-only production role: the same session/RX/TX completion
    // path is available, but no production transport lease exists and all
    // non-VERSION/OPEN frames are rejected below the caller.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        assert(session.enableProductionHandshakeOnly(true));
        assert(session.role() == RpmSessionRole::ProductionHandshake);
        assert(session.productionHandshakeOnly());
        assert(!session.resourceSubmitEnabled());
        assert(!session.enableProduction(true));
        assert(session.productionHandshakeOnly());
        assert(session.bindProduction(fake.ops(), fake.layout));
        assert(!session.productionTransport().valid());

        uint32_t version[2] = {};
        buildRpmVersionRequest(version);
        const RpmTxResult version_tx = session.sendFrame(version, sizeof(version));
        assert(version_tx.reason == RpmTxReason::Published);
        session.markVersionRequestSent();
        consumeTx(fake);

        uint32_t peer_version[2] = {};
        buildRpmVersionRequest(peer_version);
        fake.pushRx(peer_version, 2u);
        const RpmSessionPollResult v = session.pollOne();
        assert(v.status == RpmSessionPollStatus::Committed && v.has_ack);

        const std::vector<uint32_t> peer_open = openFrame(4u, "rpm_requests", 13u);
        push(fake, peer_open);
        const RpmSessionPollResult o = session.pollOne();
        assert(o.status == RpmSessionPollStatus::Committed && o.has_ack);
        consumeTx(fake);

        uint32_t local_open[6] = {};
        buildRpmLocalOpenRequest(local_open);
        const RpmTxResult open_tx = session.sendFrame(local_open, sizeof(local_open));
        assert(open_tx.reason == RpmTxReason::Published);
        assert(session.markLocalOpenSent());
        consumeTx(fake);

        uint32_t open_ack[2] = {};
        buildRpmOpenAck(1u, open_ack);
        fake.pushRx(open_ack, 2u);
        const RpmSessionPollResult ack = session.pollOne();
        assert(ack.status == RpmSessionPollStatus::Committed);
        assert(session.openReady());

        // A resource/MX frame is rejected before appendTxFrame; no ring write
        // occurs even though the session is fully open.
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(3u, MxSet::Active, MxKey::Level, 128u, request));
        const uint32_t writes = fake.write_calls;
        const RpmTxResult blocked =
            session.sendFrame(request, sizeof(request));
        assert(blocked.reason == RpmTxReason::InvalidArgument);
        assert(blocked.legacy_code == 0u);
        assert(fake.write_calls == writes);
        assert(!session.productionTransport().valid());

        // A data/reply frame cannot enter the handshake-only receive path.
        const std::vector<uint8_t> reply = innerReply(80u);
        push(fake, dataFrame(4u, 0u, 9u, reply.data(), 20u, 0u));
        const RpmSessionPollResult data = session.pollOne();
        assert(data.status == RpmSessionPollStatus::Rejected);
        assert(session.faulted());
        session.unbind();
    }

    // The A2b.24 isolation gate is default-off, requires w1=0, rejects any
    // sibling probe, and never reaches the real ring without owner proof.
    {
        using namespace cheeseburger_gpu_a2b24;
        const GateInputs off = {false, 0u, true, 0u, false, true, true, true, true};
        assert(evaluateGate(off).decision == GateDecision::Disabled);
        const GateInputs missing_w1 = {true, 1u, false, 0u, false, true, true, true, true};
        assert(evaluateGate(missing_w1).decision == GateDecision::W1Missing);
        const GateInputs nonzero_w1 = {true, 1u, true, 1u, false, true, true, true, true};
        assert(evaluateGate(nonzero_w1).decision == GateDecision::W1NonZero);
        const GateInputs conflict = {true, 1u, true, 0u, true, true, true, true, true};
        assert(evaluateGate(conflict).decision == GateDecision::ProbeConflict);
        const GateInputs local_unproven = {true, 1u, true, 0u, false, false, true, true, true};
        assert(evaluateGate(local_unproven).decision == GateDecision::LocalOwnerUnproven);
        const GateInputs predecessor_unproven = {true, 1u, true, 0u, false, true, false, true, true};
        assert(evaluateGate(predecessor_unproven).decision ==
               GateDecision::PredecessorUnproven);
        const GateInputs mapping_unproven = {true, 1u, true, 0u, false, true, true, false, true};
        assert(evaluateGate(mapping_unproven).decision ==
               GateDecision::MappingLifecycleUnproven);
        const GateInputs global_unproven = {true, 1u, true, 0u, false, true, true, true, false};
        assert(evaluateGate(global_unproven).decision ==
               GateDecision::GlobalAccessUnproven);
        const GateInputs eligible = {true, 1u, true, 0u, false, true, true, true, true};
        assert(evaluateGate(eligible).decision == GateDecision::Run);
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

    // Native diagnostic-wrapper boundary: the scope owns its IO context.
    // A rejected re-entrant bind against another mapping must neither replace
    // the outer context nor consume/write the second mapping.  After the outer
    // scope closes, the unbound session performs zero MMIO.
    {
        FakeRpmRing ring_a;
        FakeRpmRing ring_b;
        DiagnosticIo source_a{&ring_a};
        DiagnosticIo source_b{&ring_b};
        RpmOwnerSessionCore session;
        {
            RpmDiagnosticSessionScope<DiagnosticIo> outer(
                session, source_a, ring_a.layout, &makeDiagnosticOps);
            assert(outer.ok());
            assert(session.bound());
            // Mutating the caller's source after construction must not alter
            // the context retained by the active scope.
            source_a.ring = &ring_b;
            {
                RpmDiagnosticSessionScope<DiagnosticIo> inner(
                    session, source_b, ring_b.layout, &makeDiagnosticOps);
                assert(!inner.ok());
            }
            assert(session.bound());
            assert(ring_b.read_calls == 0u && ring_b.write_calls == 0u &&
                   ring_b.irq_calls == 0u);

            const uint32_t a_reads = ring_a.read_calls;
            (void)session.rxAvailable();
            assert(ring_a.read_calls > a_reads);
            assert(ring_b.read_calls == 0u && ring_b.write_calls == 0u &&
                   ring_b.irq_calls == 0u);

            uint32_t version[2] = {};
            buildRpmVersionRequest(version);
            const uint32_t a_writes = ring_a.write_calls;
            const uint32_t a_irqs = ring_a.irq_calls;
            const RpmTxResult tx = session.sendFrame(version, sizeof(version));
            assert(tx.reason == RpmTxReason::Published);
            assert(tx.head_published && tx.irq_attempted && tx.irq_ok);
            assert(ring_a.write_calls > a_writes);
            assert(ring_a.irq_calls == a_irqs + 1u);
            assert(ring_b.read_calls == 0u && ring_b.write_calls == 0u &&
                   ring_b.irq_calls == 0u);
        }
        assert(!session.bound());
        const uint32_t a_reads = ring_a.read_calls;
        const uint32_t a_writes = ring_a.write_calls;
        const uint32_t a_irqs = ring_a.irq_calls;
        const RpmSessionPollResult stopped = session.pollOne();
        assert(stopped.status == RpmSessionPollStatus::Stopped);
        assert(ring_a.read_calls == a_reads &&
               ring_a.write_calls == a_writes &&
               ring_a.irq_calls == a_irqs);
        assert(!session.productionTransport().valid());
    }

    // Cross-poll VERSION/OPEN handshake using one short-lived diagnostic
    // scope per mapping.  TX publication/IRQ, the peer's observed frames, and
    // the peer OPEN_ACK are separate events.  Repeated polling does not move
    // the RX tail twice; openReady becomes true only after the local open mark
    // is made while the same binding is still live.
    {
        FakeRpmRing fake;
        DiagnosticIo io{&fake};
        RpmOwnerSessionCore session;
        uint32_t our_version[2] = {};
        buildRpmVersionRequest(our_version);
        {
            RpmDiagnosticSessionScope<DiagnosticIo> scope(
                session, io, fake.layout, &makeDiagnosticOps);
            assert(scope.ok());
            const RpmTxResult tx =
                session.sendFrame(our_version, sizeof(our_version));
            assert(tx.reason == RpmTxReason::Published);
            assert(tx.head_published && tx.irq_attempted && tx.irq_ok);
            session.markVersionRequestSent();
        }
        assert(!session.bound());
        assert(fake.irq_calls == 1u);
        // The peer consumed our VERSION request before replying.
        fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));

        uint32_t peer_version[2] = {};
        buildRpmVersionRequest(peer_version);
        fake.pushRx(peer_version, 2u);
        const uint32_t rx_tail_before = fake.raw(fake.layout.rx);
        uint32_t rx_tail_after = 0u;
        {
            RpmDiagnosticSessionScope<DiagnosticIo> scope(
                session, io, fake.layout, &makeDiagnosticOps);
            assert(scope.ok());
            const RpmSessionPollResult version_poll = session.pollOne();
            assert(version_poll.status == RpmSessionPollStatus::Committed);
            assert(version_poll.has_ack && version_poll.ack_marked_sent);
            assert(version_poll.ack_tx.reason == RpmTxReason::Published);
            assert(version_poll.ack_tx.irq_attempted &&
                   version_poll.ack_tx.irq_ok);
            rx_tail_after = fake.raw(fake.layout.rx);
            assert(rx_tail_after == wrapOffset(rx_tail_before, 8u,
                                               fake.layout.rxBytes));
            const uint32_t writes = fake.write_calls;
            const RpmSessionPollResult empty = session.pollOne();
            assert(empty.status == RpmSessionPollStatus::NoFrame);
            assert(fake.raw(fake.layout.rx) == rx_tail_after);
            assert(fake.write_calls == writes);

            const std::vector<uint32_t> peer_open =
                openFrame(4u, "rpm_requests", 13u);
            push(fake, peer_open);
            const RpmSessionPollResult open_poll = session.pollOne();
            assert(open_poll.status == RpmSessionPollStatus::Committed);
            assert(open_poll.has_ack && open_poll.ack_marked_sent);
            assert(open_poll.ack_tx.reason == RpmTxReason::Published);
            assert(open_poll.ack_tx.irq_ok);
            rx_tail_after = fake.raw(fake.layout.rx);
        }
        assert(!session.bound());
        // Peer consumed the two ACK frames before our local OPEN is sent.
        fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));

        uint32_t local_open[6] = {};
        buildRpmLocalOpenRequest(local_open);
        {
            RpmDiagnosticSessionScope<DiagnosticIo> scope(
                session, io, fake.layout, &makeDiagnosticOps);
            assert(scope.ok());
            const RpmTxResult open_tx =
                session.sendFrame(local_open, sizeof(local_open));
            assert(open_tx.reason == RpmTxReason::Published);
            assert(open_tx.head_published && open_tx.irq_ok);
            assert(session.markLocalOpenSent());
        }
        assert(!session.bound());
        fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));

        uint32_t open_ack[2] = {};
        buildRpmOpenAck(1u, open_ack);
        fake.pushRx(open_ack, 2u);
        {
            RpmDiagnosticSessionScope<DiagnosticIo> scope(
                session, io, fake.layout, &makeDiagnosticOps);
            assert(scope.ok());
            const RpmSessionPollResult ack_poll = session.pollOne();
            assert(ack_poll.status == RpmSessionPollStatus::Committed);
            assert(ack_poll.frame_committed);
            assert(session.openReady());
        }
        assert(!session.bound());
        assert(fake.raw(fake.layout.rx) ==
               wrapOffset(rx_tail_after, 8u, fake.layout.rxBytes));
    }

    // A2b.25 end-to-end policy: the gate's Run decision feeds the same
    // stepped production-handshake scheduler used by Native.  The replay
    // follows the A2b.23 sample 3 -> sample 4 sequence: VERSION and OPEN are
    // exchanged, READY remains false until the peer OPEN_ACK, the mode cannot
    // submit a resource frame, and finish unbinds/releases the local claim.
    {
        HandshakeFixture fixture;
        RpmOwnerSessionCore session;
        const a2b24::GateInputs gate_inputs =
            {true, 1u, true, 0u, false, true, true, true, true};
        assert(a2b24::evaluateGate(gate_inputs).decision ==
               a2b24::GateDecision::Run);
        a2b24::RpmHandshakeOnlyRunner runner(
            session, makeHandshakePort(fixture), 1000000u);
        assert(runner.start(1000u));
        assert(runner.stage() == a2b24::HandshakeStage::VersionSent);
        assert(session.bound());
        assert(session.role() == RpmSessionRole::ProductionHandshake);
        assert(!session.productionTransport().valid());
        assert(session.exclusiveAccessClaimed());

        // A concurrent claimant cannot enter the same owner object and its
        // port is never opened.
        assert(!session.claimExclusiveAccess());
        {
            HandshakeFixture competing;
            a2b24::RpmHandshakeOnlyRunner busy(
                session, makeHandshakePort(competing), 1000000u);
            assert(!busy.start(1000u));
            assert(busy.stage() == a2b24::HandshakeStage::OwnerBusy);
            assert(competing.open_calls == 0u &&
                   competing.fake.write_calls == 0u);
        }
        // The failed competing runner's destructor must not unbind or disable
        // the active owner.
        assert(session.bound());
        assert(session.role() == RpmSessionRole::ProductionHandshake);
        assert(session.accessClaimConflicts() >= 1u);

        // Sample 3: peer VERSION request/ACK, RPM OPEN request and the
        // unrelated glink_ssr OPEN.  The runner drains these, emits the two
        // ACKs and its own OPEN, and must still report waiting.
        consumeTx(fixture.fake);
        uint32_t peer_version[2] = {};
        buildRpmVersionRequest(peer_version);
        fixture.fake.pushRx(peer_version, 2u);
        uint32_t peer_version_ack[2] = {};
        buildRpmVersionAck(peer_version_ack);
        fixture.fake.pushRx(peer_version_ack, 2u);
        const std::vector<uint32_t> peer_open =
            openFrame(3u, "rpm_requests", 13u);
        push(fixture.fake, peer_open);
        const std::vector<uint32_t> unrelated_open =
            openFrame(4u, "glink_ssr", 10u);
        push(fixture.fake, unrelated_open);
        assert(runner.poll(2000u) == a2b24::HandshakeStage::OpenSent);
        assert(runner.peerVersionRequestSeen());
        assert(runner.peerVersionAckSeen());
        assert(runner.peerOpenRequestSeen());
        assert(!runner.peerOpenAckSeen());
        assert(runner.localOpenSent());
        assert(!runner.readyObserved());
        assert(!session.openReady());
        assert(fixture.fake.raw(fixture.fake.layout.rx) ==
               fixture.fake.raw(fixture.fake.layout.rx + 4u));
        consumeTx(fixture.fake);

        // Sample 4: only the peer OPEN_ACK completes the handshake.
        uint32_t open_ack[2] = {};
        buildRpmOpenAck(1u, open_ack);
        fixture.fake.pushRx(open_ack, 2u);
        assert(runner.poll(3000u) == a2b24::HandshakeStage::Ready);
        assert(runner.peerOpenAckSeen());
        assert(runner.readyObserved());
        assert(session.openReady());
        assert(fixture.fake.raw(fixture.fake.layout.rx) ==
               fixture.fake.raw(fixture.fake.layout.rx + 4u));

        // Even after READY there is no resource lease; an MX frame is denied
        // before touching the ring.
        assert(!session.productionTransport().valid());
        assert(!session.resourceSubmitEnabled());
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(2u, MxSet::Active, MxKey::Level, 128u, request));
        const uint32_t writes = fixture.fake.write_calls;
        const RpmTxResult blocked =
            session.sendFrame(request, sizeof(request));
        assert(blocked.reason == RpmTxReason::InvalidArgument);
        assert(fixture.fake.write_calls == writes);

        assert(runner.finish());
        assert(runner.stage() == a2b24::HandshakeStage::Ready);
        assert(!runner.finishBlocked());
        assert(!session.bound());
        assert(!session.productionEnabled());
        assert(!session.openReady());
        assert(!session.exclusiveAccessClaimed());
        assert(fixture.close_calls == 1u);
    }

    // Dirty ring: the runner rejects takeover before any bind or write, closes
    // its injection, and releases the local claim.
    {
        HandshakeFixture fixture;
        RpmOwnerSessionCore session;
        fixture.fake.put(fixture.fake.layout.tx + 4u, 8u);
        a2b24::RpmHandshakeOnlyRunner runner(
            session, makeHandshakePort(fixture), 1000000u);
        assert(!runner.start(1000u));
        assert(runner.stage() == a2b24::HandshakeStage::DirtyQueue);
        assert(fixture.fake.write_calls == 0u);
        assert(fixture.open_calls == 1u && fixture.close_calls == 1u);
        assert(session.claimExclusiveAccess()); // released, so this succeeds
        assert(session.releaseExclusiveAccess());
        assert(!session.bound());
        assert(!session.productionEnabled());
    }

    // Timeout before any poll: no MMIO is issued after the deadline; leaving
    // the TX queue non-empty makes finish report the retained QueueNonEmpty
    // fault instead of silently clearing the session.
    {
        HandshakeFixture fixture;
        RpmOwnerSessionCore session;
        a2b24::RpmHandshakeOnlyRunner runner(
            session, makeHandshakePort(fixture), 1000000u);
        assert(runner.start(1000u));
        const uint32_t reads = fixture.fake.read_calls;
        assert(runner.poll(1001000u) == a2b24::HandshakeStage::TimedOut);
        assert(fixture.fake.read_calls == reads);
        assert(!runner.finish());
        assert(runner.finishBlocker() == RpmGenerationBlocker::QueueNonEmpty);
        assert(session.faulted());
        assert(!session.bound());
        assert(!session.exclusiveAccessClaimed());
        assert(fixture.close_calls == 1u);
    }

    // A stale OPEN_ACK before the current generation's local OPEN is rejected;
    // the would-be PREEMPTOR cannot make ready, and finish retains the fault.
    {
        HandshakeFixture fixture;
        RpmOwnerSessionCore session;
        a2b24::RpmHandshakeOnlyRunner runner(
            session, makeHandshakePort(fixture), 1000000u);
        assert(runner.start(1000u));
        consumeTx(fixture.fake);
        uint32_t stale_ack[2] = {};
        buildRpmOpenAck(1u, stale_ack);
        fixture.fake.pushRx(stale_ack, 2u);
        assert(runner.poll(2000u) == a2b24::HandshakeStage::Rejected);
        assert(session.quarantined());
        assert(!session.openReady());
        assert(!runner.finish());
        assert(runner.finishBlocker() == RpmGenerationBlocker::Quarantined);
        assert(session.faulted());
        assert(!session.bound());
        assert(!session.exclusiveAccessClaimed());
    }

    // Early return through a scope must still unbind, disable, close the port,
    // and release the local claim.  The peer consumes the VERSION TX first so
    // this represents a clean early exit rather than a dirty timeout.
    {
        HandshakeFixture fixture;
        RpmOwnerSessionCore session;
        bool started = false;
        {
            a2b24::RpmHandshakeOnlyRunner runner(
                session, makeHandshakePort(fixture), 1000000u);
            started = runner.start(1000u);
            consumeTx(fixture.fake);
        }
        assert(started);
        assert(!session.bound());
        assert(!session.productionEnabled());
        assert(!session.faulted());
        assert(!session.exclusiveAccessClaimed());
        assert(fixture.close_calls == 1u);
    }

    // The local access claim is owner-scoped and does not masquerade as a
    // firmware handoff proof.
    {
        RpmOwnerSessionCore session;
        assert(session.claimExclusiveAccess());
        assert(!session.claimExclusiveAccess());
        assert(session.releaseExclusiveAccess());
        assert(!session.releaseExclusiveAccess());
        assert(session.claimExclusiveAccess());
        assert(session.releaseExclusiveAccess());
    }

    // R2.23 W1 receive-side end-to-end: the real owner mailbox queues only
    // strict complete replies, and the shared expected-id judgement is what
    // W1 uses for its vote decision.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session);
        uint32_t words[64] = {};
        uint32_t count = 0u;

        const std::vector<uint8_t> ack20 = innerReply(1u);
        push(fake, dataFrame(3u, 0u, 9u, ack20.data(), 20u, 0u));
        RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        cheeseburger_rpm_v0::RpmReplyJudgement ok =
            cheeseburger_rpm_v0::judgeRpmV0Reply(words, count * 4u, 1u);
        assert(ok.valid && ok.matched && !ok.remote_error &&
               (ok.valid && ok.matched && !ok.remote_error));

        // A valid but wrong/late id is not a W1 success; the next expected id
        // can still be matched in the same session.
        const std::vector<uint8_t> wrong_id = innerReply(9u);
        push(fake, dataFrame(3u, 0u, 9u, wrong_id.data(), 20u, 0u));
        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        cheeseburger_rpm_v0::RpmReplyJudgement wrong =
            cheeseburger_rpm_v0::judgeRpmV0Reply(words, count * 4u, 1u);
        assert(wrong.valid && !wrong.matched &&
               !(wrong.valid && wrong.matched && !wrong.remote_error));
        const std::vector<uint8_t> expected = innerReply(7u);
        push(fake, dataFrame(3u, 0u, 9u, expected.data(), 20u, 0u));
        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        cheeseburger_rpm_v0::RpmReplyJudgement matched =
            cheeseburger_rpm_v0::judgeRpmV0Reply(words, count * 4u, 7u);
        assert(matched.valid && matched.matched && !matched.remote_error);

        // A valid error reply keeps its matching id and text, but cannot pass
        // the W1 vote condition because remote_error is set.
        const std::vector<uint8_t> nack_payload =
            innerReply(2u, "resource does not exist");
        push(fake, dataFrame(3u, 0u, 9u, nack_payload.data(), 52u, 0u));
        r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Committed && r.reply_queued);
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::Frame);
        cheeseburger_rpm_v0::RpmReplyJudgement nack =
            cheeseburger_rpm_v0::judgeRpmV0Reply(words, count * 4u, 2u);
        assert(nack.valid && nack.matched && nack.remote_error);
        assert(std::strcmp(nack.error_text, "resource does not exist") == 0);
        assert(!(nack.valid && nack.matched && !nack.remote_error));
    }

    // Malformed reply containing a valid msg# item before a corrupted trailing
    // item must be rejected before receiveReply; it must not be mistaken for a
    // W1 success and must not advance/commit RX tail twice.
    {
        FakeRpmRing fake;
        RpmOwnerSessionCore session;
        establishOpen(fake, session);
        const uint32_t bad_payload[7] = {
            kRpmReplyMagic, 20u, kRpmReplyMsgIdType, 4u, 1u,
            kRpmReplyErrorType, 8u
        };
        const std::vector<uint32_t> frame =
            dataFrame(3u, 0u, 9u,
                      reinterpret_cast<const uint8_t *>(bad_payload),
                      sizeof(bad_payload), 0u);
        push(fake, frame);
        const uint32_t tail_before = fake.raw(fake.layout.rx);
        RpmSessionPollResult r = poll(fake, session);
        assert(r.status == RpmSessionPollStatus::Rejected &&
               !r.reply_queued && !r.frame_committed);
        assert(session.faulted() && session.quarantined());
        assert(fake.raw(fake.layout.rx) == tail_before);
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(session.receiveReply(words, 64u, &count) == RpmReceiveStatus::NoFrame);
        assert(poll(fake, session).status == RpmSessionPollStatus::Stopped);
        assert(fake.raw(fake.layout.rx) == tail_before);
    }

    std::puts("PASS: GPU-A2b.21 RPM owner session regressions");
    std::puts("PASS: GPU-A2b.22 RPM session lifetime and generation regressions");
    std::puts("PASS: GPU-A2b.23 diagnostic scope ownership and handshake regressions");
    std::puts("PASS: GPU-A2b.24 generation handoff and handshake-only regressions");
    std::puts("PASS: GPU-A2b.25 end-to-end handshake scheduler regressions");
    return 0;
}