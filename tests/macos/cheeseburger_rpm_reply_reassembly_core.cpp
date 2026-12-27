// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmReplyReassemblyCore.h"
#include "CheeseburgerRpmOwnerDispatchCore.h"
#include "CheeseburgerSharedRpmOwnerCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_rx;
using namespace cheeseburger_rpm_reassembly;
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_owner;
using namespace cheeseburger_shared_rpm_owner;

static void appendWord(std::vector<uint8_t> &bytes, uint32_t word)
{
    bytes.push_back(static_cast<uint8_t>(word & 0xffu));
    bytes.push_back(static_cast<uint8_t>((word >> 8u) & 0xffu));
    bytes.push_back(static_cast<uint8_t>((word >> 16u) & 0xffu));
    bytes.push_back(static_cast<uint8_t>((word >> 24u) & 0xffu));
}

static std::vector<uint8_t> innerReply(uint32_t message_id, bool remote_error = false)
{
    std::vector<uint8_t> bytes;
    appendWord(bytes, kRpmReplyMagic);
    appendWord(bytes, remote_error ? 24u : 12u);
    appendWord(bytes, kRpmReplyMsgIdType);
    appendWord(bytes, 4u);
    appendWord(bytes, message_id);
    if (remote_error) {
        appendWord(bytes, kRpmReplyErrorType);
        appendWord(bytes, 4u);
        appendWord(bytes, kRpmReplyErrorType);
    }
    return bytes;
}

static std::vector<uint32_t> chunkFrame(uint32_t rcid, uint32_t intent,
                                        uint32_t cmd, const uint8_t *payload,
                                        uint32_t length, uint32_t left)
{
    const uint32_t padded = (length + 7u) & ~7u;
    std::vector<uint32_t> words(4u + padded / 4u, 0u);
    words[0] = (rcid << 16u) | (cmd & 0xffffu);
    words[1] = intent;
    words[2] = length;
    words[3] = left;
    for (uint32_t i = 0u; i < length; ++i)
        words[4u + i / 4u] |= static_cast<uint32_t>(payload[i])
                              << ((i & 3u) * 8u);
    return words;
}

static RpmReassemblyResult feed(RpmReplyReassembler &reassembler,
                                const uint8_t *payload, uint32_t length,
                                uint32_t cmd, uint32_t left,
                                uint32_t rcid = 7u, uint32_t intent = 0u,
                                uint32_t expected_rcid = 7u)
{
    const std::vector<uint32_t> words =
        chunkFrame(rcid, intent, cmd, payload, length, left);
    const RpmRxFrame frame = classifyRpmRxFrame(
        words.data(), static_cast<uint32_t>(words.size()));
    assert(frame.kind == RpmRxFrameKind::DataChunk);
    return reassembler.ingestFrame(frame, words.data(),
                                   static_cast<uint32_t>(words.size()),
                                   expected_rcid);
}

struct RawOwner {
    uint32_t last[64] = {};
    uint32_t last_count = 0u;
    unsigned submit_calls = 0u;
    unsigned accepted_writes = 0u;

    static bool submit(void *context, const uint32_t *words, uint32_t word_count)
    {
        RawOwner *self = static_cast<RawOwner *>(context);
        ++self->submit_calls;
        if (words == nullptr || word_count != kRpmRequestWordCount) return false;
        std::memcpy(self->last, words, word_count * sizeof(uint32_t));
        self->last_count = word_count;
        ++self->accepted_writes;
        return true;
    }
};

static RpmOwnerEvidence readyEvidence()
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

static void peerOpen(uint32_t rcid, uint32_t out[6])
{
    out[0] = (rcid << 16u) | 2u;
    out[1] = 13u;
    out[2] = 0x5f6d7072u;
    out[3] = 0x75716572u;
    out[4] = 0x73747365u;
    out[5] = 0u;
}

static void handshake(RpmOwnerDispatchTransport &d, uint32_t rcid = 7u)
{
    d.markVersionRequestSent();
    uint32_t version[2] = {};
    buildRpmVersionRequest(version);
    RpmOwnerDispatchResult r = d.ingestRawFrame(version, 2u);
    assert(r.action == RpmOwnerDispatchAction::SendVersionAck);
    assert(d.markVersionAckSent(true));

    uint32_t open[6] = {};
    peerOpen(rcid, open);
    r = d.ingestRawFrame(open, 6u);
    assert(r.action == RpmOwnerDispatchAction::SendOpenAck);
    assert(d.markOpenAckSent(true));
    assert(d.markLocalOpenSent());

    uint32_t ack[2] = {};
    buildRpmOpenAck(1u, ack);
    assert(d.ingestRawFrame(ack, 2u).action == RpmOwnerDispatchAction::None);
    assert(d.openReady());
}

static RpmOwnerDispatchResult sendChunks(
    RpmOwnerDispatchTransport &d, uint32_t cmd, const uint8_t *payload,
    uint32_t length, uint32_t left, uint32_t rcid = 7u, uint32_t intent = 0u)
{
    const std::vector<uint32_t> words =
        chunkFrame(rcid, intent, cmd, payload, length, left);
    return d.ingestRawFrame(words.data(), static_cast<uint32_t>(words.size()));
}

static void establishMx(MxVoteManager &mx)
{
    assert(mx.establishBaseline(MxSet::Active, MxKey::Level, 64u,
                                MxBaselineSource::OwnerBoot));
    assert(mx.establishBaseline(MxSet::Active, MxKey::Enable, 0u,
                                MxBaselineSource::OwnerBoot));
    assert(mx.establishBaseline(MxSet::Sleep, MxKey::Level, 16u,
                                MxBaselineSource::OwnerBoot));
    assert(mx.establishBaseline(MxSet::Sleep, MxKey::Enable, 0u,
                                MxBaselineSource::OwnerBoot));
}

int main()
{
    // Non-data frames are outside this core and are not changed or quarantined.
    {
        RpmReplyReassembler reassembler;
        const uint32_t version[2] = {0x00010000u, 0u};
        const RpmRxFrame frame = classifyRpmRxFrame(version, 2u);
        const RpmReassemblyResult r =
            reassembler.ingestFrame(frame, version, 2u, 7u);
        assert(r.action == RpmReassemblyAction::NotData);
        assert(!reassembler.active() && !reassembler.quarantined());
        assert(reassembler.chunksSeen() == 0u);
    }

    // A word-unaligned three-fragment reply reassembles bytes exactly, then
    // passes the existing strict inner parser and can start a fresh transfer.
    {
        const std::vector<uint8_t> reply = innerReply(7u);
        assert(reply.size() == 20u);
        RpmReplyReassembler reassembler;

        RpmReassemblyResult r =
            feed(reassembler, reply.data(), 5u, 9u, 15u);
        assert(r.action == RpmReassemblyAction::NeedMore);
        assert(r.reject == RpmReassemblyReject::None);
        assert(r.total_bytes == 20u && r.received_bytes == 5u &&
               r.remaining_bytes == 15u);
        assert(reassembler.active() && !reassembler.quarantined());
        assert(reassembler.chunksSeen() == 1u);

        r = feed(reassembler, reply.data() + 5u, 7u, 12u, 8u);
        assert(r.action == RpmReassemblyAction::NeedMore);
        assert(r.received_bytes == 12u && r.remaining_bytes == 8u);

        r = feed(reassembler, reply.data() + 12u, 8u, 12u, 0u);
        assert(r.action == RpmReassemblyAction::Complete);
        assert(r.reject == RpmReassemblyReject::None);
        assert(r.payload_word_count == 5u);
        assert(r.payload_words[0] == kRpmReplyMagic &&
               r.payload_words[1] == 12u && r.payload_words[4] == 7u);
        assert(r.reply.status == RpmReplyParseStatus::Ok &&
               r.reply.message_id == 7u && !r.reply.remote_error);
        assert(!reassembler.active() && !reassembler.quarantined());
        assert(reassembler.completedCount() == 1u);
        assert(reassembler.chunksSeen() == 3u);

        r = feed(reassembler, reply.data(), 5u, 9u, 15u);
        assert(r.action == RpmReassemblyAction::NeedMore);
        assert(reassembler.active());
    }

    // A remote err item is preserved only after the complete reassembled
    // payload passes the strict reply parser.
    {
        const std::vector<uint8_t> reply = innerReply(9u, true);
        assert(reply.size() == 32u);
        RpmReplyReassembler reassembler;
        RpmReassemblyResult r =
            feed(reassembler, reply.data(), 11u, 9u, 21u);
        assert(r.action == RpmReassemblyAction::NeedMore);
        r = feed(reassembler, reply.data() + 11u, 13u, 12u, 8u);
        assert(r.action == RpmReassemblyAction::NeedMore);
        r = feed(reassembler, reply.data() + 24u, 8u, 12u, 0u);
        assert(r.action == RpmReassemblyAction::Complete &&
               r.reply.remote_error && r.reply.message_id == 9u);
        assert(std::strcmp(r.reply.error_text, "err") == 0);
        assert(reassembler.completedCount() == 1u);
    }

    // The exact 256-byte / 64-word limit is accepted, not rejected off-by-one.
    {
        std::vector<uint8_t> reply;
        appendWord(reply, kRpmReplyMagic);
        appendWord(reply, 248u);
        appendWord(reply, kRpmReplyMsgIdType);
        appendWord(reply, 4u);
        appendWord(reply, 3u);
        appendWord(reply, 0x11223344u);
        appendWord(reply, 228u);
        for (uint32_t i = 0u; i < 57u; ++i) appendWord(reply, 0u);
        assert(reply.size() == 256u);
        RpmReplyReassembler r;
        RpmReassemblyResult x = feed(r, reply.data(), 100u, 9u, 156u);
        assert(x.action == RpmReassemblyAction::NeedMore &&
               x.total_bytes == 256u);
        x = feed(r, reply.data() + 100u, 100u, 12u, 56u);
        assert(x.action == RpmReassemblyAction::NeedMore);
        x = feed(r, reply.data() + 200u, 56u, 12u, 0u);
        assert(x.action == RpmReassemblyAction::Complete);
        assert(x.payload_word_count == 64u &&
               x.reply.status == RpmReplyParseStatus::Ok &&
               x.reply.message_id == 3u);
    }
    // Every structural violation latches quarantine and cannot become a reply.
    {
        const std::vector<uint8_t> reply = innerReply(1u);
        {
            RpmReplyReassembler r;
            const RpmReassemblyResult x =
                feed(r, reply.data(), 5u, 12u, 15u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::UnexpectedContinuation);
            assert(r.quarantined());
        }
        {
            RpmReplyReassembler r;
            assert(feed(r, reply.data(), 5u, 9u, 15u).action ==
                   RpmReassemblyAction::NeedMore);
            const RpmReassemblyResult x =
                feed(r, reply.data() + 5u, 5u, 9u, 10u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::MissingContinuation);
        }
        {
            RpmReplyReassembler r;
            assert(feed(r, reply.data(), 5u, 9u, 15u).action ==
                   RpmReassemblyAction::NeedMore);
            const RpmReassemblyResult x =
                feed(r, reply.data() + 5u, 7u, 12u, 8u, 8u, 0u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::IdentityMismatch);
        }
        {
            RpmReplyReassembler r;
            assert(feed(r, reply.data(), 5u, 9u, 15u).action ==
                   RpmReassemblyAction::NeedMore);
            const RpmReassemblyResult x =
                feed(r, reply.data() + 5u, 7u, 12u, 8u, 7u, 1u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::IdentityMismatch);
        }
        {
            RpmReplyReassembler r;
            assert(feed(r, reply.data(), 5u, 9u, 15u).action ==
                   RpmReassemblyAction::NeedMore);
            const RpmReassemblyResult x =
                feed(r, reply.data() + 5u, 7u, 12u, 9u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::SizeMismatch);
        }
        {
            RpmReplyReassembler r;
            assert(feed(r, reply.data(), 5u, 9u, 15u).action ==
                   RpmReassemblyAction::NeedMore);
            const RpmReassemblyResult x =
                feed(r, reply.data() + 5u, 16u, 12u, 0u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::SizeMismatch);
        }
        {
            RpmReplyReassembler r;
            const RpmReassemblyResult x =
                feed(r, reply.data(), 0u, 9u, 15u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::ZeroChunk);
        }
        {
            RpmReplyReassembler r;
            const RpmReassemblyResult x =
                feed(r, reply.data(), 4u, 9u, 253u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::Overflow);
        }
        {
            RpmReplyReassembler r;
            const RpmReassemblyResult x =
                feed(r, reply.data(), 5u, 9u, 10u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::SizeInvalid);
        }
        {
            RpmReplyReassembler r;
            const std::vector<uint32_t> words =
                chunkFrame(7u, 0u, 9u, reply.data(), 5u, 15u);
            const RpmRxFrame frame = classifyRpmRxFrame(
                words.data(), static_cast<uint32_t>(words.size()));
            const RpmReassemblyResult x =
                r.ingestFrame(frame, words.data(),
                              static_cast<uint32_t>(words.size()) - 1u, 7u);
            assert(x.action == RpmReassemblyAction::Rejected &&
                   x.reject == RpmReassemblyReject::InvalidInput);
            assert(r.quarantined());
        }
        {
            std::vector<uint8_t> bad(12u, 0u);
            RpmReplyReassembler r;
            const RpmReassemblyResult x =
                feed(r, bad.data(), 6u, 9u, 6u);
            assert(x.action == RpmReassemblyAction::NeedMore);
            const RpmReassemblyResult y =
                feed(r, bad.data() + 6u, 6u, 12u, 0u);
            assert(y.action == RpmReassemblyAction::Rejected &&
                   y.reject == RpmReassemblyReject::FinalMalformed);
            const RpmReassemblyResult z =
                feed(r, reply.data(), 5u, 9u, 15u);
            assert(z.action == RpmReassemblyAction::Rejected &&
                   z.reject == RpmReassemblyReject::AlreadyQuarantined);
            assert(r.quarantined());
        }
    }

    // The opt-in owner dispatcher path composes with the single-reader owner
    // and MxVoteManager: a multi-chunk reply completes one request, blocks a
    // second raw submission while reassembly is active, and a direct complete
    // reply still works after the mailbox is empty.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw, true);
        assert(d.reassemblyEnabled());
        handshake(d, 7u);
        SharedRpmOwner owner(&d);
        assert(owner.installProduction(readyEvidence()));
        RpmSingleReaderChannel *channel = owner.acquireMxChannel();
        assert(channel != nullptr);
        MxVoteManager mx(*channel, 1u, 1000u);
        establishMx(mx);
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128u));
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable, 1u));

        MxStepResult step = mx.step(false, 0u);
        assert(step.status == MxStepStatus::Submitted && step.message_id == 1u);
        assert(raw.accepted_writes == 1u);
        const std::vector<uint8_t> reply1 = innerReply(step.message_id);
        RpmOwnerDispatchResult r =
            sendChunks(d, 9u, reply1.data(), 5u, 15u);
        assert(r.action == RpmOwnerDispatchAction::ChunkAccepted);
        assert(r.reassembly.action == RpmReassemblyAction::NeedMore);
        assert(d.reassemblyActive());

        uint32_t blocked_request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(99u, MxSet::Active, MxKey::Level, 99u,
                              blocked_request));
        assert(!d.submit(blocked_request, kRpmRequestWordCount));
        assert(raw.accepted_writes == 1u && d.reassemblyActive());

        r = sendChunks(d, 12u, reply1.data() + 5u, 7u, 8u);
        assert(r.action == RpmOwnerDispatchAction::ChunkAccepted);
        r = sendChunks(d, 12u, reply1.data() + 12u, 8u, 0u);
        assert(r.action == RpmOwnerDispatchAction::ReplyQueued);
        assert(!d.reassemblyActive() && d.replyPending());
        assert(mx.step(false, 1u).status == MxStepStatus::Acked);
        assert(mx.ackCount() == 1u && d.repliesConsumed() == 1u);

        step = mx.step(false, 2u);
        assert(step.status == MxStepStatus::Submitted && step.message_id == 2u);
        assert(step.key == MxKey::Enable && raw.accepted_writes == 2u);
        const std::vector<uint8_t> reply2 = innerReply(step.message_id);
        r = sendChunks(d, 9u, reply2.data(), 20u, 0u);
        assert(r.action == RpmOwnerDispatchAction::ReplyQueued);
        assert(mx.step(false, 3u).status == MxStepStatus::Acked);
        assert(mx.step(false, 4u).status == MxStepStatus::NoChange);
        assert(raw.accepted_writes == 2u && mx.ackCount() == 2u &&
               d.repliesConsumed() == 2u);
    }

    // Data before open is rejected in reassembly mode rather than buffered.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw, true);
        const std::vector<uint8_t> reply = innerReply(1u);
        const RpmOwnerDispatchResult r =
            sendChunks(d, 9u, reply.data(), 5u, 15u);
        assert(r.action == RpmOwnerDispatchAction::Rejected);
        assert(d.quarantined() && !d.replyPending());
    }

    // A continuation with a different intent id rejects the whole transfer and
    // leaves no visible reply.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw, true);
        handshake(d, 7u);
        const std::vector<uint8_t> reply = innerReply(1u);
        assert(sendChunks(d, 9u, reply.data(), 5u, 15u).action ==
               RpmOwnerDispatchAction::ChunkAccepted);
        const RpmOwnerDispatchResult bad =
            sendChunks(d, 12u, reply.data() + 5u, 7u, 8u, 7u, 1u);
        assert(bad.action == RpmOwnerDispatchAction::Rejected);
        assert(bad.reassembly.reject == RpmReassemblyReject::IdentityMismatch);
        assert(d.quarantined() && d.reassemblyQuarantined());
        assert(!d.replyPending());
        uint32_t words[64] = {};
        uint32_t count = 99u;
        assert(d.receive(words, 64u, &count) == RpmReceiveStatus::NoFrame);
        assert(count == 0u);
    }

    // A direct complete reply interleaved while reassembly is active cannot
    // bypass the in-progress transfer.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw, true);
        handshake(d, 7u);
        const std::vector<uint8_t> reply = innerReply(1u);
        assert(sendChunks(d, 9u, reply.data(), 5u, 15u).action ==
               RpmOwnerDispatchAction::ChunkAccepted);
        const RpmOwnerDispatchResult r =
            sendChunks(d, 9u, reply.data(), 20u, 0u);
        assert(r.action == RpmOwnerDispatchAction::Rejected);
        assert(d.quarantined() && !d.replyPending());
    }

    // A completed reassembly arriving while the one-slot mailbox is occupied
    // is dropped without overwriting the earlier complete reply.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw, true);
        handshake(d, 7u);
        const std::vector<uint8_t> first = innerReply(11u);
        const std::vector<uint8_t> second = innerReply(12u);
        assert(sendChunks(d, 9u, first.data(), 20u, 0u).action ==
               RpmOwnerDispatchAction::ReplyQueued);
        assert(d.replyPending());
        assert(sendChunks(d, 9u, second.data(), 5u, 15u).action ==
               RpmOwnerDispatchAction::ChunkAccepted);
        assert(sendChunks(d, 12u, second.data() + 5u, 7u, 8u).action ==
               RpmOwnerDispatchAction::ChunkAccepted);
        const RpmOwnerDispatchResult dropped =
            sendChunks(d, 12u, second.data() + 12u, 8u, 0u);
        assert(dropped.action == RpmOwnerDispatchAction::DroppedPendingReply);
        assert(d.replyPending() && d.droppedPendingReplies() == 1u);

        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(d.receive(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 5u && words[4] == 11u);
        assert(d.repliesConsumed() == 1u);
    }

    // A direct one-chunk reply must carry the negotiated remote channel id
    // once reassembly mode is enabled.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw, true);
        handshake(d, 7u);
        const std::vector<uint8_t> reply = innerReply(1u);
        const RpmOwnerDispatchResult r =
            sendChunks(d, 9u, reply.data(), 20u, 0u, 8u, 0u);
        assert(r.action == RpmOwnerDispatchAction::Rejected);
        assert(d.quarantined() && !d.replyPending());
    }
    // The default constructor remains the A2b.19 compatibility behaviour.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        assert(!d.reassemblyEnabled());
    }

    std::puts("PASS: GPU-A2b.20 RPM reply chunk reassembly regressions");
    return 0;
}