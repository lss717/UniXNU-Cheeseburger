// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmOwnerDispatchCore.h"
#include "CheeseburgerSharedRpmOwnerCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_owner;
using namespace cheeseburger_shared_rpm_owner;

struct RawOwner {
    uint32_t last[64] = {};
    uint32_t last_count = 0u;
    unsigned submit_calls = 0u;
    unsigned accepted_writes = 0u;
    bool accept = true;

    static bool submit(void *context, const uint32_t *words, uint32_t word_count)
    {
        RawOwner *self = static_cast<RawOwner *>(context);
        ++self->submit_calls;
        if (!self->accept || words == nullptr || word_count == 0u ||
            word_count > 64u)
            return false;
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
    e.w1_raw_diagnostic_selected = false;
    e.w1_raw_ring_touched = false;
    e.other_reader_or_writer_present = false;
    return e;
}

static void peerOpen(uint32_t rcid, uint32_t out[6])
{
    out[0] = (rcid << 16) | 2u;
    out[1] = 13u;
    out[2] = 0x5f6d7072u;  // rpm_
    out[3] = 0x75716572u;  // requ
    out[4] = 0x73747365u;  // ests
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
    assert(r.ack_rcid == rcid);
    assert(d.markOpenAckSent(true));
    assert(d.markLocalOpenSent());

    uint32_t open_ack[2] = {};
    buildRpmOpenAck(1u, open_ack);
    r = d.ingestRawFrame(open_ack, 2u);
    assert(r.action == RpmOwnerDispatchAction::None);
    assert(d.openReady());
}

static std::vector<uint32_t> replyFrame(uint32_t rcid, uint32_t message_id,
                                         bool remote_error = false)
{
    if (!remote_error) {
        return {
            (rcid << 16) | 9u, 0u, 20u, 0u,
            kRpmReplyMagic, 12u, kRpmReplyMsgIdType, 4u, message_id, 0u,
        };
    }
    return {
        (rcid << 16) | 9u, 0u, 32u, 0u,
        kRpmReplyMagic, 24u, kRpmReplyMsgIdType, 4u, message_id,
        kRpmReplyErrorType, 4u, kRpmReplyErrorType,
    };
}

static void queueReply(RpmOwnerDispatchTransport &d, uint32_t rcid,
                       uint32_t message_id)
{
    const std::vector<uint32_t> frame = replyFrame(rcid, message_id);
    const RpmOwnerDispatchResult r =
        d.ingestRawFrame(frame.data(), static_cast<uint32_t>(frame.size()));
    assert(r.action == RpmOwnerDispatchAction::ReplyQueued);
}

static void establishMx(MxVoteManager &mx, uint32_t level_baseline)
{
    assert(mx.establishBaseline(MxSet::Active, MxKey::Level, level_baseline,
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
    // A valid RpmTransport must not reach the injected raw owner before the
    // version/open handshake is complete.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(1u, MxSet::Active, MxKey::Level, 128u, request));
        assert(!d.submit(request, kRpmRequestWordCount));
        assert(d.submitCalls() == 1u);
        assert(raw.submit_calls == 0u && raw.accepted_writes == 0u);
        assert(!d.markVersionAckSent(true));
        assert(!d.markOpenAckSent(true));
        assert(!d.markLocalOpenSent());
        assert(!d.openReady());

        handshake(d, 7u);
        assert(d.remoteRcid() == 7u);
        assert(d.submit(request, kRpmRequestWordCount));
        assert(d.submitCalls() == 2u && d.submittedRequests() == 1u);
        assert(raw.submit_calls == 1u && raw.accepted_writes == 1u);
        assert(raw.last_count == kRpmRequestWordCount);
        assert(raw.last[0] == kRpmRequestHeader0 && raw.last[6] == 1u);
        assert(raw.last[8] == kMxResourceType && raw.last[11] == kMxLevelKey);
        assert(raw.last[13] == 128u);

        uint32_t foreign[kRpmRequestWordCount];
        std::memcpy(foreign, request, sizeof(foreign));
        foreign[8] = 0x78637772u;  // rwcx is not accepted by this MX facade
        assert(!d.submit(foreign, kRpmRequestWordCount));
        std::memcpy(foreign, request, sizeof(foreign));
        foreign[13] = 385u;
        assert(!d.submit(foreign, kRpmRequestWordCount));
        assert(!d.submit(request, kRpmRequestWordCount - 1u));
        assert(raw.submit_calls == 1u && raw.accepted_writes == 1u);
        assert(d.submitCalls() == 5u && d.submittedRequests() == 1u);
    }

    // Only a complete strict reply is visible.  One pending reply blocks new
    // submissions, a second complete reply cannot overwrite it, and an
    // undersized receive retains the pending frame.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);

        uint32_t first[kRpmRequestWordCount] = {};
        uint32_t second[kRpmRequestWordCount] = {};
        assert(buildMxRequest(1u, MxSet::Active, MxKey::Level, 128u, first));
        assert(buildMxRequest(2u, MxSet::Active, MxKey::Level, 64u, second));
        assert(d.submit(first, kRpmRequestWordCount));

        const std::vector<uint32_t> frame1 = replyFrame(7u, 1u);
        RpmOwnerDispatchResult r =
            d.ingestRawFrame(frame1.data(), static_cast<uint32_t>(frame1.size()));
        assert(r.action == RpmOwnerDispatchAction::ReplyQueued);
        assert(d.replyPending() && !d.quarantined());

        assert(!d.submit(second, kRpmRequestWordCount));
        assert(raw.accepted_writes == 1u);

        const std::vector<uint32_t> frame2 = replyFrame(7u, 2u);
        r = d.ingestRawFrame(frame2.data(), static_cast<uint32_t>(frame2.size()));
        assert(r.action == RpmOwnerDispatchAction::DroppedPendingReply);
        assert(d.droppedPendingReplies() == 1u && d.replyPending());

        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(d.receive(words, 4u, &count) == RpmReceiveStatus::TransportError);
        assert(count == 0u && d.replyPending());
        assert(d.receive(words, 64u, &count) == RpmReceiveStatus::Frame);
        assert(count == 5u && words[4] == 1u);
        assert(!d.replyPending() && d.repliesConsumed() == 1u);
        assert(d.receive(nullptr, 64u, &count) == RpmReceiveStatus::TransportError);
        assert(d.receive(words, 64u, nullptr) == RpmReceiveStatus::TransportError);

        assert(d.submit(second, kRpmRequestWordCount));
        assert(raw.accepted_writes == 2u && d.submittedRequests() == 2u);
    }

    // Non-final chunks, continuation chunks, unrelated controls and replies
    // before open are never delivered as completed replies.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        const std::vector<uint32_t> early = replyFrame(7u, 1u);
        RpmOwnerDispatchResult r =
            d.ingestRawFrame(early.data(), static_cast<uint32_t>(early.size()));
        assert(r.action == RpmOwnerDispatchAction::ReplyBeforeOpen);
        assert(!d.replyPending() && !d.quarantined() && d.repliesBeforeOpen() == 1u);

        handshake(d, 7u);
        std::vector<uint32_t> nonfinal = replyFrame(7u, 1u);
        nonfinal[3] = 1u;  // left != 0
        r = d.ingestRawFrame(nonfinal.data(), static_cast<uint32_t>(nonfinal.size()));
        assert(r.action == RpmOwnerDispatchAction::ChunkNotDelivered);

        std::vector<uint32_t> continuation = replyFrame(7u, 1u);
        continuation[0] = (7u << 16) | 12u;
        r = d.ingestRawFrame(continuation.data(),
                             static_cast<uint32_t>(continuation.size()));
        assert(r.action == RpmOwnerDispatchAction::ChunkNotDelivered);

        const uint32_t control[2] = {0x00010003u, 0u};
        r = d.ingestRawFrame(control, 2u);
        assert(r.action == RpmOwnerDispatchAction::OtherControlIgnored);
        assert(d.chunksSeen() == 2u && d.otherControlSeen() == 1u);
        assert(!d.replyPending() && !d.quarantined());

        uint32_t words[64] = {};
        uint32_t count = 99u;
        assert(d.receive(words, 64u, &count) == RpmReceiveStatus::NoFrame);
        assert(count == 0u);

        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(3u, MxSet::Active, MxKey::Level, 128u, request));
        assert(d.submit(request, kRpmRequestWordCount));
        assert(raw.accepted_writes == 1u);
    }

    // Malformed frames, zero/conflicting remote open IDs, malformed replies
    // and failed ACK transmission all latch quarantine.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        const uint32_t invalid[2] = {0x00000055u, 0u};
        assert(d.ingestRawFrame(invalid, 2u).action == RpmOwnerDispatchAction::Rejected);
        assert(d.quarantined());
        uint32_t request[kRpmRequestWordCount] = {};
        assert(buildMxRequest(1u, MxSet::Active, MxKey::Level, 128u, request));
        assert(!d.submit(request, kRpmRequestWordCount));
        assert(raw.submit_calls == 0u);
    }
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        assert(!d.markVersionAckSent(false));
        assert(d.quarantined());
        assert(!d.markOpenAckSent(true));
        assert(raw.submit_calls == 0u);
    }
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        d.markVersionRequestSent();
        uint32_t version[2] = {};
        buildRpmVersionRequest(version);
        assert(d.ingestRawFrame(version, 2u).action ==
               RpmOwnerDispatchAction::SendVersionAck);
        uint32_t open_zero[6] = {};
        peerOpen(0u, open_zero);
        const RpmOwnerDispatchResult r = d.ingestRawFrame(open_zero, 6u);
        assert(r.action == RpmOwnerDispatchAction::Rejected && d.quarantined());
        assert(!d.openReady());
    }
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);
        uint32_t open_eight[6] = {};
        peerOpen(8u, open_eight);
        const RpmOwnerDispatchResult r = d.ingestRawFrame(open_eight, 6u);
        assert(r.action == RpmOwnerDispatchAction::Rejected && d.quarantined());
        assert(!d.openReady());
    }
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);
        std::vector<uint32_t> bad = replyFrame(7u, 1u);
        bad[4] = 0x12345678u;
        const RpmOwnerDispatchResult r =
            d.ingestRawFrame(bad.data(), static_cast<uint32_t>(bad.size()));
        assert(r.action == RpmOwnerDispatchAction::Rejected && d.quarantined());
        assert(!d.replyPending());
    }

    // The dispatcher has a fixed 64-word reply capacity.  A syntactically
    // valid 65-word inner payload is rejected rather than truncated.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);
        std::vector<uint32_t> big(70u, 0u);
        big[0] = (7u << 16) | 9u;
        big[1] = 0u;
        big[2] = 260u;
        big[3] = 0u;
        big[4] = kRpmReplyMagic;
        big[5] = 252u;
        big[6] = kRpmReplyMsgIdType;
        big[7] = 4u;
        big[8] = 1u;
        big[9] = 0x11223344u;
        big[10] = 232u;
        assert(d.ingestRawFrame(big.data(), static_cast<uint32_t>(big.size())).action ==
               RpmOwnerDispatchAction::Rejected);
        assert(d.quarantined() && !d.replyPending());
        assert(raw.accepted_writes == 0u);
    }

    // End-to-end owner handoff: SharedRpmOwner gives its only channel to
    // MxVoteManager, requests pass through the one dispatch transport, complete
    // replies are correlated by message ID, and the 384 baseline makes a GPU
    // 128 vote a zero-write no-change after earlier apply/withdraw cycles.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);
        SharedRpmOwner owner(&d);
        assert(owner.installProduction(readyEvidence()));
        RpmSingleReaderChannel *channel = owner.acquireMxChannel();
        assert(channel != nullptr);
        assert(owner.acquireMxChannel() == nullptr);

        MxVoteManager mx(*channel, 1u, 1000u);
        assert(mx.state() == MxState::Active);
        establishMx(mx, 64u);
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128u));
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable, 1u));

        MxStepResult r = mx.step(false, 0u);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 1u);
        assert(r.set == MxSet::Active && r.key == MxKey::Level);
        assert(raw.accepted_writes == 1u && raw.last[6] == 1u &&
               raw.last[8] == kMxResourceType && raw.last[11] == kMxLevelKey &&
               raw.last[13] == 128u);
        queueReply(d, 7u, r.message_id);
        assert(mx.step(false, 1u).status == MxStepStatus::Acked);
        assert(mx.ackCount() == 1u && d.repliesConsumed() == 1u);

        r = mx.step(false, 2u);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 2u);
        assert(r.key == MxKey::Enable && raw.last[13] == 1u);
        queueReply(d, 7u, r.message_id);
        assert(mx.step(false, 3u).status == MxStepStatus::Acked);
        assert(mx.ackCount() == 2u);
        assert(mx.step(false, 4u).status == MxStepStatus::NoChange);
        assert(raw.accepted_writes == 2u);

        assert(mx.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        assert(mx.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable));
        r = mx.step(false, 5u);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 3u);
        assert(r.key == MxKey::Level && raw.last[13] == 64u);
        queueReply(d, 7u, r.message_id);
        assert(mx.step(false, 6u).status == MxStepStatus::Acked);

        r = mx.step(false, 7u);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 4u);
        assert(r.key == MxKey::Enable && raw.last[13] == 0u);
        queueReply(d, 7u, r.message_id);
        assert(mx.step(false, 8u).status == MxStepStatus::Acked);
        assert(mx.step(false, 9u).status == MxStepStatus::NoChange);
        assert(raw.accepted_writes == 4u && d.submittedRequests() == 4u &&
               d.repliesConsumed() == 4u && mx.ackCount() == 4u);

        assert(mx.observeBaseline(MxSet::Active, MxKey::Level, 384u,
                                  MxBaselineSource::OwnerReconciled));
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128u));
        r = mx.step(false, 10u);
        assert(r.status == MxStepStatus::NoChange);
        assert(raw.accepted_writes == 4u);
        assert(d.submittedRequests() == 4u);
        assert(mx.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
    }

    // A W1 raw-diagnostic reservation quarantines the shared owner; an open
    // dispatch that has not completed handshake rejects Mx submission; and a
    // raw callback failure never counts as an accepted write.
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);
        SharedRpmOwner owner(&d);
        RpmOwnerEvidence e = readyEvidence();
        e.w1_raw_diagnostic_selected = true;
        assert(!owner.installProduction(e));
        assert(owner.state() == cheeseburger_shared_rpm_owner::OwnerState::Quarantined);
        assert(owner.acquireMxChannel() == nullptr);
        assert(raw.submit_calls == 0u && raw.accepted_writes == 0u);
    }
    {
        RawOwner raw;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        SharedRpmOwner owner(&d);
        assert(owner.installProduction(readyEvidence()));
        RpmSingleReaderChannel *channel = owner.acquireMxChannel();
        assert(channel != nullptr);
        MxVoteManager mx(*channel, 1u, 1000u);
        establishMx(mx, 64u);
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128u));
        assert(mx.step(false, 0u).status == MxStepStatus::Blocked);
        assert(mx.state() == MxState::Unknown);
        assert(mx.submitFailureCount() == 1u);
        assert(d.submitCalls() == 1u && d.submittedRequests() == 0u);
        assert(raw.submit_calls == 0u && raw.accepted_writes == 0u);
    }
    {
        RawOwner raw;
        raw.accept = false;
        RpmOwnerDispatchTransport d(&RawOwner::submit, &raw);
        handshake(d, 7u);
        SharedRpmOwner owner(&d);
        assert(owner.installProduction(readyEvidence()));
        RpmSingleReaderChannel *channel = owner.acquireMxChannel();
        assert(channel != nullptr);
        MxVoteManager mx(*channel, 1u, 1000u);
        establishMx(mx, 64u);
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128u));
        assert(mx.step(false, 0u).status == MxStepStatus::Blocked);
        assert(mx.state() == MxState::Unknown);
        assert(raw.submit_calls == 1u && raw.accepted_writes == 0u);
        assert(d.submitCalls() == 1u && d.submittedRequests() == 0u);
    }

    std::puts("PASS: GPU-A2b.19 owner RPM dispatch transport regressions");
    return 0;
}