// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmMxCore.h"

#include <array>
#include <cassert>
#include <cstring>
#include <deque>
#include <vector>

using namespace cheeseburger_rpm_mx;

struct FakeTransport : RpmTransport {
    struct Submission {
        uint32_t words[kRpmRequestWordCount];
    };
    std::vector<Submission> writes;
    std::deque<std::vector<uint32_t> > replies;
    unsigned submit_attempts = 0;
    unsigned receive_calls = 0;
    bool fail_next_submit = false;
    bool next_receive_error = false;

    bool submit(const uint32_t *words, uint32_t word_count) override
    {
        ++submit_attempts;
        if (fail_next_submit) {
            fail_next_submit = false;
            return false;
        }
        if (words == nullptr || word_count != kRpmRequestWordCount) return false;
        Submission s = {};
        std::memcpy(s.words, words, sizeof(s.words));
        writes.push_back(s);
        return true;
    }

    RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                             uint32_t *word_count) override
    {
        ++receive_calls;
        if (word_count == nullptr) return RpmReceiveStatus::TransportError;
        *word_count = 0U;
        if (next_receive_error) {
            next_receive_error = false;
            return RpmReceiveStatus::TransportError;
        }
        if (replies.empty()) return RpmReceiveStatus::NoFrame;
        const std::vector<uint32_t> &reply = replies.front();
        if (words == nullptr || reply.size() > capacity_words) {
            replies.pop_front();
            return RpmReceiveStatus::TransportError;
        }
        std::memcpy(words, reply.data(), reply.size() * sizeof(uint32_t));
        *word_count = static_cast<uint32_t>(reply.size());
        replies.pop_front();
        return RpmReceiveStatus::Frame;
    }

    void queueReply(uint32_t id, bool error = false)
    {
        if (!error) {
            replies.push_back({kRpmReplyMagic, 12U, kRpmReplyMsgIdType, 4U, id});
            return;
        }
        // msg# item (12 bytes) plus err\0 item (8-byte header + 4 data bytes).
        replies.push_back({kRpmReplyMagic, 24U,
                           kRpmReplyMsgIdType, 4U, id,
                           kRpmReplyErrorType, 4U, kRpmReplyErrorType});
    }
};

static void assertRequest(const FakeTransport::Submission &s, uint32_t id,
                          MxSet set, MxKey key, uint32_t value)
{
    assert(s.words[0] == 0x00010009U);
    assert(s.words[1] == 0U);
    assert(s.words[2] == 40U);
    assert(s.words[3] == 0U);
    assert(s.words[4] == 0x00716572U);
    assert(s.words[5] == 32U);
    assert(s.words[6] == id);
    assert(s.words[7] == static_cast<uint32_t>(set));
    assert(s.words[8] == 0x786d7772U);
    assert(s.words[9] == 0U);
    assert(s.words[10] == 12U);
    assert(s.words[11] == (key == MxKey::Enable ? 0x6e657773U : 0x6c766c76U));
    assert(s.words[12] == 4U);
    assert(s.words[13] == value);
}

int main()
{
    // Exact 14-word request layout copied from main@6842d577 W1/X.
    uint32_t request[kRpmRequestWordCount] = {};
    assert(buildMxRequest(7U, MxSet::Active, MxKey::Level, 384U, request));

    assert(request[0] == 0x00010009U && request[1] == 0U && request[2] == 40U);
    assert(request[4] == 0x00716572U && request[5] == 32U && request[6] == 7U);
    assert(request[7] == 0U && request[8] == 0x786d7772U && request[9] == 0U);
    assert(request[10] == 12U && request[11] == 0x6c766c76U &&
           request[12] == 4U && request[13] == 384U);
    assert(kMxResourceType != 0x78637772U);
    assert(kMxLevelKey != kMxEnableKey);
    assert(kMxLevelMin == 16U && kMxLevelMax == 384U && kMxEnableMax == 1U);
    assert(mxValueValid(MxKey::Level, 16U) && mxValueValid(MxKey::Level, 384U));
    assert(!mxValueValid(MxKey::Level, 15U) && !mxValueValid(MxKey::Level, 385U));
    assert(mxValueValid(MxKey::Enable, 0U) && mxValueValid(MxKey::Enable, 1U));
    assert(!mxValueValid(MxKey::Enable, 2U));
    uint32_t rejected_request[kRpmRequestWordCount] = {};
    assert(!buildMxRequest(7U, MxSet::Active, MxKey::Level, 15U, rejected_request));
    assert(!buildMxRequest(7U, MxSet::Active, MxKey::Level, 385U, rejected_request));
    assert(!buildMxRequest(7U, MxSet::Active, MxKey::Enable, 2U, rejected_request));
    assert(!buildMxRequest(0U, MxSet::Active, MxKey::Level, 128U, rejected_request));
    assert(mxBaselineSourceAuthoritative(MxBaselineSource::OwnerBoot));
    assert(mxBaselineSourceAuthoritative(MxBaselineSource::OwnerReconciled));
    assert(!mxBaselineSourceAuthoritative(MxBaselineSource::HistoricalAck));
    assert(!mxBaselineSourceAuthoritative(MxBaselineSource::SoftwareCache));
    assert(!mxBaselineSourceAuthoritative(MxBaselineSource::VoltageReadback));
    assert(std::strcmp(mxCellStateName(MxCellState::NoRequest), "no-request") == 0);
    assert(std::strcmp(mxCellStateName(MxCellState::UnknownBaseline), "unknown-baseline") == 0);

    // Strict reply parser: exact frame, one msg#, exact msg# length, no tail.
    {
        const uint32_t good[] = {0x00716572U, 12U, 0x2367736dU, 4U, 2U};
        RpmReply r = parseRpmReply(good, 5U);
        assert(r.status == RpmReplyParseStatus::Ok && r.has_message_id &&
               r.message_id == 2U && r.item_count == 1U && !r.remote_error);
        const uint32_t wrong_magic[] = {0x12345678U, 12U, 0x2367736dU, 4U, 2U};
        assert(parseRpmReply(wrong_magic, 5U).status == RpmReplyParseStatus::BadMagic);
        const uint32_t unaligned[] = {0x00716572U, 10U, 0x2367736dU, 4U, 2U};
        assert(parseRpmReply(unaligned, 5U).status == RpmReplyParseStatus::UnalignedLength);
        const uint32_t mismatch[] = {0x00716572U, 16U, 0x2367736dU, 4U, 2U};
        assert(parseRpmReply(mismatch, 5U).status == RpmReplyParseStatus::LengthMismatch);
        const uint32_t trailing[] = {0x00716572U, 12U, 0x2367736dU, 4U, 2U, 0U};
        assert(parseRpmReply(trailing, 6U).status == RpmReplyParseStatus::LengthMismatch);
        const uint32_t truncated[] = {0x00716572U, 12U, 0x2367736dU, 4U};
        assert(parseRpmReply(truncated, 4U).status == RpmReplyParseStatus::LengthMismatch);
        const uint32_t missing[] = {0x00716572U, 12U, 0x11223344U, 4U, 2U};
        assert(parseRpmReply(missing, 5U).status == RpmReplyParseStatus::MissingMessageId);
        const uint32_t duplicate[] = {0x00716572U, 24U, 0x2367736dU, 4U, 2U,
                                      0x2367736dU, 4U, 2U};
        assert(parseRpmReply(duplicate, 8U).status == RpmReplyParseStatus::DuplicateMessageId);
        const uint32_t short_msg[] = {0x00716572U, 8U, 0x2367736dU, 0U};
        assert(parseRpmReply(short_msg, 4U).status == RpmReplyParseStatus::MessageItemWrongLength);
        const uint32_t truncated_header[] = {0x00716572U, 4U, 0x2367736dU};
        assert(parseRpmReply(truncated_header, 3U).status == RpmReplyParseStatus::TruncatedItemHeader);
        const uint32_t item_overrun[] = {0x00716572U, 8U, 0x2367736dU, 8U};
        assert(parseRpmReply(item_overrun, 4U).status == RpmReplyParseStatus::ItemOverrun);
        const uint32_t error_frame[] = {0x00716572U, 24U, 0x2367736dU, 4U, 2U,
                                        0x00727265U, 4U, 0x00727265U};
        r = parseRpmReply(error_frame, 8U);
        assert(r.status == RpmReplyParseStatus::Ok && r.remote_error &&
               r.message_id == 2U && std::strcmp(r.error_text, "err") == 0);
        const uint32_t bad_padding[] = {0x00716572U, 24U, 0x2367736dU, 4U, 2U,
                                        0x00727265U, 3U, 0x01727265U};
        assert(parseRpmReply(bad_padding, 8U).status == RpmReplyParseStatus::NonZeroPadding);
    }

    // Single-reader ownership: a channel accepts exactly one claimant.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager first(ch);
        MxVoteManager second(ch);
        assert(first.state() == MxState::Active);
        assert(second.state() == MxState::Unbound);
        assert(ch.owner() == kMxChannelOwnerToken);
        assert(!ch.claim(0x12345678U));
    }

    // Baseline state is explicit: no local request, known valid baseline, and
    // unknown differ.  Historical/cache/voltage observations are never valid
    // boot-baseline provenance, and invalid values poison the cell.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.cellState(MxSet::Active, MxKey::Level) == MxCellState::NoRequest);
        assert(!m.cellKnown(MxSet::Active, MxKey::Level));
        assert(!m.establishBaseline(MxSet::Active, MxKey::Level, 64U,
                                    MxBaselineSource::HistoricalAck));
        assert(!m.cellKnown(MxSet::Active, MxKey::Level) &&
               m.cellState(MxSet::Active, MxKey::Level) == MxCellState::NoRequest);
        assert(!m.establishBaseline(MxSet::Active, MxKey::Enable, 2U,
                                    MxBaselineSource::OwnerBoot));
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U,
                                   MxBaselineSource::OwnerBoot));
        assert(m.cellKnown(MxSet::Active, MxKey::Level));
        assert(m.baselineSource(MxSet::Active, MxKey::Level) == MxBaselineSource::OwnerBoot);
        assert(m.cellState(MxSet::Active, MxKey::Level) == MxCellState::NoRequest);
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        assert(m.cellState(MxSet::Active, MxKey::Level) == MxCellState::KnownNeedsWrite);
        assert(!m.observeBaseline(MxSet::Active, MxKey::Level, 385U,
                                  MxBaselineSource::OwnerReconciled));
        assert(m.cellState(MxSet::Active, MxKey::Level) == MxCellState::UnknownBaseline);
        assert(!m.observeBaseline(MxSet::Active, MxKey::Level, 64U,
                                  MxBaselineSource::SoftwareCache));
        assert(m.cellState(MxSet::Active, MxKey::Level) == MxCellState::UnknownBaseline);
        assert(t.submit_attempts == 0U && t.writes.empty());
    }

    // A multi-key transaction must not partially submit a known key when a
    // peer key baseline is unknown.  Once both baselines are valid, requests
    // are emitted one at a time in deterministic order.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 128U,
                                   MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 192U));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable, 1U));
        assert(m.cellState(MxSet::Active, MxKey::Level) == MxCellState::KnownNeedsWrite);
        assert(m.cellState(MxSet::Active, MxKey::Enable) == MxCellState::UnknownBaseline);
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Blocked && r.blocker != nullptr &&
               std::strcmp(r.blocker, "baseline-unknown") == 0 &&
               t.submit_attempts == 0U && t.writes.empty());
        assert(m.establishBaseline(MxSet::Active, MxKey::Enable, 0U,
                                   MxBaselineSource::OwnerBoot));
        r = m.step(false, 1U);
        assert(r.status == MxStepStatus::Submitted && r.key == MxKey::Level &&
               r.value == 192U && t.writes.size() == 1U);
        t.queueReply(2U);
        assert(m.step(false, 2U).status == MxStepStatus::Acked);
        r = m.step(false, 3U);
        assert(r.status == MxStepStatus::Submitted && r.key == MxKey::Enable &&
               r.value == 1U && r.message_id == 3U && t.writes.size() == 2U);
    }

    // Invalid level/swen observations block withdrawal rather than becoming a
    // 0/2 target.  The last acknowledged value stays recorded as applied.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U,
                                   MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 384U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U);
        assert(m.step(false, 1U).status == MxStepStatus::Acked);
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        assert(!m.observeBaseline(MxSet::Active, MxKey::Level, 385U,
                                  MxBaselineSource::OwnerReconciled));
        MxStepResult r = m.step(false, 2U);
        assert(r.status == MxStepStatus::Blocked && r.blocker != nullptr &&
               std::strcmp(r.blocker, "baseline-unknown") == 0 && t.writes.size() == 1U);
    }
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Enable, 0U,
                                   MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable, 1U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U);
        assert(m.step(false, 1U).status == MxStepStatus::Acked);
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable));
        assert(!m.observeBaseline(MxSet::Active, MxKey::Enable, 2U,
                                  MxBaselineSource::OwnerReconciled));
        MxStepResult r = m.step(false, 2U);
        assert(r.status == MxStepStatus::Blocked && r.blocker != nullptr &&
               std::strcmp(r.blocker, "baseline-unknown") == 0 && t.writes.size() == 1U);
    }

    // Existing 384 baseline + GPU 128 in and out: no RPM write in either case.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 384U, MxBaselineSource::OwnerBoot));
        assert(!m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 15U));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Submitted ? false : true);
        assert(r.status == MxStepStatus::NoChange && t.submit_attempts == 0U);
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        r = m.step(false, 10U);
        assert(r.status == MxStepStatus::NoChange && t.submit_attempts == 0U);
        assert(m.submittedCount() == 0U && m.ackCount() == 0U);
    }

    // Known lower baseline: apply then withdraw own demand, with exact
    // restore value and no repeated writes.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 128U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 384U));
        MxStepResult r = m.step(false, 100U);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 2U &&
               r.value == 384U && t.writes.size() == 1U);
        assertRequest(t.writes[0], 2U, MxSet::Active, MxKey::Level, 384U);
        t.queueReply(2U);
        r = m.step(false, 110U);
        assert(r.status == MxStepStatus::Acked && m.currentValue(MxSet::Active, MxKey::Level) == 384U);
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        r = m.step(false, 120U);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 3U &&
               r.value == 128U && t.writes.size() == 2U);
        assertRequest(t.writes[1], 3U, MxSet::Active, MxKey::Level, 128U);
        t.queueReply(3U);
        r = m.step(false, 130U);
        assert(r.status == MxStepStatus::Acked &&
               m.currentValue(MxSet::Active, MxKey::Level) == 128U);
        assert(m.submittedCount() == 2U && m.ackCount() == 2U);
        r = m.step(false, 140U);
        assert(r.status == MxStepStatus::NoChange && t.writes.size() == 2U);
    }

    // Concurrent demand/baseline change while a request is outstanding is not
    // lost: completion commits the matched message, then the next step emits
    // the new maximum and finally restores the new external baseline.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        MxStepResult r = m.step(false, 100U);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 2U);
        assert(m.setDemand(MxClient::Wifi, MxSet::Active, MxKey::Level, 256U));
        assert(m.observeBaseline(MxSet::Active, MxKey::Level, 96U, MxBaselineSource::OwnerReconciled));
        t.queueReply(2U);
        r = m.step(false, 110U);
        assert(r.status == MxStepStatus::Acked && m.currentValue(MxSet::Active, MxKey::Level) == 128U);
        r = m.step(false, 120U);
        assert(r.status == MxStepStatus::Submitted && r.value == 256U && r.message_id == 3U);
        t.queueReply(3U);
        r = m.step(false, 130U);
        assert(r.status == MxStepStatus::Acked);
        assert(m.clearDemand(MxClient::Wifi, MxSet::Active, MxKey::Level));
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        r = m.step(false, 140U);
        assert(r.status == MxStepStatus::Submitted && r.value == 96U && r.message_id == 4U);
        t.queueReply(4U);
        r = m.step(false, 150U);
        assert(r.status == MxStepStatus::Acked);
        assert(t.writes.size() == 3U);
    }

    // Missing baseline blocks all transport writes; once established the
    // same demand may proceed without retrying or guessing a baseline.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 384U));
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Blocked && r.blocker != nullptr &&
               std::strcmp(r.blocker, "baseline-unknown") == 0);
        assert(t.submit_attempts == 0U && m.submittedCount() == 0U);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 128U, MxBaselineSource::OwnerBoot));
        r = m.step(false, 1U);
        assert(r.status == MxStepStatus::Submitted && r.value == 384U);
    }

    // Active/sleep and vlvl/swen are independent cells.  Only the changed cell
    // produces a request, and state bits are carried in the wire packet.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.establishBaseline(MxSet::Sleep, MxKey::Enable, 0U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 100U));
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Submitted && r.set == MxSet::Active &&
               r.key == MxKey::Level && t.writes.size() == 1U);
        t.queueReply(2U);
        assert(m.step(false, 10U).status == MxStepStatus::Acked);
        assert(m.setDemand(MxClient::Gpu, MxSet::Sleep, MxKey::Enable, 1U));
        r = m.step(false, 20U);
        assert(r.status == MxStepStatus::Submitted && r.set == MxSet::Sleep &&
               r.key == MxKey::Enable && r.value == 1U && t.writes.size() == 2U);
        assertRequest(t.writes[1], 3U, MxSet::Sleep, MxKey::Enable, 1U);
        assert(t.writes[1].words[8] == 0x786d7772U && t.writes[1].words[11] == 0x6e657773U);
    }

    // Wrong msg_id or malformed/truncated reply cannot commit the outstanding
    // request.  A later exact matching response still completes it normally.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(99U);
        MxStepResult r = m.step(false, 1U);
        assert(r.status == MxStepStatus::WrongMessageIdIgnored &&
               m.state() == MxState::WaitingAck && m.currentValue(MxSet::Active, MxKey::Level) == 64U);
        t.replies.push_back({kRpmReplyMagic, 16U, kRpmReplyMsgIdType, 4U, 2U});
        r = m.step(false, 2U);
        assert(r.status == MxStepStatus::InvalidReplyIgnored && m.state() == MxState::WaitingAck);
        assert(m.ackCount() == 0U);
        t.queueReply(2U);
        r = m.step(false, 3U);
        assert(r.status == MxStepStatus::Acked && m.ackCount() == 1U);
    }

    // Explicit RPM error rejection is terminal for this manager: no commit and
    // no blind retry or zeroing of the request state.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U, true);
        MxStepResult r = m.step(false, 1U);
        assert(r.status == MxStepStatus::ReplyRejected && m.state() == MxState::Rejected);
        assert(m.currentValue(MxSet::Active, MxKey::Level) == 64U && m.ackCount() == 0U);
        const unsigned writes = static_cast<unsigned>(t.writes.size());
        r = m.step(false, 2U);
        assert(r.status == MxStepStatus::Blocked && t.writes.size() == writes &&
               m.state() == MxState::Rejected);
    }

    // Timeout is not recoverable by an ACK that arrives later; the abandoned
    // message remains unknown and duplicate ACKs after success are ignored.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch, 1U, 1000U);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        assert(m.step(false, 100U).status == MxStepStatus::Submitted);
        t.queueReply(2U);  // arrives after the deadline; not consumed until later
        MxStepResult r = m.step(false, 1100U);
        assert(r.status == MxStepStatus::TimedOut && m.state() == MxState::Unknown);
        r = m.step(false, 1101U);
        assert(r.status == MxStepStatus::LateAckIgnored && r.message_id == 2U &&
               m.state() == MxState::Unknown && m.ackCount() == 0U);
        assert(m.currentValue(MxSet::Active, MxKey::Level) == 64U);
        assert(t.writes.size() == 1U);
    }
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U);
        assert(m.step(false, 1U).status == MxStepStatus::Acked);
        t.queueReply(2U);
        MxStepResult r = m.step(false, 2U);
        assert(r.status == MxStepStatus::DuplicateAckIgnored && m.ackCount() == 1U &&
               m.currentValue(MxSet::Active, MxKey::Level) == 128U);
        assert(t.writes.size() == 1U);
    }

    // Forward submit failure leaves the shared resource unknown and does not
    // retry on later steps.  A reverse/withdraw submit failure likewise does
    // not blindly clear or repeat the request.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        t.fail_next_submit = true;
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Blocked && r.blocker != nullptr &&
               std::strcmp(r.blocker, "request-submit-failed") == 0);
        assert(m.state() == MxState::Unknown && m.submitFailureCount() == 1U &&
               t.writes.empty());
        const unsigned attempts = t.submit_attempts;
        r = m.step(false, 10U);
        assert(r.status == MxStepStatus::Blocked && t.submit_attempts == attempts &&
               m.state() == MxState::Unknown);
    }
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 384U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U);
        assert(m.step(false, 1U).status == MxStepStatus::Acked);
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        t.fail_next_submit = true;
        MxStepResult r = m.step(false, 2U);
        assert(r.status == MxStepStatus::Blocked && m.state() == MxState::Unknown &&
               t.writes.size() == 1U);
        const unsigned attempts = t.submit_attempts;
        r = m.step(false, 3U);
        assert(r.status == MxStepStatus::Blocked && t.submit_attempts == attempts);
    }

    // No submit, poll, or deadline aging occurs while a short CX hold is active.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Submitted && t.submit_attempts == 1U);
        const unsigned rx_before = t.receive_calls;
        r = m.step(true, 50000U);
        assert(r.status == MxStepStatus::Blocked && r.transport_called == false &&
               r.blocker != nullptr && std::strcmp(r.blocker, "cx-hold-active") == 0);
        assert(t.receive_calls == rx_before && t.submit_attempts == 1U &&
               m.state() == MxState::WaitingAck);
        assert(m.step(true, 100000U).status == MxStepStatus::Blocked);
        r = m.step(false, 100000U);
        assert(r.status == MxStepStatus::TimedOut && m.state() == MxState::Unknown);
    }

    // Message IDs stop at 0xffffffff instead of wrapping into vendor 0/1.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch, 0xffffffffU);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 384U));
        MxStepResult r = m.step(false, 0U);
        assert(r.status == MxStepStatus::Submitted && r.message_id == 0xffffffffU);
        assert(m.nextMessageId() == 0U && t.writes[0].words[6] == 0xffffffffU);
        t.queueReply(0xffffffffU);
        assert(m.step(false, 1U).status == MxStepStatus::Acked);
        assert(m.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        r = m.step(false, 2U);
        assert(r.status == MxStepStatus::Blocked &&
               std::strcmp(r.blocker, "wire-message-id-exhausted") == 0);
        assert(t.writes.size() == 1U);
    }

    // Replay-shaped observed W1/X reply (rwmx msg=2 matched, err=0) is parsed
    // with the same exact 20-byte shape; no live RPM path is invoked here.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch, 2U);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U);
        const RpmReply r = parseRpmReply(t.replies.front().data(),
                                         static_cast<uint32_t>(t.replies.front().size()));
        assert(r.status == RpmReplyParseStatus::Ok && r.message_id == 2U &&
               !r.remote_error && std::strcmp(r.error_text, "") == 0);
    }

    // An invalidated baseline blocks restructuring an already applied vote;
    // establishing a new baseline is the only path back to a writable state.
    {
        FakeTransport t;
        RpmSingleReaderChannel ch(&t);
        MxVoteManager m(ch);
        assert(m.establishBaseline(MxSet::Active, MxKey::Level, 64U, MxBaselineSource::OwnerBoot));
        assert(m.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 384U));
        assert(m.step(false, 0U).status == MxStepStatus::Submitted);
        t.queueReply(2U);
        assert(m.step(false, 1U).status == MxStepStatus::Acked);
        assert(m.invalidateBaseline(MxSet::Active, MxKey::Level));
        MxStepResult r = m.step(false, 2U);
        assert(r.status == MxStepStatus::Blocked && r.blocker != nullptr &&
               std::strcmp(r.blocker, "baseline-unknown") == 0 && t.writes.size() == 1U);
    }

    return 0;
}
