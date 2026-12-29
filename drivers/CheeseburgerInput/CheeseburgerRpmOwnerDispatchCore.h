// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.19: pure owner-side RPM raw-RX dispatcher and one RpmTransport facade.
// The mainline RPM owner owns all MMIO/IRQ/ring/tail operations and calls
// ingestRawFrame() with one complete frame. This core never maps memory, never
// creates a second reader and queues only strict CompleteReply payloads.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmRxDispatchCore.h"
#include "CheeseburgerRpmReplyReassemblyCore.h"

namespace cheeseburger_rpm_owner_transport {

using cheeseburger_rpm_rx::RpmRxFrame;
using cheeseburger_rpm_rx::RpmRxFrameKind;
using cheeseburger_rpm_rx::RpmRxReject;
using cheeseburger_rpm_rx::classifyRpmRxFrame;
using cheeseburger_rpm_reassembly::RpmReassemblyAction;
using cheeseburger_rpm_reassembly::RpmReassemblyResult;
using cheeseburger_rpm_mx::RpmReceiveStatus;
using cheeseburger_rpm_mx::RpmTransport;
using cheeseburger_rpm_mx::RpmReply;
using cheeseburger_rpm_mx::RpmReplyParseStatus;

constexpr uint32_t kRpmOwnerReplyCapacityWords = 64u;

enum class RpmOwnerDispatchAction : uint8_t {
    None = 0,
    SendVersionAck,
    SendOpenAck,
    ReplyQueued,
    ChunkNotDelivered,
    OtherControlIgnored,
    DroppedPendingReply,
    ReplyBeforeOpen,
    Rejected,
    ChunkAccepted,
};

struct RpmOwnerDispatchResult {
    RpmOwnerDispatchAction action;
    RpmRxFrame frame;
    uint32_t ack_rcid;
    RpmReassemblyResult reassembly;
};

using RpmRawSubmitFn = bool (*)(void *context, const uint32_t *words,
                                uint32_t word_count);
using RpmOwnerFrameValidator = bool (*)(const uint32_t *words,
                                        uint32_t word_count);

// The MX manager is the only intended caller of this facade.  Refuse a
// syntactically foreign 14-word buffer before it can reach the raw owner.
static inline bool isValidOwnerMxRequest(const uint32_t *words, uint32_t word_count)
{
    if (words == nullptr ||
        word_count != cheeseburger_rpm_mx::kRpmRequestWordCount)
        return false;
    if (words[0] != cheeseburger_rpm_mx::kRpmRequestHeader0 ||
        words[1] != 0u ||
        words[2] != cheeseburger_rpm_mx::kRpmRequestPayloadBytes ||
        words[3] != 0u ||
        words[4] != cheeseburger_rpm_mx::kRpmRequestMagic ||
        words[5] != cheeseburger_rpm_mx::kRpmRequestInnerBytes ||
        !cheeseburger_rpm_v0::isValidWireMessageId(words[6]) ||
        !cheeseburger_rpm_mx::validMxSet(
            static_cast<cheeseburger_rpm_mx::MxSet>(words[7])) ||
        words[8] != cheeseburger_rpm_mx::kMxResourceType ||
        words[9] != cheeseburger_rpm_mx::kMxResourceId ||
        words[10] != 12u || words[12] != 4u)
        return false;
    if (words[11] == cheeseburger_rpm_mx::kMxLevelKey)
        return cheeseburger_rpm_mx::mxValueValid(
            cheeseburger_rpm_mx::MxKey::Level, words[13]);
    if (words[11] == cheeseburger_rpm_mx::kMxEnableKey)
        return cheeseburger_rpm_mx::mxValueValid(
            cheeseburger_rpm_mx::MxKey::Enable, words[13]);
    return false;
}

static inline void buildRpmVersionRequest(uint32_t out[2])
{
    out[0] = cb_smem::rpmHeader(0u, 1u);
    out[1] = 0u;
}

static inline void buildRpmVersionAck(uint32_t out[2])
{
    out[0] = cb_smem::rpmHeader(1u, 1u);
    out[1] = 0u;
}

static inline void buildRpmLocalOpenRequest(uint32_t out[6])
{
    out[0] = cb_smem::rpmHeader(2u, 1u);
    out[1] = 13u;
    out[2] = 0x5f6d7072u;  // rpm_
    out[3] = 0x75716572u;  // requ
    out[4] = 0x73747365u;  // ests
    out[5] = 0u;
}

static inline void buildRpmOpenAck(uint32_t rcid, uint32_t out[2])
{
    out[0] = cb_smem::rpmHeader(4u, rcid);
    out[1] = 0u;
}

class RpmOwnerDispatchTransport final : public RpmTransport {
public:
    explicit RpmOwnerDispatchTransport(RpmRawSubmitFn raw_submit = nullptr,
                                       void *context = nullptr,
                                       bool enable_reassembly = false)
        : raw_submit_(raw_submit), context_(context),
          reassembly_enabled_(enable_reassembly)
    {
    }

    void reset()
    {
        version_request_sent_ = false;
        peer_version_requested_ = false;
        versioned_ = false;
        version_ack_sent_ = false;
        local_open_sent_ = false;
        remote_open_ = false;
        remote_rcid_ = 0u;
        open_ack_sent_ = false;
        own_open_acknowledged_ = false;
        open_ready_ = false;
        quarantined_ = false;
        submit_calls_ = 0u;
        submitted_requests_ = 0u;
        receive_calls_ = 0u;
        replies_consumed_ = 0u;
        chunks_seen_ = 0u;
        other_control_seen_ = 0u;
        replies_before_open_ = 0u;
        dropped_pending_replies_ = 0u;
        reply_pending_ = false;
        reply_word_count_ = 0u;
        memset(reply_words_, 0, sizeof(reply_words_));
        reassembler_.reset();
    }
    RpmOwnerDispatchTransport(const RpmOwnerDispatchTransport &) = delete;
    RpmOwnerDispatchTransport &operator=(const RpmOwnerDispatchTransport &) = delete;

    void markVersionRequestSent()
    {
        if (quarantined_) return;
        version_request_sent_ = true;
        updateReady();
    }

    bool markVersionAckSent(bool sent)
    {
        if (quarantined_) return false;
        if (!sent) {
            quarantine();
            return false;
        }
        if (!peer_version_requested_) return false;
        version_ack_sent_ = true;
        updateReady();
        return true;
    }

    bool markLocalOpenSent()
    {
        if (quarantined_ || !versioned_ || !remote_open_) return false;
        local_open_sent_ = true;
        updateReady();
        return true;
    }

    bool markOpenAckSent(bool sent)
    {
        if (quarantined_) return false;
        if (!sent) {
            quarantine();
            return false;
        }
        if (!remote_open_ || remote_rcid_ == 0u) return false;
        open_ack_sent_ = true;
        updateReady();
        return true;
    }

    // Process one complete raw frame supplied by the single mainline owner.
    // Tail commit and ACK transmission remain outside this pure core.
    RpmOwnerDispatchResult ingestRawFrame(const uint32_t *words, uint32_t word_count)
    {
        RpmOwnerDispatchResult result = {};
        result.frame = classifyRpmRxFrame(words, word_count);
        if (quarantined_) {
            result.action = RpmOwnerDispatchAction::Rejected;
            return result;
        }
        if (result.frame.kind == RpmRxFrameKind::Invalid) {
            quarantine();
            result.action = RpmOwnerDispatchAction::Rejected;
            return result;
        }

        switch (result.frame.kind) {
        case RpmRxFrameKind::VersionRequest:
            peer_version_requested_ = true;
            versioned_ = true;
            if (!version_ack_sent_)
                result.action = RpmOwnerDispatchAction::SendVersionAck;
            updateReady();
            return result;

        case RpmRxFrameKind::VersionAck:
            if (!version_request_sent_) {
                quarantine();
                result.action = RpmOwnerDispatchAction::Rejected;
                return result;
            }
            versioned_ = true;
            updateReady();
            return result;

        case RpmRxFrameKind::OpenRequest:
            if (result.frame.p1 == 0u ||
                (remote_open_ && remote_rcid_ != result.frame.p1)) {
                quarantine();
                result.action = RpmOwnerDispatchAction::Rejected;
                return result;
            }
            remote_open_ = true;
            remote_rcid_ = result.frame.p1;
            result.ack_rcid = remote_rcid_;
            if (!open_ack_sent_)
                result.action = RpmOwnerDispatchAction::SendOpenAck;
            updateReady();
            return result;

        case RpmRxFrameKind::OpenAck:
            if (!local_open_sent_) {
                // An ACK for a previous owner generation cannot complete the
                // new generation before its own local OPEN was sent.
                quarantine();
                result.action = RpmOwnerDispatchAction::Rejected;
                return result;
            }
            own_open_acknowledged_ = true;
            updateReady();
            return result;

        case RpmRxFrameKind::DataChunk:
            ++chunks_seen_;
            if (!reassembly_enabled_) {
                // A2b.19 compatibility mode: a non-final chunk never appears to
                // MxVoteManager as a complete reply.
                result.action = RpmOwnerDispatchAction::ChunkNotDelivered;
                return result;
            }
            if (!open_ready_) {
                quarantine();
                result.action = RpmOwnerDispatchAction::Rejected;
                return result;
            }
            result.reassembly = reassembler_.ingestFrame(
                result.frame, words, word_count, remote_rcid_);
            if (result.reassembly.action == RpmReassemblyAction::NeedMore) {
                result.action = RpmOwnerDispatchAction::ChunkAccepted;
                return result;
            }
            if (result.reassembly.action == RpmReassemblyAction::Complete) {
                return queueReplyPayload(result.reassembly.payload_words,
                                         result.reassembly.payload_word_count,
                                         result);
            }
            quarantine();
            result.action = RpmOwnerDispatchAction::Rejected;
            return result;

        case RpmRxFrameKind::OtherControl:
            ++other_control_seen_;
            result.action = RpmOwnerDispatchAction::OtherControlIgnored;
            return result;

        case RpmRxFrameKind::CompleteReply:
            if (reassembly_enabled_ &&
                (reassembler_.active() ||
                 result.frame.p1 != remote_rcid_)) {
                quarantine();
                result.action = RpmOwnerDispatchAction::Rejected;
                return result;
            }
            return queueReplyPayload(
                words + result.frame.payload_word_offset,
                result.frame.payload_word_count, result);

        default:
            quarantine();
            result.action = RpmOwnerDispatchAction::Rejected;
            return result;
        }
    }

    // RpmTransport: this remains the MX-only production path.
    bool submit(const uint32_t *words, uint32_t word_count) override
    {
        ++submit_calls_;
        if (!isValidOwnerMxRequest(words, word_count))
            return false;
        return submitValidated(words, word_count, &isValidOwnerMxRequest);
    }

    // Explicit policy boundary for an offline/host client.  The caller must
    // supply the validator; no global switch changes the MX-only submit path
    // above.  The same open/quarantine/mailbox/raw-owner checks still apply.
    bool submitWithValidator(const uint32_t *words, uint32_t word_count,
                             RpmOwnerFrameValidator validator)
    {
        ++submit_calls_;
        return submitValidated(words, word_count, validator);
    }

    // RpmTransport: only an owner-ingested, strict CompleteReply is visible.
    RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                             uint32_t *word_count) override
    {
        ++receive_calls_;
        if (words == nullptr || word_count == nullptr || capacity_words == 0u)
            return RpmReceiveStatus::TransportError;
        *word_count = 0u;
        if (!reply_pending_) return RpmReceiveStatus::NoFrame;
        if (reply_word_count_ > capacity_words) return RpmReceiveStatus::TransportError;
        memcpy(words, reply_words_, reply_word_count_ * sizeof(uint32_t));
        *word_count = reply_word_count_;
        reply_pending_ = false;
        ++replies_consumed_;
        return RpmReceiveStatus::Frame;
    }

    bool openReady() const { return open_ready_; }
    bool versioned() const { return versioned_; }
    bool remoteOpen() const { return remote_open_; }
    bool localOpenSent() const { return local_open_sent_; }
    bool ownOpenAcknowledged() const { return own_open_acknowledged_; }
    bool quarantined() const { return quarantined_; }
    bool reassemblyEnabled() const { return reassembly_enabled_; }
    bool reassemblyActive() const { return !quarantined_ && reassembler_.active(); }
    bool reassemblyQuarantined() const { return quarantined_ || reassembler_.quarantined(); }
    bool replyPending() const { return reply_pending_; }
    uint32_t remoteRcid() const { return remote_rcid_; }
    uint32_t submitCalls() const { return submit_calls_; }
    uint32_t submittedRequests() const { return submitted_requests_; }
    uint32_t receiveCalls() const { return receive_calls_; }
    uint32_t repliesConsumed() const { return replies_consumed_; }
    uint32_t chunksSeen() const { return chunks_seen_; }
    uint32_t otherControlSeen() const { return other_control_seen_; }
    uint32_t repliesBeforeOpen() const { return replies_before_open_; }
    uint32_t droppedPendingReplies() const { return dropped_pending_replies_; }

private:
    bool submitValidated(const uint32_t *words, uint32_t word_count,
                         RpmOwnerFrameValidator validator)
    {
        if (validator == nullptr || !validator(words, word_count) ||
            raw_submit_ == nullptr || !open_ready_ || quarantined_ || reply_pending_ ||
            (reassembly_enabled_ && reassembler_.active()))
            return false;
        if (!raw_submit_(context_, words, word_count)) return false;
        ++submitted_requests_;
        return true;
    }

    RpmOwnerDispatchResult queueReplyPayload(const uint32_t *payload,
                                             uint32_t word_count,
                                             RpmOwnerDispatchResult result)
    {
        if (!open_ready_) {
            ++replies_before_open_;
            result.action = RpmOwnerDispatchAction::ReplyBeforeOpen;
            return result;
        }
        if (reply_pending_) {
            ++dropped_pending_replies_;
            result.action = RpmOwnerDispatchAction::DroppedPendingReply;
            return result;
        }
        if (payload == nullptr || word_count == 0u ||
            word_count > kRpmOwnerReplyCapacityWords) {
            quarantine();
            result.action = RpmOwnerDispatchAction::Rejected;
            return result;
        }
        memcpy(reply_words_, payload, word_count * sizeof(uint32_t));
        reply_word_count_ = word_count;
        reply_pending_ = true;
        result.action = RpmOwnerDispatchAction::ReplyQueued;
        return result;
    }

    void updateReady()
    {
        if (quarantined_) {
            open_ready_ = false;
            return;
        }
        open_ready_ = version_request_sent_ && versioned_ &&
                      remote_open_ && remote_rcid_ != 0u &&
                      local_open_sent_ && own_open_acknowledged_ &&
                      open_ack_sent_ &&
                      (!peer_version_requested_ || version_ack_sent_);
    }

    void quarantine()
    {
        quarantined_ = true;
        open_ready_ = false;
        reply_pending_ = false;
    }

    RpmRawSubmitFn raw_submit_;
    void *context_;
    bool reassembly_enabled_;
    cheeseburger_rpm_reassembly::RpmReplyReassembler reassembler_;

    bool version_request_sent_ = false;
    bool peer_version_requested_ = false;
    bool versioned_ = false;
    bool version_ack_sent_ = false;
    bool local_open_sent_ = false;
    bool remote_open_ = false;
    uint32_t remote_rcid_ = 0u;
    bool open_ack_sent_ = false;
    bool own_open_acknowledged_ = false;
    bool open_ready_ = false;
    bool quarantined_ = false;

    uint32_t submit_calls_ = 0u;
    uint32_t submitted_requests_ = 0u;
    uint32_t receive_calls_ = 0u;
    uint32_t replies_consumed_ = 0u;
    uint32_t chunks_seen_ = 0u;
    uint32_t other_control_seen_ = 0u;
    uint32_t replies_before_open_ = 0u;
    uint32_t dropped_pending_replies_ = 0u;
    bool reply_pending_ = false;
    uint32_t reply_words_[kRpmOwnerReplyCapacityWords] = {};
    uint32_t reply_word_count_ = 0u;
};

}  // namespace cheeseburger_rpm_owner_transport
