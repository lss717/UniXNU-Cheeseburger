// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.21: single-owner RPM ring session.  It binds the pure ring boundary
// to the A2b.18 RX classifier, A2b.19 owner transport and A2b.20 reply
// reassembler.  Software/hardware callers inject one RpmRingOps; no second
// reader or direct MMIO path exists in this core.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmOwnerDispatchCore.h"
#include "CheeseburgerRpmReplyReassemblyCore.h"
#include "CheeseburgerRpmRingCore.h"
#include "CheeseburgerRpmRxDispatchCore.h"

namespace cheeseburger_rpm_owner_session {

using cheeseburger_rpm_mx::RpmReceiveStatus;
using cheeseburger_rpm_mx::RpmTransport;
using cheeseburger_rpm_owner_transport::RpmOwnerDispatchAction;
using cheeseburger_rpm_owner_transport::RpmOwnerDispatchResult;
using cheeseburger_rpm_owner_transport::RpmOwnerDispatchTransport;
using cheeseburger_rpm_owner_transport::RpmRawSubmitFn;
using cheeseburger_rpm_reassembly::RpmReassemblyAction;
using cheeseburger_rpm_ring::RpmFrameReadStatus;
using cheeseburger_rpm_ring::RpmQueueState;
using cheeseburger_rpm_ring::RpmRingFrame;
using cheeseburger_rpm_ring::RpmRingOps;
using cheeseburger_rpm_ring::RpmRxCommitResult;
using cheeseburger_rpm_ring::RpmTxReason;
using cheeseburger_rpm_ring::RpmTxResult;
using cheeseburger_rpm_rx::RpmRxFrame;

enum class RpmSessionPollStatus : uint8_t {
    NoFrame = 0,
    Committed,
    MailboxBusy,
    RingChanged,
    InvalidFrame,
    NotOpen,
    Rejected,
    AckFailed,
    CommitUnknown,
    Stopped,
};

static inline const char *rpmSessionPollStatusName(RpmSessionPollStatus status)
{
    switch (status) {
    case RpmSessionPollStatus::NoFrame: return "no-frame";
    case RpmSessionPollStatus::Committed: return "committed";
    case RpmSessionPollStatus::MailboxBusy: return "mailbox-busy";
    case RpmSessionPollStatus::RingChanged: return "ring-changed";
    case RpmSessionPollStatus::InvalidFrame: return "invalid-frame";
    case RpmSessionPollStatus::NotOpen: return "not-open";
    case RpmSessionPollStatus::Rejected: return "rejected";
    case RpmSessionPollStatus::AckFailed: return "ack-failed";
    case RpmSessionPollStatus::CommitUnknown: return "commit-unknown";
    case RpmSessionPollStatus::Stopped: return "stopped";
    default: return "invalid";
    }
}

struct RpmSessionPollResult {
    RpmSessionPollStatus status;
    RpmFrameReadStatus read_status;
    RpmTxResult ack_tx;
    RpmRxCommitResult commit;
    bool has_ack;
    bool ack_marked_sent;
    bool reply_queued;
    bool frame_committed;
    bool needs_drain;
};

class RpmOwnerSessionCore {
public:
    RpmOwnerSessionCore()
        : dispatch_(&RpmOwnerSessionCore::rawSubmit, this, true)
    {
    }

    RpmOwnerSessionCore(const RpmOwnerSessionCore &) = delete;
    RpmOwnerSessionCore &operator=(const RpmOwnerSessionCore &) = delete;

    // Bind the currently mapped ring.  Re-binding the same logical layout to a
    // new virtual mapping does not reset protocol ownership state.
    bool bind(const RpmRingOps &ops, const cb_smem::RpmLayout &layout)
    {
        ops_ = ops;
        layout_ = layout;
        has_io_ = cheeseburger_rpm_ring::validOps(ops) &&
                  cb_smem::rpmPvt1(layout);
        return has_io_;
    }

    // Production handoff is explicitly opt-in.  W1 diagnostics use sendFrame()
    // and pollOne() directly but still get the same ring and RX state machine.
    void enableProduction(bool enabled) { production_enabled_ = enabled; }
    bool productionEnabled() const { return production_enabled_; }

    RpmTransport *productionTransport()
    {
        if (!production_enabled_ || !has_io_ || faulted_) return nullptr;
        return &dispatch_;
    }

    void markVersionRequestSent()
    {
        if (has_io_) dispatch_.markVersionRequestSent();
    }

    bool markLocalOpenSent()
    {
        if (!has_io_ || faulted_) return false;
        return dispatch_.markLocalOpenSent();
    }

    RpmTxResult sendFrame(const uint32_t *words, uint32_t bytes,
                          uint32_t empty_at =
                              cheeseburger_rpm_ring::kRpmAnyEmptyOffset)
    {
        RpmTxResult result = {};
        if (!has_io_ || faulted_) {
            result.reason = RpmTxReason::Stopped;
            return result;
        }
        result = cheeseburger_rpm_ring::appendTxFrame(
            ops_, layout_, words, bytes, empty_at);
        last_tx_ = result;
        if (result.publish_unknown ||
            result.reason == RpmTxReason::PublishedIrqFailed) {
            faulted_ = true;
        }
        return result;
    }

    // Consume at most one whole RX frame.  The frame is copied before any
    // dispatch action; RX tail is committed exactly once only after the
    // mailbox/ACK outcome is known.  A busy mailbox leaves the frame in place.
    RpmSessionPollResult pollOne()
    {
        RpmSessionPollResult out = {};
        out.status = RpmSessionPollStatus::Stopped;
        out.read_status = RpmFrameReadStatus::NoFrame;
        if (!has_io_ || faulted_) return out;
        if (dispatch_.quarantined()) {
            faulted_ = true;
            out.status = RpmSessionPollStatus::Stopped;
            return out;
        }

        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops_, layout_);
        if (!q.stable) {
            out.status = RpmSessionPollStatus::RingChanged;
            return out;
        }
        if (!q.rx_valid || !q.tx_valid) {
            faulted_ = true;
            out.status = RpmSessionPollStatus::InvalidFrame;
            return out;
        }
        if (q.rx_pending < 8u) {
            out.status = RpmSessionPollStatus::NoFrame;
            return out;
        }

        RpmRingFrame raw = {};
        out.read_status = cheeseburger_rpm_ring::readFrameAt(
            ops_, layout_, q.rx.tail, q.rx_pending, raw);
        if (out.read_status == RpmFrameReadStatus::NoFrame) {
            out.status = RpmSessionPollStatus::NoFrame;
            return out;
        }
        if (out.read_status != RpmFrameReadStatus::Ok) {
            faulted_ = true;
            out.status = RpmSessionPollStatus::InvalidFrame;
            return out;
        }
        last_frame_ = raw;
        last_classified_ = cheeseburger_rpm_rx::classifyRpmRxFrame(
            raw.words, raw.word_count);
        last_dispatch_ = {};

        if ((last_classified_.kind ==
                 cheeseburger_rpm_rx::RpmRxFrameKind::DataChunk ||
             last_classified_.kind ==
                 cheeseburger_rpm_rx::RpmRxFrameKind::CompleteReply) &&
            dispatch_.replyPending()) {
            out.status = RpmSessionPollStatus::MailboxBusy;
            out.needs_drain = true;
            return out;
        }

        const bool otherOpen =
            last_classified_.kind ==
                cheeseburger_rpm_rx::RpmRxFrameKind::Invalid &&
            last_classified_.reject ==
                cheeseburger_rpm_rx::RpmRxReject::OpenNameMismatch &&
            last_classified_.cmd == 2u;
        if (otherOpen) {
            // The single GLINK edge carries open requests for other channels
            // (the observed W1 log includes glink_ssr).  They are unrelated
            // traffic, not a malformed RPM frame: consume once without
            // touching the RPM handshake state.
            last_dispatch_.frame = last_classified_;
            last_dispatch_.action =
                RpmOwnerDispatchAction::OtherControlIgnored;
        } else {
            last_dispatch_ = dispatch_.ingestRawFrame(raw.words, raw.word_count);
        }
        const RpmOwnerDispatchAction action = last_dispatch_.action;
        if (action == RpmOwnerDispatchAction::DroppedPendingReply) {
            out.status = RpmSessionPollStatus::MailboxBusy;
            out.needs_drain = true;
            return out;
        }
        if (action == RpmOwnerDispatchAction::ReplyBeforeOpen) {
            faulted_ = true;
            out.status = RpmSessionPollStatus::NotOpen;
            return out;
        }
        if (action == RpmOwnerDispatchAction::Rejected ||
            action == RpmOwnerDispatchAction::ChunkNotDelivered) {
            faulted_ = true;
            out.status = RpmSessionPollStatus::Rejected;
            return out;
        }

        bool ack_failed = false;
        if (action == RpmOwnerDispatchAction::SendVersionAck ||
            action == RpmOwnerDispatchAction::SendOpenAck) {
            uint32_t ack[2] = {};
            if (action == RpmOwnerDispatchAction::SendVersionAck)
                cheeseburger_rpm_owner_transport::buildRpmVersionAck(ack);
            else
                cheeseburger_rpm_owner_transport::buildRpmOpenAck(
                    last_dispatch_.ack_rcid, ack);
            out.has_ack = true;
            out.ack_tx = sendFrame(ack, sizeof(ack));
            const bool reported_sent =
                out.ack_tx.reason == RpmTxReason::Published;
            const bool marked = action == RpmOwnerDispatchAction::SendVersionAck
                ? dispatch_.markVersionAckSent(reported_sent)
                : dispatch_.markOpenAckSent(reported_sent);
            out.ack_marked_sent = reported_sent && marked;
            ack_failed = !out.ack_marked_sent;
            if (ack_failed) faulted_ = true;
        }

        const bool attempt_commit =
            !ack_failed ||
            cheeseburger_rpm_ring::txHeadPossiblyPublished(out.ack_tx);
        if (attempt_commit) {
            out.commit = cheeseburger_rpm_ring::commitRxTail(
                ops_, layout_, q.rx.tail, raw.bytes);
            if (out.commit.status == cheeseburger_rpm_ring::RpmRxCommitStatus::Committed) {
                out.frame_committed = true;
            } else {
                faulted_ = true;
                out.status = RpmSessionPollStatus::CommitUnknown;
                out.reply_queued =
                    action == RpmOwnerDispatchAction::ReplyQueued;
                return out;
            }
        }

        out.reply_queued = action == RpmOwnerDispatchAction::ReplyQueued;
        if (ack_failed) {
            out.status = RpmSessionPollStatus::AckFailed;
            return out;
        }
        out.status = RpmSessionPollStatus::Committed;
        return out;
    }

    // Drain one strict complete reply from the A2b.19 mailbox.  W1 diagnostics
    // and a future mainline owner both use this same receive path.
    RpmReceiveStatus receiveReply(uint32_t *words, uint32_t capacity_words,
                                  uint32_t *word_count)
    {
        return dispatch_.receive(words, capacity_words, word_count);
    }

    bool openReady() const { return dispatch_.openReady(); }
    bool replyPending() const { return dispatch_.replyPending(); }
    bool reassemblyActive() const { return dispatch_.reassemblyActive(); }
    bool quarantined() const { return dispatch_.quarantined(); }
    bool faulted() const { return faulted_; }
    bool hasIo() const { return has_io_; }
    uint32_t remoteRcid() const { return dispatch_.remoteRcid(); }
    uint32_t rxAvailable() const
    {
        if (!has_io_) return 0u;
        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops_, layout_);
        return q.rx_valid ? q.rx_pending : 0u;
    }
    const RpmRingFrame &lastFrame() const { return last_frame_; }
    const RpmRxFrame &lastClassified() const { return last_classified_; }
    const RpmOwnerDispatchResult &lastDispatch() const { return last_dispatch_; }

private:
    static bool rawSubmit(void *context, const uint32_t *words,
                          uint32_t word_count)
    {
        RpmOwnerSessionCore *self =
            static_cast<RpmOwnerSessionCore *>(context);
        if (self == nullptr || !self->production_enabled_ ||
            !self->has_io_ || self->faulted_)
            return false;
        if (words == nullptr || word_count == 0u ||
            word_count > 0xffffffffu / 4u)
            return false;
        const RpmTxResult tx = self->sendFrame(words, word_count * 4u);
        return tx.reason == RpmTxReason::Published;
    }

    RpmRingOps ops_ = {};
    cb_smem::RpmLayout layout_ = {};
    RpmOwnerDispatchTransport dispatch_;
    bool has_io_ = false;
    bool production_enabled_ = false;
    bool faulted_ = false;
    RpmRingFrame last_frame_ = {};
    RpmRxFrame last_classified_ = {};
    RpmOwnerDispatchResult last_dispatch_ = {};
    RpmTxResult last_tx_ = {};
};

}  // namespace cheeseburger_rpm_owner_session