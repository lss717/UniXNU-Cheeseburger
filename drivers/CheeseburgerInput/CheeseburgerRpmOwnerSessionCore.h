// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.21/A2b.22: single-owner RPM ring session.  It binds the pure ring boundary
// to the A2b.18 RX classifier, A2b.19 owner transport and A2b.20 reply
// reassembler.  Software/hardware callers inject one RpmRingOps; no second
// reader or direct MMIO path exists in this core.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmOwnerDispatchCore.h"
#include "CheeseburgerRpmV0Core.h"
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
using cheeseburger_rpm_owner_transport::RpmOwnerFrameValidator;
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

enum class RpmSessionRole : uint8_t {
    None = 0,
    W1Diagnostic,
    ProductionHandshake,
    Production,
};

static inline const char *rpmSessionRoleName(RpmSessionRole role)
{
    switch (role) {
    case RpmSessionRole::None: return "none";
    case RpmSessionRole::W1Diagnostic: return "w1-diagnostic";
    case RpmSessionRole::ProductionHandshake: return "production-handshake";
    case RpmSessionRole::Production: return "production";
    default: return "invalid";
    }
}

enum class RpmGenerationBlocker : uint8_t {
    None = 0,
    W1Selected,
    Quarantined,
    ReplyPending,
    ReassemblyActive,
    UnresolvedRequest,
    PublishUnknown,
    IrqFailed,
    Faulted,
    QueueUnchecked,
    QueueInvalid,
    QueueNonEmpty,
};

static inline const char *rpmGenerationBlockerName(RpmGenerationBlocker blocker)
{
    switch (blocker) {
    case RpmGenerationBlocker::None: return "none";
    case RpmGenerationBlocker::W1Selected: return "w1-selected";
    case RpmGenerationBlocker::Quarantined: return "quarantined";
    case RpmGenerationBlocker::ReplyPending: return "reply-pending";
    case RpmGenerationBlocker::ReassemblyActive: return "reassembly-active";
    case RpmGenerationBlocker::UnresolvedRequest: return "unresolved-request";
    case RpmGenerationBlocker::PublishUnknown: return "publish-unknown";
    case RpmGenerationBlocker::IrqFailed: return "irq-failed";
    case RpmGenerationBlocker::Faulted: return "faulted";
    case RpmGenerationBlocker::QueueUnchecked: return "queue-unchecked";
    case RpmGenerationBlocker::QueueInvalid: return "queue-invalid";
    case RpmGenerationBlocker::QueueNonEmpty: return "queue-nonempty";
    default: return "invalid";
    }
}

class RpmOwnerSessionCore;

// A generation/binding-scoped view of the one session transport.  It is
// deliberately copyable as a small value, but every submit/receive rechecks
// the session owner generation and the current mapping binding epoch.
class RpmTransportLease final : public RpmTransport {
public:
    RpmTransportLease() = default;

    bool valid() const;
    explicit operator bool() const { return valid(); }
    bool submit(const uint32_t *words, uint32_t word_count) override;
    bool submitWithValidator(const uint32_t *words, uint32_t word_count,
                             RpmOwnerFrameValidator validator);
    RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                             uint32_t *word_count) override;

private:
    friend class RpmOwnerSessionCore;
    RpmTransportLease(RpmOwnerSessionCore *session, uint32_t owner_generation,
                      uint32_t binding_epoch)
        : session_(session), owner_generation_(owner_generation),
          binding_epoch_(binding_epoch)
    {
    }

    RpmOwnerSessionCore *session_ = nullptr;
    uint32_t owner_generation_ = 0u;
    uint32_t binding_epoch_ = 0u;
};
class RpmOwnerSessionCore {
public:
    RpmOwnerSessionCore()
        : dispatch_(&RpmOwnerSessionCore::rawSubmit, this, true)
    {
    }

    RpmOwnerSessionCore(const RpmOwnerSessionCore &) = delete;
    RpmOwnerSessionCore &operator=(const RpmOwnerSessionCore &) = delete;

    // Bind a temporary mapping for the W1 diagnostic role.  A second bind
    // while bound is rejected as re-entry; an early return must call unbind()
    // before releasing the mapping.  Unbind/rebind of the same logical layout
    // preserves protocol state but advances binding_epoch_, invalidating old
    // transport leases.
    bool bind(const RpmRingOps &ops, const cb_smem::RpmLayout &layout)
    {
        if (!cheeseburger_rpm_ring::validOps(ops) || !cb_smem::rpmPvt1(layout) ||
            has_io_ || production_enabled_ || isProductionRole(role_))
            return false;
        if (has_last_layout_ && !sameLayout(layout, last_layout_)) return false;
        if (role_ == RpmSessionRole::None) role_ = RpmSessionRole::W1Diagnostic;
        if (role_ != RpmSessionRole::W1Diagnostic) return false;
        w1_selected_ = true;
        has_last_layout_ = true;
        last_layout_ = layout;
        ops_ = ops;
        layout_ = layout;
        has_io_ = true;
        generation_clean_ = false;
        queue_snapshot_present_ = false;
        ++binding_epoch_;
        return true;
    }

    // Kernel-local exclusion for every existing ring access entry.  This is
    // intentionally not global firmware handoff evidence: it only prevents a
    // second XNU caller from entering the same owner object while a mapping or
    // diagnostic operation is live.  Nested bind() calls by the current
    // claimant remain possible because the claim belongs to the same owner.
    bool claimExclusiveAccess()
    {
        ++access_claim_attempts_;
        if (local_access_claimed_) {
            ++access_claim_conflicts_;
            return false;
        }
        local_access_claimed_ = true;
        ++access_claim_serial_;
        // A successful new claim proves that no earlier facade still owns the
        // session.  Drop only their unused reservation quota; published
        // ledger entries and the monotonic wire-id floor remain untouched.
        (void)wire_ledger_.releaseReservationsFromOlderClaims(
            access_claim_serial_);
        return true;
    }

    bool releaseExclusiveAccess()
    {
        if (!local_access_claimed_) return false;
        local_access_claimed_ = false;
        return true;
    }

    // No-I/O invalidation for an owner whose credential was revoked while a
    // binding was still live.  It succeeds only for the exact owner/binding
    // identity and drops the ops/layout pointers without reading or writing
    // any queue or register.  The session is left faulted so a later owner
    // cannot treat the dirty binding as a clean generation.
    bool invalidateBindingWithoutIo(uint32_t expected_owner_generation,
                                    uint32_t expected_binding_epoch,
                                    uint32_t expected_claim_serial)
    {
        if (!has_io_ || !local_access_claimed_ ||
            owner_generation_ != expected_owner_generation ||
            binding_epoch_ != expected_binding_epoch ||
            access_claim_serial_ != expected_claim_serial)
            return false;
        clearGenerationProtocol();
        ops_ = {};
        layout_ = {};
        has_io_ = false;
        generation_clean_ = false;
        faulted_ = true;
        production_enabled_ = false;
        resource_submit_enabled_ = false;
        role_ = RpmSessionRole::None;
        local_access_claimed_ = false;
        ++binding_epoch_;
        ++owner_generation_;
        return true;
    }

    bool exclusiveAccessClaimed() const { return local_access_claimed_; }
    uint32_t accessClaimAttempts() const { return access_claim_attempts_; }
    uint32_t accessClaimConflicts() const { return access_claim_conflicts_; }
    uint32_t accessClaimSerial() const { return access_claim_serial_; }

    // Explicit production ownership is mutually exclusive with the W1
    // diagnostic role and is disabled by default.  The handshake-only role
    // uses the same bound RX/TX engine but has no resource-submit lease and
    // accepts only VERSION/OPEN control frames in either direction.
    bool enableProduction(bool enabled)
    {
        return setProductionMode(enabled, false);
    }

    bool enableProductionHandshakeOnly(bool enabled)
    {
        return setProductionMode(enabled, true);
    }

    bool bindProduction(const RpmRingOps &ops, const cb_smem::RpmLayout &layout)
    {
        if (!production_enabled_ || !isProductionRole(role_) ||
            w1_selected_ || has_io_ ||
            !cheeseburger_rpm_ring::validOps(ops) || !cb_smem::rpmPvt1(layout))
            return false;
        if (has_last_layout_ && !sameLayout(layout, last_layout_)) return false;
        has_last_layout_ = true;
        last_layout_ = layout;
        ops_ = ops;
        layout_ = layout;
        has_io_ = true;
        generation_clean_ = false;
        queue_snapshot_present_ = false;
        ++binding_epoch_;
        return true;
    }

    // Unbind before the owner releases the mapped memory.  Protocol state is
    // retained for a same-ring temporary remap, but every old lease becomes
    // invalid because binding_epoch_ advances immediately.
    void unbind()
    {
        if (!has_io_) return;
        // Capture the ring state while the mapping is still live.  A
        // temporary same-role remap preserves protocol state; a future true
        // generation handoff must see this snapshot and reject a non-empty
        // or unstable queue instead of guessing after the mapping is gone.
        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops_, layout_);
        queue_snapshot_present_ = true;
        queue_snapshot_valid_ = q.stable && q.tx_valid && q.rx_valid;
        queue_snapshot_empty_ =
            queue_snapshot_valid_ && q.tx_pending == 0u && q.rx_pending == 0u;
        generation_clean_ = false;
        ops_ = {};
        layout_ = {};
        has_io_ = false;
        ++binding_epoch_;
    }

    // A new owner/session starts a new owner generation and resets the
    // protocol state.  It is valid only while unbound.
    bool resetForNewOwner()
    {
        if (has_io_ || local_access_claimed_) return false;
        const RpmGenerationBlocker blocker = generationBlocker(false);
        if (blocker != RpmGenerationBlocker::None) {
            last_transition_blocker_ = blocker;
            faulted_ = true;
            return false;
        }
        ++owner_generation_;
        role_ = RpmSessionRole::None;
        w1_selected_ = false;
        production_enabled_ = false;
        resource_submit_enabled_ = false;
        clearGenerationProtocol();
        return true;
    }

    bool productionEnabled() const
    {
        return production_enabled_ && isProductionRole(role_);
    }

    bool productionHandshakeOnly() const
    {
        return production_enabled_ &&
               role_ == RpmSessionRole::ProductionHandshake;
    }

    bool resourceSubmitEnabled() const
    {
        return production_enabled_ &&
               role_ == RpmSessionRole::Production &&
               resource_submit_enabled_;
    }

    // The one session owns the resource-request wire-id high-water mark.
    // The response carries only msg_id, so reusing an id after release,
    // abandon, binding remap or an entry rebuild would let a late duplicate
    // masquerade as the next transaction.  Callers may choose any valid id
    // at or above the current floor; lower/duplicate ids are refused before
    // the caller reaches the transport.  The allocator is intentionally not
    // reset by clearGenerationProtocol()/resetForNewOwner(): a fresh boot or
    // owner object, not a same-ring reacquire, is the new id namespace.
    bool claimWireMessageId(uint32_t requested)
    {
        if (!resourceSubmitEnabled() || !has_io_ || faulted_)
            return false;
        return wire_ids_.reserveFresh(requested);
    }

    uint32_t nextWireMessageId() const { return wire_ids_.next(); }

    bool canRecordWireTransaction(
        uint32_t reservation_token = 0u,
        const cheeseburger_rpm_v0::RpmV0ReservationBinding &binding = {}) const
    {
        return wire_ledger_.canAdd(reservation_token, binding);
    }

    bool recordWireTransaction(
        const cheeseburger_rpm_v0::RpmV0WireTransaction &txn,
        uint32_t reservation_token = 0u,
        const cheeseburger_rpm_v0::RpmV0ReservationBinding &binding = {})
    {
        if (!resourceSubmitEnabled() || !has_io_ || faulted_)
            return false;
        if (!wire_ledger_.add(txn, reservation_token, binding))
            return false;
        if (txn.wait_mode == cheeseburger_rpm_v0::RpmV0WaitMode::NoWait)
            ++no_wait_unanswered_current_;
        return true;
    }

    bool reserveWireTransactions(
        uint32_t slots, uint32_t other_headroom,
        const cheeseburger_rpm_v0::RpmV0ReservationBinding &binding,
        uint32_t *token_out)
    {
        if (!resourceSubmitEnabled() || !has_io_ || faulted_)
            return false;
        return wire_ledger_.reserve(slots, other_headroom, binding,
                                    token_out);
    }

    bool releaseWireReservation(
        uint32_t token,
        const cheeseburger_rpm_v0::RpmV0ReservationBinding &binding)
    {
        return wire_ledger_.releaseReservation(token, binding);
    }

    uint32_t releaseWireReservationsForOwner(
        const cheeseburger_rpm_v0::RpmV0ReservationBinding &binding)
    {
        return wire_ledger_.releaseReservationsForOwner(binding);
    }

    uint32_t activeWireTransactions() const
    {
        return wire_ledger_.activeCount();
    }

    uint32_t reservedWireSlots() const
    {
        return wire_ledger_.reservedFuture();
    }

    uint32_t availableWireSlots() const
    {
        return wire_ledger_.normalAvailable();
    }

    const cheeseburger_rpm_v0::RpmV0WireLedgerEntry *
    findWireTransaction(uint32_t wire_message_id) const
    {
        return wire_ledger_.find(wire_message_id);
    }

    bool markWireReplySeen(uint32_t wire_message_id)
    {
        cheeseburger_rpm_v0::RpmV0WireLedgerEntry *entry =
            wire_ledger_.find(wire_message_id);
        if (entry == nullptr || entry->reply_seen)
            return false;
        const bool current_generation =
            entry->txn.owner_session == owner_generation_ &&
            entry->txn.owner_generation == binding_epoch_;
        if (entry->txn.wait_mode ==
                cheeseburger_rpm_v0::RpmV0WaitMode::NoWait &&
            current_generation && no_wait_unanswered_current_ != 0u)
            --no_wait_unanswered_current_;
        return wire_ledger_.markReplySeen(wire_message_id);
    }

    bool retireWireTransaction(uint32_t wire_message_id)
    {
        return wire_ledger_.retire(wire_message_id);
    }

    RpmTransportLease productionTransport()
    {
        if (!resourceSubmitEnabled() || !has_io_ || faulted_)
            return {};
        return RpmTransportLease(this, owner_generation_, binding_epoch_);
    }

    bool leaseValid(uint32_t owner_generation, uint32_t binding_epoch) const
    {
        return has_io_ && resourceSubmitEnabled() && !faulted_ &&
               owner_generation == owner_generation_ &&
               binding_epoch == binding_epoch_;
    }

    bool leaseSubmit(uint32_t owner_generation, uint32_t binding_epoch,
                     const uint32_t *words, uint32_t word_count)
    {
        if (!leaseValid(owner_generation, binding_epoch)) return false;
        return dispatch_.submit(words, word_count);
    }

    bool leaseSubmitWithValidator(
        uint32_t owner_generation, uint32_t binding_epoch,
        const uint32_t *words, uint32_t word_count,
        RpmOwnerFrameValidator validator)
    {
        if (!leaseValid(owner_generation, binding_epoch)) return false;
        return dispatch_.submitWithValidator(words, word_count, validator);
    }

    RpmReceiveStatus leaseReceive(uint32_t owner_generation,
                                  uint32_t binding_epoch, uint32_t *words,
                                  uint32_t capacity_words,
                                  uint32_t *word_count)
    {
        if (!leaseValid(owner_generation, binding_epoch)) {
            if (word_count != nullptr) *word_count = 0u;
            return RpmReceiveStatus::TransportError;
        }
        return dispatch_.receive(words, capacity_words, word_count);
    }

    void markVersionRequestSent()
    {
        if (has_io_ && role_ != RpmSessionRole::None)
            dispatch_.markVersionRequestSent();
    }

    bool markLocalOpenSent()
    {
        if (!has_io_ || role_ == RpmSessionRole::None || faulted_) return false;
        return dispatch_.markLocalOpenSent();
    }

    RpmTxResult sendFrame(const uint32_t *words, uint32_t bytes,
                          uint32_t empty_at =
                              cheeseburger_rpm_ring::kRpmAnyEmptyOffset)
    {
        RpmTxResult result = {};
        if (!has_io_ || role_ == RpmSessionRole::None || faulted_) {
            result.reason = RpmTxReason::Stopped;
            return result;
        }
        if (role_ == RpmSessionRole::ProductionHandshake &&
            !handshakeControlFrameAllowed(words, bytes)) {
            // The handshake-only production role is enforced here, below the
            // caller.  A resource/MX frame or any non-control frame cannot
            // reach the injected ring write callback.
            result.reason = RpmTxReason::InvalidArgument;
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
        if (!has_io_ || role_ == RpmSessionRole::None || faulted_) return out;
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

        const bool otherOpen =
            last_classified_.kind ==
                cheeseburger_rpm_rx::RpmRxFrameKind::Invalid &&
            last_classified_.reject ==
                cheeseburger_rpm_rx::RpmRxReject::OpenNameMismatch &&
            last_classified_.cmd == 2u;
        if (role_ == RpmSessionRole::ProductionHandshake && !otherOpen) {
            const bool allowed =
                last_classified_.kind ==
                    cheeseburger_rpm_rx::RpmRxFrameKind::VersionRequest ||
                last_classified_.kind ==
                    cheeseburger_rpm_rx::RpmRxFrameKind::VersionAck ||
                last_classified_.kind ==
                    cheeseburger_rpm_rx::RpmRxFrameKind::OpenRequest ||
                last_classified_.kind ==
                    cheeseburger_rpm_rx::RpmRxFrameKind::OpenAck;
            if (!allowed) {
                faulted_ = true;
                out.status = RpmSessionPollStatus::Rejected;
                return out;
            }
        }

        if ((last_classified_.kind ==
                 cheeseburger_rpm_rx::RpmRxFrameKind::DataChunk ||
             last_classified_.kind ==
                 cheeseburger_rpm_rx::RpmRxFrameKind::CompleteReply) &&
            dispatch_.replyPending()) {
            out.status = RpmSessionPollStatus::MailboxBusy;
            out.needs_drain = true;
            return out;
        }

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
        if (!has_io_ || role_ == RpmSessionRole::None) {
            if (word_count != nullptr) *word_count = 0u;
            return RpmReceiveStatus::TransportError;
        }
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
        if (!has_io_ || role_ == RpmSessionRole::None) return 0u;
        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops_, layout_);
        return q.rx_valid ? q.rx_pending : 0u;
    }
    bool bound() const { return has_io_; }
    bool sessionBound() const { return has_io_; }
    bool versioned() const { return dispatch_.versioned(); }
    bool remoteOpen() const { return dispatch_.remoteOpen(); }
    bool localOpenSent() const { return dispatch_.localOpenSent(); }
    bool ownOpenAcknowledged() const
    {
        return dispatch_.ownOpenAcknowledged();
    }
    RpmSessionRole role() const { return role_; }
    bool w1Selected() const { return w1_selected_; }
    RpmGenerationBlocker handoffBlocker() const
    {
        return generationBlocker(true);
    }
    RpmGenerationBlocker resetBlocker() const
    {
        return generationBlocker(false);
    }
    RpmGenerationBlocker lastTransitionBlocker() const
    {
        return last_transition_blocker_;
    }
    uint32_t ownerGeneration() const { return owner_generation_; }
    uint32_t bindingEpoch() const { return binding_epoch_; }
    const RpmRingFrame &lastFrame() const { return last_frame_; }
    const RpmRxFrame &lastClassified() const { return last_classified_; }
    const RpmOwnerDispatchResult &lastDispatch() const { return last_dispatch_; }

private:
    static bool isProductionRole(RpmSessionRole role)
    {
        return role == RpmSessionRole::ProductionHandshake ||
               role == RpmSessionRole::Production;
    }

    static bool handshakeControlFrameAllowed(const uint32_t *words,
                                             uint32_t bytes)
    {
        if (words == nullptr || bytes < 8u || (bytes & 7u) != 0u)
            return false;
        const uint32_t cmd = words[0] & 0xffffu;
        const uint32_t version = words[0] >> 16;
        if (bytes == 8u) {
            if (words[1] != 0u) return false;
            if ((cmd == 0u || cmd == 1u) && version == 1u) return true;
            if (cmd == 4u && version != 0u) return true;  // peer rcid
            return false;
        }
        if (bytes == 24u && cmd == 2u && version == 1u &&
            words[1] == 13u && words[2] == 0x5f6d7072u &&
            words[3] == 0x75716572u && words[4] == 0x73747365u &&
            words[5] == 0u)
            return true;
        return false;
    }

    bool setProductionMode(bool enabled, bool handshake_only)
    {
        if (has_io_) return false;
        if (!enabled) {
            if (w1_selected_ || role_ == RpmSessionRole::W1Diagnostic)
                return false;
            if (!production_enabled_) return true;
            const RpmGenerationBlocker blocker = generationBlocker(false);
            if (blocker != RpmGenerationBlocker::None) {
                last_transition_blocker_ = blocker;
                faulted_ = true;
                return false;
            }
            production_enabled_ = false;
            role_ = RpmSessionRole::None;
            resource_submit_enabled_ = false;
            ++owner_generation_;
            clearGenerationProtocol();
            return true;
        }
        if (w1_selected_ || role_ == RpmSessionRole::W1Diagnostic)
            return false;
        const RpmSessionRole target = handshake_only
            ? RpmSessionRole::ProductionHandshake
            : RpmSessionRole::Production;
        if (production_enabled_) return role_ == target && !faulted_;
        const RpmGenerationBlocker blocker = generationBlocker(false);
        if (blocker != RpmGenerationBlocker::None) {
            last_transition_blocker_ = blocker;
            faulted_ = true;
            return false;
        }
        production_enabled_ = true;
        role_ = target;
        resource_submit_enabled_ = !handshake_only;
        ++owner_generation_;
        clearGenerationProtocol();
        return true;
    }

    RpmGenerationBlocker generationBlocker(bool include_w1_role) const
    {
        if (include_w1_role &&
            (w1_selected_ || role_ == RpmSessionRole::W1Diagnostic))
            return RpmGenerationBlocker::W1Selected;
        if (dispatch_.quarantined()) return RpmGenerationBlocker::Quarantined;
        if (dispatch_.replyPending()) return RpmGenerationBlocker::ReplyPending;
        if (dispatch_.reassemblyActive())
            return RpmGenerationBlocker::ReassemblyActive;
        // NoWait publications are never expected to produce a reply.  The
        // dispatch counter still counts them as submitted, so subtract only
        // the current generation's unanswered NoWait records; a pending
        // WaitAck still makes this blocker nonzero.
        const uint32_t dispatched =
            dispatch_.submittedRequests() >= dispatch_.repliesConsumed()
                ? dispatch_.submittedRequests() - dispatch_.repliesConsumed()
                : 0u;
        if (dispatched > no_wait_unanswered_current_)
            return RpmGenerationBlocker::UnresolvedRequest;
        if (last_tx_.publish_unknown)
            return RpmGenerationBlocker::PublishUnknown;
        if (last_tx_.reason == RpmTxReason::PublishedIrqFailed)
            return RpmGenerationBlocker::IrqFailed;
        if (faulted_) return RpmGenerationBlocker::Faulted;
        if (!generation_clean_) {
            if (!queue_snapshot_present_)
                return RpmGenerationBlocker::QueueUnchecked;
            if (!queue_snapshot_valid_)
                return RpmGenerationBlocker::QueueInvalid;
            if (!queue_snapshot_empty_)
                return RpmGenerationBlocker::QueueNonEmpty;
        }
        return RpmGenerationBlocker::None;
    }

    void clearGenerationProtocol()
    {
        dispatch_.reset();
        faulted_ = false;
        has_last_layout_ = false;
        last_layout_ = {};
        last_frame_ = {};
        last_classified_ = {};
        last_dispatch_ = {};
        last_tx_ = {};
        queue_snapshot_present_ = false;
        queue_snapshot_valid_ = false;
        queue_snapshot_empty_ = false;
        no_wait_unanswered_current_ = 0u;
        generation_clean_ = true;
        last_transition_blocker_ = RpmGenerationBlocker::None;
    }

    static bool rawSubmit(void *context, const uint32_t *words,
                          uint32_t word_count)
    {
        RpmOwnerSessionCore *self =
            static_cast<RpmOwnerSessionCore *>(context);
        if (self == nullptr || !self->resourceSubmitEnabled() ||
            self->role_ != RpmSessionRole::Production ||
            !self->has_io_ || self->faulted_)
            return false;
        if (words == nullptr || word_count == 0u ||
            word_count > 0xffffffffu / 4u)
            return false;
        const RpmTxResult tx = self->sendFrame(words, word_count * 4u);
        return tx.reason == RpmTxReason::Published;
    }

    static bool sameLayout(const cb_smem::RpmLayout &a,
                           const cb_smem::RpmLayout &b)
    {
        return a.tx == b.tx && a.txBytes == b.txBytes &&
               a.rx == b.rx && a.rxBytes == b.rxBytes;
    }

    RpmRingOps ops_ = {};
    cb_smem::RpmLayout layout_ = {};
    cb_smem::RpmLayout last_layout_ = {};
    RpmOwnerDispatchTransport dispatch_;
    // Same-session (not per-entry) high-water mark.  Never cleared by the
    // protocol reset path so a rebuilt RpmSharedEntry cannot reuse old ids.
    cheeseburger_rpm_v0::RpmV0WireIdAllocator wire_ids_;
    // The session ledger is also intentionally retained across a same-ring
    // entry rebuild so a late reply to a prior NoWait request remains
    // recognizable instead of becoming a new transaction's reply.
    cheeseburger_rpm_v0::RpmV0WireLedger wire_ledger_;
    bool has_io_ = false;
    bool has_last_layout_ = false;
    bool w1_selected_ = false;
    bool production_enabled_ = false;
    bool resource_submit_enabled_ = false;
    bool faulted_ = false;
    bool generation_clean_ = true;
    bool local_access_claimed_ = false;
    uint32_t access_claim_attempts_ = 0u;
    uint32_t access_claim_conflicts_ = 0u;
    uint32_t access_claim_serial_ = 0u;
    bool queue_snapshot_present_ = false;
    bool queue_snapshot_valid_ = false;
    bool queue_snapshot_empty_ = false;
    RpmSessionRole role_ = RpmSessionRole::None;
    RpmGenerationBlocker last_transition_blocker_ =
        RpmGenerationBlocker::None;
    uint32_t owner_generation_ = 1u;
    uint32_t binding_epoch_ = 0u;
    uint32_t no_wait_unanswered_current_ = 0u;
    RpmRingFrame last_frame_ = {};
    RpmRxFrame last_classified_ = {};
    RpmOwnerDispatchResult last_dispatch_ = {};
    RpmTxResult last_tx_ = {};
};

inline bool RpmTransportLease::valid() const
{
    return session_ != nullptr &&
           session_->leaseValid(owner_generation_, binding_epoch_);
}

inline bool RpmTransportLease::submit(const uint32_t *words,
                                      uint32_t word_count)
{
    return session_ != nullptr &&
           session_->leaseSubmit(owner_generation_, binding_epoch_, words,
                                 word_count);
}

inline bool RpmTransportLease::submitWithValidator(
    const uint32_t *words, uint32_t word_count,
    RpmOwnerFrameValidator validator)
{
    return session_ != nullptr &&
           session_->leaseSubmitWithValidator(
               owner_generation_, binding_epoch_, words, word_count, validator);
}

inline RpmReceiveStatus RpmTransportLease::receive(
    uint32_t *words, uint32_t capacity_words, uint32_t *word_count)
{
    if (session_ == nullptr) {
        if (word_count != nullptr) *word_count = 0u;
        return RpmReceiveStatus::TransportError;
    }
    return session_->leaseReceive(owner_generation_, binding_epoch_, words,
                                  capacity_words, word_count);
}
// RAII binding for the W1 diagnostic role.  The scope owns a private copy of
// the IO context, so a rejected re-entrant binding cannot overwrite or dangle
// the context retained by an already-active outer scope.
template <typename IoContext>
class RpmDiagnosticSessionScope {
public:
    using MakeOpsFn = RpmRingOps (*)(IoContext *);

    RpmDiagnosticSessionScope(RpmOwnerSessionCore &session,
                              const IoContext &io,
                              const cb_smem::RpmLayout &layout,
                              MakeOpsFn make_ops)
        : session_(&session), io_(io), active_(false)
    {
        if (make_ops != nullptr)
            active_ = session_->bind(make_ops(&io_), layout);
    }

    bool close()
    {
        if (!active_) return false;
        active_ = false;
        session_->unbind();
        return true;
    }

    ~RpmDiagnosticSessionScope()
    {
        (void)close();
    }

    RpmDiagnosticSessionScope(const RpmDiagnosticSessionScope &) = delete;
    RpmDiagnosticSessionScope &operator=(
        const RpmDiagnosticSessionScope &) = delete;

    bool ok() const { return active_; }
    const IoContext &io() const { return io_; }

private:
    RpmOwnerSessionCore *session_;
    IoContext io_;
    bool active_;
};
}  // namespace cheeseburger_rpm_owner_session