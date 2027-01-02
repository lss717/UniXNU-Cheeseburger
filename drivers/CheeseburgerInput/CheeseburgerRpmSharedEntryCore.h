// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// R2: the one shared mainline RPM entry.  Bluetooth, Wi-Fi and GPU are
// intended to reach RPM through this facade only; it composes the existing
// mainline arbitration slot (RpmSessionSlot) and the single ring owner
// session (RpmOwnerSessionCore) instead of adding a second reader/writer.
//
// Wiring status: NativeCheeseburgerInput.cpp includes this header and drives
// only the gated A2b24 production handshake through it (W1 diagnostics still
// use the same slot/session directly).  The shipped arbiter keeps the
// Production backend disabled and all evidence false, so this path is
// default-off.
//
// Concurrency: not internally locked, the same contract as RpmSessionSlot
// and RpmOwnerSessionCore.  All existing Native RPM entry points (w1RpmScan,
// w1RpmOpen, w1RpmVote and w1RpmA2b24HandshakeOnce) run on the single
// inputThread kernel thread.  A future multi-threaded consumer must add one
// external lock around the shared entry and must not call the session/slot
// directly; the registration gate cannot make a non-serialized owner safe.
//
// Rules enforced here:
//   * admission is the Production transport role only at the arbiter/slot
//     layer (the shipped arbiter keeps the production backend disabled and
//     every owner-evidence claim false); a bound session may use either
//     Production (resource submissions allowed after Open) or the explicit
//     ProductionHandshake role (VERSION/OPEN control frames only);
//   * a candidate owner first performs a read-only snapshot of both queue
//     pairs.  A non-empty, unaligned or changing queue is treated as a
//     previous/active session and stops immediately with zero writes.  This
//     facade never resets a queue index.  The separate friend-only R2.88
//     cold-handshake admission path does not change this default gate: it
//     accepts only a bounded, exact-match VERSION-request prefix and rejects
//     pre-existing VERSION_ACK before any write;
//   * glink_ssr OPEN and other non-rpm_requests control frames are handled by
//     the existing session classification (ignored, no ACK, tail committed),
//     exactly as observed in A2b23.  Data frames on another rcid are NOT
//     silently consumed: this phase has no legitimate route for them, so
//     they stop the shared entry with the RX tail untouched;
//   * at most one WaitAck resource request is in flight.  Its reply is
//     delivered only to the consumer that submitted the matching message id;
//     a successfully published NoWait request leaves no waiter, consumes its
//     session wire id, and is tracked in the session ledger so a late reply
//     can be classified without blocking the next WaitAck;
//   * release/abandon drops the lease without touching TX/RX indices.
//
// This header is offline-verifiable only.  It performs no MMIO by itself and
// the default configuration acquires nothing.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmOwnerDispatchCore.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmRingCore.h"
#include "CheeseburgerRpmSessionSlot.h"

namespace cheeseburger_rpm_cold_handshake {
class ColdHandshakeAdapter;
}

namespace cheeseburger_rpm_shared_entry {

using cheeseburger_rpm_mx::RpmReceiveStatus;
using cheeseburger_rpm_owner_session::RpmOwnerSessionCore;
using cheeseburger_rpm_owner_session::RpmTransportLease;
using cheeseburger_rpm_owner_session::RpmSessionPollResult;
using cheeseburger_rpm_owner_session::RpmSessionPollStatus;
using cheeseburger_rpm_session::RpmSessionRole;
using cheeseburger_rpm_ring::RpmFrameReadStatus;
using cheeseburger_rpm_ring::RpmQueueState;
using cheeseburger_rpm_ring::RpmRingFrame;
using cheeseburger_rpm_ring::RpmRingOps;
using cheeseburger_rpm_ring::RpmTxReason;
using cheeseburger_rpm_ring::RpmTxResult;
using cheeseburger_rpm_rx::RpmRxFrame;
using cheeseburger_rpm_rx::RpmRxFrameKind;
using cheeseburger_rpm_session::RpmSessionBlocker;
using cheeseburger_rpm_session::RpmSessionSlot;

// Consumer identity is attribution only.  It does not grant a power vote or
// touch any hardware resource.
enum class RpmConsumer : uint8_t {
    None = 0,
    Bluetooth,
    Wifi,
    Gpu,
    Count,
};

static inline const char *rpmConsumerName(RpmConsumer consumer)
{
    switch (consumer) {
    case RpmConsumer::None: return "none";
    case RpmConsumer::Bluetooth: return "bluetooth";
    case RpmConsumer::Wifi: return "wifi";
    case RpmConsumer::Gpu: return "gpu";
    default: return "invalid";
    }
}

enum class RpmSharedStage : uint8_t {
    Closed = 0,      // nothing acquired; default for the shipped policy
    Authorized,      // exclusive slot grant held; no port/session/queue access
    Acquired,        // queue gate passed, single mapping bound, no TX yet
    VersionSent,     // VERSION request published
    LocalOpenSent,   // local rpm_requests OPEN published
    Open,            // handshake complete, resource submissions allowed
    Stopped,         // fault/refusal/old session; no further I/O allowed
    Released,        // lease dropped (cleanly or after abandonment)
};

static inline const char *rpmSharedStageName(RpmSharedStage stage)
{
    switch (stage) {
    case RpmSharedStage::Closed: return "closed";
    case RpmSharedStage::Authorized: return "authorized";
    case RpmSharedStage::Acquired: return "acquired";
    case RpmSharedStage::VersionSent: return "version-sent";
    case RpmSharedStage::LocalOpenSent: return "local-open-sent";
    case RpmSharedStage::Open: return "open";
    case RpmSharedStage::Stopped: return "stopped";
    case RpmSharedStage::Released: return "released";
    default: return "invalid";
    }
}

enum class RpmSharedBlocker : uint8_t {
    None = 0,
    InvalidArgument,
    AlreadyAttempted,
    SlotRefused,
    ExclusiveAccessBusy,
    QueueUnstable,
    QueueInvalid,
    QueueNotEmpty,
    SessionFaulted,
    ProductionEnableRefused,
    BindRefused,
    InvalidStage,
    TxRefused,
    ConsumerInvalid,
    ConsumerPending,
    RequestInvalid,
    TransportRefused,
    NotOpen,
    ReplyPending,
    ConsumerMismatch,
    UnmatchedReply,
    UnroutableChannel,
    StaleLease,
    ReleaseBlocked,
    WireLedgerFull,
    ReservationInvalid,
    Stopped,
    ColdHandshakeChanged,
    ColdHandshakeInitialAck,
    ColdHandshakeUnsupportedInitial,
    Count,
};

static inline const char *rpmSharedBlockerName(RpmSharedBlocker blocker)
{
    switch (blocker) {
    case RpmSharedBlocker::None: return "none";
    case RpmSharedBlocker::InvalidArgument: return "invalid-argument";
    case RpmSharedBlocker::AlreadyAttempted: return "already-attempted";
    case RpmSharedBlocker::SlotRefused: return "slot-refused";
    case RpmSharedBlocker::ExclusiveAccessBusy: return "exclusive-access-busy";
    case RpmSharedBlocker::QueueUnstable: return "queue-unstable";
    case RpmSharedBlocker::QueueInvalid: return "queue-invalid";
    case RpmSharedBlocker::QueueNotEmpty: return "queue-not-empty";
    case RpmSharedBlocker::SessionFaulted: return "session-faulted";
    case RpmSharedBlocker::ProductionEnableRefused: return "production-enable-refused";
    case RpmSharedBlocker::BindRefused: return "bind-refused";
    case RpmSharedBlocker::InvalidStage: return "invalid-stage";
    case RpmSharedBlocker::TxRefused: return "tx-refused";
    case RpmSharedBlocker::ConsumerInvalid: return "consumer-invalid";
    case RpmSharedBlocker::ConsumerPending: return "consumer-pending";
    case RpmSharedBlocker::RequestInvalid: return "request-invalid";
    case RpmSharedBlocker::TransportRefused: return "transport-refused";
    case RpmSharedBlocker::NotOpen: return "not-open";
    case RpmSharedBlocker::ReplyPending: return "reply-pending";
    case RpmSharedBlocker::ConsumerMismatch: return "consumer-mismatch";
    case RpmSharedBlocker::UnmatchedReply: return "unmatched-reply";
    case RpmSharedBlocker::UnroutableChannel: return "unroutable-channel";
    case RpmSharedBlocker::StaleLease: return "stale-lease";
    case RpmSharedBlocker::ReleaseBlocked: return "release-blocked";
    case RpmSharedBlocker::WireLedgerFull: return "wire-ledger-full";
    case RpmSharedBlocker::ReservationInvalid: return "reservation-invalid";
    case RpmSharedBlocker::Stopped: return "stopped";
    case RpmSharedBlocker::ColdHandshakeChanged: return "cold-handshake-changed";
    case RpmSharedBlocker::ColdHandshakeInitialAck: return "cold-handshake-initial-ack";
    case RpmSharedBlocker::ColdHandshakeUnsupportedInitial: return "cold-handshake-unsupported-initial";
    default: return "invalid";
    }
}

enum class RpmSharedEvent : uint8_t {
    None = 0,
    Idle,
    HandshakeControl,
    LinkOpen,
    ReplyChunk,
    ReplyReady,
    ReplyPending,
    UnknownControl,
    UnknownChannelData,
    RingChanged,
    PeerIndexAnomaly,
    UnmatchedReply,
    DuplicateReply,
    StaleReply,
    NoWaitReplyIgnored,
    StaleNoWaitReplyIgnored,
    NoWaitNackObserved,
    Rejected,
    AckFailed,
    CommitUnknown,
    Stopped,
};

static inline const char *rpmSharedEventName(RpmSharedEvent event)
{
    switch (event) {
    case RpmSharedEvent::None: return "none";
    case RpmSharedEvent::Idle: return "idle";
    case RpmSharedEvent::HandshakeControl: return "handshake-control";
    case RpmSharedEvent::LinkOpen: return "link-open";
    case RpmSharedEvent::ReplyChunk: return "reply-chunk";
    case RpmSharedEvent::ReplyReady: return "reply-ready";
    case RpmSharedEvent::ReplyPending: return "reply-pending";
    case RpmSharedEvent::UnknownControl: return "unknown-control";
    case RpmSharedEvent::UnknownChannelData: return "unknown-channel-data";
    case RpmSharedEvent::RingChanged: return "ring-changed";
    case RpmSharedEvent::PeerIndexAnomaly: return "peer-index-anomaly";
    case RpmSharedEvent::UnmatchedReply: return "unmatched-reply";
    case RpmSharedEvent::DuplicateReply: return "duplicate-reply";
    case RpmSharedEvent::StaleReply: return "stale-reply";
    case RpmSharedEvent::NoWaitReplyIgnored: return "no-wait-reply-ignored";
    case RpmSharedEvent::StaleNoWaitReplyIgnored: return "stale-no-wait-reply-ignored";
    case RpmSharedEvent::NoWaitNackObserved: return "no-wait-nack-observed";
    case RpmSharedEvent::Rejected: return "rejected";
    case RpmSharedEvent::AckFailed: return "ack-failed";
    case RpmSharedEvent::CommitUnknown: return "commit-unknown";
    case RpmSharedEvent::Stopped: return "stopped";
    default: return "invalid";
    }
}

struct RpmSharedPollResult {
    RpmSharedEvent event;
    RpmSessionPollStatus session_status;
    RpmSharedBlocker blocker;
    RpmRxFrameKind frame_kind;
    RpmConsumer reply_consumer;
    uint32_t reply_message_id;
    uint32_t other_rcid;
    bool frame_committed;
    bool ack_sent;
    bool reply_queued;
    bool needs_drain;
    bool stopped;
    RpmSharedStage stage;
};

// Input captured by the host-only cold-handshake adapter immediately before
// binding.  The bytes are compared again inside bindAuthorizedColdHandshake;
// this is not an independently authenticated boot identity or remote proof.
struct RpmColdHandshakeBindView {
    uint32_t tx_tail;
    uint32_t tx_head;
    uint32_t rx_tail;
    uint32_t rx_head;
    uint32_t word_count;
    const uint32_t *words;
};

class RpmSharedEntry final {
public:
    friend class cheeseburger_rpm_cold_handshake::ColdHandshakeAdapter;
    constexpr RpmSharedEntry() = default;

    RpmSharedEntry(RpmSessionSlot *slot, RpmOwnerSessionCore *session)
        : slot_(slot), session_(session)
    {
    }

    RpmSharedEntry(const RpmSharedEntry &) = delete;
    RpmSharedEntry &operator=(const RpmSharedEntry &) = delete;

    // Split admission.  authorizeProduction() obtains only the exclusive
    // slot grant and performs no port open, mapping, queue read or session
    // claim.  A caller that needs a mapped port (Native A2b24) must call this
    // first so a refused authorization never opens the port.  Only after the
    // port is ready does bindAuthorizedProduction() claim the session, run
    // the read-only queue gate and bind the ops.
    bool authorizeProduction(RpmSessionBlocker *slot_blocker = nullptr)
    {
        last_blocker_ = RpmSharedBlocker::None;
        last_slot_blocker_ = RpmSessionBlocker::None;
        if (slot_blocker != nullptr) *slot_blocker = RpmSessionBlocker::None;
        if (stage_ != RpmSharedStage::Closed) {
            last_blocker_ = RpmSharedBlocker::AlreadyAttempted;
            if (slot_blocker != nullptr)
                *slot_blocker = RpmSessionBlocker::StaleLease;
            return false;
        }
        if (slot_ == nullptr || session_ == nullptr) {
            last_blocker_ = RpmSharedBlocker::InvalidArgument;
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        // Another live entry (or a diagnostic role) already holds this slot.
        // Never reuse its lease: a same-role ensure() would otherwise let a
        // second facade appear to acquire and then clean up the first one.
        if (slot_->valid()) {
            last_blocker_ = RpmSharedBlocker::SlotRefused;
            last_slot_blocker_ = RpmSessionBlocker::Contended;
            if (slot_blocker != nullptr)
                *slot_blocker = RpmSessionBlocker::Contended;
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        uint32_t token = 0u;
        if (!slot_->ensureExclusive(RpmSessionRole::Production, &token,
                                    &last_slot_blocker_) ||
            token == 0u) {
            last_blocker_ = RpmSharedBlocker::SlotRefused;
            if (slot_blocker != nullptr)
                *slot_blocker = last_slot_blocker_;
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        if (slot_blocker != nullptr) *slot_blocker = last_slot_blocker_;
        slot_token_ = token;
        stage_ = RpmSharedStage::Authorized;
        return true;
    }

    // Bind the exclusive Production transport grant to the session's full
    // Production role.  Resource submissions remain available only after the
    // shared handshake reaches Open.
    bool bindAuthorizedProduction(const RpmRingOps &ops,
                                  const cb_smem::RpmLayout &layout)
    {
        return bindAuthorizedWithSessionRole(ops, layout, false);
    }

    // Bind the same Production transport grant to the session's
    // ProductionHandshake role.  The slot/arbiter authorization and port
    // credential remain Production; only the session role is handshake-only,
    // so no resource-submit lease, wire ID reservation, or reply ledger may be
    // created.  This is the Native A2b24 VERSION/OPEN path.
    bool bindAuthorizedHandshake(const RpmRingOps &ops,
                                 const cb_smem::RpmLayout &layout)
    {
        return bindAuthorizedWithSessionRole(ops, layout, true);
    }

    // Convenience for callers that already have ops/layout (host tests).
    bool acquireProduction(const RpmRingOps &ops,
                           const cb_smem::RpmLayout &layout)
    {
        if (!authorizeProduction())
            return false;
        return bindAuthorizedProduction(ops, layout);
    }

    // Publish the single VERSION request.  Only the offline replay and a
    // separately authorised future diagnostic call this.
    bool sendVersionRequest()
    {
        last_blocker_ = RpmSharedBlocker::None;
        if (stage_ != RpmSharedStage::Acquired || !ownsSession() ||
            !session_->productionEnabled()) {
            last_blocker_ = RpmSharedBlocker::InvalidStage;
            return false;
        }
        uint32_t version[2] = {};
        cheeseburger_rpm_owner_transport::buildRpmVersionRequest(version);
        const RpmTxResult tx = session_->sendFrame(version, sizeof(version));
        last_tx_ = tx;
        if (tx.reason != RpmTxReason::Published) {
            last_blocker_ = RpmSharedBlocker::TxRefused;
            fail();
            return false;
        }
        session_->markVersionRequestSent();
        stage_ = RpmSharedStage::VersionSent;
        return true;
    }

    // One bounded poll.  The caller owns the timeout and, on expiry, calls
    // abandon(); this core never retries or resets indices.
    RpmSharedPollResult poll()
    {
        RpmSharedPollResult out = {};
        out.event = RpmSharedEvent::None;
        out.session_status = RpmSessionPollStatus::Stopped;
        out.blocker = RpmSharedBlocker::None;
        out.reply_consumer = RpmConsumer::None;
        out.stage = stage_;
        if (stage_ == RpmSharedStage::Closed) {
            out.event = RpmSharedEvent::Stopped;
            out.blocker = RpmSharedBlocker::NotOpen;
            out.stopped = true;
            return out;
        }
        if (stage_ == RpmSharedStage::Stopped ||
            stage_ == RpmSharedStage::Released) {
            out.event = RpmSharedEvent::Stopped;
            out.blocker = RpmSharedBlocker::Stopped;
            out.stopped = true;
            return out;
        }
        if (stage_ == RpmSharedStage::Acquired ||
            stage_ == RpmSharedStage::Authorized) {
            out.event = RpmSharedEvent::Idle;
            out.session_status = RpmSessionPollStatus::NoFrame;
            out.stage = stage_;
            return out;
        }
        if (!owned_ || !have_layout_) {
            out.event = RpmSharedEvent::Stopped;
            out.blocker = RpmSharedBlocker::NotOpen;
            out.stopped = true;
            out.stage = stage_;
            return out;
        }
        if (!ownsSession()) {
            last_blocker_ = RpmSharedBlocker::StaleLease;
            out.event = RpmSharedEvent::Stopped;
            out.blocker = RpmSharedBlocker::StaleLease;
            out.stopped = true;
            out.stage = stage_;
            return out;
        }

        // Read-only peek of the next frame.  Only complete data frames for a
        // different rcid (after the peer opened rpm_requests) are consumed
        // here: they belong to another GLINK channel on the same edge, are
        // never an rpm_requests reply and are never acknowledged by us.
        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops_, layout_);
        if (!q.stable) {
            ++ring_changed_;
            out.event = RpmSharedEvent::RingChanged;
            out.session_status = RpmSessionPollStatus::RingChanged;
            out.blocker = RpmSharedBlocker::QueueUnstable;
            return out;
        }
        if (!q.tx_valid || !q.rx_valid) {
            fail();
            out.event = RpmSharedEvent::PeerIndexAnomaly;
            out.session_status = RpmSessionPollStatus::InvalidFrame;
            out.blocker = RpmSharedBlocker::QueueInvalid;
            out.stopped = true;
            out.stage = stage_;
            return out;
        }
        if (q.rx_pending >= 8u) {
            RpmRingFrame raw = {};
            const RpmFrameReadStatus rs = cheeseburger_rpm_ring::readFrameAt(
                ops_, layout_, q.rx.tail, q.rx_pending, raw);
            if (rs == RpmFrameReadStatus::Ok) {
                const RpmRxFrame peek =
                    cheeseburger_rpm_rx::classifyRpmRxFrame(raw.words,
                                                            raw.word_count);
                const uint32_t remote = session_->remoteRcid();
                const bool other_channel_data =
                    (peek.kind == RpmRxFrameKind::DataChunk ||
                     peek.kind == RpmRxFrameKind::CompleteReply) &&
                    remote != 0u && peek.p1 != remote;
                if (other_channel_data) {
                    // No legitimate route exists yet for another GLINK
                    // channel's data.  Do not swallow it: leave the frame in
                    // the ring (RX tail untouched), report it and stop.
                    ++unknown_channel_data_;
                    last_other_rcid_ = peek.p1;
                    fail();
                    last_blocker_ = RpmSharedBlocker::UnroutableChannel;
                    out.event = RpmSharedEvent::UnknownChannelData;
                    out.session_status = RpmSessionPollStatus::Stopped;
                    out.blocker = RpmSharedBlocker::UnroutableChannel;
                    out.other_rcid = peek.p1;
                    out.frame_committed = false;
                    out.stopped = true;
                    out.stage = stage_;
                    return out;
                }
            }
        }

        const bool was_open = stage_ == RpmSharedStage::Open;
        const RpmSessionPollResult r = session_->pollOne();
        out.session_status = r.status;
        if (r.status == RpmSessionPollStatus::Committed)
            out.frame_kind = session_->lastClassified().kind;
        out.frame_committed = r.frame_committed;
        out.ack_sent = r.ack_marked_sent;
        out.reply_queued = r.reply_queued;
        out.needs_drain = r.needs_drain;

        switch (r.status) {
        case RpmSessionPollStatus::NoFrame:
            out.event = RpmSharedEvent::Idle;
            break;
        case RpmSessionPollStatus::RingChanged:
            ++ring_changed_;
            out.event = RpmSharedEvent::RingChanged;
            out.blocker = RpmSharedBlocker::QueueUnstable;
            break;
        case RpmSessionPollStatus::InvalidFrame:
            fail();
            out.event = RpmSharedEvent::PeerIndexAnomaly;
            out.blocker = RpmSharedBlocker::QueueInvalid;
            break;
        case RpmSessionPollStatus::CommitUnknown:
            fail();
            out.event = RpmSharedEvent::CommitUnknown;
            out.blocker = RpmSharedBlocker::ReleaseBlocked;
            break;
        case RpmSessionPollStatus::AckFailed:
            fail();
            out.event = RpmSharedEvent::AckFailed;
            out.blocker = RpmSharedBlocker::TxRefused;
            break;
        case RpmSessionPollStatus::Rejected:
            fail();
            out.event = RpmSharedEvent::Rejected;
            out.blocker = RpmSharedBlocker::Stopped;
            break;
        case RpmSessionPollStatus::NotOpen:
        case RpmSessionPollStatus::Stopped:
            fail();
            out.event = RpmSharedEvent::Rejected;
            out.blocker = RpmSharedBlocker::Stopped;
            break;
        case RpmSessionPollStatus::MailboxBusy:
            out.event = RpmSharedEvent::ReplyPending;
            out.blocker = RpmSharedBlocker::ReplyPending;
            break;
        case RpmSessionPollStatus::Committed:
            out.event = classifyCommitted(out);
            break;
        default:
            fail();
            out.event = RpmSharedEvent::Stopped;
            out.blocker = RpmSharedBlocker::Stopped;
            break;
        }

        if (stage_ != RpmSharedStage::Stopped &&
            stage_ == RpmSharedStage::VersionSent &&
            session_->versioned() && session_->remoteOpen() &&
            !session_->localOpenSent()) {
            uint32_t open[6] = {};
            cheeseburger_rpm_owner_transport::buildRpmLocalOpenRequest(open);
            const RpmTxResult tx =
                session_->sendFrame(open, sizeof(open));
            last_tx_ = tx;
            if (tx.reason != RpmTxReason::Published ||
                !session_->markLocalOpenSent()) {
                fail();
                out.event = RpmSharedEvent::Rejected;
                out.blocker = RpmSharedBlocker::TxRefused;
            } else {
                stage_ = RpmSharedStage::LocalOpenSent;
                if (out.event == RpmSharedEvent::HandshakeControl ||
                    out.event == RpmSharedEvent::Idle)
                    out.event = RpmSharedEvent::HandshakeControl;
            }
        }
        if (stage_ == RpmSharedStage::VersionSent ||
            stage_ == RpmSharedStage::LocalOpenSent ||
            stage_ == RpmSharedStage::Open) {
            if (session_->openReady()) {
                stage_ = RpmSharedStage::Open;
                if (!was_open && out.event != RpmSharedEvent::Rejected &&
                    out.event != RpmSharedEvent::AckFailed &&
                    out.event != RpmSharedEvent::CommitUnknown &&
                    out.event != RpmSharedEvent::UnmatchedReply)
                    out.event = RpmSharedEvent::LinkOpen;
            }
        }
        out.stopped = stage_ == RpmSharedStage::Stopped;
        out.stage = stage_;
        return out;
    }

    using RpmV0RequestValidator = bool (*)(const uint32_t *words,
                                           uint32_t word_count);

    // Submit one strict MX request for a named consumer.  This is the
    // production policy: rwmx/id0, one KVP, WaitAck.  No BT frame can pass.
    bool submit(RpmConsumer consumer, const uint32_t *words,
                uint32_t word_count)
    {
        return submitV0WithPolicy(
            consumer, words, word_count,
            cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck,
            &RpmSharedEntry::isValidMxClientRequest);
    }

    // Explicit policy boundary for a host/offline v0 client.  It still uses
    // this entry's owner/session, session-wide wire-id allocator, RX path and
    // reply ledger.  The validator is intentionally caller-supplied so a
    // future BT/Wi-Fi policy change is reviewable and cannot be reached by
    // the production MX-only submit() above or by a Native runtime switch.
    bool submitV0WithPolicy(RpmConsumer consumer, const uint32_t *words,
                            uint32_t word_count,
                            cheeseburger_rpm_v0::RpmV0WaitMode wait_mode,
                            RpmV0RequestValidator validator,
                            uint32_t reservation_token = 0u)
    {
        last_blocker_ = RpmSharedBlocker::None;
        if (stage_ == RpmSharedStage::Stopped ||
            stage_ == RpmSharedStage::Released) {
            last_blocker_ = RpmSharedBlocker::Stopped;
            return false;
        }
        if (stage_ != RpmSharedStage::Open) {
            last_blocker_ = RpmSharedBlocker::NotOpen;
            return false;
        }
        if (!isConsumer(consumer)) {
            last_blocker_ = RpmSharedBlocker::ConsumerInvalid;
            return false;
        }
        if (wait_mode != cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck &&
            wait_mode != cheeseburger_rpm_v0::RpmV0WaitMode::NoWait) {
            last_blocker_ = RpmSharedBlocker::RequestInvalid;
            return false;
        }
        if (has_pending_ || reply_ready_) {
            last_blocker_ = RpmSharedBlocker::ConsumerPending;
            return false;
        }
        if (validator == nullptr || !validator(words, word_count)) {
            last_blocker_ = RpmSharedBlocker::RequestInvalid;
            return false;
        }
        if (!ownsSession() || !session_->resourceSubmitEnabled() ||
            session_->faulted() ||
            session_->quarantined() || session_->replyPending() ||
            session_->reassemblyActive()) {
            last_blocker_ = RpmSharedBlocker::TransportRefused;
            return false;
        }
        const uint32_t message_id = words[6];
        if (!cheeseburger_rpm_v0::isValidWireMessageId(message_id)) {
            last_blocker_ = RpmSharedBlocker::RequestInvalid;
            return false;
        }
        const cheeseburger_rpm_v0::RpmV0ReservationBinding reservation_binding =
            reservation_token != 0u ? currentReservationBinding(consumer)
                                    : cheeseburger_rpm_v0::RpmV0ReservationBinding{};
        if (!session_->canRecordWireTransaction(reservation_token,
                                                reservation_binding)) {
            last_blocker_ = reservation_token != 0u
                                ? RpmSharedBlocker::ReservationInvalid
                                : RpmSharedBlocker::WireLedgerFull;
            return false;
        }
        RpmTransportLease lease = session_->productionTransport();
        if (!lease.valid()) {
            last_blocker_ = RpmSharedBlocker::TransportRefused;
            if (session_->faulted()) fail();
            return false;
        }
        // The wire id is a session-wide high-water reservation, not a
        // per-entry or per-consumer counter.  Refuse a stale/reused id
        // before any transport write.  If lease.submitWithValidator() later fails after
        // reaching the transport, the id remains consumed on purpose.
        if (!session_->claimWireMessageId(message_id)) {
            last_blocker_ = RpmSharedBlocker::RequestInvalid;
            return false;
        }
        if (!lease.submitWithValidator(words, word_count, validator)) {
            last_blocker_ = RpmSharedBlocker::TransportRefused;
            if (session_->faulted()) fail();
            return false;
        }
        cheeseburger_rpm_v0::RpmV0WireTransaction txn = {};
        txn.local_request_id = next_local_request_id_++;
        txn.owner_session = session_->ownerGeneration();
        txn.owner_generation = session_->bindingEpoch();
        txn.wire_message_id = message_id;
        txn.wait_mode = wait_mode;
        txn.send_accepted = true;
        txn.retired = false;
        if (!session_->recordWireTransaction(txn, reservation_token,
                                             reservation_binding)) {
            // The frame has already been published; without the ledger the
            // outcome is uncertain and must not be retried or delivered.
            fail();
            last_blocker_ = RpmSharedBlocker::TransportRefused;
            return false;
        }
        ++submits_[consumerIndex(consumer)];
        if (wait_mode == cheeseburger_rpm_v0::RpmV0WaitMode::NoWait) {
            // Publish succeeded; this is only a local queue acknowledgement.
            // It does not occupy the single WaitAck slot or confirm RPM.
            ++no_wait_submits_;
            return true;
        }
        pending_transaction_ = txn;
        has_pending_ = true;
        pending_consumer_ = consumer;
        pending_message_id_ = message_id;
        return true;
    }

    // Deliver the pending reply only to its owning consumer.
    bool receive(RpmConsumer consumer, uint32_t *words,
                 uint32_t capacity_words, uint32_t *word_count)
    {
        if (word_count != nullptr) *word_count = 0u;
        last_blocker_ = RpmSharedBlocker::None;
        if (words == nullptr || word_count == nullptr ||
            capacity_words == 0u || !isConsumer(consumer)) {
            last_blocker_ = RpmSharedBlocker::InvalidArgument;
            return false;
        }
        if (!reply_ready_ || reply_consumer_ != consumer) {
            last_blocker_ = RpmSharedBlocker::ConsumerMismatch;
            return false;
        }
        uint32_t count = 0u;
        const RpmReceiveStatus st =
            session_->receiveReply(words, capacity_words, &count);
        if (st != RpmReceiveStatus::Frame) {
            last_blocker_ = RpmSharedBlocker::ReplyPending;
            return false;
        }
        *word_count = count;
        (void)session_->retireWireTransaction(pending_message_id_);
        reply_ready_ = false;
        reply_consumer_ = RpmConsumer::None;
        has_pending_ = false;
        pending_consumer_ = RpmConsumer::None;
        pending_message_id_ = 0u;
        pending_transaction_.retired = true;
        pending_transaction_ = {};
        ++replies_delivered_;
        return true;
    }

    // Clean release: only the current owner, only with nothing outstanding
    // and an empty queue snapshot.  If the slot credential was revoked after
    // binding, the cleanup falls back to the no-I/O invalidation path and
    // returns false (not clean).  A stale or foreign entry touches nothing.
    bool release()
    {
        last_blocker_ = RpmSharedBlocker::None;
        if (!owned_ ||
            (stage_ != RpmSharedStage::VersionSent &&
             stage_ != RpmSharedStage::LocalOpenSent &&
             stage_ != RpmSharedStage::Open &&
             stage_ != RpmSharedStage::Acquired)) {
            last_blocker_ = RpmSharedBlocker::InvalidStage;
            return false;
        }
        if (!sessionIdentityMatches()) {
            last_blocker_ = RpmSharedBlocker::StaleLease;
            return false;
        }
        bool clean = false;
        if (!cleanupOwned(true, &clean)) {
            last_blocker_ = RpmSharedBlocker::StaleLease;
            return false;
        }
        if (!clean) last_blocker_ = RpmSharedBlocker::ReleaseBlocked;
        return clean;
    }

    // Abandon after timeout, revocation or an unresolved transaction.  The
    // current owner's binding/claim and exclusive grant are always cleaned:
    // with a live credential the normal read-only unbind snapshot is used;
    // after credential loss the exact generation/claim serial is invalidated
    // without any MMIO read/write so the session never keeps a stale port.
    // Repeated calls and stale objects touch nothing.
    bool abandon()
    {
        if (stage_ == RpmSharedStage::Authorized) {
            // Authorized but never bound: drop only our own slot grant.  No
            // session state exists to touch and no ring index was read.
            const bool released =
                slot_ != nullptr &&
                slot_->releaseGrant(RpmSessionRole::Production, slot_token_);
            slot_token_ = 0u;
            session_claimed_ = false;
            session_enabled_ = false;
            stage_ = RpmSharedStage::Released;
            ++releases_;
            return released;
        }
        if (!owned_ || !sessionIdentityMatches())
            return false;
        bool clean = false;
        return cleanupOwned(true, &clean);
    }

    // Read authorization for the production port.  Reads are allowed only in
    // two states:
    //   * Authorized (before bind): the exclusive slot grant is still valid,
    //     so the one read-only queue gate may run; or
    //   * a live bound session with the same exact owner/binding identity and
    //     a valid exclusive slot grant (normal polling and the unbind
    //     snapshot during a clean release).
    // Once the grant is revoked, even an owned session may no longer read.
    bool readGranted(uintptr_t base, uint32_t offset) const
    {
        (void)base;
        (void)offset;
        if (slot_ == nullptr || slot_token_ == 0u ||
            !slot_->validForGrant(RpmSessionRole::Production, slot_token_))
            return false;
        if (stage_ == RpmSharedStage::Authorized)
            return true;
        return ownsSession() && session_->bound();
    }

    // Credential-carrying write gate for a future Native adapter that binds
    // RpmRingOps to this entry.  Only the live owner can use its grant; the
    // legacy role-only gate rejects the same lease.
    template <typename WriteFn>
    bool writeGranted(uintptr_t base, uint32_t offset, uint32_t value,
                      WriteFn write)
    {
        if (!ownsSession()) return false;
        return cheeseburger_rpm_session::rpmSessionWriteGranted(
            *slot_, RpmSessionRole::Production, slot_token_, base, offset,
            value, write);
    }

    // Read-only credential accessor for an adapter that must carry the grant
    // explicitly.  Treat it as a capability; never log or persist it.
    uint32_t exclusiveGrant() const { return slot_token_; }

    RpmSharedStage stage() const { return stage_; }
    bool authorized() const { return stage_ == RpmSharedStage::Authorized; }
    bool open() const { return stage_ == RpmSharedStage::Open; }
    bool stopped() const { return stage_ == RpmSharedStage::Stopped; }
    bool hasPending() const { return has_pending_; }
    RpmConsumer pendingConsumer() const { return pending_consumer_; }
    uint32_t pendingMessageId() const { return pending_message_id_; }
    uint64_t pendingLocalRequestId() const
    {
        return pending_transaction_.local_request_id;
    }
    uint32_t nextWireMessageId() const
    {
        return session_ != nullptr ? session_->nextWireMessageId() : 0u;
    }
    bool reserveWireGroup(RpmConsumer consumer, uint32_t slots,
                          uint32_t other_headroom, uint32_t *token_out)
    {
        if (!isConsumer(consumer) || !ownsSession() ||
            stage_ != RpmSharedStage::Open ||
            !session_->resourceSubmitEnabled() ||
            session_->faulted() || session_->quarantined())
            return false;
        return session_->reserveWireTransactions(
            slots, other_headroom, currentReservationBinding(consumer),
            token_out);
    }
    bool releaseWireGroup(RpmConsumer consumer, uint32_t token)
    {
        if (!isConsumer(consumer) || token == 0u || !ownsSession() ||
            !session_->resourceSubmitEnabled())
            return false;
        return session_->releaseWireReservation(
            token, currentReservationBinding(consumer));
    }
    uint32_t activeWireTransactions() const
    {
        return session_ != nullptr ? session_->activeWireTransactions() : 0u;
    }
    uint32_t reservedWireSlots() const
    {
        return session_ != nullptr ? session_->reservedWireSlots() : 0u;
    }
    uint32_t availableWireSlots() const
    {
        return session_ != nullptr ? session_->availableWireSlots() : 0u;
    }
    uint32_t sessionGeneration() const
    {
        return session_ != nullptr ? session_->ownerGeneration() : 0u;
    }
    uint32_t sessionBindingEpoch() const
    {
        return session_ != nullptr ? session_->bindingEpoch() : 0u;
    }
    uint32_t noWaitSubmits() const { return no_wait_submits_; }
    uint32_t lateNoWaitReplies() const { return late_no_wait_replies_; }
    uint32_t staleNoWaitReplies() const { return stale_no_wait_replies_; }
    uint32_t noWaitNacks() const { return no_wait_nacks_; }
    bool replyReady() const { return reply_ready_; }
    RpmConsumer replyConsumer() const { return reply_consumer_; }
    uint32_t replyMessageId() const { return reply_message_id_; }
    RpmSharedBlocker lastBlocker() const { return last_blocker_; }
    RpmSessionBlocker lastSlotBlocker() const { return last_slot_blocker_; }
    uint32_t unknownControlCount() const { return unknown_control_; }
    uint32_t unknownChannelDataCount() const { return unknown_channel_data_; }
    uint32_t ringChangedCount() const { return ring_changed_; }
    uint32_t repliesDelivered() const { return replies_delivered_; }
    uint32_t releases() const { return releases_; }
    uint32_t lastOtherRcid() const { return last_other_rcid_; }
    uint32_t submits(RpmConsumer consumer) const
    {
        if (!isConsumer(consumer)) return 0u;
        return submits_[consumerIndex(consumer)];
    }
    uint32_t ownerGeneration() const
    {
        return slot_ != nullptr ? slot_->ownerGeneration() : 0u;
    }
    uint32_t bindingEpoch() const
    {
        return slot_ != nullptr ? slot_->bindingEpoch() : 0u;
    }
    const RpmTxResult &lastTx() const { return last_tx_; }

private:
    cheeseburger_rpm_v0::RpmV0ReservationBinding currentReservationBinding(
        RpmConsumer consumer) const
    {
        cheeseburger_rpm_v0::RpmV0ReservationBinding binding = {};
        binding.owner_generation =
            session_ != nullptr ? session_->ownerGeneration() : 0u;
        binding.binding_epoch =
            session_ != nullptr ? session_->bindingEpoch() : 0u;
        binding.claim_serial =
            session_ != nullptr ? session_->accessClaimSerial() : 0u;
        binding.slot_token = slot_token_;
        binding.consumer = static_cast<uint32_t>(consumer);
        return binding;
    }

    static bool isValidMxClientRequest(const uint32_t *words,
                                       uint32_t word_count)
    {
        return cheeseburger_rpm_owner_transport::isValidOwnerMxRequest(
            words, word_count);
    }

    static bool isConsumer(RpmConsumer consumer)
    {
        return consumer != RpmConsumer::None &&
               consumer != RpmConsumer::Count &&
               static_cast<uint8_t>(consumer) <
                   static_cast<uint8_t>(RpmConsumer::Count);
    }

    static uint32_t consumerIndex(RpmConsumer consumer)
    {
        switch (consumer) {
        case RpmConsumer::Bluetooth: return 0u;
        case RpmConsumer::Wifi: return 1u;
        case RpmConsumer::Gpu: return 2u;
        default: return 3u;
        }
    }

    bool bindAuthorizedWithSessionRole(const RpmRingOps &ops,
                                       const cb_smem::RpmLayout &layout,
                                       bool handshake_only)
    {
        last_blocker_ = RpmSharedBlocker::None;
        if (stage_ != RpmSharedStage::Authorized) {
            last_blocker_ = RpmSharedBlocker::InvalidStage;
            return false;
        }
        if (!cheeseburger_rpm_ring::validOps(ops) ||
            !cb_smem::rpmPvt1(layout)) {
            last_blocker_ = RpmSharedBlocker::InvalidArgument;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        // The claim below is the session's only admission point.  If it
        // fails, another owner holds the session: undo only our own slot
        // grant and never touch that session.
        if (!session_->claimExclusiveAccess()) {
            last_blocker_ = RpmSharedBlocker::ExclusiveAccessBusy;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        session_claimed_ = true;
        // A faulted/uncertain session from a previous dirty invalidation must
        // not be read again: stop before any queue access.
        if (session_->faulted() || session_->quarantined()) {
            last_blocker_ = RpmSharedBlocker::SessionFaulted;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        // Read-only queue gate before enabling/binding anything.  A dirty or
        // unstable pair means a previous or concurrent session may still own
        // this FIFO.  Stop with zero writes and never clear an index.
        const RpmQueueState q = cheeseburger_rpm_ring::readQueues(ops, layout);
        if (!q.stable) {
            last_blocker_ = RpmSharedBlocker::QueueUnstable;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        if (!q.tx_valid || !q.rx_valid) {
            last_blocker_ = RpmSharedBlocker::QueueInvalid;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        if (q.tx_pending != 0u || q.rx_pending != 0u) {
            last_blocker_ = RpmSharedBlocker::QueueNotEmpty;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        const bool enabled = handshake_only
            ? session_->enableProductionHandshakeOnly(true)
            : session_->enableProduction(true);
        if (!enabled) {
            last_blocker_ = RpmSharedBlocker::ProductionEnableRefused;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        session_enabled_ = true;
        if (!session_->bindProduction(ops, layout)) {
            last_blocker_ = RpmSharedBlocker::BindRefused;
            (void)session_->enableProduction(false);
            session_enabled_ = false;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        bound_generation_ = session_->ownerGeneration();
        bound_binding_ = session_->bindingEpoch();
        bound_claim_serial_ = session_->accessClaimSerial();
        ops_ = ops;
        layout_ = layout;
        have_layout_ = true;
        owned_ = true;
        stage_ = RpmSharedStage::Acquired;
        return true;
    }

    // Opt-in cold handshake binding, reachable only through the host-only
    // ColdHandshakeAdapter friend.  It deliberately differs from the default
    // bindAuthorizedWithSessionRole gate in exactly one reviewed way: the RX
    // queue may contain a bounded prefix of already-arrived VERSION requests.
    // Those bytes must match the preflight view exactly, TX must still be zero,
    // and any pre-existing VERSION_ACK is rejected and left untouched.  The
    // default QueueNotEmpty path above is unchanged.
    bool bindAuthorizedColdHandshake(const RpmRingOps &ops,
                                     const cb_smem::RpmLayout &layout,
                                     const RpmColdHandshakeBindView &view)
    {
        last_blocker_ = RpmSharedBlocker::None;
        if (stage_ != RpmSharedStage::Authorized) {
            last_blocker_ = RpmSharedBlocker::InvalidStage;
            return false;
        }
        if (!cheeseburger_rpm_ring::validOps(ops) ||
            !cb_smem::rpmPvt1(layout) || view.word_count > 64u ||
            (view.word_count != 0u && view.words == nullptr)) {
            last_blocker_ = RpmSharedBlocker::InvalidArgument;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        }
        auto reject = [&](RpmSharedBlocker blocker) {
            last_blocker_ = blocker;
            releaseOwnedGrant();
            stage_ = RpmSharedStage::Stopped;
            return false;
        };
        if (!session_->claimExclusiveAccess())
            return reject(RpmSharedBlocker::ExclusiveAccessBusy);
        session_claimed_ = true;
        if (session_->faulted() || session_->quarantined())
            return reject(RpmSharedBlocker::SessionFaulted);

        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops, layout);
        if (!q.stable) return reject(RpmSharedBlocker::QueueUnstable);
        if (!q.tx_valid || !q.rx_valid)
            return reject(RpmSharedBlocker::QueueInvalid);
        if (q.tx.tail != 0u || q.tx.head != 0u || q.rx.tail != 0u)
            return reject(RpmSharedBlocker::QueueNotEmpty);
        if ((q.rx.head & 7u) != 0u || q.rx.head > 256u ||
            q.rx.head != view.rx_head || view.tx_tail != 0u ||
            view.tx_head != 0u || view.rx_tail != 0u ||
            view.rx_head != q.rx.head || view.word_count != q.rx.head / 4u)
            return reject(RpmSharedBlocker::ColdHandshakeChanged);
        for (uint32_t i = 0u; i < view.word_count; ++i) {
            if (cheeseburger_rpm_ring::ringRead32(
                    ops, layout.rx + 8u + i * 4u) != view.words[i])
                return reject(RpmSharedBlocker::ColdHandshakeChanged);
        }
        for (uint32_t i = 0u; i < view.word_count; i += 2u) {
            const uint32_t word0 = view.words[i];
            const uint32_t word1 = view.words[i + 1u];
            const uint32_t command = word0 & 0xffffu;
            const uint32_t version = word0 >> 16u;
            if (version == 1u && command == 1u && word1 == 0u)
                return reject(RpmSharedBlocker::ColdHandshakeInitialAck);
            if (version != 1u || command != 0u)
                return reject(RpmSharedBlocker::ColdHandshakeUnsupportedInitial);
        }

        if (!session_->enableProductionHandshakeOnly(true))
            return reject(RpmSharedBlocker::ProductionEnableRefused);
        session_enabled_ = true;
        if (!session_->bindProduction(ops, layout)) {
            (void)session_->enableProduction(false);
            session_enabled_ = false;
            return reject(RpmSharedBlocker::BindRefused);
        }
        bound_generation_ = session_->ownerGeneration();
        bound_binding_ = session_->bindingEpoch();
        bound_claim_serial_ = session_->accessClaimSerial();
        ops_ = ops;
        layout_ = layout;
        have_layout_ = true;
        owned_ = true;
        stage_ = RpmSharedStage::Acquired;
        return true;
    }

    // Read-only capability check used by the friend adapter before any
    // snapshot revalidation.  It performs no ring/MMIO access; a revoked
    // Production grant must stop the adapter before it reads again.
    bool coldHandshakeBindingValid() const
    {
        return stage_ == RpmSharedStage::Acquired && ownsSession();
    }

    // Revalidate a bound cold handshake immediately before the adapter is
    // about to publish its VERSION request.  This closes the previously
    // untested bind-to-send gap, but it does NOT make the subsequent
    // check->publish sequence atomic: the adapter must still report that the
    // final check-to-write window is unproven.
    bool coldHandshakeSnapshotStillValid(const RpmRingOps &ops,
                                          const cb_smem::RpmLayout &layout,
                                          const RpmColdHandshakeBindView &view)
    {
        last_blocker_ = RpmSharedBlocker::None;
        if (!cheeseburger_rpm_ring::validOps(ops) ||
            !cb_smem::rpmPvt1(layout) || view.word_count > 64u ||
            (view.word_count != 0u && view.words == nullptr)) {
            last_blocker_ = RpmSharedBlocker::InvalidArgument;
            return false;
        }
        const RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops, layout);
        if (!q.stable) {
            last_blocker_ = RpmSharedBlocker::QueueUnstable;
            return false;
        }
        if (!q.tx_valid || !q.rx_valid) {
            last_blocker_ = RpmSharedBlocker::QueueInvalid;
            return false;
        }
        if (q.tx.tail != 0u || q.tx.head != 0u || q.rx.tail != 0u) {
            last_blocker_ = RpmSharedBlocker::QueueNotEmpty;
            return false;
        }
        if ((q.rx.head & 7u) != 0u || q.rx.head > 256u) {
            last_blocker_ = RpmSharedBlocker::ColdHandshakeUnsupportedInitial;
            return false;
        }
        // Detect any pre-existing ACK before index/content comparison so the
        // adapter can report the concrete freshness violation.
        for (uint32_t i = 0u; i < q.rx.head / 8u; ++i) {
            const uint32_t word0 = cheeseburger_rpm_ring::ringRead32(
                ops, layout.rx + 8u + i * 8u);
            const uint32_t word1 = cheeseburger_rpm_ring::ringRead32(
                ops, layout.rx + 12u + i * 8u);
            const uint32_t command = word0 & 0xffffu;
            const uint32_t version = word0 >> 16u;
            if (version == 1u && command == 1u && word1 == 0u) {
                last_blocker_ = RpmSharedBlocker::ColdHandshakeInitialAck;
                return false;
            }
            if (version != 1u || command != 0u) {
                last_blocker_ = RpmSharedBlocker::ColdHandshakeUnsupportedInitial;
                return false;
            }
        }
        if (q.rx.head != view.rx_head || view.tx_tail != 0u ||
            view.tx_head != 0u || view.rx_tail != 0u ||
            view.rx_head != q.rx.head || view.word_count != q.rx.head / 4u) {
            last_blocker_ = RpmSharedBlocker::ColdHandshakeChanged;
            return false;
        }
        for (uint32_t i = 0u; i < view.word_count; ++i) {
            if (cheeseburger_rpm_ring::ringRead32(
                    ops, layout.rx + 8u + i * 4u) != view.words[i]) {
                last_blocker_ = RpmSharedBlocker::ColdHandshakeChanged;
                return false;
            }
        }
        return true;
    }

    void fail()
    {
        stage_ = RpmSharedStage::Stopped;
    }

    bool sessionIdentityMatches() const
    {
        return owned_ && session_ != nullptr &&
               session_->exclusiveAccessClaimed() &&
               session_->ownerGeneration() == bound_generation_ &&
               session_->bindingEpoch() == bound_binding_ &&
               session_->accessClaimSerial() == bound_claim_serial_;
    }

    bool ownsSession() const
    {
        return sessionIdentityMatches() && slot_token_ != 0u &&
               slot_ != nullptr &&
               slot_->validForGrant(RpmSessionRole::Production,
                                    slot_token_);
    }

    // Shared cleanup for release()/abandon().  When the credential is still
    // valid it performs the normal unbind snapshot; when it was revoked it
    // uses invalidateBindingWithoutIo() with the exact owner generation,
    // binding epoch and access-claim serial captured at bind time.  It never
    // reads or writes MMIO on the invalidated path and never touches a
    // session whose identity changed (e.g. a new owner).
    bool cleanupOwned(bool allow_normal_unbind, bool *clean_out)
    {
        *clean_out = false;
        if (!owned_ || !sessionIdentityMatches()) return false;
        // Capacity reservations are pure session-ledger state.  Drop only
        // unused capacity for this exact old owner/claim binding; published
        // unretired entries and the wire-id high-water remain untouched.
        const cheeseburger_rpm_v0::RpmV0ReservationBinding owner_binding =
            currentReservationBinding(RpmConsumer::None);
        (void)session_->releaseWireReservationsForOwner(owner_binding);
        const bool normal = allow_normal_unbind && ownsSession();
        bool clean = false;
        if (normal) {
            clean = !has_pending_ && !reply_ready_ &&
                    !session_->replyPending() &&
                    !session_->reassemblyActive() && !session_->faulted();
            if (session_->bound()) session_->unbind();
            if (session_->productionEnabled() &&
                !session_->enableProduction(false))
                clean = false;
        } else {
            if (!session_->invalidateBindingWithoutIo(
                    bound_generation_, bound_binding_, bound_claim_serial_))
                return false;
            clean = false;
        }
        if (session_->exclusiveAccessClaimed())
            (void)session_->releaseExclusiveAccess();
        const bool released = slot_ != nullptr && slot_token_ != 0u &&
            slot_->releaseGrant(RpmSessionRole::Production, slot_token_);
        slot_token_ = 0u;
        owned_ = false;
        session_claimed_ = false;
        session_enabled_ = false;
        stage_ = RpmSharedStage::Released;
        ++releases_;
        if (normal && !released) clean = false;
        *clean_out = clean;
        return true;
    }

    void releaseOwnedGrant()
    {
        if (session_ != nullptr && session_claimed_ &&
            session_->exclusiveAccessClaimed())
            (void)session_->releaseExclusiveAccess();
        session_claimed_ = false;
        if (slot_ != nullptr && slot_token_ != 0u)
            (void)slot_->releaseGrant(RpmSessionRole::Production,
                                      slot_token_);
        slot_token_ = 0u;
        owned_ = false;
    }

    bool drainIgnoredReplyMailbox()
    {
        uint32_t discard[cheeseburger_rpm_mx::kRpmMaxReplyWords] = {};
        uint32_t count = 0u;
        return session_->receiveReply(
                   discard, cheeseburger_rpm_mx::kRpmMaxReplyWords, &count) ==
               RpmReceiveStatus::Frame;
    }

    RpmSharedEvent classifyCommitted(RpmSharedPollResult &out)
    {
        const cheeseburger_rpm_owner_transport::RpmOwnerDispatchResult &d =
            session_->lastDispatch();
        const RpmRxFrame &f = session_->lastClassified();
        using A = cheeseburger_rpm_owner_transport::RpmOwnerDispatchAction;
        switch (d.action) {
        case A::SendVersionAck:
        case A::SendOpenAck:
            return RpmSharedEvent::HandshakeControl;
        case A::OtherControlIgnored:
            ++unknown_control_;
            last_other_rcid_ = f.p1;
            out.other_rcid = f.p1;
            return RpmSharedEvent::UnknownControl;
        case A::ReplyQueued: {
            const cheeseburger_rpm_v0::RpmReply &reply =
                (d.reassembly.action ==
                 cheeseburger_rpm_reassembly::RpmReassemblyAction::Complete)
                    ? d.reassembly.reply : d.frame.reply;
            out.reply_message_id = reply.message_id;
            const cheeseburger_rpm_v0::RpmV0WireLedgerEntry *entry =
                session_->findWireTransaction(reply.message_id);
            if (entry == nullptr) {
                // Never issued in this session: unknown/wrong id.  Keep the
                // existing strict UnmatchedReply terminal behavior.
                fail();
                out.blocker = RpmSharedBlocker::UnmatchedReply;
                return RpmSharedEvent::UnmatchedReply;
            }
            if (entry->reply_seen || entry->retired) {
                fail();
                out.blocker = RpmSharedBlocker::UnmatchedReply;
                return RpmSharedEvent::DuplicateReply;
            }
            // The reply carries only the wire msg_id.  Local session and
            // binding epochs are checked in addition to the session-scoped
            // monotonic id, but they are never claimed to exist on the wire.
            const cheeseburger_rpm_v0::RpmV0CorrelationResult correlated =
                cheeseburger_rpm_v0::correlateRpmV0Reply(
                    entry->txn, reply, session_->ownerGeneration(),
                    session_->bindingEpoch());
            if (entry->txn.wait_mode ==
                cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck) {
                if (!has_pending_ ||
                    pending_message_id_ != reply.message_id) {
                    fail();
                    out.blocker = RpmSharedBlocker::UnmatchedReply;
                    return RpmSharedEvent::StaleReply;
                }
                if (correlated.status ==
                        cheeseburger_rpm_v0::RpmV0CorrelationStatus::MatchedAck ||
                    correlated.status ==
                        cheeseburger_rpm_v0::RpmV0CorrelationStatus::MatchedNack) {
                    if (!session_->markWireReplySeen(reply.message_id)) {
                        fail();
                        out.blocker = RpmSharedBlocker::ReplyPending;
                        return RpmSharedEvent::Rejected;
                    }
                    reply_ready_ = true;
                    reply_consumer_ = pending_consumer_;
                    reply_message_id_ = reply.message_id;
                    out.reply_consumer = reply_consumer_;
                    return RpmSharedEvent::ReplyReady;
                }
                fail();
                out.blocker = RpmSharedBlocker::UnmatchedReply;
                if (correlated.status ==
                        cheeseburger_rpm_v0::RpmV0CorrelationStatus::WrongSession ||
                    correlated.status ==
                        cheeseburger_rpm_v0::RpmV0CorrelationStatus::WrongGeneration)
                    return RpmSharedEvent::StaleReply;
                return RpmSharedEvent::UnmatchedReply;
            }
            if (entry->txn.wait_mode ==
                cheeseburger_rpm_v0::RpmV0WaitMode::NoWait) {
                // A NoWait request was published without a synchronous waiter.
                // A late reply is known only by the session ledger id: consume
                // it without delivery, but never let a NACK or duplicate look
                // like success or a fresh transaction.
                const bool nack = reply.remote_error;
                const bool stale =
                    (correlated.status ==
                         cheeseburger_rpm_v0::RpmV0CorrelationStatus::WrongSession ||
                     correlated.status ==
                         cheeseburger_rpm_v0::RpmV0CorrelationStatus::WrongGeneration);
                if (!session_->markWireReplySeen(reply.message_id) ||
                    !session_->retireWireTransaction(reply.message_id)) {
                    fail();
                    out.blocker = RpmSharedBlocker::UnmatchedReply;
                    return RpmSharedEvent::Rejected;
                }
                if (!drainIgnoredReplyMailbox()) {
                    fail();
                    out.blocker = RpmSharedBlocker::ReplyPending;
                    return RpmSharedEvent::ReplyPending;
                }
                if (nack) {
                    ++no_wait_nacks_;
                    return RpmSharedEvent::NoWaitNackObserved;
                }
                if (stale) {
                    ++stale_no_wait_replies_;
                    return RpmSharedEvent::StaleNoWaitReplyIgnored;
                }
                if (correlated.status ==
                    cheeseburger_rpm_v0::RpmV0CorrelationStatus::NoWaitReplyObserved) {
                    ++late_no_wait_replies_;
                    return RpmSharedEvent::NoWaitReplyIgnored;
                }
                fail();
                out.blocker = RpmSharedBlocker::UnmatchedReply;
                return RpmSharedEvent::UnmatchedReply;
            }
            fail();
            out.blocker = RpmSharedBlocker::UnmatchedReply;
            return RpmSharedEvent::UnmatchedReply;
        }
        case A::ChunkAccepted:
            return RpmSharedEvent::ReplyChunk;
        default:
            return RpmSharedEvent::HandshakeControl;
        }
    }

    RpmSessionSlot *slot_ = nullptr;
    RpmOwnerSessionCore *session_ = nullptr;
    RpmRingOps ops_ = {};
    cb_smem::RpmLayout layout_ = {};
    bool have_layout_ = false;
    uint32_t slot_token_ = 0u;
    uint32_t bound_generation_ = 0u;
    uint32_t bound_binding_ = 0u;
    uint32_t bound_claim_serial_ = 0u;
    bool owned_ = false;
    bool session_claimed_ = false;
    bool session_enabled_ = false;
    RpmSharedStage stage_ = RpmSharedStage::Closed;
    RpmSharedBlocker last_blocker_ = RpmSharedBlocker::None;
    RpmSessionBlocker last_slot_blocker_ = RpmSessionBlocker::None;
    RpmTxResult last_tx_ = {};
    bool has_pending_ = false;
    RpmConsumer pending_consumer_ = RpmConsumer::None;
    uint32_t pending_message_id_ = 0u;
    cheeseburger_rpm_v0::RpmV0WireTransaction pending_transaction_ = {};
    uint64_t next_local_request_id_ = 1u;
    bool reply_ready_ = false;
    RpmConsumer reply_consumer_ = RpmConsumer::None;
    uint32_t reply_message_id_ = 0u;
    uint32_t unknown_control_ = 0u;
    uint32_t unknown_channel_data_ = 0u;
    uint32_t ring_changed_ = 0u;
    uint32_t replies_delivered_ = 0u;
    uint32_t no_wait_submits_ = 0u;
    uint32_t late_no_wait_replies_ = 0u;
    uint32_t stale_no_wait_replies_ = 0u;
    uint32_t no_wait_nacks_ = 0u;
    uint32_t releases_ = 0u;
    uint32_t last_other_rcid_ = 0u;
    uint32_t submits_[4] = {0u, 0u, 0u, 0u};
};

}  // namespace cheeseburger_rpm_shared_entry


