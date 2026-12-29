// SPDX-License-Identifier: BSD-2-Clause-Patent
// Non-production correlation layer for the existing W1 diagnostic requests.
//
// The raw W1 probes predate the shared RPM v0 allocator and deliberately use
// the legacy on-wire message ids 1..9.  In the vendor protocol and in
// CheeseburgerRpmV0Core.h, 1 is the "unsent" sentinel and the public production
// validator rejects it.  This layer keeps that public contract unchanged:
//
//   * the real on-wire id remains exactly 1..9 (no wire bytes change);
//   * an internal ledger key >= 0x80000000 is allocated only for the private
//     RpmV0WireLedger slot state and is never emitted on the wire;
//   * the mapping between the internal key and the legacy wire id is stored in
//     one record, so it is bidirectional and checked on every reply;
//   * only a legacy W1Diagnostic identity (never Production or
//     ProductionHandshake) may start or observe a W1 transaction;
//   * at most one W1 request may be outstanding per correlator, and a legacy
//     wire id may not be reused in the same boot/correlator instance.  The
//     wire reply carries no generation, so reuse would be indistinguishable
//     from a late duplicate and is refused instead of guessed;
//   * a same-owner remap (binding_epoch increasing) is accepted because the
//     Native W1 path binds and unbinds around every send and poll.  A changed
//     owner generation/session, a role change, or a regressed binding epoch is
//     never accepted as the same transaction.
//
// This header is pure host/kernel logic and performs no MMIO, SCM, power or
// RPM submit operation.  NativeCheeseburgerInput.cpp still owns the existing
// W1 TX permission, ring order and power policy.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmV0Core.h"

namespace cheeseburger_rpm_w1 {

constexpr uint32_t kLegacyWireMessageIdFirst = 1u;
constexpr uint32_t kLegacyWireMessageIdLast = 9u;
constexpr uint32_t kInternalLedgerKeyFirst = 0x80000000u;
constexpr uint32_t kMaxRequestRecords =
    cheeseburger_rpm_v0::kRpmV0WireLedgerCapacity;

// The public allocator still rejects reserveFresh(1) and the production
// validator still rejects isValidWireMessageId(1); those contracts are not
// changed here.  Only the private ledger-key allocator below starts above 2.

static inline bool isLegacyW1WireMessageId(uint32_t message_id)
{
    return message_id >= kLegacyWireMessageIdFirst &&
           message_id <= kLegacyWireMessageIdLast;
}

enum class RpmW1RequestState : uint8_t {
    Empty = 0,
    Prepared,
    Published,
    SendRefused,
    SendUncertain,
    TimedOut,
    WaitAborted,
    Acked,
    Nacked,
};

static inline const char *rpmW1RequestStateName(RpmW1RequestState state)
{
    switch (state) {
    case RpmW1RequestState::Empty: return "empty";
    case RpmW1RequestState::Prepared: return "prepared";
    case RpmW1RequestState::Published: return "published";
    case RpmW1RequestState::SendRefused: return "send-refused";
    case RpmW1RequestState::SendUncertain: return "send-uncertain";
    case RpmW1RequestState::TimedOut: return "timed-out";
    case RpmW1RequestState::WaitAborted: return "wait-aborted";
    case RpmW1RequestState::Acked: return "acked";
    case RpmW1RequestState::Nacked: return "nacked";
    default: return "invalid";
    }
}

enum class RpmW1CorrelationStatus : uint8_t {
    Ok = 0,
    InvalidLegacyWireMessageId,
    InvalidOwnerIdentity,
    RoleConflict,
    UnresolvedRequestPresent,
    LegacyWireMessageIdAlreadyUsed,
    LedgerFull,
    NoMatchingRequest,
    RequestNotPrepared,
    RequestAlreadyResolved,
    OwnerMismatch,
    BindingEpochRegressed,
    InvalidReply,
    UnmatchedWireMessageId,
    UnexpectedWireMessageId,
    ReplyForUnpublishedRequest,
    ReplyForUncertainRequest,
    LateOrDuplicateReply,
    LedgerMismatch,
    MatchedAck,
    MatchedNack,
};

static inline const char *rpmW1CorrelationStatusName(
    RpmW1CorrelationStatus status)
{
    switch (status) {
    case RpmW1CorrelationStatus::Ok: return "ok";
    case RpmW1CorrelationStatus::InvalidLegacyWireMessageId:
        return "invalid-legacy-wire-id";
    case RpmW1CorrelationStatus::InvalidOwnerIdentity:
        return "invalid-owner-identity";
    case RpmW1CorrelationStatus::RoleConflict: return "role-conflict";
    case RpmW1CorrelationStatus::UnresolvedRequestPresent:
        return "unresolved-request-present";
    case RpmW1CorrelationStatus::LegacyWireMessageIdAlreadyUsed:
        return "legacy-wire-id-already-used";
    case RpmW1CorrelationStatus::LedgerFull: return "ledger-full";
    case RpmW1CorrelationStatus::NoMatchingRequest:
        return "no-matching-request";
    case RpmW1CorrelationStatus::RequestNotPrepared:
        return "request-not-prepared";
    case RpmW1CorrelationStatus::RequestAlreadyResolved:
        return "request-already-resolved";
    case RpmW1CorrelationStatus::OwnerMismatch: return "owner-mismatch";
    case RpmW1CorrelationStatus::BindingEpochRegressed:
        return "binding-epoch-regressed";
    case RpmW1CorrelationStatus::InvalidReply: return "invalid-reply";
    case RpmW1CorrelationStatus::UnmatchedWireMessageId:
        return "unmatched-wire-id";
    case RpmW1CorrelationStatus::UnexpectedWireMessageId:
        return "unexpected-wire-id";
    case RpmW1CorrelationStatus::ReplyForUnpublishedRequest:
        return "reply-for-unpublished-request";
    case RpmW1CorrelationStatus::ReplyForUncertainRequest:
        return "reply-for-uncertain-request";
    case RpmW1CorrelationStatus::LateOrDuplicateReply:
        return "late-or-duplicate-reply";
    case RpmW1CorrelationStatus::LedgerMismatch: return "ledger-mismatch";
    case RpmW1CorrelationStatus::MatchedAck: return "matched-ack";
    case RpmW1CorrelationStatus::MatchedNack: return "matched-nack";
    default: return "invalid";
    }
}

// The caller supplies the stable owner/session identity plus the current
// mapping binding epoch.  `role` must be the arbiter's W1Diagnostic role; this
// layer deliberately does not depend on the owner-session Production enums.
struct RpmW1OwnerIdentity {
    cheeseburger_rpm_session::RpmSessionRole role;
    uint32_t session;
    uint32_t owner_generation;
    uint32_t binding_epoch;
};

struct RpmW1RequestRecord {
    bool used;
    RpmW1RequestState state;
    uint32_t legacy_wire_message_id;
    uint32_t ledger_key;  // internal only; never emitted on the wire
    uint64_t local_request_id;
    RpmW1OwnerIdentity owner;
    uint32_t published_binding_epoch;
    uint32_t reply_binding_epoch;
};

struct RpmW1BeginResult {
    RpmW1CorrelationStatus status;
    uint64_t local_request_id;
    uint32_t legacy_wire_message_id;
    uint32_t ledger_key;
};

struct RpmW1ReplyResult {
    RpmW1CorrelationStatus status;
    cheeseburger_rpm_v0::RpmReplyParseStatus parse_status;
    bool valid;
    bool matched;
    bool remote_error;
    uint32_t legacy_wire_message_id;
    uint32_t ledger_key;
    uint64_t local_request_id;
    char error_text[40];
};

static inline bool rpmW1ReplyMatched(const RpmW1ReplyResult &result)
{
    return result.matched && result.valid &&
           (result.status == RpmW1CorrelationStatus::MatchedAck ||
            result.status == RpmW1CorrelationStatus::MatchedNack);
}

class RpmW1RequestCorrelator {
public:
    RpmW1RequestCorrelator()
        : internal_ids_(kInternalLedgerKeyFirst)
    {
        clear();
    }

    RpmW1BeginResult begin(uint32_t legacy_wire_message_id,
                           const RpmW1OwnerIdentity &owner)
    {
        RpmW1BeginResult out = {};
        out.status = validateOwner(owner, false);
        if (out.status != RpmW1CorrelationStatus::Ok)
            return out;
        if (!isLegacyW1WireMessageId(legacy_wire_message_id)) {
            out.status =
                RpmW1CorrelationStatus::InvalidLegacyWireMessageId;
            return out;
        }
        if (hasUnresolvedRequest()) {
            out.status = RpmW1CorrelationStatus::UnresolvedRequestPresent;
            return out;
        }
        if (findByLegacy(legacy_wire_message_id) != nullptr) {
            out.status =
                RpmW1CorrelationStatus::LegacyWireMessageIdAlreadyUsed;
            return out;
        }
        if (internal_ids_.exhausted() || records_used_ >= kMaxRequestRecords) {
            out.status = RpmW1CorrelationStatus::LedgerFull;
            return out;
        }
        uint32_t slot = kMaxRequestRecords;
        for (uint32_t i = 0u; i < kMaxRequestRecords; ++i) {
            if (!records_[i].used) {
                slot = i;
                break;
            }
        }
        if (slot == kMaxRequestRecords) {
            out.status = RpmW1CorrelationStatus::LedgerFull;
            return out;
        }
        uint64_t local = next_local_request_id_++;
        if (next_local_request_id_ == 0u)
            next_local_request_id_ = 1u;
        if (local == 0u)
            local = next_local_request_id_++;
        RpmW1RequestRecord &record = records_[slot];
        record = {};
        record.used = true;
        record.state = RpmW1RequestState::Prepared;
        record.legacy_wire_message_id = legacy_wire_message_id;
        record.local_request_id = local;
        record.owner = owner;
        ++records_used_;
        out.status = RpmW1CorrelationStatus::Ok;
        out.local_request_id = local;
        out.legacy_wire_message_id = legacy_wire_message_id;
        return out;
    }

    RpmW1CorrelationStatus markPublished(uint64_t local_request_id,
                                         const RpmW1OwnerIdentity &owner)
    {
        RpmW1RequestRecord *record = findByLocal(local_request_id);
        if (record == nullptr)
            return RpmW1CorrelationStatus::NoMatchingRequest;
        if (record->state != RpmW1RequestState::Prepared)
            return RpmW1CorrelationStatus::RequestNotPrepared;
        RpmW1CorrelationStatus owner_status =
            checkOwner(*record, owner, true);
        if (owner_status != RpmW1CorrelationStatus::Ok)
            return owner_status;
        if (!isLegacyW1WireMessageId(record->legacy_wire_message_id))
            return RpmW1CorrelationStatus::InvalidLegacyWireMessageId;
        uint32_t ledger_key = 0u;
        if (!internal_ids_.take(&ledger_key))
            return RpmW1CorrelationStatus::LedgerFull;
        cheeseburger_rpm_v0::RpmV0WireTransaction txn = {};
        txn.local_request_id = record->local_request_id;
        txn.owner_session = record->owner.session;
        txn.owner_generation = record->owner.owner_generation;
        txn.wire_message_id = ledger_key;  // private ledger key, not wire id
        txn.wait_mode = cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck;
        txn.send_accepted = true;
        txn.retired = false;
        if (!ledger_.add(txn)) {
            return RpmW1CorrelationStatus::LedgerFull;
        }
        record->ledger_key = ledger_key;
        record->published_binding_epoch = owner.binding_epoch;
        record->state = RpmW1RequestState::Published;
        return RpmW1CorrelationStatus::Ok;
    }

    RpmW1CorrelationStatus markSendRefused(
        uint64_t local_request_id, const RpmW1OwnerIdentity &owner)
    {
        RpmW1RequestRecord *record = findByLocal(local_request_id);
        if (record == nullptr)
            return RpmW1CorrelationStatus::NoMatchingRequest;
        if (record->state != RpmW1RequestState::Prepared)
            return RpmW1CorrelationStatus::RequestNotPrepared;
        RpmW1CorrelationStatus owner_status =
            checkOwner(*record, owner, false);
        if (owner_status != RpmW1CorrelationStatus::Ok)
            return owner_status;
        record->state = RpmW1RequestState::SendRefused;
        return RpmW1CorrelationStatus::Ok;
    }

    RpmW1CorrelationStatus markSendUncertain(
        uint64_t local_request_id, const RpmW1OwnerIdentity &owner)
    {
        RpmW1RequestRecord *record = findByLocal(local_request_id);
        if (record == nullptr)
            return RpmW1CorrelationStatus::NoMatchingRequest;
        if (record->state != RpmW1RequestState::Prepared)
            return RpmW1CorrelationStatus::RequestNotPrepared;
        RpmW1CorrelationStatus owner_status =
            checkOwner(*record, owner, false);
        if (owner_status != RpmW1CorrelationStatus::Ok)
            return owner_status;
        record->state = RpmW1RequestState::SendUncertain;
        return RpmW1CorrelationStatus::Ok;
    }

    RpmW1CorrelationStatus markTimedOut(
        uint64_t local_request_id, const RpmW1OwnerIdentity &owner)
    {
        return markWaitEnded(local_request_id, owner,
                             RpmW1RequestState::TimedOut);
    }

    RpmW1CorrelationStatus markWaitAborted(
        uint64_t local_request_id, const RpmW1OwnerIdentity &owner)
    {
        return markWaitEnded(local_request_id, owner,
                             RpmW1RequestState::WaitAborted);
    }

    // Observe one complete strict v0 reply.  A reply is matched only when the
    // legacy on-wire id resolves to the sole Published record, the caller is
    // still the same W1 owner/session, and the binding epoch has not regressed.
    // The internal ledger key is used only for slot/reply/retire bookkeeping.
    RpmW1ReplyResult observeReply(const uint32_t *words, uint32_t bytes,
                                  const RpmW1OwnerIdentity &current)
    {
        return observeReplyInternal(words, bytes, 0u, false, current);
    }

    RpmW1ReplyResult observeReplyExpected(
        const uint32_t *words, uint32_t bytes,
        uint32_t expected_legacy_wire_message_id,
        const RpmW1OwnerIdentity &current)
    {
        return observeReplyInternal(words, bytes,
                                    expected_legacy_wire_message_id, true,
                                    current);
    }

    bool hasUnresolvedRequest() const
    {
        return unresolvedCount() != 0u;
    }

    uint32_t unresolvedCount() const
    {
        uint32_t count = 0u;
        for (uint32_t i = 0u; i < kMaxRequestRecords; ++i) {
            if (!records_[i].used)
                continue;
            switch (records_[i].state) {
            case RpmW1RequestState::Prepared:
            case RpmW1RequestState::Published:
            case RpmW1RequestState::SendUncertain:
            case RpmW1RequestState::TimedOut:
            case RpmW1RequestState::WaitAborted:
                ++count;
                break;
            default:
                break;
            }
        }
        return count;
    }

    uint32_t recordsUsed() const { return records_used_; }
    uint32_t activeLedgerCount() const { return ledger_.activeCount(); }
    uint32_t availableLedgerSlots() const
    {
        return ledger_.normalAvailable();
    }

    const RpmW1RequestRecord *findByLegacy(uint32_t legacy_id) const
    {
        for (uint32_t i = 0u; i < kMaxRequestRecords; ++i) {
            if (records_[i].used &&
                records_[i].legacy_wire_message_id == legacy_id)
                return &records_[i];
        }
        return nullptr;
    }

    const RpmW1RequestRecord *findByLocal(uint64_t local_request_id) const
    {
        for (uint32_t i = 0u; i < kMaxRequestRecords; ++i) {
            if (records_[i].used &&
                records_[i].local_request_id == local_request_id)
                return &records_[i];
        }
        return nullptr;
    }

    const RpmW1RequestRecord *findByLedgerKey(uint32_t ledger_key) const
    {
        for (uint32_t i = 0u; i < kMaxRequestRecords; ++i) {
            if (records_[i].used && records_[i].ledger_key != 0u &&
                records_[i].ledger_key == ledger_key)
                return &records_[i];
        }
        return nullptr;
    }

private:
    RpmW1RequestRecord *findByLocal(uint64_t local_request_id)
    {
        for (uint32_t i = 0u; i < kMaxRequestRecords; ++i) {
            if (records_[i].used &&
                records_[i].local_request_id == local_request_id)
                return &records_[i];
        }
        return nullptr;
    }

    static RpmW1CorrelationStatus validateOwner(
        const RpmW1OwnerIdentity &owner, bool require_binding)
    {
        if (owner.role != cheeseburger_rpm_session::RpmSessionRole::W1Diagnostic)
            return RpmW1CorrelationStatus::RoleConflict;
        if (owner.session == 0u || owner.owner_generation == 0u ||
            (require_binding && owner.binding_epoch == 0u))
            return RpmW1CorrelationStatus::InvalidOwnerIdentity;
        return RpmW1CorrelationStatus::Ok;
    }

    static RpmW1CorrelationStatus checkOwner(
        const RpmW1RequestRecord &record, const RpmW1OwnerIdentity &current,
        bool require_binding)
    {
        RpmW1CorrelationStatus status = validateOwner(current, require_binding);
        if (status != RpmW1CorrelationStatus::Ok)
            return status;
        if (current.session != record.owner.session ||
            current.owner_generation != record.owner.owner_generation)
            return RpmW1CorrelationStatus::OwnerMismatch;
        const uint32_t floor = record.published_binding_epoch != 0u
                                   ? record.published_binding_epoch
                                   : record.owner.binding_epoch;
        if (current.binding_epoch < floor)
            return RpmW1CorrelationStatus::BindingEpochRegressed;
        return RpmW1CorrelationStatus::Ok;
    }

    RpmW1CorrelationStatus markWaitEnded(
        uint64_t local_request_id, const RpmW1OwnerIdentity &owner,
        RpmW1RequestState terminal)
    {
        RpmW1RequestRecord *record = findByLocal(local_request_id);
        if (record == nullptr)
            return RpmW1CorrelationStatus::NoMatchingRequest;
        if (record->state != RpmW1RequestState::Published)
            return RpmW1CorrelationStatus::RequestNotPrepared;
        RpmW1CorrelationStatus status = checkOwner(*record, owner, false);
        if (status != RpmW1CorrelationStatus::Ok)
            return status;
        record->state = terminal;
        return RpmW1CorrelationStatus::Ok;
    }

    RpmW1ReplyResult observeReplyInternal(
        const uint32_t *words, uint32_t bytes,
        uint32_t expected_legacy_wire_message_id, bool has_expected,
        const RpmW1OwnerIdentity &current)
    {
        RpmW1ReplyResult out = {};
        out.status = RpmW1CorrelationStatus::InvalidReply;
        out.parse_status =
            cheeseburger_rpm_v0::RpmReplyParseStatus::TooShort;
        RpmW1CorrelationStatus owner_status =
            validateOwner(current, true);
        if (words == nullptr || bytes < 8u || (bytes & 3u) != 0u) {
            out.status = (owner_status == RpmW1CorrelationStatus::Ok)
                             ? RpmW1CorrelationStatus::InvalidReply
                             : owner_status;
            return out;
        }
        const cheeseburger_rpm_v0::RpmReplyJudgement judged =
            cheeseburger_rpm_v0::judgeRpmV0Reply(words, bytes, 0u);
        out.parse_status = judged.status;
        out.valid = judged.valid;
        out.remote_error = judged.remote_error;
        out.legacy_wire_message_id = judged.message_id;
        out.status = owner_status;
        if (owner_status != RpmW1CorrelationStatus::Ok)
            return out;
        if (!judged.valid) {
            out.status = RpmW1CorrelationStatus::InvalidReply;
            return out;
        }
        const RpmW1RequestRecord *record =
            findByLegacy(judged.message_id);
        if (record == nullptr) {
            out.status = RpmW1CorrelationStatus::UnmatchedWireMessageId;
            return out;
        }
        out.local_request_id = record->local_request_id;
        out.ledger_key = record->ledger_key;
        if (has_expected &&
            (expected_legacy_wire_message_id != record->legacy_wire_message_id ||
             judged.message_id != expected_legacy_wire_message_id)) {
            out.status = RpmW1CorrelationStatus::UnexpectedWireMessageId;
            return out;
        }
        owner_status = checkOwner(*record, current, true);
        if (owner_status != RpmW1CorrelationStatus::Ok) {
            out.status = owner_status;
            return out;
        }
        if (record->state == RpmW1RequestState::Prepared ||
            record->state == RpmW1RequestState::SendRefused) {
            out.status =
                RpmW1CorrelationStatus::ReplyForUnpublishedRequest;
            return out;
        }
        if (record->state == RpmW1RequestState::SendUncertain) {
            out.status = RpmW1CorrelationStatus::ReplyForUncertainRequest;
            return out;
        }
        if (record->state != RpmW1RequestState::Published) {
            out.status = RpmW1CorrelationStatus::LateOrDuplicateReply;
            return out;
        }
        const cheeseburger_rpm_v0::RpmV0WireLedgerEntry *ledger_entry =
            ledger_.find(record->ledger_key);
        if (ledger_entry == nullptr || ledger_entry->retired ||
            ledger_entry->reply_seen) {
            out.status = RpmW1CorrelationStatus::LateOrDuplicateReply;
            return out;
        }
        if (ledger_entry->txn.local_request_id != record->local_request_id ||
            ledger_entry->txn.owner_session != record->owner.session ||
            ledger_entry->txn.owner_generation !=
                record->owner.owner_generation) {
            out.status = RpmW1CorrelationStatus::LedgerMismatch;
            return out;
        }
        // Reuse the shared ledger's pure state transitions.  The reply's
        // message id remains the legacy 1..9; only the private ledger key is
        // passed to the ledger.
        (void)ledger_.markReplySeen(record->ledger_key);
        (void)ledger_.retire(record->ledger_key);
        RpmW1RequestRecord *mutable_record =
            findByLocal(record->local_request_id);
        if (mutable_record == nullptr) {
            out.status = RpmW1CorrelationStatus::LedgerMismatch;
            return out;
        }
        mutable_record->reply_binding_epoch = current.binding_epoch;
        mutable_record->state = judged.remote_error
                                    ? RpmW1RequestState::Nacked
                                    : RpmW1RequestState::Acked;
        out.matched = true;
        out.remote_error = judged.remote_error;
        out.status = judged.remote_error
                         ? RpmW1CorrelationStatus::MatchedNack
                         : RpmW1CorrelationStatus::MatchedAck;
        if (judged.remote_error) {
            for (uint32_t i = 0u; i + 1u < sizeof(out.error_text); ++i) {
                out.error_text[i] = judged.error_text[i];
                if (out.error_text[i] == '\0')
                    break;
            }
        }
        return out;
    }

    void clear()
    {
        memset(records_, 0, sizeof(records_));
        ledger_ = cheeseburger_rpm_v0::RpmV0WireLedger();
        internal_ids_.resetForNewBoot(kInternalLedgerKeyFirst);
        next_local_request_id_ = 1u;
        records_used_ = 0u;
    }

    RpmW1RequestRecord records_[kMaxRequestRecords] = {};
    uint32_t records_used_ = 0u;
    uint64_t next_local_request_id_ = 1u;
    cheeseburger_rpm_v0::RpmV0WireIdAllocator internal_ids_;
    cheeseburger_rpm_v0::RpmV0WireLedger ledger_;
};

}  // namespace cheeseburger_rpm_w1
