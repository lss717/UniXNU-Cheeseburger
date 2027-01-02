// SPDX-License-Identifier: BSD-2-Clause-Patent
// Reusable host/pure RPM v0 request encoding, reply parsing, wire message-id
// allocation and reply correlation.  Nothing here maps or accesses RPM, GLINK
// or any hardware; callers provide the single owner transport and baselines.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cheeseburger_rpm_v0 {

constexpr uint32_t kTxDataHeader0 = 0x00010009u;  // lcid=1, TX_DATA_CMD=9
constexpr uint32_t kRequestMagic = 0x00716572u;   // "req\0"
constexpr uint32_t kReplyMagic = 0x00716572u;     // "req\0"
constexpr uint32_t kReplyMsgIdType = 0x2367736du; // "msg#"
constexpr uint32_t kReplyErrorType = 0x00727265u; // "err\0"
constexpr uint32_t kRequestOverheadBytes = 20u;   // request_len = data_len + 20
constexpr uint32_t kRpmHeaderBytes = 28u;         // rpm_message_header_v0
constexpr uint32_t kGlkPrefixBytes = 16u;         // GLINK command + payload prefix
constexpr uint32_t kFifoAlignmentBytes = 8u;
constexpr uint32_t kKvpHeaderBytes = 8u;
constexpr uint32_t kMaxKvpValueBytes = 8u;
constexpr uint32_t kInvalidMessageId = 0u;
constexpr uint32_t kUnsentMessageId = 1u;         // vendor wait-for-ack early return
constexpr uint32_t kFirstWireMessageId = 2u;      // first valid allocated id

static inline uint32_t align4_u32(uint32_t value)
{
    return (value + 3u) & ~3u;
}

static inline uint32_t align8_u32(uint32_t value)
{
    return (value + 7u) & ~7u;
}

static inline bool isValidWireMessageId(uint32_t message_id)
{
    return message_id >= kFirstWireMessageId;
}

struct RpmV0Kvp {
    uint32_t key;
    uint64_t value;   // little-endian bytes, up to kMaxKvpValueBytes
    uint32_t nbytes;
};

struct RpmV0Request {
    uint32_t resource_type;
    uint32_t resource_id;
    uint32_t set;
    uint32_t message_id;  // wire id, never the B3e/owner uint64 request_id
    const RpmV0Kvp *kvps;
    uint32_t kvp_count;
};

// Returns false for malformed/overflowing requests.  out_words is the exact
// 32-bit word count needed for the single-packet GLINK TX_DATA frame.
static inline bool rpmV0RequestWordCount(const RpmV0Request &request,
                                         uint32_t *out_words)
{
    if (out_words == nullptr)
        return false;
    *out_words = 0u;
    if (!isValidWireMessageId(request.message_id) ||
        request.set > 1u || request.kvps == nullptr ||
        request.kvp_count == 0u)
        return false;

    uint64_t data_len = 0u;
    for (uint32_t i = 0u; i < request.kvp_count; ++i) {
        const RpmV0Kvp &kvp = request.kvps[i];
        if (kvp.nbytes > kMaxKvpValueBytes)
            return false;
        uint64_t padded = (static_cast<uint64_t>(kvp.nbytes) + 3u) & ~3ull;
        data_len += kKvpHeaderBytes + padded;
        if (data_len > 0xffffffffu)
            return false;
    }
    if (data_len == 0u || data_len + kRequestOverheadBytes > 0xffffffffu ||
        data_len + kRpmHeaderBytes > 0xffffffffu ||
        data_len + kRpmHeaderBytes + kGlkPrefixBytes > 0xffffffffu)
        return false;

    const uint64_t msg_size = data_len + kRpmHeaderBytes;
    const uint64_t payload_bytes = msg_size + kGlkPrefixBytes;
    const uint64_t frame_bytes =
        (payload_bytes + kFifoAlignmentBytes - 1u) & ~(kFifoAlignmentBytes - 1u);
    if (frame_bytes == 0u || (frame_bytes & 3u) != 0u ||
        frame_bytes > 0xffffffffu)
        return false;
    *out_words = static_cast<uint32_t>(frame_bytes / 4u);
    return true;
}

// Build one complete v0 GLINK TX_DATA message.  Returns frame byte length, or
// 0 if the request is invalid, overflows, or does not fit out_capacity_words.
static inline uint32_t buildRpmV0GlinkRequest(const RpmV0Request &request,
                                               uint32_t *out,
                                               uint32_t out_capacity_words)
{
    uint32_t frame_words = 0u;
    if (!rpmV0RequestWordCount(request, &frame_words) ||
        out == nullptr || frame_words > out_capacity_words)
        return 0u;

    uint64_t data_len64 = 0u;
    for (uint32_t i = 0u; i < request.kvp_count; ++i) {
        uint64_t padded = (static_cast<uint64_t>(request.kvps[i].nbytes) + 3u) &
                          ~3ull;
        data_len64 += kKvpHeaderBytes + padded;
    }
    const uint32_t data_len = static_cast<uint32_t>(data_len64);
    const uint32_t request_len = data_len + kRequestOverheadBytes;
    const uint32_t msg_size = data_len + kRpmHeaderBytes;
    const uint32_t frame_bytes = static_cast<uint32_t>(frame_words * 4u);
    memset(out, 0, static_cast<size_t>(frame_words) * sizeof(uint32_t));

    out[0] = kTxDataHeader0;
    out[1] = 0u;
    out[2] = msg_size;
    out[3] = 0u;
    out[4] = kRequestMagic;
    out[5] = request_len;
    out[6] = request.message_id;
    out[7] = request.set;
    out[8] = request.resource_type;
    out[9] = request.resource_id;
    out[10] = data_len;

    uint32_t at = 11u;
    for (uint32_t i = 0u; i < request.kvp_count; ++i) {
        const RpmV0Kvp &kvp = request.kvps[i];
        const uint32_t padded = align4_u32(kvp.nbytes);
        const uint32_t value_words = padded / 4u;
        out[at++] = kvp.key;
        out[at++] = padded;
        for (uint32_t w = 0u; w < value_words; ++w) {
            uint32_t word = 0u;
            for (uint32_t b = 0u; b < 4u; ++b) {
                const uint32_t byte_index = w * 4u + b;
                if (byte_index < kvp.nbytes) {
                    const uint32_t byte = static_cast<uint32_t>(
                        (kvp.value >> (8u * byte_index)) & 0xffu);
                    word |= byte << (8u * b);
                }
            }
            out[at++] = word;
        }
    }
    return frame_bytes;
}

enum class RpmReplyParseStatus {
    Ok = 0,
    TooShort,
    BadMagic,
    UnalignedLength,
    LengthOverflow,
    LengthMismatch,
    TruncatedItemHeader,
    ItemLengthOverflow,
    ItemOverrun,
    NonZeroPadding,
    MessageItemWrongLength,
    DuplicateMessageId,
    MissingMessageId,
};

struct RpmReply {
    RpmReplyParseStatus status;
    uint32_t message_id;
    uint32_t item_count;
    bool has_message_id;
    bool remote_error;
    char error_text[40];
};

static inline const char *rpmReplyParseStatusName(RpmReplyParseStatus status)
{
    switch (status) {
    case RpmReplyParseStatus::Ok: return "ok";
    case RpmReplyParseStatus::TooShort: return "too-short";
    case RpmReplyParseStatus::BadMagic: return "bad-magic";
    case RpmReplyParseStatus::UnalignedLength: return "unaligned-length";
    case RpmReplyParseStatus::LengthOverflow: return "length-overflow";
    case RpmReplyParseStatus::LengthMismatch: return "length-mismatch";
    case RpmReplyParseStatus::TruncatedItemHeader: return "truncated-item-header";
    case RpmReplyParseStatus::ItemLengthOverflow: return "item-length-overflow";
    case RpmReplyParseStatus::ItemOverrun: return "item-overrun";
    case RpmReplyParseStatus::NonZeroPadding: return "nonzero-padding";
    case RpmReplyParseStatus::MessageItemWrongLength: return "msg-item-wrong-length";
    case RpmReplyParseStatus::DuplicateMessageId: return "duplicate-message-id";
    case RpmReplyParseStatus::MissingMessageId: return "missing-message-id";
    default: return "invalid";
    }
}

// Strict v0 reply parser: one complete outer frame and one exact "msg#" item.
// A remote NACK is represented by a separate "err\0" item and remote_error.
static inline RpmReply parseRpmV0Reply(const uint32_t *words,
                                       uint32_t word_count)
{
    RpmReply out;
    memset(&out, 0, sizeof(out));
    out.status = RpmReplyParseStatus::TooShort;
    if (words == nullptr || word_count < 2u)
        return out;
    if (words[0] != kReplyMagic) {
        out.status = RpmReplyParseStatus::BadMagic;
        return out;
    }
    const uint32_t payload_bytes = words[1];
    if ((payload_bytes & 3u) != 0u) {
        out.status = RpmReplyParseStatus::UnalignedLength;
        return out;
    }
    if (payload_bytes > 0xfffffff7u) {
        out.status = RpmReplyParseStatus::LengthOverflow;
        return out;
    }
    const uint64_t total_bytes = 8ULL + static_cast<uint64_t>(payload_bytes);
    if (total_bytes != static_cast<uint64_t>(word_count) * 4ULL) {
        out.status = RpmReplyParseStatus::LengthMismatch;
        return out;
    }

    uint32_t at = 2u;
    bool saw_message = false;
    uint32_t message_id = 0u;
    while (at < word_count) {
        if (word_count - at < 2u) {
            out.status = RpmReplyParseStatus::TruncatedItemHeader;
            return out;
        }
        const uint32_t type = words[at];
        const uint32_t length = words[at + 1u];
        if (length > 0xfffffffcu) {
            out.status = RpmReplyParseStatus::ItemLengthOverflow;
            return out;
        }
        const uint32_t padded = (length + 3u) & ~3u;
        const uint32_t item_words = 2u + padded / 4u;
        if (item_words > word_count - at) {
            out.status = RpmReplyParseStatus::ItemOverrun;
            return out;
        }
        for (uint32_t i = length; i < padded; ++i) {
            const uint32_t word = words[at + 2u + i / 4u];
            if (((word >> ((i & 3u) * 8u)) & 0xffu) != 0u) {
                out.status = RpmReplyParseStatus::NonZeroPadding;
                return out;
            }
        }
        if (type == kReplyMsgIdType) {
            if (length != 4u) {
                out.status = RpmReplyParseStatus::MessageItemWrongLength;
                return out;
            }
            if (saw_message) {
                out.status = RpmReplyParseStatus::DuplicateMessageId;
                return out;
            }
            saw_message = true;
            message_id = words[at + 2u];
        } else if (type == kReplyErrorType) {
            out.remote_error = true;
            const uint32_t limit = length < sizeof(out.error_text) - 1u
                                       ? length
                                       : static_cast<uint32_t>(sizeof(out.error_text) - 1u);
            for (uint32_t i = 0u; i < limit; ++i) {
                const uint8_t c = static_cast<uint8_t>(
                    (words[at + 2u + i / 4u] >> ((i & 3u) * 8u)) & 0xffu);
                if (c == 0u) break;
                out.error_text[i] = (c >= 0x20u && c <= 0x7eu)
                                        ? static_cast<char>(c) : ' ';
            }
            out.error_text[limit] = '\0';
        }
        ++out.item_count;
        at += item_words;
    }
    if (!saw_message) {
        out.status = RpmReplyParseStatus::MissingMessageId;
        return out;
    }
    out.has_message_id = true;
    out.message_id = message_id;
    out.status = RpmReplyParseStatus::Ok;
    return out;
}

// Shared expected-id judgement for a complete v0 reply payload.  This is the
// single parser used by both the shared owner path and the W1 diagnostic path;
// malformed payloads are never promoted to a matched/answered success.
struct RpmReplyJudgement {
    RpmReplyParseStatus status;
    bool valid;
    bool matched;
    bool remote_error;
    uint32_t message_id;
    char error_text[40];
};

static inline RpmReplyJudgement judgeRpmV0Reply(
        const uint32_t *words, uint32_t bytes, uint32_t expected_message_id)
{
    RpmReplyJudgement out;
    memset(&out, 0, sizeof(out));
    out.status = RpmReplyParseStatus::TooShort;
    if (words == nullptr || bytes < 8u)
        return out;
    if ((bytes & 3u) != 0u) {
        out.status = RpmReplyParseStatus::UnalignedLength;
        return out;
    }
    const RpmReply reply = parseRpmV0Reply(words, bytes / 4u);
    out.status = reply.status;
    if (reply.status != RpmReplyParseStatus::Ok)
        return out;
    out.valid = true;
    out.message_id = reply.message_id;
    out.matched = expected_message_id != 0u &&
                  reply.message_id == expected_message_id;
    out.remote_error = reply.remote_error;
    for (uint32_t i = 0u; i + 1u < sizeof(out.error_text); ++i) {
        out.error_text[i] = reply.error_text[i];
        if (out.error_text[i] == '\0') break;
    }
    return out;
}

// One-session monotonic wire-id allocator.  0/1 are vendor sentinels and are
// never emitted.  Exhaustion stops the session rather than wrapping into
// possible stale/no-ACK replies; a new boot/owner may construct a new one.
class RpmV0WireIdAllocator {
public:
    explicit RpmV0WireIdAllocator(uint32_t first = kFirstWireMessageId)
    {
        resetForNewBoot(first);
    }

    void resetForNewBoot(uint32_t first = kFirstWireMessageId)
    {
        next_ = isValidWireMessageId(first) ? first : kFirstWireMessageId;
        exhausted_ = false;
    }

    bool take(uint32_t *out)
    {
        if (out == nullptr || exhausted_)
            return false;
        const uint32_t id = next_;
        *out = id;
        advanceAfter(id);
        return true;
    }

    // Reserve a caller-provided wire id only when it is strictly above every
    // id already reserved in this allocator.  This preserves the Mx/W1
    // caller's existing id for correlation while preventing reuse across
    // consumers and across an entry that is released and rebuilt around the
    // same session.  Gaps below the new high-water mark are deliberately
    // consumed and never handed out later.  UINT32_MAX is terminal.
    bool reserveFresh(uint32_t requested)
    {
        if (exhausted_ || !isValidWireMessageId(requested) || requested < next_)
            return false;
        advanceAfter(requested);
        return true;
    }

    uint32_t next() const { return exhausted_ ? kInvalidMessageId : next_; }
    bool exhausted() const { return exhausted_; }

private:
    void advanceAfter(uint32_t id)
    {
        if (id == 0xffffffffu) {
            exhausted_ = true;
            next_ = kInvalidMessageId;
        } else {
            next_ = id + 1u;
        }
    }

    uint32_t next_ = kFirstWireMessageId;
    bool exhausted_ = false;
};

enum class RpmV0WaitMode : uint8_t {
    WaitAck = 0,
    NoWait = 1,
    BufferedSleep = 2,  // coalesced before msg_id allocation; no wire reply
};

struct RpmV0WireTransaction {
    uint64_t local_request_id;  // B3e/owner-local id; never truncated on wire
    uint32_t owner_session;
    uint32_t owner_generation;
    uint32_t wire_message_id;   // separately allocated 2..0xffffffff
    RpmV0WaitMode wait_mode;
    bool send_accepted;
    bool retired;
};

// Small session-scoped ledger of issued wire transactions.  The reply only
// carries msg_id, so this is the explicit local inventory that lets a late
// reply for a published NoWait request be distinguished from an unknown or
// duplicate frame.  Entries are retained after retirement for duplicate
// detection and may be reclaimed only once retired; unretired entries are
// never evicted.  A full ledger is fail-closed rather than overwriting state.
constexpr uint32_t kRpmV0WireLedgerCapacity = 64u;
constexpr uint32_t kRpmV0WireReservationLimit = 4u;

struct RpmV0WireLedgerEntry {
    bool used;
    bool reply_seen;
    bool retired;
    uint32_t reservation_token;
    RpmV0WireTransaction txn;
};

// Immutable owner identity attached to a reservation.  The consumer is a
// policy tag supplied by SharedEntry; 0 is allowed only for an owner-wide
// cleanup query, never for a live reservation.
struct RpmV0ReservationBinding {
    uint32_t owner_generation;
    uint32_t binding_epoch;
    uint32_t claim_serial;
    uint32_t slot_token;
    uint32_t consumer;
};

struct RpmV0WireReservation {
    bool used;
    uint32_t token;
    uint32_t limit;
    uint32_t inflight;
    RpmV0ReservationBinding binding;
};

class RpmV0WireLedger {
public:
    bool canAdd(uint32_t reservation_token = 0u,
                const RpmV0ReservationBinding &binding = {}) const
    {
        if (reservation_token != 0u) {
            const RpmV0WireReservation *res =
                findReservation(reservation_token);
            return res != nullptr && bindingMatches(*res, binding) &&
                   res->inflight < res->limit;
        }
        return normalAvailable() != 0u;
    }

    bool add(const RpmV0WireTransaction &txn,
             uint32_t reservation_token = 0u,
             const RpmV0ReservationBinding &binding = {})
    {
        if (!isValidWireMessageId(txn.wire_message_id) || !txn.send_accepted ||
            (txn.wait_mode != RpmV0WaitMode::WaitAck &&
             txn.wait_mode != RpmV0WaitMode::NoWait))
            return false;
        for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
            if (entries_[i].used &&
                entries_[i].txn.wire_message_id == txn.wire_message_id)
                return false;
        }
        RpmV0WireReservation *reservation = nullptr;
        if (reservation_token != 0u) {
            reservation = findReservation(reservation_token);
            if (reservation == nullptr ||
                !bindingMatches(*reservation, binding) ||
                txn.owner_session !=
                    reservation->binding.owner_generation ||
                txn.owner_generation != reservation->binding.binding_epoch ||
                reservation->inflight >= reservation->limit)
                return false;
        } else if (normalAvailable() == 0u) {
            return false;
        }
        uint32_t slot = kRpmV0WireLedgerCapacity;
        for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
            if (!entries_[i].used) {
                slot = i;
                break;
            }
        }
        if (slot == kRpmV0WireLedgerCapacity) {
            for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
                if (entries_[i].retired) {
                    slot = i;
                    break;
                }
            }
        }
        if (slot == kRpmV0WireLedgerCapacity)
            return false;
        entries_[slot] = {};
        entries_[slot].used = true;
        entries_[slot].reservation_token = reservation_token;
        entries_[slot].txn = txn;
        ++active_count_;
        if (reservation != nullptr)
            ++reservation->inflight;
        return true;
    }

    RpmV0WireLedgerEntry *find(uint32_t wire_message_id)
    {
        for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
            if (entries_[i].used &&
                entries_[i].txn.wire_message_id == wire_message_id)
                return &entries_[i];
        }
        return nullptr;
    }

    const RpmV0WireLedgerEntry *find(uint32_t wire_message_id) const
    {
        for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
            if (entries_[i].used &&
                entries_[i].txn.wire_message_id == wire_message_id)
                return &entries_[i];
        }
        return nullptr;
    }

    bool markReplySeen(uint32_t wire_message_id)
    {
        RpmV0WireLedgerEntry *entry = find(wire_message_id);
        if (entry == nullptr) return false;
        entry->reply_seen = true;
        return true;
    }

    bool retire(uint32_t wire_message_id)
    {
        RpmV0WireLedgerEntry *entry = find(wire_message_id);
        if (entry == nullptr || entry->retired)
            return false;
        if (entry->reservation_token != 0u) {
            RpmV0WireReservation *reservation =
                findReservation(entry->reservation_token);
            if (reservation != nullptr && reservation->inflight != 0u)
                --reservation->inflight;
            entry->reservation_token = 0u;
        }
        entry->retired = true;
        --active_count_;
        return true;
    }

    // Reserve peak concurrent slots for one call group.  The arithmetic is
    // checked sequentially against the remaining capacity at every step so
    // malformed large inputs cannot wrap uint32_t.  `headroom` is an
    // admission-only check for other consumers; it is not reserved by this
    // token, but the group is refused if claiming its peak would leave less
    // than that many unreserved slots.  Interleaved normal add() calls can
    // use only unreserved capacity and therefore cannot steal the token.
    bool reserve(uint32_t slots, uint32_t headroom,
                 const RpmV0ReservationBinding &binding,
                 uint32_t *token_out)
    {
        if (token_out == nullptr || slots == 0u || !bindingComplete(binding) ||
            slots > kRpmV0WireLedgerCapacity ||
            headroom > kRpmV0WireLedgerCapacity)
            return false;
        uint32_t future = reservedFuture();
        if (active_count_ > kRpmV0WireLedgerCapacity ||
            future > kRpmV0WireLedgerCapacity - active_count_)
            return false;
        uint32_t remaining =
            kRpmV0WireLedgerCapacity - active_count_ - future;
        if (slots > remaining)
            return false;
        remaining -= slots;
        if (headroom > remaining)
            return false;
        uint32_t slot = kRpmV0WireReservationLimit;
        for (uint32_t i = 0u; i < kRpmV0WireReservationLimit; ++i) {
            if (!reservations_[i].used) {
                slot = i;
                break;
            }
        }
        if (slot == kRpmV0WireReservationLimit)
            return false;
        uint32_t token = next_reservation_token_++;
        if (token == 0u) token = next_reservation_token_++;
        while (findReservation(token) != nullptr) {
            token = next_reservation_token_++;
            if (token == 0u) token = next_reservation_token_++;
        }
        reservations_[slot] = {};
        reservations_[slot].used = true;
        reservations_[slot].token = token;
        reservations_[slot].limit = slots;
        reservations_[slot].binding = binding;
        *token_out = token;
        return true;
    }

    bool releaseReservation(uint32_t token,
                            const RpmV0ReservationBinding &binding)
    {
        RpmV0WireReservation *reservation = findReservation(token);
        if (reservation == nullptr || !bindingMatches(*reservation, binding))
            return false;
        releaseReservationAt(reservation);
        return true;
    }

    // Owner-scoped cleanup used by release()/abandon()/revocation.  It only
    // drops unused reservations for this exact old binding; published entries
    // remain in the ledger and their wire ids are never reclaimed here.
    uint32_t releaseReservationsForOwner(
        const RpmV0ReservationBinding &owner)
    {
        if (!ownerBindingComplete(owner))
            return 0u;
        uint32_t released = 0u;
        for (uint32_t i = 0u; i < kRpmV0WireReservationLimit; ++i) {
            if (!reservations_[i].used ||
                !ownerMatches(reservations_[i], owner))
                continue;
            releaseReservationAt(&reservations_[i]);
            ++released;
        }
        return released;
    }

    // Called only when a new exclusive access claim is granted.  There can be
    // no live reservation for the just-issued claim yet, so every surviving
    // reservation belongs to an older claim and its unused capacity is stale.
    // Published/unretired entries and the wire-id high-water remain intact.
    uint32_t releaseReservationsFromOlderClaims(uint32_t current_claim)
    {
        if (current_claim == 0u)
            return 0u;
        uint32_t released = 0u;
        for (uint32_t i = 0u; i < kRpmV0WireReservationLimit; ++i) {
            if (!reservations_[i].used ||
                reservations_[i].binding.claim_serial == current_claim)
                continue;
            releaseReservationAt(&reservations_[i]);
            ++released;
        }
        return released;
    }

    uint32_t activeCount() const { return active_count_; }
    uint32_t reservedFuture() const
    {
        uint32_t total = 0u;
        for (uint32_t i = 0u; i < kRpmV0WireReservationLimit; ++i) {
            if (reservations_[i].used &&
                reservations_[i].limit >= reservations_[i].inflight)
                total += reservations_[i].limit - reservations_[i].inflight;
        }
        return total;
    }
    uint32_t normalAvailable() const
    {
        if (active_count_ >= kRpmV0WireLedgerCapacity)
            return 0u;
        const uint32_t future = reservedFuture();
        const uint32_t remaining =
            kRpmV0WireLedgerCapacity - active_count_;
        return future >= remaining ? 0u : remaining - future;
    }

private:
    static bool bindingComplete(const RpmV0ReservationBinding &binding)
    {
        return binding.owner_generation != 0u &&
               binding.binding_epoch != 0u &&
               binding.claim_serial != 0u &&
               binding.slot_token != 0u &&
               binding.consumer != 0u;
    }

    static bool ownerBindingComplete(const RpmV0ReservationBinding &binding)
    {
        return binding.owner_generation != 0u &&
               binding.binding_epoch != 0u &&
               binding.claim_serial != 0u &&
               binding.slot_token != 0u;
    }

    static bool bindingMatches(const RpmV0WireReservation &reservation,
                               const RpmV0ReservationBinding &binding)
    {
        return bindingComplete(binding) &&
               reservation.binding.owner_generation == binding.owner_generation &&
               reservation.binding.binding_epoch == binding.binding_epoch &&
               reservation.binding.claim_serial == binding.claim_serial &&
               reservation.binding.slot_token == binding.slot_token &&
               reservation.binding.consumer == binding.consumer;
    }

    static bool ownerMatches(const RpmV0WireReservation &reservation,
                             const RpmV0ReservationBinding &owner)
    {
        return reservation.binding.owner_generation == owner.owner_generation &&
               reservation.binding.binding_epoch == owner.binding_epoch &&
               reservation.binding.claim_serial == owner.claim_serial &&
               reservation.binding.slot_token == owner.slot_token &&
               (owner.consumer == 0u ||
                reservation.binding.consumer == owner.consumer);
    }

    RpmV0WireReservation *findReservation(uint32_t token)
    {
        for (uint32_t i = 0u; i < kRpmV0WireReservationLimit; ++i) {
            if (reservations_[i].used && reservations_[i].token == token)
                return &reservations_[i];
        }
        return nullptr;
    }

    const RpmV0WireReservation *findReservation(uint32_t token) const
    {
        for (uint32_t i = 0u; i < kRpmV0WireReservationLimit; ++i) {
            if (reservations_[i].used && reservations_[i].token == token)
                return &reservations_[i];
        }
        return nullptr;
    }

    void releaseReservationAt(RpmV0WireReservation *reservation)
    {
        if (reservation == nullptr) return;
        const uint32_t token = reservation->token;
        for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
            if (entries_[i].used && !entries_[i].retired &&
                entries_[i].reservation_token == token)
                entries_[i].reservation_token = 0u;
        }
        *reservation = {};
    }

    RpmV0WireLedgerEntry entries_[kRpmV0WireLedgerCapacity] = {};
    RpmV0WireReservation reservations_[kRpmV0WireReservationLimit] = {};
    uint32_t active_count_ = 0u;
    uint32_t next_reservation_token_ = 1u;
};

enum class RpmV0CorrelationStatus : uint8_t {
    InvalidReply = 0,
    InvalidIdentity,
    SendNotAccepted,
    BufferedSleepNoWire,
    MatchedAck,
    MatchedNack,
    NoWaitReplyObserved,
    WrongWireMessageId,
    WrongSession,
    WrongGeneration,
    LateOrDuplicate,
};

struct RpmV0CorrelationResult {
    RpmV0CorrelationStatus status;
    uint64_t local_request_id;
    uint32_t wire_message_id;
    bool remote_error;
};

// Pure local correlation.  On-wire replies contain only the uint32 msg_id and
// error item; they do not contain the B3e local request_id or session/gen.
static inline RpmV0CorrelationResult correlateRpmV0Reply(
    const RpmV0WireTransaction &txn, const RpmReply &reply,
    uint32_t active_session, uint32_t active_generation)
{
    RpmV0CorrelationResult out = {};
    out.local_request_id = txn.local_request_id;
    out.wire_message_id = reply.message_id;
    out.remote_error = reply.remote_error;
    if (!txn.owner_session || !txn.owner_generation ||
        !active_session || !active_generation) {
        out.status = RpmV0CorrelationStatus::InvalidIdentity;
        return out;
    }
    if (txn.wait_mode == RpmV0WaitMode::BufferedSleep) {
        out.status = RpmV0CorrelationStatus::BufferedSleepNoWire;
        return out;
    }
    if (!txn.send_accepted) {
        out.status = RpmV0CorrelationStatus::SendNotAccepted;
        return out;
    }
    if (reply.status != RpmReplyParseStatus::Ok) {
        out.status = RpmV0CorrelationStatus::InvalidReply;
        return out;
    }
    if (txn.owner_session != active_session) {
        out.status = RpmV0CorrelationStatus::WrongSession;
        return out;
    }
    if (txn.owner_generation != active_generation) {
        out.status = RpmV0CorrelationStatus::WrongGeneration;
        return out;
    }
    if (!isValidWireMessageId(txn.wire_message_id) ||
        reply.message_id != txn.wire_message_id) {
        out.status = RpmV0CorrelationStatus::WrongWireMessageId;
        return out;
    }
    if (txn.retired) {
        out.status = RpmV0CorrelationStatus::LateOrDuplicate;
        return out;
    }
    if (txn.wait_mode == RpmV0WaitMode::NoWait) {
        out.status = RpmV0CorrelationStatus::NoWaitReplyObserved;
        return out;
    }
    out.status = reply.remote_error ? RpmV0CorrelationStatus::MatchedNack
                                    : RpmV0CorrelationStatus::MatchedAck;
    return out;
}

}  // namespace cheeseburger_rpm_v0