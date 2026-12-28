// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.2: shared RPM-SMD transport boundary and the `rwmx` id 0 MX
// request manager.  This is a pure protocol/state-machine core.  It is not
// wired to an MMIO or interrupt path and must never be instantiated with a
// second RPM reader.  Production integration must give this one manager the
// submit/receive binding to the already-owned RPM transport.  A local
// RpmSingleReaderChannel::claim() proves exclusivity only inside this object;
// it does not prove that another CPU or driver has not opened a separate RPM
// reader.  Global exclusivity and the boot baseline must come from the single
// already-existing RPM owner.  Historical Wi-Fi ACKs, reg->req.param software
// caches and voltage readbacks are rejected as baseline evidence.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cheeseburger_rpm_mx {

// Layout copied from the accepted main-branch W1/X diagnostic (main 6842d577,
// NativeCheeseburgerInput.cpp w1RpmKvpRequest).  The MX manager deliberately
// supports only rwmx/id 0; rwcx is a different resource and is never aliased.
constexpr uint32_t kRpmRequestHeader0 = 0x00010009u;
constexpr uint32_t kRpmRequestPayloadBytes = 40u;
constexpr uint32_t kRpmRequestMagic = 0x00716572u;
constexpr uint32_t kRpmRequestInnerBytes = 32u;
constexpr uint32_t kMxResourceType = 0x786d7772u;  // 'rwmx'
constexpr uint32_t kMxResourceId = 0u;
constexpr uint32_t kMxLevelKey = 0x6c766c76u;      // 'vlvl'
constexpr uint32_t kMxEnableKey = 0x6e657773u;     // 'swen'
constexpr uint32_t kRpmRequestWordCount = 14u;
constexpr uint32_t kRpmReplyMagic = 0x00716572u;
constexpr uint32_t kRpmReplyMsgIdType = 0x2367736du;  // 'msg#'
constexpr uint32_t kRpmReplyErrorType = 0x00727265u;  // 'err\0'
constexpr uint32_t kRpmMaxReplyWords = 64u;
constexpr uint32_t kMxChannelOwnerToken = 0x4d585631u;  // internal 'MXV1'
constexpr uint32_t kMxLevelMin = 16u;
constexpr uint32_t kMxLevelMax = 384u;
constexpr uint32_t kMxEnableMax = 1u;

enum class MxSet : uint32_t {
    Active = 0,  // MSM_RPM_CTX_ACTIVE_SET
    Sleep = 1,   // MSM_RPM_CTX_SLEEP_SET
    Count = 2,
};

enum class MxKey : uint32_t {
    Level = 0,   // vlvl, max aggregation
    Enable = 1,  // swen, max aggregation
    Count = 2,
};

enum class MxBaselineSource : uint8_t {
    Unknown = 0,
    HistoricalAck = 1,
    SoftwareCache = 2,
    VoltageReadback = 3,
    OwnerBoot = 4,
    OwnerReconciled = 5,
};

static inline const char *mxBaselineSourceName(MxBaselineSource source)
{
    switch (source) {
    case MxBaselineSource::Unknown: return "unknown";
    case MxBaselineSource::HistoricalAck: return "historical-ack";
    case MxBaselineSource::SoftwareCache: return "software-cache";
    case MxBaselineSource::VoltageReadback: return "voltage-readback";
    case MxBaselineSource::OwnerBoot: return "owner-boot";
    case MxBaselineSource::OwnerReconciled: return "owner-reconciled";
    default: return "invalid";
    }
}

// Only the sole global RPM owner can provide a boot/reconciled aggregate.
// Historical Wi-Fi ACK values, Linux reg->req.param software caches and a
// voltage readback are explicitly not baseline evidence.
static inline bool mxBaselineSourceAuthoritative(MxBaselineSource source)
{
    return source == MxBaselineSource::OwnerBoot ||
           source == MxBaselineSource::OwnerReconciled;
}

enum class MxClient : uint32_t {
    Wifi = 0,
    Gpu = 1,
    Reserved0 = 2,
    Reserved1 = 3,
    Count = 4,
};

static_assert(static_cast<uint32_t>(MxSet::Active) == 0u,
              "active RPM context must remain zero");
static_assert(static_cast<uint32_t>(MxSet::Sleep) == 1u,
              "sleep RPM context must remain one");
static_assert(kMxResourceType != 0x78637772u,
              "rwmx must never alias the Wi-Fi rwcx resource");
static_assert(kMxLevelKey != kMxEnableKey, "vlvl and swen are distinct keys");

static inline const char *mxSetName(MxSet set)
{
    switch (set) {
    case MxSet::Active: return "active";
    case MxSet::Sleep: return "sleep";
    default: return "invalid";
    }
}

static inline const char *mxKeyName(MxKey key)
{
    switch (key) {
    case MxKey::Level: return "vlvl";
    case MxKey::Enable: return "swen";
    default: return "invalid";
    }
}

static inline uint32_t mxKeyWireValue(MxKey key)
{
    return key == MxKey::Enable ? kMxEnableKey : kMxLevelKey;
}

static inline bool validMxSet(MxSet set)
{
    return static_cast<uint32_t>(set) < static_cast<uint32_t>(MxSet::Count);
}

static inline bool validMxKey(MxKey key)
{
    return static_cast<uint32_t>(key) < static_cast<uint32_t>(MxKey::Count);
}

static inline bool mxValueValid(MxKey key, uint32_t value)
{
    if (key == MxKey::Enable) return value <= kMxEnableMax;
    if (key == MxKey::Level) return value >= kMxLevelMin && value <= kMxLevelMax;
    return false;
}

static inline bool buildMxRequest(uint32_t message_id, MxSet set, MxKey key,
                                  uint32_t value, uint32_t out[kRpmRequestWordCount])
{
    if (out == nullptr || message_id == 0u || !validMxSet(set) || !validMxKey(key) ||
        !mxValueValid(key, value))
        return false;
    out[0] = kRpmRequestHeader0;
    out[1] = 0u;
    out[2] = kRpmRequestPayloadBytes;
    out[3] = 0u;
    out[4] = kRpmRequestMagic;
    out[5] = kRpmRequestInnerBytes;
    out[6] = message_id;
    out[7] = static_cast<uint32_t>(set);
    out[8] = kMxResourceType;
    out[9] = kMxResourceId;
    out[10] = 12u;
    out[11] = mxKeyWireValue(key);
    out[12] = 4u;
    out[13] = value;
    return true;
}

enum class RpmReceiveStatus {
    NoFrame = 0,
    Frame = 1,
    TransportError = 2,
};

// A transport adapter presents exactly one complete reply frame per receive
// call.  It may be a host fake or the sole real RPM reader.  No client owns a
// second adapter; RpmSingleReaderChannel enforces that boundary.
class RpmTransport {
public:
    virtual ~RpmTransport() {}
    virtual bool submit(const uint32_t *words, uint32_t word_count) = 0;
    virtual RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                                     uint32_t *word_count) = 0;
};

// This object permits only one local claimant.  A second claim is rejected even
// if another component learned the same wire layout, but this is not a global
// hardware lock and does not authorize creating a separate transport.
class RpmSingleReaderChannel {
public:
    explicit RpmSingleReaderChannel(RpmTransport *transport)
        : transport_(transport), owner_(0u), submit_calls_(0u), receive_calls_(0u) {}

    bool claim(uint32_t owner)
    {
        if (transport_ == nullptr || owner == 0u || owner_ != 0u) return false;
        owner_ = owner;
        return true;
    }


    bool claimedBy(uint32_t owner) const { return owner_ != 0u && owner_ == owner; }
    uint32_t owner() const { return owner_; }
    uint32_t submitCalls() const { return submit_calls_; }
    uint32_t receiveCalls() const { return receive_calls_; }

    bool submit(uint32_t caller, const uint32_t *words, uint32_t word_count)
    {
        ++submit_calls_;
        if (!claimedBy(caller) || caller != kMxChannelOwnerToken ||
            words == nullptr || word_count != kRpmRequestWordCount)
            return false;
        return transport_->submit(words, word_count);
    }

    RpmReceiveStatus receive(uint32_t caller, uint32_t *words,
                             uint32_t capacity_words, uint32_t *word_count)
    {
        ++receive_calls_;
        if (word_count != nullptr) *word_count = 0u;
        if (!claimedBy(caller) || caller != kMxChannelOwnerToken ||
            words == nullptr || word_count == nullptr || capacity_words == 0u)
            return RpmReceiveStatus::TransportError;
        return transport_->receive(words, capacity_words, word_count);
    }

private:
    RpmTransport *transport_;
    uint32_t owner_;
    uint32_t submit_calls_;
    uint32_t receive_calls_;
};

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
    char error_text[24];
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

// Unlike the old W1 diagnostic, this parser neither clamps a declared length nor
// accepts any item as "answered".  It requires one exact outer frame and one
// complete msg# item.  A mismatching msg_id remains a separate policy decision
// in MxVoteManager so a stale frame cannot be mistaken for our completion.
static inline RpmReply parseRpmReply(const uint32_t *words, uint32_t word_count)
{
    RpmReply out;
    memset(&out, 0, sizeof(out));
    out.status = RpmReplyParseStatus::TooShort;
    if (words == nullptr || word_count < 2u) return out;
    if (words[0] != kRpmReplyMagic) {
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
        // The RPM ring is 32-bit aligned.  Non-word item data must have zero
        // padding; a polluted tail is a malformed residual frame.
        for (uint32_t i = length; i < padded; ++i) {
            const uint32_t word = words[at + 2u + i / 4u];
            if (((word >> ((i & 3u) * 8u)) & 0xffu) != 0u) {
                out.status = RpmReplyParseStatus::NonZeroPadding;
                return out;
            }
        }
        if (type == kRpmReplyMsgIdType) {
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
        } else if (type == kRpmReplyErrorType) {
            out.remote_error = true;
            const uint32_t limit = length < sizeof(out.error_text) - 1u
                                 ? length : static_cast<uint32_t>(sizeof(out.error_text) - 1u);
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

enum class MxState {
    Unbound = 0,
    Active,
    WaitingAck,
    Unknown,
    Rejected,
};

enum class MxCellState : uint8_t {
    NoRequest = 0,
    KnownNoChange,
    KnownNeedsWrite,
    UnknownBaseline,
    UnknownCurrent,
};

static inline const char *mxCellStateName(MxCellState state)
{
    switch (state) {
    case MxCellState::NoRequest: return "no-request";
    case MxCellState::KnownNoChange: return "known-no-change";
    case MxCellState::KnownNeedsWrite: return "known-needs-write";
    case MxCellState::UnknownBaseline: return "unknown-baseline";
    case MxCellState::UnknownCurrent: return "unknown-current";
    default: return "invalid";
    }
}

static inline const char *mxStateName(MxState state)
{
    switch (state) {
    case MxState::Unbound: return "unbound";
    case MxState::Active: return "active";
    case MxState::WaitingAck: return "waiting-ack";
    case MxState::Unknown: return "unknown";
    case MxState::Rejected: return "rejected";
    default: return "invalid";
    }
}

enum class MxStepStatus {
    Unbound = 0,
    Blocked,
    NoChange,
    WaitingAck,
    Submitted,
    Acked,
    TimedOut,
    InvalidReplyIgnored,
    WrongMessageIdIgnored,
    DuplicateAckIgnored,
    LateAckIgnored,
    UnexpectedReplyIgnored,
    ReplyRejected,
};

static inline const char *mxStepStatusName(MxStepStatus status)
{
    switch (status) {
    case MxStepStatus::Unbound: return "unbound";
    case MxStepStatus::Blocked: return "blocked";
    case MxStepStatus::NoChange: return "no-change";
    case MxStepStatus::WaitingAck: return "waiting-ack";
    case MxStepStatus::Submitted: return "submitted";
    case MxStepStatus::Acked: return "acked";
    case MxStepStatus::TimedOut: return "timed-out";
    case MxStepStatus::InvalidReplyIgnored: return "invalid-reply-ignored";
    case MxStepStatus::WrongMessageIdIgnored: return "wrong-message-id-ignored";
    case MxStepStatus::DuplicateAckIgnored: return "duplicate-ack-ignored";
    case MxStepStatus::LateAckIgnored: return "late-ack-ignored";
    case MxStepStatus::UnexpectedReplyIgnored: return "unexpected-reply-ignored";
    case MxStepStatus::ReplyRejected: return "reply-rejected";
    default: return "invalid";
    }
}

struct MxStepResult {
    MxStepStatus status;
    MxState state;
    const char *blocker;
    uint32_t message_id;
    uint32_t value;
    MxSet set;
    MxKey key;
    bool transport_called;
};

class MxVoteManager {
public:
    explicit MxVoteManager(RpmSingleReaderChannel &channel,
                           uint32_t initial_message_id = 1u,
                           uint32_t timeout_ms = 1000u)
        : channel_(channel), state_(MxState::Unbound),
          next_message_id_(initial_message_id == 0u ? 1u : initial_message_id),
          timeout_ms_(timeout_ms == 0u ? 1u : timeout_ms), now_ms_(0u),
          last_acked_message_id_(0u), abandoned_message_id_(0u),
          submitted_count_(0u), ack_count_(0u), timeout_count_(0u),
          reject_count_(0u), stale_count_(0u), malformed_count_(0u),
          submit_failure_count_(0u), last_blocker_("unbound")
    {
        memset(demands_, 0, sizeof(demands_));
        memset(cells_, 0, sizeof(cells_));
        memset(&pending_, 0, sizeof(pending_));
        memset(last_request_, 0, sizeof(last_request_));
        if (channel_.claim(kMxChannelOwnerToken)) {
            state_ = MxState::Active;
            last_blocker_ = "none";
        }
    }

    MxVoteManager(const MxVoteManager &) = delete;
    MxVoteManager &operator=(const MxVoteManager &) = delete;

    MxState state() const { return state_; }
    const char *lastBlocker() const { return last_blocker_; }
    uint32_t submittedCount() const { return submitted_count_; }
    uint32_t ackCount() const { return ack_count_; }
    uint32_t timeoutCount() const { return timeout_count_; }
    uint32_t rejectCount() const { return reject_count_; }
    uint32_t staleCount() const { return stale_count_; }
    uint32_t malformedCount() const { return malformed_count_; }
    uint32_t submitFailureCount() const { return submit_failure_count_; }
    uint32_t nextMessageId() const { return next_message_id_; }

    bool establishBaseline(MxSet set, MxKey key, uint32_t value,
                           MxBaselineSource source)
    {
        if (!validMxSet(set) || !validMxKey(key) || state_ == MxState::Unbound ||
            state_ == MxState::WaitingAck || state_ == MxState::Unknown ||
            state_ == MxState::Rejected)
            return false;
        Cell &cell = cells_[index(set, key)];
        if (!mxValueValid(key, value) || !mxBaselineSourceAuthoritative(source)) {
            cell.baseline_known = false;
            cell.current_known = false;
            return false;
        }
        cell.baseline_known = true;
        cell.baseline = value;
        cell.baseline_source = source;
        if (!cell.managed_applied) {
            cell.current_known = true;
            cell.current = value;
        }
        return true;
    }

    // Observe a new external aggregate while retaining an acknowledged local
    // contribution.  Re-evaluation happens only in step(); this call is inert.
    // An invalid or non-authoritative observation poisons the baseline rather
    // than allowing an old value to become a withdrawal target.
    bool observeBaseline(MxSet set, MxKey key, uint32_t value,
                         MxBaselineSource source)
    {
        if (!validMxSet(set) || !validMxKey(key) || state_ == MxState::Unbound ||
            state_ == MxState::Unknown || state_ == MxState::Rejected)
            return false;
        Cell &cell = cells_[index(set, key)];
        if (!mxValueValid(key, value) || !mxBaselineSourceAuthoritative(source)) {
            cell.baseline_known = false;
            cell.current_known = false;
            return false;
        }
        cell.baseline_known = true;
        cell.baseline = value;
        cell.baseline_source = source;
        // With no acknowledged local contribution we know the resource still
        // equals the newly observed external aggregate, even if a client has
        // queued a demand that has not yet been submitted.
        if (!cell.managed_applied) {
            cell.current_known = true;
            cell.current = value;
        }
        return true;
    }

    bool invalidateBaseline(MxSet set, MxKey key)
    {
        if (!validMxSet(set) || !validMxKey(key) || state_ != MxState::Active)
            return false;
        Cell &cell = cells_[index(set, key)];
        cell.baseline_known = false;
        cell.current_known = false;
        return true;
    }

    bool setDemand(MxClient client, MxSet set, MxKey key, uint32_t value)
    {
        if (!validClient(client) || !validMxSet(set) || !validMxKey(key) ||
            state_ == MxState::Unbound || !mxValueValid(key, value))
            return false;
        Demand &d = demands_[index(client, set, key)];
        d.present = true;
        d.value = value;
        return true;
    }

    bool clearDemand(MxClient client, MxSet set, MxKey key)
    {
        if (!validClient(client) || !validMxSet(set) || !validMxKey(key) ||
            state_ == MxState::Unbound)
            return false;
        demands_[index(client, set, key)].present = false;
        return true;
    }

    uint32_t demand(MxClient client, MxSet set, MxKey key) const
    {
        if (!validClient(client) || !validMxSet(set) || !validMxKey(key)) return 0u;
        const Demand &d = demands_[index(client, set, key)];
        return d.present ? d.value : 0u;
    }

    bool cellKnown(MxSet set, MxKey key) const
    {
        if (!validMxSet(set) || !validMxKey(key)) return false;
        const Cell &c = cells_[index(set, key)];
        return c.baseline_known && c.current_known;
    }

    uint32_t currentValue(MxSet set, MxKey key) const
    {
        if (!validMxSet(set) || !validMxKey(key)) return 0u;
        return cells_[index(set, key)].current;
    }

    MxBaselineSource baselineSource(MxSet set, MxKey key) const
    {
        if (!validMxSet(set) || !validMxKey(key)) return MxBaselineSource::Unknown;
        return cells_[index(set, key)].baseline_source;
    }

    MxCellState cellState(MxSet set, MxKey key) const
    {
        if (!validMxSet(set) || !validMxKey(key)) return MxCellState::UnknownBaseline;
        const Cell &cell = cells_[index(set, key)];
        const bool any = anyDemand(set, key);
        if (!any && !cell.managed_applied) return MxCellState::NoRequest;
        if (!cell.baseline_known || !mxValueValid(key, cell.baseline))
            return MxCellState::UnknownBaseline;
        if (!cell.current_known || !mxValueValid(key, cell.current))
            return MxCellState::UnknownCurrent;
        return desiredFor(set, key) == cell.current
                   ? MxCellState::KnownNoChange
                   : MxCellState::KnownNeedsWrite;
    }

    uint32_t lastRequestValue() const { return last_request_[13]; }
    uint32_t lastRequestMessageId() const { return last_request_[6]; }
    const uint32_t *lastRequestWords() const { return last_request_; }

    MxStepResult step(bool cx_hold_active, uint64_t now_ms)
    {
        now_ms_ = now_ms;
        MxStepResult result;
        memset(&result, 0, sizeof(result));
        result.status = MxStepStatus::Blocked;
        result.state = state_;
        result.blocker = last_blocker_;
        result.set = MxSet::Active;
        result.key = MxKey::Level;

        if (state_ == MxState::Unbound) {
            result.status = MxStepStatus::Unbound;
            result.blocker = "channel-unbound";
            return result;
        }
        // The RPM wait must never overlap the short CX hold.  Return before
        // submitting, polling, or aging an outstanding deadline.
        if (cx_hold_active) {
            result.status = MxStepStatus::Blocked;
            result.state = state_;
            result.blocker = "cx-hold-active";
            result.transport_called = false;
            return result;
        }
        if (state_ == MxState::Unknown) return drainAfterUnknown(result);
        if (state_ == MxState::Rejected) {
            result.blocker = last_blocker_;
            return result;
        }
        if (state_ == MxState::WaitingAck) return waitForAck(result, now_ms);

        // Active, no outstanding request.  Drain one stale frame before
        // considering new work so duplicate/late replies cannot mutate state.
        if (drainOneUnexpected(result)) return result;
        result = MxStepResult();
        memset(&result, 0, sizeof(result));
        return submitNext(result);
    }

private:
    struct Demand {
        bool present;
        uint32_t value;
    };
    struct Cell {
        bool baseline_known;
        uint32_t baseline;
        MxBaselineSource baseline_source;
        bool current_known;
        uint32_t current;
        bool managed_applied;
    };
    enum class PendingKind : uint8_t { None = 0, Apply = 1, Withdraw = 2 };
    struct Pending {
        uint32_t message_id;
        uint32_t target;
        uint64_t sent_at_ms;
        MxSet set;
        MxKey key;
        PendingKind kind;
    };

    static uint32_t index(MxSet set, MxKey key)
    {
        return static_cast<uint32_t>(set) * static_cast<uint32_t>(MxKey::Count) +
               static_cast<uint32_t>(key);
    }
    static uint32_t index(MxClient client, MxSet set, MxKey key)
    {
        return (static_cast<uint32_t>(client) * static_cast<uint32_t>(MxSet::Count) +
                static_cast<uint32_t>(set)) * static_cast<uint32_t>(MxKey::Count) +
               static_cast<uint32_t>(key);
    }
    static bool validClient(MxClient client)
    {
        return static_cast<uint32_t>(client) < static_cast<uint32_t>(MxClient::Count);
    }
    bool anyDemand(MxSet set, MxKey key) const
    {
        for (uint32_t c = 0u; c < static_cast<uint32_t>(MxClient::Count); ++c) {
            if (demands_[index(static_cast<MxClient>(c), set, key)].present) return true;
        }
        return false;
    }
    uint32_t desiredFor(MxSet set, MxKey key) const
    {
        const Cell &cell = cells_[index(set, key)];
        uint32_t desired = cell.baseline;
        for (uint32_t c = 0u; c < static_cast<uint32_t>(MxClient::Count); ++c) {
            const Demand &d = demands_[index(static_cast<MxClient>(c), set, key)];
            if (d.present && d.value > desired) desired = d.value;
        }
        return desired;
    }
    uint32_t takeMessageId()
    {
        uint32_t id = next_message_id_;
        if (id == 0u) id = 1u;
        next_message_id_ = (id == 0xffffffffu) ? 1u : id + 1u;
        return id;
    }
    static bool deadlineReached(uint64_t sent_at, uint64_t now, uint32_t timeout,
                                bool *clock_invalid)
    {
        *clock_invalid = false;
        if (now < sent_at) {
            *clock_invalid = true;
            return true;
        }
        return now - sent_at >= static_cast<uint64_t>(timeout);
    }

    MxStepResult makeResult(MxStepStatus status, const char *blocker,
                            uint32_t message_id = 0u,
                            uint32_t value = 0u,
                            MxSet set = MxSet::Active,
                            MxKey key = MxKey::Level,
                            bool transport_called = false) const
    {
        MxStepResult r;
        memset(&r, 0, sizeof(r));
        r.status = status;
        r.state = state_;
        r.blocker = blocker;
        r.message_id = message_id;
        r.value = value;
        r.set = set;
        r.key = key;
        r.transport_called = transport_called;
        return r;
    }

    MxStepResult drainAfterUnknown(MxStepResult result)
    {
        uint32_t words[kRpmMaxReplyWords] = {};
        uint32_t count = 0u;
        const RpmReceiveStatus rx = channel_.receive(kMxChannelOwnerToken, words,
                                                     kRpmMaxReplyWords, &count);
        result.transport_called = true;
        if (rx != RpmReceiveStatus::Frame) return result;
        const RpmReply reply = parseRpmReply(words, count);
        if (reply.status != RpmReplyParseStatus::Ok) {
            ++malformed_count_;
            last_blocker_ = "unknown-after-timeout";
            result.blocker = last_blocker_;
            return result;
        }
        if (abandoned_message_id_ != 0u && reply.message_id == abandoned_message_id_ &&
            !reply.remote_error) {
            result.status = MxStepStatus::LateAckIgnored;
            result.message_id = reply.message_id;
        } else {
            ++stale_count_;
        }
        // No state change: an aborted vote stays unknown until an external
        // owner reconciles the whole shared resource.  A late ACK is evidence,
        // not permission to clear or retry the vote.
        result.state = state_;
        result.blocker = last_blocker_;
        return result;
    }

    MxStepResult waitForAck(MxStepResult result, uint64_t now_ms)
    {
        bool clock_invalid = false;
        if (deadlineReached(pending_.sent_at_ms, now_ms, timeout_ms_, &clock_invalid)) {
            abandoned_message_id_ = pending_.message_id;
            memset(&pending_, 0, sizeof(pending_));
            state_ = MxState::Unknown;
            ++timeout_count_;
            last_blocker_ = clock_invalid ? "clock-invalid" : "ack-timeout";
            result.status = MxStepStatus::TimedOut;
            result.state = state_;
            result.blocker = last_blocker_;
            result.message_id = abandoned_message_id_;
            return result;
        }

        uint32_t words[kRpmMaxReplyWords] = {};
        uint32_t count = 0u;
        const RpmReceiveStatus rx = channel_.receive(kMxChannelOwnerToken, words,
                                                     kRpmMaxReplyWords, &count);
        result.transport_called = true;
        result.set = pending_.set;
        result.key = pending_.key;
        result.value = pending_.target;
        result.message_id = pending_.message_id;
        if (rx == RpmReceiveStatus::NoFrame) {
            result.status = MxStepStatus::WaitingAck;
            result.blocker = last_blocker_;
            return result;
        }
        if (rx == RpmReceiveStatus::TransportError) {
            return failUnknown(result, "reply-transport-error", pending_.message_id);
        }
        const RpmReply reply = parseRpmReply(words, count);
        if (reply.status != RpmReplyParseStatus::Ok) {
            ++malformed_count_;
            last_blocker_ = rpmReplyParseStatusName(reply.status);
            result.status = MxStepStatus::InvalidReplyIgnored;
            result.blocker = last_blocker_;
            return result;
        }
        if (reply.message_id != pending_.message_id) {
            ++stale_count_;
            last_blocker_ = "reply-message-id-mismatch";
            result.status = MxStepStatus::WrongMessageIdIgnored;
            result.blocker = last_blocker_;
            result.message_id = reply.message_id;
            return result;
        }
        if (reply.remote_error) {
            abandoned_message_id_ = pending_.message_id;
            memset(&pending_, 0, sizeof(pending_));
            state_ = MxState::Rejected;
            ++reject_count_;
            last_blocker_ = "reply-rejected";
            result.status = MxStepStatus::ReplyRejected;
            result.state = state_;
            result.blocker = last_blocker_;
            result.message_id = reply.message_id;
            return result;
        }

        Cell &cell = cells_[index(pending_.set, pending_.key)];
        cell.current_known = true;
        cell.current = pending_.target;
        cell.managed_applied = !cell.baseline_known ||
                               !mxValueValid(pending_.key, cell.baseline) ||
                               pending_.target != cell.baseline;
        last_acked_message_id_ = pending_.message_id;
        ++ack_count_;
        const MxSet set = pending_.set;
        const MxKey key = pending_.key;
        const uint32_t target = pending_.target;
        const uint32_t msg = pending_.message_id;
        memset(&pending_, 0, sizeof(pending_));
        state_ = MxState::Active;
        last_blocker_ = "none";
        result.status = MxStepStatus::Acked;
        result.state = state_;
        result.blocker = last_blocker_;
        result.message_id = msg;
        result.value = target;
        result.set = set;
        result.key = key;
        return result;
    }

    MxStepResult submitNext(MxStepResult result)
    {
        // Preflight every key/set with local intent before allowing the first
        // request.  One unknown baseline must not let another key in the same
        // transaction be submitted partially.
        for (uint32_t s = 0u; s < static_cast<uint32_t>(MxSet::Count); ++s) {
            for (uint32_t k = 0u; k < static_cast<uint32_t>(MxKey::Count); ++k) {
                const MxSet set = static_cast<MxSet>(s);
                const MxKey key = static_cast<MxKey>(k);
                const MxCellState state = cellState(set, key);
                if (state == MxCellState::UnknownBaseline) {
                    last_blocker_ = "baseline-unknown";
                    return makeResult(MxStepStatus::Blocked, last_blocker_);
                }
                if (state == MxCellState::UnknownCurrent) {
                    last_blocker_ = "current-unknown";
                    return makeResult(MxStepStatus::Blocked, last_blocker_);
                }
                if (state == MxCellState::KnownNoChange && !anyDemand(set, key))
                    cells_[index(set, key)].managed_applied = false;
            }
        }

        for (uint32_t s = 0u; s < static_cast<uint32_t>(MxSet::Count); ++s) {
            for (uint32_t k = 0u; k < static_cast<uint32_t>(MxKey::Count); ++k) {
                const MxSet set = static_cast<MxSet>(s);
                const MxKey key = static_cast<MxKey>(k);
                if (cellState(set, key) != MxCellState::KnownNeedsWrite) continue;
                Cell &cell = cells_[index(set, key)];
                const uint32_t desired = desiredFor(set, key);
                if (!mxValueValid(key, desired)) {
                    cell.baseline_known = false;
                    cell.current_known = false;
                    last_blocker_ = "request-value-invalid";
                    return makeResult(MxStepStatus::Blocked, last_blocker_);
                }
                const uint32_t msg = takeMessageId();
                uint32_t request[kRpmRequestWordCount] = {};
                if (!buildMxRequest(msg, set, key, desired, request)) {
                    ++submit_failure_count_;
                    return failUnknown(result, "request-build-failed", msg);
                }
                memcpy(last_request_, request, sizeof(last_request_));
                pending_.message_id = msg;
                pending_.target = desired;
                pending_.sent_at_ms = now_ms_;
                pending_.set = set;
                pending_.key = key;
                pending_.kind = desired > cell.current ? PendingKind::Apply : PendingKind::Withdraw;
                if (!channel_.submit(kMxChannelOwnerToken, request, kRpmRequestWordCount)) {
                    ++submit_failure_count_;
                    abandoned_message_id_ = msg;
                    memset(&pending_, 0, sizeof(pending_));
                    state_ = MxState::Unknown;
                    last_blocker_ = "request-submit-failed";
                    result = makeResult(MxStepStatus::Blocked, last_blocker_, msg,
                                        desired, set, key, true);
                    result.state = state_;
                    return result;
                }
                ++submitted_count_;
                state_ = MxState::WaitingAck;
                last_blocker_ = "none";
                return makeResult(MxStepStatus::Submitted, "none", msg, desired,
                                  set, key, true);
            }
        }
        last_blocker_ = "none";
        return makeResult(MxStepStatus::NoChange, "none");
    }
    // Returns true exactly when it consumed a frame.  No reply can commit a
    // request while no request is outstanding.
    bool drainOneUnexpected(MxStepResult &result)
    {
        uint32_t words[kRpmMaxReplyWords] = {};
        uint32_t count = 0u;
        const RpmReceiveStatus rx = channel_.receive(kMxChannelOwnerToken, words,
                                                     kRpmMaxReplyWords, &count);
        if (rx == RpmReceiveStatus::NoFrame) return false;
        result.transport_called = true;
        result.state = state_;
        if (rx == RpmReceiveStatus::TransportError) {
            last_blocker_ = "unexpected-reply-transport-error";
            result.status = MxStepStatus::UnexpectedReplyIgnored;
            result.blocker = last_blocker_;
            return true;
        }
        const RpmReply reply = parseRpmReply(words, count);
        if (reply.status != RpmReplyParseStatus::Ok) {
            ++malformed_count_;
            last_blocker_ = rpmReplyParseStatusName(reply.status);
            result.status = MxStepStatus::InvalidReplyIgnored;
            result.blocker = last_blocker_;
            return true;
        }
        if (last_acked_message_id_ != 0u && reply.message_id == last_acked_message_id_) {
            ++stale_count_;
            last_blocker_ = "duplicate-ack";
            result.status = MxStepStatus::DuplicateAckIgnored;
            result.blocker = last_blocker_;
            result.message_id = reply.message_id;
            return true;
        }
        ++stale_count_;
        last_blocker_ = "unexpected-reply";
        result.status = MxStepStatus::UnexpectedReplyIgnored;
        result.blocker = last_blocker_;
        result.message_id = reply.message_id;
        return true;
    }

    MxStepResult failUnknown(MxStepResult result, const char *reason, uint32_t msg)
    {
        abandoned_message_id_ = msg;
        memset(&pending_, 0, sizeof(pending_));
        state_ = MxState::Unknown;
        last_blocker_ = reason;
        result.status = MxStepStatus::Blocked;
        result.state = state_;
        result.blocker = reason;
        result.message_id = msg;
        return result;
    }

    RpmSingleReaderChannel &channel_;
    MxState state_;
    uint32_t next_message_id_;
    uint32_t timeout_ms_;
    uint64_t now_ms_;
    uint32_t last_acked_message_id_;
    uint32_t abandoned_message_id_;
    uint32_t submitted_count_;
    uint32_t ack_count_;
    uint32_t timeout_count_;
    uint32_t reject_count_;
    uint32_t stale_count_;
    uint32_t malformed_count_;
    uint32_t submit_failure_count_;
    const char *last_blocker_;
    Demand demands_[static_cast<uint32_t>(MxClient::Count) *
                    static_cast<uint32_t>(MxSet::Count) *
                    static_cast<uint32_t>(MxKey::Count)];
    Cell cells_[static_cast<uint32_t>(MxSet::Count) *
                static_cast<uint32_t>(MxKey::Count)];
    Pending pending_;
    uint32_t last_request_[kRpmRequestWordCount];
};

}  // namespace cheeseburger_rpm_mx
