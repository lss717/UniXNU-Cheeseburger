// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.20: bounded owner-side reassembly of GLINK TX_DATA_CMD/
// TX_DATA_CONT_CMD chunks into one strict RPM reply payload.
// This core is pure: it never maps memory, commits an RX tail, or transmits.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmRxDispatchCore.h"

namespace cheeseburger_rpm_reassembly {

using cheeseburger_rpm_mx::RpmReply;
using cheeseburger_rpm_mx::RpmReplyParseStatus;
using cheeseburger_rpm_mx::parseRpmReply;
using cheeseburger_rpm_rx::RpmRxFrame;
using cheeseburger_rpm_rx::RpmRxFrameKind;

constexpr uint32_t kRpmReassemblyMaxBytes =
    cheeseburger_rpm_mx::kRpmMaxReplyWords * 4u;
constexpr uint32_t kRpmReassemblyMaxWords =
    cheeseburger_rpm_mx::kRpmMaxReplyWords;

enum class RpmReassemblyAction : uint8_t {
    NotData = 0,
    NeedMore,
    Complete,
    Rejected,
};

enum class RpmReassemblyReject : uint8_t {
    None = 0,
    AlreadyQuarantined,
    InvalidInput,
    UnexpectedContinuation,
    MissingContinuation,
    IdentityMismatch,
    ZeroChunk,
    Overflow,
    SizeInvalid,
    SizeMismatch,
    FinalMalformed,
};

static inline const char *rpmReassemblyActionName(RpmReassemblyAction action)
{
    switch (action) {
    case RpmReassemblyAction::NotData: return "not-data";
    case RpmReassemblyAction::NeedMore: return "need-more";
    case RpmReassemblyAction::Complete: return "complete";
    case RpmReassemblyAction::Rejected: return "rejected";
    default: return "invalid";
    }
}

static inline const char *rpmReassemblyRejectName(RpmReassemblyReject reject)
{
    switch (reject) {
    case RpmReassemblyReject::None: return "none";
    case RpmReassemblyReject::AlreadyQuarantined: return "already-quarantined";
    case RpmReassemblyReject::InvalidInput: return "invalid-input";
    case RpmReassemblyReject::UnexpectedContinuation: return "unexpected-continuation";
    case RpmReassemblyReject::MissingContinuation: return "missing-continuation";
    case RpmReassemblyReject::IdentityMismatch: return "identity-mismatch";
    case RpmReassemblyReject::ZeroChunk: return "zero-chunk";
    case RpmReassemblyReject::Overflow: return "overflow";
    case RpmReassemblyReject::SizeInvalid: return "size-invalid";
    case RpmReassemblyReject::SizeMismatch: return "size-mismatch";
    case RpmReassemblyReject::FinalMalformed: return "final-malformed";
    default: return "unknown";
    }
}

struct RpmReassemblyResult {
    RpmReassemblyAction action;
    RpmReassemblyReject reject;
    uint32_t remote_rcid;
    uint32_t intent_id;
    uint32_t total_bytes;
    uint32_t received_bytes;
    uint32_t remaining_bytes;
    uint32_t payload_word_count;
    uint32_t payload_words[kRpmReassemblyMaxWords];
    RpmReply reply;
};

// The GLINK SMEM native transport sends TX_DATA_CMD (9) with the first
// fragment and TX_DATA_CONT_CMD (12) for every continuation or final fragment.
// Each data frame carries frag_size at word 2 and bytes remaining after this
// fragment at word 3 (LineageOS glink_smem_native_xprt.c:1931-2023).
// A transfer is accepted only when its identity, declared total, remaining
// count and final strict inner reply all agree.
class RpmReplyReassembler {
public:
    RpmReplyReassembler() = default;

    RpmReplyReassembler(const RpmReplyReassembler &) = delete;
    RpmReplyReassembler &operator=(const RpmReplyReassembler &) = delete;

    // `expected_rcid` is zero when the single owner has not bound a session;
    // otherwise the first fragment must carry that exact remote channel id.
    // The caller still owns tail commit and must not call this for a frame
    // until its own structural validation has succeeded.
    RpmReassemblyResult ingestFrame(const RpmRxFrame &frame,
                                    const uint32_t *raw_words,
                                    uint32_t raw_word_count,
                                    uint32_t expected_rcid = 0u)
    {
        RpmReassemblyResult result = {};
        result.action = RpmReassemblyAction::Rejected;
        result.reject = RpmReassemblyReject::None;
        result.remote_rcid = frame.p1;
        result.intent_id = frame.p2;

        if (quarantined_) {
            ++rejected_count_;
            result.reject = RpmReassemblyReject::AlreadyQuarantined;
            return result;
        }
        if (frame.kind != RpmRxFrameKind::DataChunk ||
            frame.reject != cheeseburger_rpm_rx::RpmRxReject::None) {
            result.action = RpmReassemblyAction::NotData;
            return result;
        }
        if (!validDataFrame(frame, raw_words, raw_word_count)) {
            result.reject = RpmReassemblyReject::InvalidInput;
            return fail(result);
        }

        ++chunks_seen_;
        if (!active_) {
            if (frame.cmd != 9u) {
                result.reject = RpmReassemblyReject::UnexpectedContinuation;
                return fail(result);
            }
            if (frame.chunk == 0u) {
                result.reject = RpmReassemblyReject::ZeroChunk;
                return fail(result);
            }
            if ((expected_rcid != 0u && frame.p1 != expected_rcid) ||
                frame.p1 == 0u) {
                result.reject = RpmReassemblyReject::IdentityMismatch;
                return fail(result);
            }
            const uint64_t total = static_cast<uint64_t>(frame.chunk) + frame.left;
            if (total > kRpmReassemblyMaxBytes) {
                result.reject = RpmReassemblyReject::Overflow;
                return fail(result);
            }
            if (total < 8u || (total & 3u) != 0u) {
                result.reject = RpmReassemblyReject::SizeInvalid;
                return fail(result);
            }
            total_bytes_ = static_cast<uint32_t>(total);
            received_bytes_ = 0u;
            remaining_bytes_ = static_cast<uint32_t>(frame.left);
            remote_rcid_ = frame.p1;
            intent_id_ = frame.p2;
            active_ = true;
        } else {
            if (frame.cmd != 12u) {
                result.reject = RpmReassemblyReject::MissingContinuation;
                return fail(result);
            }
            if (frame.chunk == 0u) {
                result.reject = RpmReassemblyReject::ZeroChunk;
                return fail(result);
            }
            if (frame.p1 != remote_rcid_ || frame.p2 != intent_id_ ||
                (expected_rcid != 0u && frame.p1 != expected_rcid)) {
                result.reject = RpmReassemblyReject::IdentityMismatch;
                return fail(result);
            }
            if (frame.chunk > remaining_bytes_) {
                result.reject = RpmReassemblyReject::SizeMismatch;
                return fail(result);
            }
            if (frame.left != remaining_bytes_ - frame.chunk) {
                result.reject = RpmReassemblyReject::SizeMismatch;
                return fail(result);
            }
        }

        if (received_bytes_ > total_bytes_ ||
            frame.chunk > total_bytes_ - received_bytes_) {
            result.reject = RpmReassemblyReject::SizeMismatch;
            return fail(result);
        }
        copyPayload(frame, raw_words, bytes_ + received_bytes_);
        received_bytes_ += frame.chunk;
        remaining_bytes_ = frame.left;

        result.remote_rcid = remote_rcid_;
        result.intent_id = intent_id_;
        result.total_bytes = total_bytes_;
        result.received_bytes = received_bytes_;
        result.remaining_bytes = remaining_bytes_;

        if (frame.left != 0u) {
            if (received_bytes_ >= total_bytes_) {
                result.reject = RpmReassemblyReject::SizeMismatch;
                return fail(result);
            }
            result.action = RpmReassemblyAction::NeedMore;
            result.reject = RpmReassemblyReject::None;
            return result;
        }

        if (received_bytes_ != total_bytes_) {
            result.reject = RpmReassemblyReject::SizeMismatch;
            return fail(result);
        }
        packPayload();
        const uint32_t words = total_bytes_ / 4u;
        const RpmReply parsed = parseRpmReply(words_, words);
        result.reply = parsed;
        if (parsed.status != RpmReplyParseStatus::Ok) {
            result.reject = RpmReassemblyReject::FinalMalformed;
            return fail(result);
        }
        result.action = RpmReassemblyAction::Complete;
        result.reject = RpmReassemblyReject::None;
        result.payload_word_count = words;
        memcpy(result.payload_words, words_, words * sizeof(uint32_t));
        ++completed_count_;
        clearActive();
        return result;
    }

    void reset()
    {
        active_ = false;
        quarantined_ = false;
        total_bytes_ = 0u;
        received_bytes_ = 0u;
        remaining_bytes_ = 0u;
        remote_rcid_ = 0u;
        intent_id_ = 0u;
        memset(bytes_, 0, sizeof(bytes_));
        memset(words_, 0, sizeof(words_));
        chunks_seen_ = 0u;
        completed_count_ = 0u;
        rejected_count_ = 0u;
    }
    bool active() const { return active_; }
    bool quarantined() const { return quarantined_; }
    uint32_t totalBytes() const { return active_ ? total_bytes_ : 0u; }
    uint32_t receivedBytes() const { return active_ ? received_bytes_ : 0u; }
    uint32_t remainingBytes() const { return active_ ? remaining_bytes_ : 0u; }
    uint32_t chunksSeen() const { return chunks_seen_; }
    uint32_t completedCount() const { return completed_count_; }
    uint32_t rejectedCount() const { return rejected_count_; }

private:
    static bool validDataFrame(const RpmRxFrame &frame, const uint32_t *words,
                               uint32_t word_count)
    {
        if (words == nullptr || word_count < 4u || frame.frame_bytes == 0u ||
            static_cast<uint64_t>(word_count) * 4ULL != frame.frame_bytes ||
            frame.payload_word_offset != 4u)
            return false;
        const uint64_t frame_bytes = static_cast<uint64_t>(word_count) * 4ULL;
        const uint64_t padded = (static_cast<uint64_t>(frame.chunk) + 7ULL) & ~7ULL;
        if (16ULL + padded != frame_bytes ||
            frame.payload_word_offset * 4ULL + frame.chunk > frame_bytes)
            return false;
        return true;
    }

    static uint8_t payloadByte(const RpmRxFrame &frame, const uint32_t *words,
                               uint32_t index)
    {
        const uint32_t word = words[frame.payload_word_offset + index / 4u];
        return static_cast<uint8_t>((word >> ((index & 3u) * 8u)) & 0xffu);
    }

    static void copyPayload(const RpmRxFrame &frame, const uint32_t *words,
                            uint8_t *out)
    {
        for (uint32_t i = 0u; i < frame.chunk; ++i)
            out[i] = payloadByte(frame, words, i);
    }

    void packPayload()
    {
        memset(words_, 0, sizeof(words_));
        const uint32_t count = total_bytes_ / 4u;
        for (uint32_t i = 0u; i < count; ++i) {
            const uint32_t at = i * 4u;
            words_[i] = static_cast<uint32_t>(bytes_[at]) |
                        (static_cast<uint32_t>(bytes_[at + 1u]) << 8u) |
                        (static_cast<uint32_t>(bytes_[at + 2u]) << 16u) |
                        (static_cast<uint32_t>(bytes_[at + 3u]) << 24u);
        }
    }

    RpmReassemblyResult fail(RpmReassemblyResult &result)
    {
        result.action = RpmReassemblyAction::Rejected;
        if (result.reject == RpmReassemblyReject::None)
            result.reject = RpmReassemblyReject::InvalidInput;
        result.total_bytes = total_bytes_;
        result.received_bytes = received_bytes_;
        result.remaining_bytes = remaining_bytes_;
        ++rejected_count_;
        quarantine();
        return result;
    }

    void clearActive()
    {
        active_ = false;
        total_bytes_ = 0u;
        received_bytes_ = 0u;
        remaining_bytes_ = 0u;
        remote_rcid_ = 0u;
        intent_id_ = 0u;
    }

    void quarantine()
    {
        quarantined_ = true;
        clearActive();
    }

    bool active_ = false;
    bool quarantined_ = false;
    uint32_t total_bytes_ = 0u;
    uint32_t received_bytes_ = 0u;
    uint32_t remaining_bytes_ = 0u;
    uint32_t remote_rcid_ = 0u;
    uint32_t intent_id_ = 0u;
    uint8_t bytes_[kRpmReassemblyMaxBytes] = {};
    uint32_t words_[kRpmReassemblyMaxWords] = {};
    uint32_t chunks_seen_ = 0u;
    uint32_t completed_count_ = 0u;
    uint32_t rejected_count_ = 0u;
};

}  // namespace cheeseburger_rpm_reassembly