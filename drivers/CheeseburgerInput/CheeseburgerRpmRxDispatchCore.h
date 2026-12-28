// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.17: strict, side-effect-free classification for one RPM RX frame.
// The mainline owner owns the ring and tail commits; this core only validates
// frame shape, handshake identity and strict complete-reply payloads.  It never
// maps MMIO, writes TX/RX indices, acknowledges IRQ, or creates a transport.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerSmemProbe.h"
#include "CheeseburgerRpmMxCore.h"

namespace cheeseburger_rpm_rx {

using cheeseburger_rpm_mx::RpmReply;
using cheeseburger_rpm_mx::RpmReplyParseStatus;
using cheeseburger_rpm_mx::parseRpmReply;

enum class RpmRxFrameKind : uint8_t {
    Invalid = 0,
    VersionRequest,
    VersionAck,
    OpenRequest,
    OpenAck,
    DataChunk,
    CompleteReply,
    OtherControl,
    Count,
};

enum class RpmRxReject : uint8_t {
    None = 0,
    NullFrame,
    TooShort,
    UnsupportedCommand,
    ChunkInvalid,
    LengthInvalid,
    TruncatedFrame,
    LengthMismatch,
    UnsupportedVersion,
    OpenNameMismatch,
    OpenIdInvalid,
    ReplyMalformed,
};

static inline const char *rpmRxFrameKindName(RpmRxFrameKind kind)
{
    switch (kind) {
    case RpmRxFrameKind::Invalid: return "invalid";
    case RpmRxFrameKind::VersionRequest: return "version-request";
    case RpmRxFrameKind::VersionAck: return "version-ack";
    case RpmRxFrameKind::OpenRequest: return "open-request";
    case RpmRxFrameKind::OpenAck: return "open-ack";
    case RpmRxFrameKind::DataChunk: return "data-chunk";
    case RpmRxFrameKind::CompleteReply: return "complete-reply";
    case RpmRxFrameKind::OtherControl: return "other-control";
    default: return "count";
    }
}

static inline const char *rpmRxRejectName(RpmRxReject reject)
{
    switch (reject) {
    case RpmRxReject::None: return "none";
    case RpmRxReject::NullFrame: return "null-frame";
    case RpmRxReject::TooShort: return "too-short";
    case RpmRxReject::UnsupportedCommand: return "unsupported-command";
    case RpmRxReject::ChunkInvalid: return "chunk-invalid";
    case RpmRxReject::LengthInvalid: return "length-invalid";
    case RpmRxReject::TruncatedFrame: return "truncated-frame";
    case RpmRxReject::LengthMismatch: return "length-mismatch";
    case RpmRxReject::UnsupportedVersion: return "unsupported-version";
    case RpmRxReject::OpenNameMismatch: return "open-name-mismatch";
    case RpmRxReject::OpenIdInvalid: return "open-id-invalid";
    case RpmRxReject::ReplyMalformed: return "reply-malformed";
    default: return "unknown";
    }
}

struct RpmRxFrame {
    RpmRxFrameKind kind;
    RpmRxReject reject;
    uint32_t cmd;
    uint32_t p1;
    uint32_t p2;
    uint32_t chunk;
    uint32_t left;
    uint32_t frame_bytes;
    uint32_t payload_bytes;
    uint32_t payload_word_offset;
    uint32_t payload_word_count;
    bool open_name_matches;
    RpmReply reply;
};

// Classify one complete raw frame supplied by the single mainline owner.
// `words` is the whole frame beginning at cmd/version (not the whole raw ring).
// A CompleteReply is emitted only for a command-9, left==0, word-aligned chunk
// whose inner payload passes parseRpmReply exactly.  A command-12 frame or
// command-9 frame with left>0 remains DataChunk and can never be treated as a
// successful request completion.
static inline RpmRxFrame classifyRpmRxFrame(const uint32_t *words, uint32_t word_count)
{
    RpmRxFrame out = {};
    out.kind = RpmRxFrameKind::Invalid;
    out.reject = RpmRxReject::NullFrame;
    if (words == nullptr) return out;
    out.reject = RpmRxReject::TooShort;
    if (word_count == 0u) return out;

    out.cmd = words[0] & 0xffffu;
    out.p1 = words[0] >> 16;
    if (word_count < 2u) return out;
    out.p2 = words[1];

    if (out.cmd == 9u || out.cmd == 12u) {
        if (word_count < 4u) return out;
        out.chunk = words[2];
        out.left = words[3];
    }

    uint32_t frame_bytes = 0u;
    const unsigned status = cb_smem::rpmFrameBytes(out.cmd, out.p2, out.chunk, frame_bytes);
    if (status == 1u) {
        out.reject = RpmRxReject::UnsupportedCommand;
        return out;
    }
    if (status == 2u) {
        out.reject = RpmRxReject::ChunkInvalid;
        return out;
    }
    if (frame_bytes == 0u || (frame_bytes & 3u) != 0u) {
        out.reject = RpmRxReject::LengthInvalid;
        return out;
    }
    out.frame_bytes = frame_bytes;

    const uint64_t provided_bytes = static_cast<uint64_t>(word_count) * 4ULL;
    if (provided_bytes < frame_bytes) {
        out.reject = RpmRxReject::TruncatedFrame;
        return out;
    }
    if (provided_bytes != frame_bytes) {
        out.reject = RpmRxReject::LengthMismatch;
        return out;
    }

    out.reject = RpmRxReject::None;
    switch (out.cmd) {
    case 0u:
    case 1u:
        if (out.p1 != 1u) {
            out.kind = RpmRxFrameKind::Invalid;
            out.reject = RpmRxReject::UnsupportedVersion;
            return out;
        }
        out.kind = out.cmd == 0u ? RpmRxFrameKind::VersionRequest
                                 : RpmRxFrameKind::VersionAck;
        return out;

    case 2u: {
        const uint32_t name_bytes = out.p2 & 0xffffu;
        if (name_bytes != 12u && name_bytes != 13u) {
            out.kind = RpmRxFrameKind::Invalid;
            out.reject = RpmRxReject::OpenNameMismatch;
            return out;
        }
        const char expected[12] = {'r','p','m','_','r','e','q','u','e','s','t','s'};
        for (uint32_t i = 0u; i < 12u; ++i) {
            const uint8_t got = static_cast<uint8_t>(
                (words[2u + i / 4u] >> ((i & 3u) * 8u)) & 0xffu);
            if (got != static_cast<uint8_t>(expected[i])) {
                out.kind = RpmRxFrameKind::Invalid;
                out.reject = RpmRxReject::OpenNameMismatch;
                return out;
            }
        }
        out.open_name_matches = true;
        out.kind = RpmRxFrameKind::OpenRequest;
        return out;
    }

    case 4u:
        if (out.p1 != 1u) {
            out.kind = RpmRxFrameKind::Invalid;
            out.reject = RpmRxReject::OpenIdInvalid;
            return out;
        }
        out.kind = RpmRxFrameKind::OpenAck;
        return out;

    case 9u:
    case 12u:
        out.payload_bytes = out.chunk;
        out.payload_word_offset = 4u;
        out.payload_word_count = out.chunk / 4u;
        if (out.left != 0u || out.cmd == 12u) {
            out.kind = RpmRxFrameKind::DataChunk;
            return out;
        }
        if (out.chunk < 8u || (out.chunk & 3u) != 0u) {
            out.kind = RpmRxFrameKind::Invalid;
            out.reject = RpmRxReject::ReplyMalformed;
            return out;
        }
        out.reply = parseRpmReply(words + 4u, out.payload_word_count);
        if (out.reply.status != RpmReplyParseStatus::Ok) {
            out.kind = RpmRxFrameKind::Invalid;
            out.reject = RpmRxReject::ReplyMalformed;
            return out;
        }
        out.kind = RpmRxFrameKind::CompleteReply;
        return out;

    default:
        out.kind = RpmRxFrameKind::OtherControl;
        return out;
    }
}

}  // namespace cheeseburger_rpm_rx
