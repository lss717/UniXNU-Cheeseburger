// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerRpmRxDispatchCore.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_rpm_rx;
using cheeseburger_rpm_mx::RpmReplyParseStatus;

int main()
{
    // Version handshake frames are exact 8-byte controls.
    {
        const uint32_t version_request[2] = {0x00010000u, 0u};
        const RpmRxFrame req = classifyRpmRxFrame(version_request, 2u);
        assert(req.kind == RpmRxFrameKind::VersionRequest);
        assert(req.reject == RpmRxReject::None && req.frame_bytes == 8u);
        const uint32_t version_ack[2] = {0x00010001u, 0u};
        const RpmRxFrame ack = classifyRpmRxFrame(version_ack, 2u);
        assert(ack.kind == RpmRxFrameKind::VersionAck);
        const uint32_t wrong_version[2] = {0x00020000u, 0u};
        const RpmRxFrame bad = classifyRpmRxFrame(wrong_version, 2u);
        assert(bad.kind == RpmRxFrameKind::Invalid &&
               bad.reject == RpmRxReject::UnsupportedVersion);
    }

    // Open request must carry the exact rpm_requests length/name; ACK is only
    // accepted for the local open id used by the owner.
    {
        const uint32_t open_request[6] = {
            0x00070002u, 13u, 0x5f6d7072u, 0x75716572u, 0x73747365u, 0u
        };
        const RpmRxFrame open = classifyRpmRxFrame(open_request, 6u);
        assert(open.kind == RpmRxFrameKind::OpenRequest);
        assert(open.reject == RpmRxReject::None && open.open_name_matches);
        assert(open.p1 == 7u && open.frame_bytes == 24u);

        uint32_t wrong_name[6];
        std::memcpy(wrong_name, open_request, sizeof(wrong_name));
        wrong_name[2] = 0x5f6d7872u;  // rpmx_
        const RpmRxFrame bad_name = classifyRpmRxFrame(wrong_name, 6u);
        assert(bad_name.kind == RpmRxFrameKind::Invalid &&
               bad_name.reject == RpmRxReject::OpenNameMismatch);

        const uint32_t open_ack[2] = {0x00010004u, 0u};
        const RpmRxFrame ack = classifyRpmRxFrame(open_ack, 2u);
        assert(ack.kind == RpmRxFrameKind::OpenAck && ack.reject == RpmRxReject::None);
        const uint32_t wrong_id[2] = {0x00020004u, 0u};
        const RpmRxFrame bad_id = classifyRpmRxFrame(wrong_id, 2u);
        assert(bad_id.reject == RpmRxReject::OpenIdInvalid);
    }

    // A complete final data frame contains one strict inner reply.  Its outer
    // frame has four header words plus a word-aligned chunk and padding.
    {
        const uint32_t final_reply[10] = {
            0x00070009u, 0u, 20u, 0u,
            0x00716572u, 12u, 0x2367736du, 4u, 2u, 0u
        };
        const RpmRxFrame f = classifyRpmRxFrame(final_reply, 10u);
        assert(f.kind == RpmRxFrameKind::CompleteReply);
        assert(f.reject == RpmRxReject::None && f.frame_bytes == 40u);
        assert(f.payload_bytes == 20u && f.payload_word_offset == 4u &&
               f.payload_word_count == 5u);
        assert(f.reply.status == RpmReplyParseStatus::Ok &&
               f.reply.message_id == 2u && !f.reply.remote_error);

        uint32_t remote_error[12] = {
            0x00070009u, 0u, 32u, 0u,
            0x00716572u, 24u, 0x2367736du, 4u, 2u,
            0x00727265u, 4u, 0x00727265u
        };
        const RpmRxFrame e = classifyRpmRxFrame(remote_error, 12u);
        assert(e.kind == RpmRxFrameKind::CompleteReply &&
               e.reply.status == RpmReplyParseStatus::Ok &&
               e.reply.remote_error && e.reply.message_id == 2u);

        uint32_t bad_payload[10];
        std::memcpy(bad_payload, final_reply, sizeof(bad_payload));
        bad_payload[4] = 0x12345678u;
        const RpmRxFrame malformed = classifyRpmRxFrame(bad_payload, 10u);
        assert(malformed.kind == RpmRxFrameKind::Invalid &&
               malformed.reject == RpmRxReject::ReplyMalformed &&
               malformed.reply.status == RpmReplyParseStatus::BadMagic);
    }

    // A chunk or cmd12 frame is never success, even when its payload happens to
    // look like a complete reply.
    {
        const uint32_t nonfinal[10] = {
            0x00070009u, 0u, 20u, 1u,
            0x00716572u, 12u, 0x2367736du, 4u, 2u, 0u
        };
        const RpmRxFrame chunk = classifyRpmRxFrame(nonfinal, 10u);
        assert(chunk.kind == RpmRxFrameKind::DataChunk);
        assert(chunk.left == 1u && chunk.payload_word_count == 5u);

        const uint32_t continuation[10] = {
            0x0007000cu, 0u, 20u, 0u,
            0x00716572u, 12u, 0x2367736du, 4u, 2u, 0u
        };
        const RpmRxFrame cont = classifyRpmRxFrame(continuation, 10u);
        assert(cont.kind == RpmRxFrameKind::DataChunk);
        assert(cont.reject == RpmRxReject::None);
    }

    // Malformed/truncated/overlong frames fail closed; other control commands
    // are explicitly separate and never delivered as replies.
    {
        const RpmRxFrame null_frame = classifyRpmRxFrame(nullptr, 0u);
        assert(null_frame.kind == RpmRxFrameKind::Invalid &&
               null_frame.reject == RpmRxReject::NullFrame);
        const uint32_t one_word[1] = {0x00010000u};
        assert(classifyRpmRxFrame(one_word, 1u).reject == RpmRxReject::TooShort);
        const uint32_t unknown[2] = {0x00000055u, 0u};
        assert(classifyRpmRxFrame(unknown, 2u).reject == RpmRxReject::UnsupportedCommand);
        const uint32_t huge_chunk[4] = {0x00000009u, 0u, 0x10001u, 0u};
        assert(classifyRpmRxFrame(huge_chunk, 4u).reject == RpmRxReject::ChunkInvalid);

        const uint32_t reply10[10] = {
            0x00000009u, 0u, 20u, 0u,
            0x00716572u, 12u, 0x2367736du, 4u, 2u, 0u
        };
        assert(classifyRpmRxFrame(reply10, 9u).reject == RpmRxReject::TruncatedFrame);
        const uint32_t reply11[11] = {
            0x00000009u, 0u, 20u, 0u,
            0x00716572u, 12u, 0x2367736du, 4u, 2u, 0u, 0u
        };
        assert(classifyRpmRxFrame(reply11, 11u).reject == RpmRxReject::LengthMismatch);

        uint32_t unaligned[10] = {
            0x00000009u, 0u, 18u, 0u,
            0x00716572u, 12u, 0x2367736du, 4u, 2u, 0u
        };
        assert(classifyRpmRxFrame(unaligned, 10u).reject == RpmRxReject::ReplyMalformed);

        const uint32_t other[2] = {0x00000003u, 0u};
        assert(classifyRpmRxFrame(other, 2u).kind == RpmRxFrameKind::OtherControl);
    }

    std::puts("PASS: GPU-A2b.18 RPM RX strict frame dispatch regressions");
    return 0;
}
