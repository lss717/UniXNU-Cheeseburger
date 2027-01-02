// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-only checks for reusable RPM v0 encoding, wire message-id allocation
// and local reply correlation.  Every reply and frame in this file is a
// synthetic test vector; no live RPM/GLINK access is performed.
#include "CheeseburgerRpmV0Core.h"

#include <cassert>
#include <cstring>

using namespace cheeseburger_rpm_v0;

static RpmV0ReservationBinding reservationBinding(uint32_t consumer = 1u)
{
    RpmV0ReservationBinding binding = {};
    binding.owner_generation = 0x11112222u;
    binding.binding_epoch = 7u;
    binding.claim_serial = 3u;
    binding.slot_token = 4u;
    binding.consumer = consumer;
    return binding;
}
static RpmReply makeReply(uint32_t message_id, bool remote_error = false)
{
    if (!remote_error) {
        const uint32_t words[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u,
                                   message_id};
        return parseRpmV0Reply(words, 5u);
    }
    const char text[] = "err";
    uint32_t words[8] = {kReplyMagic, 24u, kReplyMsgIdType, 4u, message_id,
                         kReplyErrorType, 4u, 0u};
    for (uint32_t i = 0u; i < sizeof(text) - 1u; ++i)
        words[7] |= static_cast<uint32_t>(static_cast<uint8_t>(text[i]))
                    << (8u * i);
    return parseRpmV0Reply(words, 8u);
}

int main()
{
    // Vendor reserves 0 (error) and 1 (unsent/early-return sentinel).  The
    // allocator starts at 2 and fails closed on exhaustion instead of reusing
    // an id within the same boot/session.
    {
        RpmV0WireIdAllocator ids(0u);
        assert(ids.next() == 2u);
        uint32_t id = 0u;
        assert(ids.take(&id) && id == 2u);
        assert(ids.next() == 3u);
        RpmV0WireIdAllocator one(1u);
        assert(one.next() == 2u);
        RpmV0WireIdAllocator last(0xffffffffu);
        assert(last.take(&id) && id == 0xffffffffu);
        assert(last.exhausted() && last.next() == 0u);
        assert(!last.take(&id));
        assert(!isValidWireMessageId(0u) && !isValidWireMessageId(1u) &&
               isValidWireMessageId(2u));

        // SharedEntry reserves a caller-provided fresh id against the same
        // monotonic high-water mark.  Skipped ids below a new reservation are
        // burned; duplicate/lower ids are refused, and max is terminal.
        RpmV0WireIdAllocator reserved;
        assert(reserved.next() == 2u);
        assert(!reserved.reserveFresh(1u));
        assert(reserved.reserveFresh(7u) && reserved.next() == 8u);
        assert(!reserved.reserveFresh(7u));
        assert(!reserved.reserveFresh(2u) && reserved.next() == 8u);
        assert(reserved.reserveFresh(9u) && reserved.next() == 10u);
        assert(reserved.reserveFresh(0xffffffffu));
        assert(reserved.exhausted() && reserved.next() == 0u);
        assert(!reserved.reserveFresh(0xffffffffu));
        assert(!reserved.take(&id));
    }

    // The session ledger retains issued wire ids for late NoWait and
    // duplicate classification.  It is bounded and fail-closed while any
    // capacity is occupied by an unretired transaction.
    {
        RpmV0WireLedger ledger;
        for (uint32_t i = 0u; i < kRpmV0WireLedgerCapacity; ++i) {
            RpmV0WireTransaction txn = {};
            txn.local_request_id = 0x100000000ULL + i;
            txn.owner_session = 0x11112222u;
            txn.owner_generation = 7u;
            txn.wire_message_id = i + 2u;
            txn.wait_mode = (i & 1u) ? RpmV0WaitMode::WaitAck
                                     : RpmV0WaitMode::NoWait;
            txn.send_accepted = true;
            assert(ledger.canAdd());
            assert(ledger.add(txn));
        }
        assert(!ledger.canAdd());
        const RpmV0WireTransaction duplicate = [] {
            RpmV0WireTransaction txn = {};
            txn.wire_message_id = 2u;
            txn.owner_session = 1u;
            txn.owner_generation = 1u;
            txn.wait_mode = RpmV0WaitMode::WaitAck;
            txn.send_accepted = true;
            return txn;
        }();
        assert(!ledger.add(duplicate));
        RpmV0WireLedgerEntry *entry = ledger.find(9u);
        assert(entry != nullptr && entry->txn.wire_message_id == 9u);
        assert(ledger.markReplySeen(9u) && ledger.find(9u)->reply_seen);
        assert(ledger.retire(9u) && ledger.find(9u)->retired);
        assert(ledger.canAdd());
        RpmV0WireTransaction replacement = {};
        replacement.local_request_id = 0x200000000ULL;
        replacement.owner_session = 0x11112222u;
        replacement.owner_generation = 8u;
        replacement.wire_message_id = 66u;
        replacement.wait_mode = RpmV0WaitMode::NoWait;
        replacement.send_accepted = true;
        assert(ledger.add(replacement));
        assert(ledger.find(66u) != nullptr);
        assert(ledger.find(9u) == nullptr);
        RpmV0WireTransaction bad = replacement;
        bad.wire_message_id = 67u;
        bad.send_accepted = false;
        assert(!ledger.add(bad));
        bad = replacement;
        bad.wire_message_id = 68u;
        bad.wait_mode = RpmV0WaitMode::BufferedSleep;
        assert(!ledger.add(bad));
    }

    // Group capacity admission reserves peak slots, protects them from
    // interleaved normal requests, and checks the required headroom for the
    // other consumers before the first publication.
    {
        auto make_txn = [](uint32_t id) {
            RpmV0WireTransaction txn = {};
            txn.local_request_id = id;
            txn.owner_session = 0x11112222u;
            txn.owner_generation = 7u;
            txn.wire_message_id = id;
            txn.wait_mode = RpmV0WaitMode::NoWait;
            txn.send_accepted = true;
            return txn;
        };
        const RpmV0ReservationBinding binding = reservationBinding();
        RpmV0WireLedger protected_ledger;
        uint32_t token = 0u;
        assert(protected_ledger.reserve(8u, 2u, binding, &token));
        assert(protected_ledger.reservedFuture() == 8u);
        assert(protected_ledger.normalAvailable() == 56u);
        for (uint32_t i = 0u; i < 56u; ++i)
            assert(protected_ledger.add(make_txn(1000u + i)));
        assert(!protected_ledger.canAdd(0u));
        assert(protected_ledger.canAdd(token, binding));
        for (uint32_t i = 0u; i < 8u; ++i)
            assert(protected_ledger.add(make_txn(2000u + i), token, binding));
        assert(protected_ledger.activeCount() == 64u);
        assert(protected_ledger.reservedFuture() == 0u);
        assert(!protected_ledger.canAdd(token, binding));
        assert(protected_ledger.retire(2000u));
        assert(protected_ledger.canAdd(token, binding));
        assert(protected_ledger.add(make_txn(2008u), token, binding));
        assert(!protected_ledger.add(make_txn(2009u), token, binding));
        assert(protected_ledger.releaseReservation(token, binding));
        assert(!protected_ledger.releaseReservation(token, binding));

        // A token is tied to the exact owner/claim and consumer.  It cannot
        // be used by another consumer, reused with mismatched transaction
        // identity, or released through a foreign consumer.
        RpmV0WireLedger bound_ledger;
        uint32_t bound_token = 0u;
        const RpmV0ReservationBinding wifi_binding = reservationBinding(2u);
        assert(bound_ledger.reserve(2u, 0u, wifi_binding, &bound_token));
        const RpmV0ReservationBinding bluetooth_binding = reservationBinding(3u);
        const auto reserved_txn = make_txn(3000u);
        assert(!bound_ledger.canAdd(bound_token, bluetooth_binding));
        assert(!bound_ledger.add(reserved_txn, bound_token, bluetooth_binding));
        RpmV0WireTransaction wrong_owner = reserved_txn;
        wrong_owner.owner_session = 0x99999999u;
        assert(!bound_ledger.add(wrong_owner, bound_token, wifi_binding));
        assert(!bound_ledger.releaseReservation(bound_token,
                                                bluetooth_binding));
        assert(bound_ledger.add(reserved_txn, bound_token, wifi_binding));
        assert(bound_ledger.reservedFuture() == 1u);
        assert(bound_ledger.releaseReservation(bound_token, wifi_binding));
        assert(bound_ledger.activeCount() == 1u);

        // A replacement exclusive claim retires stale unused reservations
        // from the previous claim while leaving already-published entries.
        RpmV0WireLedger reclaimed_ledger;
        uint32_t first_token = 0u;
        assert(reclaimed_ledger.reserve(8u, 0u, reservationBinding(2u),
                                        &first_token));
        assert(reclaimed_ledger.add(make_txn(3100u), first_token,
                                    reservationBinding(2u)));
        RpmV0ReservationBinding next_claim = reservationBinding(2u);
        next_claim.claim_serial = 4u;
        assert(reclaimed_ledger.releaseReservationsFromOlderClaims(4u) == 1u);
        assert(reclaimed_ledger.activeCount() == 1u);
        assert(reclaimed_ledger.reservedFuture() == 0u);
        assert(reclaimed_ledger.normalAvailable() == 63u);

        RpmV0WireLedger overflow_ledger;
        uint32_t overflow_token = 0u;
        assert(!overflow_ledger.reserve(0xffffffffu, 0u, binding,
                                        &overflow_token));
        assert(!overflow_ledger.reserve(64u, 0xffffffffu, binding,
                                        &overflow_token));
        assert(overflow_ledger.activeCount() == 0u &&
               overflow_ledger.reservedFuture() == 0u);

        RpmV0WireLedger boundary_ledger;
        for (uint32_t i = 0u; i < 54u; ++i)
            assert(boundary_ledger.add(make_txn(i + 2u)));
        uint32_t fit_token = 0u;
        assert(boundary_ledger.reserve(8u, 2u, binding, &fit_token)); // 54 + 8 + 2
        assert(boundary_ledger.releaseReservation(fit_token, binding));
        assert(boundary_ledger.add(make_txn(56u)));          // active = 55
        uint32_t refused_token = 0u;
        assert(!boundary_ledger.reserve(8u, 2u, binding, &refused_token));
        assert(boundary_ledger.retire(2u));                  // release one slot
        assert(boundary_ledger.reserve(8u, 2u, binding, &refused_token));
        assert(boundary_ledger.releaseReservation(refused_token, binding));
    }

    // Shared encoder: 4-byte KVP, 8-byte KVP and rejected malformed inputs.
    {
        RpmV0Kvp kvp = {0x6c766c76u, 384u, 4u};
        const RpmV0Request request = {0x786d7772u, 0u, 0u, 2u, &kvp, 1u};
        uint32_t words = 0u;
        assert(rpmV0RequestWordCount(request, &words) && words == 14u);
        uint32_t out[14] = {};
        assert(buildRpmV0GlinkRequest(request, out, 14u) == 56u);
        assert(out[0] == kTxDataHeader0 && out[1] == 0u && out[2] == 40u &&
               out[3] == 0u && out[4] == kRequestMagic && out[5] == 32u &&
               out[6] == 2u && out[7] == 0u && out[8] == 0x786d7772u &&
               out[9] == 0u && out[10] == 12u && out[11] == 0x6c766c76u &&
               out[12] == 4u && out[13] == 384u);

        // 8-byte value: data_len 16, msg_size 44, request_len 36, 64-byte
        // aligned frame (16 words), low word first.
        RpmV0Kvp wide = {0x11223344u, 0x5566778899aabbccULL, 8u};
        const RpmV0Request wide_req = {0x61706d73u, 3u, 0u, 3u, &wide, 1u};
        assert(rpmV0RequestWordCount(wide_req, &words) && words == 16u);
        uint32_t wide_out[16] = {};
        assert(buildRpmV0GlinkRequest(wide_req, wide_out, 16u) == 64u);
        assert(wide_out[5] == 36u && wide_out[10] == 16u &&
               wide_out[12] == 8u && wide_out[13] == 0x99aabbccu &&
               wide_out[14] == 0x55667788u);

        // 0/1 are reserved, set is 0/1, malformed lengths and short capacity
        // fail without returning a usable frame size.
        RpmV0Request bad = request;
        bad.message_id = 0u;
        assert(buildRpmV0GlinkRequest(bad, out, 14u) == 0u);
        bad.message_id = 1u;
        assert(buildRpmV0GlinkRequest(bad, out, 14u) == 0u);
        bad = request;
        bad.set = 2u;
        assert(buildRpmV0GlinkRequest(bad, out, 14u) == 0u);
        RpmV0Kvp too_wide = {1u, 0u, kMaxKvpValueBytes + 1u};
        bad = request;
        bad.kvps = &too_wide;
        assert(buildRpmV0GlinkRequest(bad, out, 14u) == 0u);
        assert(buildRpmV0GlinkRequest(request, out, 13u) == 0u);

        // Vendor msm_rpm_add_kvp_data() rounds every value length up to four
        // bytes (size 0..8 here) and zero-fills the payload; the wire KVP
        // length is the rounded length, followed by little-endian value bytes.
        for (uint32_t nbytes = 0u; nbytes <= kMaxKvpValueBytes; ++nbytes) {
            const uint32_t padded = (nbytes + 3u) & ~3u;
            RpmV0Kvp sized = {0x01020304u, 0x0807060504030201ULL, nbytes};
            const RpmV0Request sized_req = {0x73706d61u, 3u, 0u, 4u,
                                            &sized, 1u};
            const uint32_t data_len = kKvpHeaderBytes + padded;
            const uint32_t msg_size = data_len + kRpmHeaderBytes;
            const uint32_t frame_bytes =
                ((msg_size + kGlkPrefixBytes + 7u) & ~7u);
            uint32_t sized_words = 0u;
            assert(rpmV0RequestWordCount(sized_req, &sized_words));
            assert(sized_words == frame_bytes / 4u);
            uint32_t sized_out[18] = {};
            assert(buildRpmV0GlinkRequest(sized_req, sized_out,
                                          sized_words) == frame_bytes);
            assert(sized_out[2] == msg_size);
            assert(sized_out[5] == data_len + kRequestOverheadBytes);
            assert(sized_out[10] == data_len);
            assert(sized_out[11] == sized.key && sized_out[12] == padded);
            for (uint32_t i = 0u; i < padded / 4u; ++i) {
                uint32_t expected = 0u;
                for (uint32_t b = 0u; b < 4u; ++b) {
                    const uint32_t index = i * 4u + b;
                    if (index < nbytes) {
                        expected |= static_cast<uint32_t>(
                            (sized.value >> (8u * index)) & 0xffu) << (8u * b);
                    }
                }
                assert(sized_out[13u + i] == expected);
            }
        }

        // Mixed multi-KVP lengths are independently rounded before summing
        // data_len; 1+3+8 raw bytes become 4+4+8 bytes of KVP values.
        RpmV0Kvp mixed[3] = {
            {0x11111111u, 0xaaU, 1u},
            {0x22222222u, 0xbbccddeeU, 3u},
            {0x33333333u, 0x0102030405060708ULL, 8u},
        };
        const RpmV0Request mixed_req = {0x61626364u, 9u, 1u, 5u,
                                        mixed, 3u};
        uint32_t mixed_words = 0u;
        assert(rpmV0RequestWordCount(mixed_req, &mixed_words) &&
               mixed_words == 22u);  // data 40, msg 68, payload 84, frame 88
        uint32_t mixed_out[22] = {};
        assert(buildRpmV0GlinkRequest(mixed_req, mixed_out, 22u) == 88u);
        assert(mixed_out[10] == 40u && mixed_out[13] == 0xaaU &&
               mixed_out[16] == 0x00ccddeeU &&
               mixed_out[18] == 8u && mixed_out[19] == 0x05060708U &&
               mixed_out[20] == 0x01020304U);
    }

    // Correlation distinguishes send failure, matched ACK/NACK, no-wait
    // replies, bad ids, late duplicates and cross-session/generation records.
    {
        RpmV0WireTransaction txn = {};
        txn.local_request_id = 0x123456789abcdef0ULL;
        txn.owner_session = 0x11112222u;
        txn.owner_generation = 7u;
        txn.wire_message_id = 9u;
        txn.wait_mode = RpmV0WaitMode::WaitAck;
        txn.send_accepted = true;

        const RpmReply ok = makeReply(9u, false);
        assert(ok.status == RpmReplyParseStatus::Ok && !ok.remote_error);
        RpmV0CorrelationResult got =
            correlateRpmV0Reply(txn, ok, txn.owner_session, txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::MatchedAck);
        assert(got.local_request_id == 0x123456789abcdef0ULL);
        assert(got.wire_message_id == 9u && !got.remote_error);

        const RpmReply nack = makeReply(9u, true);
        got = correlateRpmV0Reply(txn, nack, txn.owner_session,
                                  txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::MatchedNack &&
               got.remote_error);

        RpmV0WireTransaction not_sent = txn;
        not_sent.send_accepted = false;
        got = correlateRpmV0Reply(not_sent, ok, txn.owner_session,
                                  txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::SendNotAccepted);

        RpmV0WireTransaction sleep = txn;
        sleep.wait_mode = RpmV0WaitMode::BufferedSleep;
        got = correlateRpmV0Reply(sleep, ok, txn.owner_session,
                                  txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::BufferedSleepNoWire);

        got = correlateRpmV0Reply(txn, ok, 0x33334444u, txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::WrongSession);
        got = correlateRpmV0Reply(txn, ok, txn.owner_session, 8u);
        assert(got.status == RpmV0CorrelationStatus::WrongGeneration);

        const RpmReply wrong = makeReply(10u, false);
        got = correlateRpmV0Reply(txn, wrong, txn.owner_session,
                                  txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::WrongWireMessageId);

        const RpmReply malformed = parseRpmV0Reply(nullptr, 0u);
        got = correlateRpmV0Reply(txn, malformed, txn.owner_session,
                                  txn.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::InvalidReply);

        // A no-wait transaction may receive a late reply, but that reply is
        // never promoted to matched ACK.  A following wait transaction has a
        // different wire id and is not completed by the no-wait reply.
        RpmV0WireTransaction noack = txn;
        noack.local_request_id = 0x100000000ULL;
        noack.wire_message_id = 11u;
        noack.wait_mode = RpmV0WaitMode::NoWait;
        const RpmReply noack_reply = makeReply(11u, false);
        got = correlateRpmV0Reply(noack, noack_reply, noack.owner_session,
                                  noack.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::NoWaitReplyObserved);
        assert(got.local_request_id == 0x100000000ULL);

        RpmV0WireTransaction next = txn;
        next.local_request_id = 0x100000001ULL;
        next.wire_message_id = 12u;
        next.wait_mode = RpmV0WaitMode::WaitAck;
        got = correlateRpmV0Reply(next, noack_reply, next.owner_session,
                                  next.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::WrongWireMessageId);
        assert(got.local_request_id == 0x100000001ULL);

        noack.retired = true;
        got = correlateRpmV0Reply(noack, noack_reply, noack.owner_session,
                                  noack.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::LateOrDuplicate);

        got = correlateRpmV0Reply(next, makeReply(12u, false),
                                  next.owner_session, next.owner_generation);
        assert(got.status == RpmV0CorrelationStatus::MatchedAck);
    }

    // Shared expected-id judgement: one strict decoder for both owner and W1.
    {
        const uint32_t ack20[5] = {kReplyMagic, 12u, kReplyMsgIdType, 4u, 7u};
        RpmReplyJudgement ok = judgeRpmV0Reply(ack20, sizeof(ack20), 7u);
        assert(ok.valid && ok.matched && !ok.remote_error &&
               ok.message_id == 7u && ok.status == RpmReplyParseStatus::Ok);

        RpmReplyJudgement wrong = judgeRpmV0Reply(ack20, sizeof(ack20), 8u);
        assert(wrong.valid && !wrong.matched && wrong.message_id == 7u);

        const char text[] = "resource does not exist";
        uint32_t err[13] = {};
        err[0] = kReplyMagic;
        err[1] = 44u;
        err[2] = kReplyMsgIdType;
        err[3] = 4u;
        err[4] = 7u;
        err[5] = kReplyErrorType;
        err[6] = 24u;
        for (uint32_t i = 0u; i < 24u; ++i)
            err[7u + i / 4u] |= static_cast<uint32_t>(
                static_cast<uint8_t>(text[i])) << ((i & 3u) * 8u);
        RpmReplyJudgement nack = judgeRpmV0Reply(err, sizeof(err), 7u);
        assert(nack.valid && nack.matched && nack.remote_error &&
               std::strcmp(nack.error_text, text) == 0);

        const uint32_t valid_then_corrupt[7] = {
            kReplyMagic, 20u, kReplyMsgIdType, 4u, 7u,
            kReplyErrorType, 8u
        };
        RpmReplyJudgement corrupt =
            judgeRpmV0Reply(valid_then_corrupt, sizeof(valid_then_corrupt), 7u);
        assert(!corrupt.valid && !corrupt.matched &&
               corrupt.status == RpmReplyParseStatus::ItemOverrun);

        const uint32_t duplicate[8] = {
            kReplyMagic, 24u, kReplyMsgIdType, 4u, 7u,
            kReplyMsgIdType, 4u, 7u
        };
        RpmReplyJudgement dup = judgeRpmV0Reply(duplicate, sizeof(duplicate), 7u);
        assert(!dup.valid && !dup.matched &&
               dup.status == RpmReplyParseStatus::DuplicateMessageId);

        RpmReplyJudgement truncated = judgeRpmV0Reply(ack20, 16u, 7u);
        assert(!truncated.valid && !truncated.matched &&
               truncated.status == RpmReplyParseStatus::LengthMismatch);
    }

    return 0;
}