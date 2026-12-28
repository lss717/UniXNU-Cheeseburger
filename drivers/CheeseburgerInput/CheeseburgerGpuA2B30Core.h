// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.30: read-only same-boot correlation parser for the 184-byte RPM
// observation record.  Version 2 adds a per-capture correlation tag and a
// tag-flags word in place of the fourth memory-map match.  The tag proves only
// that one DarwinBoot capture and one XNU replay belong to the same log
// session; it never proves RPM/GPU exclusivity.
#pragma once

#include <stdint.h>

#include "CheeseburgerGpuA2B26Core.h"

namespace cheeseburger_gpu_a2b30 {

namespace a26 = cheeseburger_gpu_a2b26;

constexpr uint32_t kCorrelatedObservationVersion = 2u;
constexpr uint32_t kCorrelatedMaxMatches = 3u;
constexpr uint32_t kCorrelatedBootTagOffset = 148u;
constexpr uint32_t kCorrelatedTagFlagsOffset = 156u;
constexpr uint32_t kCorrelatedReservedOffset = 160u;
constexpr uint32_t kCorrelatedReservedSize = 20u;

enum class CorrelatedParseResult : uint8_t {
    Ok = 0,
    Missing,
    Truncated,
    BadMagic,
    BadVersion,
    BadSize,
    BadCrc,
    BadCounts,
    BadStatus,
    BadTarget,
    BadCorrelationTag,
};

struct CorrelatedObservation {
    a26::Observation observation;
    uint64_t boot_tag;
    uint32_t tag_flags;
    uint32_t stored_crc32;
};

enum class CorrelationBlocker : uint32_t {
    None = 0u,
    RecordMissing = 1u << 0,
    RecordInvalid = 1u << 1,
    CaptureNotComplete = 1u << 2,
    ExactDescriptorAbsent = 1u << 3,
    ReceiptLineAbsent = 1u << 4,
    DuplicateReceiptLine = 1u << 5,
    ReceiptTagMismatch = 1u << 6,
    ReceiptCrcMismatch = 1u << 7,
    StateConflict = 1u << 8,
    IndependentCapturePairingUnavailable = 1u << 9,
    OwnershipNotProven = 1u << 10,
};

struct CaptureAssessment {
    bool record_ok;
    bool captured;
    bool exact_descriptor_observed;
    bool covers_descriptor_observed;
    uint32_t blockers;
};

struct ReceiptLineInputs {
    bool replay_log_present;
    bool duplicate_replay_log;
    uint64_t replay_log_tag;
    uint32_t replay_log_crc;
    bool replay_reported_ok;
};

struct CorrelationAssessment {
    CaptureAssessment capture;
    bool xnu_receipt_verified;
    bool independent_capture_pairing;
    bool ownership_proven;
    uint32_t blockers;
};

static inline CorrelatedParseResult parseCorrelatedObservation(
    const uint8_t *in, uint32_t length, CorrelatedObservation &out)
{
    out = CorrelatedObservation{};
    if (in == nullptr || length == 0u)
        return CorrelatedParseResult::Missing;
    if (length < 8u)
        return CorrelatedParseResult::Truncated;
    if (in[0] != 'U' || in[1] != 'R' || in[2] != 'P' || in[3] != 'M')
        return CorrelatedParseResult::BadMagic;
    if (a26::loadLe16(in + 4) != kCorrelatedObservationVersion)
        return CorrelatedParseResult::BadVersion;
    if (a26::loadLe16(in + 6) != a26::kObservationSize)
        return CorrelatedParseResult::BadSize;
    if (length < a26::kObservationSize)
        return CorrelatedParseResult::Truncated;
    if (length != a26::kObservationSize)
        return CorrelatedParseResult::BadSize;
    if (a26::crc32(in, 180u) != a26::loadLe32(in + 180))
        return CorrelatedParseResult::BadCrc;

    const uint32_t status = a26::loadLe32(in + 8);
    if (status > static_cast<uint32_t>(a26::ObservationStatus::DescriptorStrideInvalid))
        return CorrelatedParseResult::BadStatus;
    a26::Observation &obs = out.observation;
    obs.status = static_cast<a26::ObservationStatus>(status);
    obs.capture_stage = a26::loadLe32(in + 12);
    obs.map_version = a26::loadLe32(in + 16);
    obs.descriptor_size = a26::loadLe32(in + 20);
    obs.descriptor_count = a26::loadLe32(in + 24);
    obs.match_count = a26::loadLe32(in + 28);
    obs.overflow = a26::loadLe32(in + 32);
    obs.target_base = a26::loadLe64(in + 36);
    obs.target_size = a26::loadLe64(in + 44);
    out.boot_tag = a26::loadLe64(in + kCorrelatedBootTagOffset);
    out.tag_flags = a26::loadLe32(in + kCorrelatedTagFlagsOffset);
    out.stored_crc32 = a26::loadLe32(in + 180);

    if (obs.match_count > kCorrelatedMaxMatches || obs.overflow > 1u)
        return CorrelatedParseResult::BadCounts;
    if (obs.target_base != a26::kRpmMessageRamBase ||
        obs.target_size != a26::kRpmMessageRamSize)
        return CorrelatedParseResult::BadTarget;
    if (obs.status == a26::ObservationStatus::Captured &&
        (obs.descriptor_size == 0u || obs.descriptor_count == 0u))
        return CorrelatedParseResult::BadCounts;
    if (obs.status != a26::ObservationStatus::Captured &&
        (obs.match_count != 0u || obs.overflow != 0u))
        return CorrelatedParseResult::BadCounts;
    for (uint32_t i = 0u; i < obs.match_count; ++i) {
        const uint8_t *m = in + 52u + i * 32u;
        a26::MemoryMapMatch &dst = obs.matches[i];
        dst.base = a26::loadLe64(m + 0);
        dst.size = a26::loadLe64(m + 8);
        dst.attributes = a26::loadLe64(m + 16);
        dst.type = a26::loadLe32(m + 24);
        dst.flags = a26::loadLe32(m + 28);
        if ((dst.flags & ~a26::kMatchFlagMask) != 0u ||
            (dst.flags & a26::kMatchOverlap) == 0u)
            return CorrelatedParseResult::BadCounts;
    }
    for (uint32_t i = 0u; i < kCorrelatedReservedSize; ++i)
        if (in[kCorrelatedReservedOffset + i] != 0u)
            return CorrelatedParseResult::BadCounts;
    if (out.boot_tag == 0u || out.tag_flags != 0u)
        return CorrelatedParseResult::BadCorrelationTag;
    return CorrelatedParseResult::Ok;
}

static inline CaptureAssessment assessCapture(
    CorrelatedParseResult result, const CorrelatedObservation *observation)
{
    CaptureAssessment out = {};
    if (observation == nullptr || result == CorrelatedParseResult::Missing) {
        out.blockers |= static_cast<uint32_t>(CorrelationBlocker::RecordMissing);
        return out;
    }
    if (result != CorrelatedParseResult::Ok) {
        out.blockers |= static_cast<uint32_t>(CorrelationBlocker::RecordInvalid);
        return out;
    }
    out.record_ok = true;
    const a26::Observation &obs = observation->observation;
    out.captured = obs.status == a26::ObservationStatus::Captured &&
                   obs.overflow == 0u;
    if (!out.captured) {
        out.blockers |= static_cast<uint32_t>(CorrelationBlocker::CaptureNotComplete);
        return out;
    }
    for (uint32_t i = 0u; i < obs.match_count; ++i) {
        if ((obs.matches[i].flags & a26::kMatchCovers) != 0u)
            out.covers_descriptor_observed = true;
        if ((obs.matches[i].flags & a26::kMatchExact) != 0u)
            out.exact_descriptor_observed = true;
    }
    if (!out.exact_descriptor_observed)
        out.blockers |= static_cast<uint32_t>(CorrelationBlocker::ExactDescriptorAbsent);
    return out;
}

static inline CorrelationAssessment assessXnuReceipt(
    CorrelatedParseResult result, const CorrelatedObservation *observation,
    const ReceiptLineInputs &in)
{
    CorrelationAssessment out = {};
    out.capture = assessCapture(result, observation);
    out.blockers = out.capture.blockers;
    if (out.capture.record_ok && out.capture.captured &&
        out.capture.exact_descriptor_observed) {
        if (!in.replay_log_present)
            out.blockers |= static_cast<uint32_t>(CorrelationBlocker::ReceiptLineAbsent);
        if (in.duplicate_replay_log)
            out.blockers |= static_cast<uint32_t>(CorrelationBlocker::DuplicateReceiptLine);
        const bool tag_match = in.replay_log_present && observation != nullptr &&
                               in.replay_log_tag != 0u &&
                               in.replay_log_tag == observation->boot_tag;
        const bool crc_match = in.replay_log_present && observation != nullptr &&
                               in.replay_log_crc == observation->stored_crc32;
        if (!tag_match)
            out.blockers |= static_cast<uint32_t>(CorrelationBlocker::ReceiptTagMismatch);
        if (!crc_match)
            out.blockers |= static_cast<uint32_t>(CorrelationBlocker::ReceiptCrcMismatch);
        if (!in.replay_reported_ok)
            out.blockers |= static_cast<uint32_t>(CorrelationBlocker::StateConflict);
        out.xnu_receipt_verified = tag_match && crc_match &&
                                   in.replay_reported_ok &&
                                   !in.duplicate_replay_log &&
                                   out.blockers == 0u;
    }
    // There is no verified DARWINBOOT->XNU USB COM channel in this tree.  The
    // XNU line is a receipt of the v2 record in the current /chosen FDT, not
    // an independent capture-side witness and not an ownership proof.
    out.independent_capture_pairing = false;
    out.ownership_proven = false;
    out.blockers |= static_cast<uint32_t>(
        CorrelationBlocker::IndependentCapturePairingUnavailable);
    out.blockers |= static_cast<uint32_t>(CorrelationBlocker::OwnershipNotProven);
    return out;
}

static inline const char *correlatedParseResultName(CorrelatedParseResult result)
{
    switch (result) {
    case CorrelatedParseResult::Ok: return "ok";
    case CorrelatedParseResult::Missing: return "missing";
    case CorrelatedParseResult::Truncated: return "truncated";
    case CorrelatedParseResult::BadMagic: return "bad-magic";
    case CorrelatedParseResult::BadVersion: return "bad-version";
    case CorrelatedParseResult::BadSize: return "bad-size";
    case CorrelatedParseResult::BadCrc: return "bad-crc";
    case CorrelatedParseResult::BadCounts: return "bad-counts";
    case CorrelatedParseResult::BadStatus: return "bad-status";
    case CorrelatedParseResult::BadTarget: return "bad-target";
    case CorrelatedParseResult::BadCorrelationTag: return "bad-correlation-tag";
    default: return "invalid";
    }
}

static inline const char *correlationBlockerName(uint32_t blockers)
{
    if (blockers == 0u) return "none";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::RecordMissing)) return "record-missing";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::RecordInvalid)) return "record-invalid";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::CaptureNotComplete)) return "capture-not-complete";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::ExactDescriptorAbsent)) return "exact-descriptor-absent";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::ReceiptLineAbsent)) return "receipt-line-absent";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::DuplicateReceiptLine)) return "duplicate-receipt-line";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::ReceiptTagMismatch)) return "receipt-tag-mismatch";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::ReceiptCrcMismatch)) return "receipt-crc-mismatch";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::StateConflict)) return "state-conflict";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::IndependentCapturePairingUnavailable)) return "independent-capture-pairing-unavailable";
    if (blockers & static_cast<uint32_t>(CorrelationBlocker::OwnershipNotProven)) return "ownership-not-proven";
    return "unknown";
}

}  // namespace cheeseburger_gpu_a2b30
