// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.60 offline-validated, read-only RPM TOC diagnostic helpers.
//
// This header parses the already-bounded 64-word TOC snapshot used by
// CheeseburgerRpmRingCore.h. It never dereferences an entry offset and never
// reads or writes a FIFO. The existing AP-only parser in CheeseburgerSmemProbe.h
// is intentionally left unchanged.
#pragma once

#include <stdint.h>
#include "CheeseburgerSmemProbe.h"

namespace cheeseburger_rpm_toc_diag {

static constexpr uint32_t kTocMagic = 0x67727430u;
static constexpr uint32_t kMaxEntries = 20u;
static constexpr uint32_t kApTxId = 0x61703272u;
static constexpr uint32_t kApRxId = 0x72326170u;
static constexpr uint32_t kTzTxId = 0x747a3272u;
static constexpr uint32_t kTzRxId = 0x7232747au;
static constexpr uint32_t kChecksumSeed = 0x811c9dc5u;

enum class TableStatus : uint8_t {
    Ok = 0,
    BadMagic = 1,
    BadCount = 2,
    BadEntry = 3,
    Misaligned = 4,
    Overflow = 5,
    OutOfBounds = 6,
    DuplicateId = 7,
    Overlap = 8,
};

enum class Decision : uint8_t {
    InvalidTable = 0,
    ApPartial = 1,
    TzPartial = 2,
    TzConflictAp = 3,
    TzConflictOther = 4,
    TzPresentSeparate = 5,
    TzNotListed = 6,
};

enum class GateDecision : uint8_t {
    Disabled = 0,
    Run = 1,
    Conflict = 2,
    MissingCbRebs = 3,
    MissingNonce = 4,
};

struct GateInput {
    bool requested;
    bool cb_rebs_present;
    bool nonce_valid;
    bool other_diag_present;
};

struct Entry {
    uint32_t id;
    uint32_t offset;
    uint32_t size;
};

struct Result {
    TableStatus table_status;
    Decision decision;
    bool structural_ok;
    bool ap_pair_present;
    bool tz_pair_present;
    bool tz_ap_overlap;
    bool tz_other_overlap;
    uint32_t count;
    uint32_t rows;
    uint32_t checksum;
    Entry entries[kMaxEntries];
};

static inline bool isApId(uint32_t id)
{
    return id == kApTxId || id == kApRxId;
}

static inline bool isTzId(uint32_t id)
{
    return id == kTzTxId || id == kTzRxId;
}

static inline GateDecision evaluateGate(const GateInput &input)
{
    if (!input.requested) return GateDecision::Disabled;
    if (input.other_diag_present) return GateDecision::Conflict;
    if (!input.cb_rebs_present) return GateDecision::MissingCbRebs;
    if (!input.nonce_valid) return GateDecision::MissingNonce;
    return GateDecision::Run;
}

// Couple the gate to the single bounded read in one host-testable operation.
// Callers provide the already-reviewed mapping/read callback; this helper
// cannot issue a read unless evaluateGate returns Run.
template <typename ReadToc>
static inline GateDecision executeOneShot(const GateInput &input,
                                          uint32_t (&words)[64],
                                          ReadToc readToc)
{
    const GateDecision gate = evaluateGate(input);
    if (gate == GateDecision::Run) readToc(words);
    return gate;
}

static inline uint32_t checksumUpdate(uint32_t checksum, uint32_t value)
{
    for (unsigned shift = 0; shift < 32; shift += 8) {
        checksum ^= (value >> shift) & 0xffu;
        checksum *= 0x01000193u;
    }
    return checksum;
}

static inline bool intervalsOverlap(uint64_t aStart, uint64_t aEnd,
                                    uint64_t bStart, uint64_t bEnd)
{
    return aStart < bEnd && bStart < aEnd;
}

static inline Result analyze(const uint32_t (&words)[64])
{
    Result out = {};
    out.table_status = TableStatus::BadMagic;
    out.decision = Decision::InvalidTable;
    out.checksum = kChecksumSeed;
    out.count = words[1];
    if (words[0] != kTocMagic) {
        out.count = words[1];
        return out;
    }
    if (words[1] == 0u || words[1] > kMaxEntries) {
        out.table_status = TableStatus::BadCount;
        out.count = words[1];
        return out;
    }

    out.rows = words[1];
    out.count = words[1];

    bool badEntry = false;
    bool misaligned = false;
    bool overflow = false;
    bool outOfBounds = false;
    bool duplicateId = false;
    bool overlap = false;
    bool rangeOk[kMaxEntries] = {};
    uint64_t rangeEnd[kMaxEntries] = {};

    for (uint32_t i = 0; i < out.rows; ++i) {
        Entry &entry = out.entries[i];
        entry.id = words[2u + 3u * i];
        entry.offset = words[3u + 3u * i];
        entry.size = words[4u + 3u * i];
        out.checksum = checksumUpdate(out.checksum, entry.id);
        out.checksum = checksumUpdate(out.checksum, entry.offset);
        out.checksum = checksumUpdate(out.checksum, entry.size);

        if (entry.id == 0u || entry.size == 0u) {
            badEntry = true;
            continue;
        }
        if (((entry.offset | entry.size) & 3u) != 0u) {
            misaligned = true;
        }
        const uint64_t end = static_cast<uint64_t>(entry.offset) +
                             8ull + static_cast<uint64_t>(entry.size);
        if (end > 0xffffffffull) {
            overflow = true;
        } else if (end > cb_smem::rpmTocOffset) {
            outOfBounds = true;
        } else {
            rangeOk[i] = true;
            rangeEnd[i] = end;
        }
        for (uint32_t j = 0; j < i; ++j) {
            if (out.entries[j].id == entry.id) duplicateId = true;
        }
    }

    for (uint32_t i = 0; i < out.rows; ++i) {
        if (!rangeOk[i]) continue;
        for (uint32_t j = 0; j < i; ++j) {
            if (!rangeOk[j] || !intervalsOverlap(
                    out.entries[i].offset, rangeEnd[i],
                    out.entries[j].offset, rangeEnd[j])) {
                continue;
            }
            overlap = true;
            const bool iTz = isTzId(out.entries[i].id);
            const bool jTz = isTzId(out.entries[j].id);
            const bool iAp = isApId(out.entries[i].id);
            const bool jAp = isApId(out.entries[j].id);
            if ((iTz && jAp) || (jTz && iAp)) out.tz_ap_overlap = true;
            if ((iTz && !jAp) || (jTz && !iAp)) out.tz_other_overlap = true;
        }
    }

    bool apTx = false;
    bool apRx = false;
    bool tzTx = false;
    bool tzRx = false;
    for (uint32_t i = 0; i < out.rows; ++i) {
        apTx |= out.entries[i].id == kApTxId;
        apRx |= out.entries[i].id == kApRxId;
        tzTx |= out.entries[i].id == kTzTxId;
        tzRx |= out.entries[i].id == kTzRxId;
    }
    out.ap_pair_present = apTx && apRx;
    out.tz_pair_present = tzTx && tzRx;

    if (badEntry) out.table_status = TableStatus::BadEntry;
    else if (misaligned) out.table_status = TableStatus::Misaligned;
    else if (overflow) out.table_status = TableStatus::Overflow;
    else if (outOfBounds) out.table_status = TableStatus::OutOfBounds;
    else if (duplicateId) out.table_status = TableStatus::DuplicateId;
    else if (overlap) out.table_status = TableStatus::Overlap;
    else out.table_status = TableStatus::Ok;
    out.structural_ok = out.table_status == TableStatus::Ok;

    if (out.table_status == TableStatus::Ok) {
        if (!out.ap_pair_present) out.decision = Decision::ApPartial;
        else if (out.tz_pair_present) out.decision = Decision::TzPresentSeparate;
        else if (!tzTx && !tzRx) out.decision = Decision::TzNotListed;
        else out.decision = Decision::TzPartial;
    } else if (out.tz_ap_overlap) {
        out.decision = Decision::TzConflictAp;
    } else if (out.tz_other_overlap) {
        out.decision = Decision::TzConflictOther;
    } else {
        out.decision = Decision::InvalidTable;
    }
    return out;
}

static inline const char *tableStatusName(TableStatus status)
{
    switch (status) {
    case TableStatus::Ok: return "ok";
    case TableStatus::BadMagic: return "bad-magic";
    case TableStatus::BadCount: return "bad-count";
    case TableStatus::BadEntry: return "bad-entry";
    case TableStatus::Misaligned: return "misaligned";
    case TableStatus::Overflow: return "overflow";
    case TableStatus::OutOfBounds: return "out-of-bounds";
    case TableStatus::DuplicateId: return "duplicate-id";
    case TableStatus::Overlap: return "overlap";
    default: return "invalid";
    }
}

static inline const char *decisionName(Decision decision)
{
    switch (decision) {
    case Decision::InvalidTable: return "invalid";
    case Decision::ApPartial: return "ap-partial";
    case Decision::TzPartial: return "tz-partial";
    case Decision::TzConflictAp: return "tz-conflict-ap";
    case Decision::TzConflictOther: return "tz-conflict-other";
    case Decision::TzPresentSeparate: return "tz-present-separate";
    case Decision::TzNotListed: return "tz-not-listed";
    default: return "invalid";
    }
}

static inline const char *gateName(GateDecision gate)
{
    switch (gate) {
    case GateDecision::Disabled: return "disabled";
    case GateDecision::Run: return "run";
    case GateDecision::Conflict: return "conflict";
    case GateDecision::MissingCbRebs: return "missing-cb-rebs";
    case GateDecision::MissingNonce: return "missing-nonce";
    default: return "invalid";
    }
}

}  // namespace cheeseburger_rpm_toc_diag