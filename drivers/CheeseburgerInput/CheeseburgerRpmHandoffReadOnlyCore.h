// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.85: host/offline read-only verification of the PVT1 RPM GLINK handoff.
//
// This core inspects either the 40-byte cold record or the 48-byte live
// channel record against the single installed PVT1 ring.  It never publishes
// a TX head, commits an RX tail, rings the GLINK doorbell, or resets a FIFO
// cursor.  A successful result is only a local fence observation: it does not
// prove that the RPM peer cleaned up an old session, that no other writer ever
// touched the ring, or that the channel is globally exclusive.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerRpmRingCore.h"
#include "CheeseburgerSmemProbe.h"

namespace cheeseburger_rpm_handoff {

static constexpr uint32_t kRpmRamBytes = cb_smem::rpmRamBytes;
static constexpr uint32_t kRpmMaxPipeBytes = 0x6ef8u;
static constexpr uint32_t kRpmMinPipeBytes = 512u;
static constexpr uint32_t kMaxInitialVersionBytes = 256u;  // 32 x 8-byte frames

struct RpmReadOnlyOps {
    void *context;
    uint32_t (*read32)(void *context, uint32_t offset);
};

struct ColdHandoffRecord {
    uint32_t version;
    uint32_t bytes;
    uint32_t flags;
    uint32_t ram_bytes;
    uint32_t tx_offset;
    uint32_t tx_length;
    uint32_t rx_offset;
    uint32_t rx_length;
    uint32_t next_message_id;
    uint32_t reserved;

    bool valid() const
    {
        if (version != 1u || bytes != sizeof(*this) || flags != 7u ||
            ram_bytes != kRpmRamBytes || next_message_id == 0u ||
            reserved != 0u)
            return false;
        return layoutValid(tx_offset, tx_length, rx_offset, rx_length);
    }

    static bool layoutValid(uint32_t tx_offset, uint32_t tx_length,
                            uint32_t rx_offset, uint32_t rx_length)
    {
        if (tx_length < kRpmMinPipeBytes || rx_length < kRpmMinPipeBytes ||
            tx_length > kRpmMaxPipeBytes || rx_length > kRpmMaxPipeBytes ||
            ((tx_offset | tx_length | rx_offset | rx_length) & 7u) != 0u)
            return false;
        if (tx_offset > kRpmMaxPipeBytes - tx_length ||
            rx_offset > kRpmMaxPipeBytes - rx_length)
            return false;
        return tx_offset + tx_length + 8u <= rx_offset ||
               rx_offset + rx_length + 8u <= tx_offset;
    }
};

static_assert(sizeof(ColdHandoffRecord) == 40u,
              "RPM cold transport handoff ABI");

struct LiveHandoffRecord {
    uint32_t version;
    uint32_t flags;
    uint32_t tx_offset;
    uint32_t tx_length;
    uint32_t rx_offset;
    uint32_t rx_length;
    uint32_t tx_head;
    uint32_t rx_tail;
    uint32_t message_id;
    uint32_t remote_id;
    uint32_t reserved[2];

    bool valid() const
    {
        if (version != 1u || flags != 7u || message_id == 0u ||
            remote_id == 0u || remote_id > 65535u ||
            reserved[0] != 0u || reserved[1] != 0u)
            return false;
        if (!ColdHandoffRecord::layoutValid(tx_offset, tx_length,
                                            rx_offset, rx_length))
            return false;
        if (((tx_head | rx_tail) & 7u) != 0u ||
            tx_head >= tx_length || rx_tail >= rx_length)
            return false;
        return true;
    }
};

static_assert(sizeof(LiveHandoffRecord) == 48u,
              "RPM live-channel handoff ABI");

enum class HandoffReject : uint8_t {
    None = 0,
    NullOps,
    InvalidRecord,
    LayoutMismatch,
    InvalidIndices,
    UnstableIndices,
    TxNotDrained,
    TxHeadMismatch,
    RxTailMismatch,
    InitialVersionTooLarge,
    InitialVersionInvalid,
    InternalWriteAttempt,
};

static inline const char *handoffRejectName(HandoffReject reject)
{
    switch (reject) {
    case HandoffReject::None: return "none";
    case HandoffReject::NullOps: return "null-ops";
    case HandoffReject::InvalidRecord: return "invalid-record";
    case HandoffReject::LayoutMismatch: return "layout-mismatch";
    case HandoffReject::InvalidIndices: return "invalid-indices";
    case HandoffReject::UnstableIndices: return "unstable-indices";
    case HandoffReject::TxNotDrained: return "tx-not-drained";
    case HandoffReject::TxHeadMismatch: return "tx-head-mismatch";
    case HandoffReject::RxTailMismatch: return "rx-tail-mismatch";
    case HandoffReject::InitialVersionTooLarge: return "initial-version-too-large";
    case HandoffReject::InitialVersionInvalid: return "initial-version-invalid";
    case HandoffReject::InternalWriteAttempt: return "internal-write-attempt";
    default: return "invalid";
    }
}

struct HandoffSnapshot {
    HandoffReject reject;
    bool record_valid;
    bool layout_pvt1;
    bool queue_stable;
    bool tx_valid;
    bool rx_valid;
    bool tx_drained;
    bool rx_tail_matches;
    bool rx_tail_zero;
    bool initial_versions_valid;
    bool rx_preserved;
    bool write_callback_invoked;
    uint32_t tx_tail;
    uint32_t tx_head;
    uint32_t rx_tail;
    uint32_t rx_head;
    uint32_t tx_pending;
    uint32_t rx_pending;
    uint32_t initial_version_frames;
    uint32_t initial_version_requests;
    uint32_t initial_version_acks;
    uint32_t initial_version_bytes;

    // These two fields are deliberately always false.  They are present so a
    // log consumer cannot accidentally treat this local structure as a remote
    // cleanup or global-exclusion certificate.
    bool remote_cleanup_proven;
    bool exclusive_proven;

    bool local_fence_verified;
    bool cold_initialization_ready;
    bool live_adoption_ready;
};

namespace detail {

struct ReadBridge {
    RpmReadOnlyOps input;
    uint32_t write_calls;
};

static inline uint32_t bridgeRead(void *context, uint32_t offset)
{
    ReadBridge *bridge = static_cast<ReadBridge *>(context);
    return bridge->input.read32(bridge->input.context, offset);
}

static inline void bridgeWrite(void *context, uint32_t, uint32_t)
{
    ReadBridge *bridge = static_cast<ReadBridge *>(context);
    ++bridge->write_calls;
}

static inline bool hasRead(const RpmReadOnlyOps &ops)
{
    return ops.context != nullptr && ops.read32 != nullptr;
}

static inline cb_smem::RpmLayout recordLayout(uint32_t tx_offset,
                                               uint32_t tx_length,
                                               uint32_t rx_offset,
                                               uint32_t rx_length)
{
    cb_smem::RpmLayout layout = {};
    layout.tx = tx_offset;
    layout.txBytes = tx_length;
    layout.rx = rx_offset;
    layout.rxBytes = rx_length;
    return layout;
}

static inline void copyQueues(HandoffSnapshot &out,
                              const cheeseburger_rpm_ring::RpmQueueState &q)
{
    out.queue_stable = q.stable;
    out.tx_valid = q.tx_valid;
    out.rx_valid = q.rx_valid;
    out.tx_tail = q.tx.tail;
    out.tx_head = q.tx.head;
    out.rx_tail = q.rx.tail;
    out.rx_head = q.rx.head;
    out.tx_pending = q.tx_pending;
    out.rx_pending = q.rx_pending;
    out.tx_drained = q.tx_valid && q.tx.tail == q.tx.head;
}

}  // namespace detail

// Inspect a cold (40-byte) handoff record without mutating the ring.  The
// accepted RX prefix mirrors QcomRPM initializeCold: at most 256 bytes of
// already-arrived channel-1 VERSION/VERSION_ACK frames.  Those bytes remain in
// the ring for the actual owner to process; this verifier neither acknowledges
// nor consumes them.
static inline HandoffSnapshot verifyColdHandoff(
    const RpmReadOnlyOps &ops, const ColdHandoffRecord &record)
{
    HandoffSnapshot out = {};
    out.reject = HandoffReject::NullOps;
    if (!detail::hasRead(ops)) return out;
    out.reject = HandoffReject::InvalidRecord;
    out.record_valid = record.valid();
    if (!out.record_valid) return out;

    const cb_smem::RpmLayout layout = detail::recordLayout(
        record.tx_offset, record.tx_length, record.rx_offset, record.rx_length);
    out.layout_pvt1 = cb_smem::rpmPvt1(layout);
    out.reject = HandoffReject::LayoutMismatch;
    if (!out.layout_pvt1) return out;

    detail::ReadBridge bridge = {ops, 0u};
    const cheeseburger_rpm_ring::RpmRingOps ringOps = {
        &bridge, &detail::bridgeRead, &detail::bridgeWrite, nullptr, nullptr,
    };
    const cheeseburger_rpm_ring::RpmQueueState q =
        cheeseburger_rpm_ring::readQueues(ringOps, layout);
    detail::copyQueues(out, q);

    if (bridge.write_calls != 0u) {
        out.write_callback_invoked = true;
        out.reject = HandoffReject::InternalWriteAttempt;
        return out;
    }
    if (!q.stable) {
        out.reject = HandoffReject::UnstableIndices;
        return out;
    }
    if (!q.tx_valid || !q.rx_valid) {
        out.reject = HandoffReject::InvalidIndices;
        return out;
    }
    if (q.tx.tail != 0u || q.tx.head != 0u) {
        out.reject = HandoffReject::TxNotDrained;
        return out;
    }
    out.rx_tail_zero = q.rx.tail == 0u;
    out.rx_tail_matches = q.rx.tail == 0u;
    if (!out.rx_tail_zero) {
        out.reject = HandoffReject::RxTailMismatch;
        return out;
    }
    if (q.rx.head > kMaxInitialVersionBytes || (q.rx.head & 7u) != 0u) {
        out.reject = HandoffReject::InitialVersionTooLarge;
        return out;
    }

    for (uint32_t offset = 0u; offset < q.rx.head; offset += 8u) {
        cheeseburger_rpm_ring::RpmRingFrame frame = {};
        const cheeseburger_rpm_ring::RpmFrameReadStatus status =
            cheeseburger_rpm_ring::readFrameAt(ringOps, layout, offset, 8u,
                                               frame);
        if (status != cheeseburger_rpm_ring::RpmFrameReadStatus::Ok ||
            (frame.cmd != 0u && frame.cmd != 1u) || frame.p1 != 1u ||
            (frame.cmd == 1u && frame.p2 != 0u)) {
            out.reject = HandoffReject::InitialVersionInvalid;
            return out;
        }
        ++out.initial_version_frames;
        if (frame.cmd == 0u)
            ++out.initial_version_requests;
        else
            ++out.initial_version_acks;
    }
    out.initial_version_bytes = q.rx.head;
    out.initial_versions_valid = true;
    out.rx_preserved = true;
    out.local_fence_verified = true;
    out.cold_initialization_ready = true;
    out.reject = HandoffReject::None;
    return out;
}

// Inspect a live-channel (48-byte) handoff record without mutating the ring.
// The local TX pair must be drained at the recorded head and the local RX tail
// must still equal the recorded tail.  The remote RX head may already have
// advanced, so pending RX bytes are reported but never consumed or cleared.
static inline HandoffSnapshot verifyLiveHandoff(
    const RpmReadOnlyOps &ops, const LiveHandoffRecord &record)
{
    HandoffSnapshot out = {};
    out.reject = HandoffReject::NullOps;
    if (!detail::hasRead(ops)) return out;
    out.reject = HandoffReject::InvalidRecord;
    out.record_valid = record.valid();
    if (!out.record_valid) return out;

    const cb_smem::RpmLayout layout = detail::recordLayout(
        record.tx_offset, record.tx_length, record.rx_offset, record.rx_length);
    out.layout_pvt1 = cb_smem::rpmPvt1(layout);
    out.reject = HandoffReject::LayoutMismatch;
    if (!out.layout_pvt1) return out;

    detail::ReadBridge bridge = {ops, 0u};
    const cheeseburger_rpm_ring::RpmRingOps ringOps = {
        &bridge, &detail::bridgeRead, &detail::bridgeWrite, nullptr, nullptr,
    };
    const cheeseburger_rpm_ring::RpmQueueState q =
        cheeseburger_rpm_ring::readQueues(ringOps, layout);
    detail::copyQueues(out, q);

    if (bridge.write_calls != 0u) {
        out.write_callback_invoked = true;
        out.reject = HandoffReject::InternalWriteAttempt;
        return out;
    }
    if (!q.stable) {
        out.reject = HandoffReject::UnstableIndices;
        return out;
    }
    if (!q.tx_valid || !q.rx_valid) {
        out.reject = HandoffReject::InvalidIndices;
        return out;
    }
    if (!out.tx_drained) {
        out.reject = HandoffReject::TxNotDrained;
        return out;
    }
    if (q.tx.tail != record.tx_head || q.tx.head != record.tx_head) {
        out.reject = HandoffReject::TxHeadMismatch;
        return out;
    }
    out.rx_tail_matches = q.rx.tail == record.rx_tail;
    if (!out.rx_tail_matches) {
        out.reject = HandoffReject::RxTailMismatch;
        return out;
    }

    out.rx_preserved = true;
    out.local_fence_verified = true;
    out.live_adoption_ready = true;
    out.reject = HandoffReject::None;
    return out;
}

}  // namespace cheeseburger_rpm_handoff
