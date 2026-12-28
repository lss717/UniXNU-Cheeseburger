// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.21: one pure, callback-driven boundary for the PVT1 RPM SMEM ring.
// All TX/RX frame copies, index checks, head publication and tail commit live
// here.  No hardware address is dereferenced by this header.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerSmemProbe.h"

namespace cheeseburger_rpm_ring {

// A complete GLINK frame is 16 bytes of header plus at most the 256-byte RPM
// reply payload accepted by A2b.20.  Larger frames fail closed before copy.
constexpr uint32_t kRpmMaxFrameBytes = 272u;
constexpr uint32_t kRpmMaxFrameWords = kRpmMaxFrameBytes / 4u;
constexpr uint32_t kRpmAnyEmptyOffset = 0xffffffffu;

struct RpmRingOps {
    void *context;
    uint32_t (*read32)(void *context, uint32_t offset);
    void (*write32)(void *context, uint32_t offset, uint32_t value);
    void (*barrier)(void *context);
    bool (*notifyIrq)(void *context);
};

static inline bool validOps(const RpmRingOps &ops)
{
    return ops.read32 != nullptr && ops.write32 != nullptr;
}

static inline uint32_t ringRead32(const RpmRingOps &ops, uint32_t offset)
{
    return ops.read32(ops.context, offset);
}

static inline void ringWrite32(const RpmRingOps &ops, uint32_t offset,
                               uint32_t value)
{
    ops.write32(ops.context, offset, value);
}

static inline void ringBarrier(const RpmRingOps &ops)
{
    if (ops.barrier != nullptr) ops.barrier(ops.context);
}

static inline bool ringNotifyIrq(const RpmRingOps &ops)
{
    if (ops.notifyIrq == nullptr) return false;
    return ops.notifyIrq(ops.context);
}

static inline uint32_t wrapOffset(uint32_t start, uint32_t delta,
                                  uint32_t length)
{
    if (length == 0u || start >= length) return 0u;
    return static_cast<uint32_t>(
        (static_cast<uint64_t>(start) + delta) % length);
}

static inline cb_smem::RpmPair readPair(const RpmRingOps &ops, uint32_t offset)
{
    if (!validOps(ops)) return {};
    return {ringRead32(ops, offset), ringRead32(ops, offset + 4u)};
}

struct RpmQueueState {
    cb_smem::RpmPair tx;
    cb_smem::RpmPair tx2;
    cb_smem::RpmPair rx;
    cb_smem::RpmPair rx2;
    uint32_t tx_pending;
    uint32_t rx_pending;
    unsigned tx_code;
    unsigned rx_code;
    bool tx_valid;
    bool rx_valid;
    bool stable;
};

static inline RpmQueueState readQueues(const RpmRingOps &ops,
                                       const cb_smem::RpmLayout &r)
{
    RpmQueueState out = {};
    out.tx_code = 2u;
    out.rx_code = 2u;
    if (!validOps(ops) || !cb_smem::rpmPvt1(r)) return out;
    out.tx = readPair(ops, r.tx);
    out.rx = readPair(ops, r.rx);
    out.tx2 = readPair(ops, r.tx);
    out.rx2 = readPair(ops, r.rx);
    out.tx_code = cb_smem::rpmPending(out.tx, out.tx2, r.txBytes,
                                      out.tx_pending);
    out.rx_code = cb_smem::rpmPending(out.rx, out.rx2, r.rxBytes,
                                      out.rx_pending);
    out.tx_valid = out.tx_code == 0u;
    out.rx_valid = out.rx_code == 0u;
    out.stable = out.tx_code != 1u && out.rx_code != 1u;
    return out;
}

static inline unsigned readGate(const RpmRingOps &ops,
                                const cb_smem::RpmLayout &r,
                                RpmQueueState *out = nullptr)
{
    const RpmQueueState q = readQueues(ops, r);
    if (out != nullptr) *out = q;
    if (!validOps(ops) || !cb_smem::rpmPvt1(r)) return 3u;
    return cb_smem::rpmGate(r, q.tx, q.tx2, q.rx, q.rx2);
}

static inline unsigned readDirectory(const RpmRingOps &ops,
                                     uint32_t (&words)[64],
                                     cb_smem::RpmLayout &out)
{
    out = {};
    if (!validOps(ops)) return 0xffffffffu;
    for (uint32_t i = 0u; i < 64u; ++i)
        words[i] = ringRead32(ops, cb_smem::rpmTocOffset + i * 4u);
    return cb_smem::rpmDirectory(words, out);
}

enum class RpmFrameReadStatus : uint8_t {
    Ok = 0,
    NoFrame,
    InvalidLayout,
    InvalidIndices,
    TruncatedHeader,
    UnsupportedCommand,
    InvalidLength,
    FrameTooLarge,
    TruncatedFrame,
};

struct RpmRingFrame {
    uint32_t start;
    uint32_t bytes;
    uint32_t word_count;
    uint32_t cmd;
    uint32_t p1;
    uint32_t p2;
    uint32_t chunk;
    uint32_t left;
    uint32_t words[kRpmMaxFrameWords];
};

static inline uint32_t frameWordAt(const RpmRingOps &ops,
                                   const cb_smem::RpmLayout &r,
                                   uint32_t start, uint32_t delta)
{
    return ringRead32(ops, r.rx + 8u +
                         wrapOffset(start, delta, r.rxBytes));
}

// Copy one complete frame out of the RX ring without advancing any index.
// The caller can inspect or dispatch the owned copy before deciding whether to
// commit the RX tail exactly once.
static inline RpmFrameReadStatus readFrameAt(
    const RpmRingOps &ops, const cb_smem::RpmLayout &r, uint32_t start,
    uint32_t available, RpmRingFrame &out)
{
    memset(&out, 0, sizeof(out));
    out.start = start;
    if (!validOps(ops) || !cb_smem::rpmPvt1(r)) {
        return RpmFrameReadStatus::InvalidLayout;
    }
    if (start >= r.rxBytes || ((start | available) & 7u) ||
        available > r.rxBytes) {
        return RpmFrameReadStatus::InvalidIndices;
    }
    if (available < 8u) return RpmFrameReadStatus::NoFrame;

    const uint32_t word0 = frameWordAt(ops, r, start, 0u);
    const uint32_t word1 = frameWordAt(ops, r, start, 4u);
    out.cmd = word0 & 0xffffu;
    out.p1 = word0 >> 16u;
    out.p2 = word1;
    if (out.cmd == 9u || out.cmd == 12u) {
        if (available < 16u) return RpmFrameReadStatus::TruncatedHeader;
        out.chunk = frameWordAt(ops, r, start, 8u);
        out.left = frameWordAt(ops, r, start, 12u);
    }

    uint32_t bytes = 0u;
    const unsigned status =
        cb_smem::rpmFrameBytes(out.cmd, out.p2, out.chunk, bytes);
    if (status == 1u) return RpmFrameReadStatus::UnsupportedCommand;
    if (status == 2u || bytes < 8u || (bytes & 7u) != 0u) {
        return RpmFrameReadStatus::InvalidLength;
    }
    if (bytes > kRpmMaxFrameBytes) return RpmFrameReadStatus::FrameTooLarge;
    if (bytes > available) return RpmFrameReadStatus::TruncatedFrame;

    out.bytes = bytes;
    out.word_count = bytes / 4u;
    for (uint32_t i = 0u; i < out.word_count; ++i)
        out.words[i] = frameWordAt(ops, r, start, i * 4u);
    return RpmFrameReadStatus::Ok;
}

enum class RpmTxReason : uint8_t {
    Published = 0,
    InvalidArgument,
    InvalidIndices,
    Full,
    EmptyAtMismatch,
    WriteVerifyFailed,
    HeadChangedBeforePublish,
    PublishReadbackFailed,
    PublishedIrqFailed,
    Stopped,
};

struct RpmTxResult {
    RpmTxReason reason;
    uint8_t legacy_code;
    uint32_t head_before;
    uint32_t tail_before;
    uint32_t new_head;
    bool head_attempted;
    bool head_published;
    bool publish_unknown;
    bool irq_attempted;
    bool irq_ok;
};

static inline RpmTxResult txResult(RpmTxReason reason, uint8_t legacy_code)
{
    RpmTxResult out = {};
    out.reason = reason;
    out.legacy_code = legacy_code;
    return out;
}

// Copy the complete TX frame, verify it, publish the new head once, then notify
// the remote.  Head publication is deliberately separate from IRQ outcome:
// after a head write/readback anomaly or an IRQ failure the caller must never
// retry the same frame because the remote may already have observed it.
static inline RpmTxResult appendTxFrame(const RpmRingOps &ops,
                                        const cb_smem::RpmLayout &r,
                                        const uint32_t *words, uint32_t bytes,
                                        uint32_t empty_at = kRpmAnyEmptyOffset)
{
    if (!words || bytes < 8u || (bytes & 7u) != 0u || bytes > r.txBytes - 8u) {
        return txResult(RpmTxReason::InvalidArgument, 0u);
    }
    if (!validOps(ops) || !cb_smem::rpmPvt1(r)) {
        return txResult(RpmTxReason::InvalidIndices, 0u);
    }

    RpmTxResult out = {};
    out.tail_before = ringRead32(ops, r.tx);
    out.head_before = ringRead32(ops, r.tx + 4u);
    if (out.head_before >= r.txBytes || out.tail_before >= r.txBytes ||
        ((out.head_before | out.tail_before | r.txBytes) & 7u) != 0u) {
        out.reason = RpmTxReason::InvalidIndices;
        return out;
    }
    if (empty_at != kRpmAnyEmptyOffset &&
        (out.head_before != empty_at || out.tail_before != empty_at)) {
        out.reason = RpmTxReason::EmptyAtMismatch;
        return out;
    }
    const uint32_t free_bytes = out.tail_before <= out.head_before
        ? r.txBytes - out.head_before + out.tail_before
        : out.tail_before - out.head_before;
    if (free_bytes < bytes + 8u) {
        out.reason = RpmTxReason::Full;
        return out;
    }

    uint32_t at = out.head_before;
    for (uint32_t i = 0u; i < bytes / 4u; ++i) {
        ringWrite32(ops, r.tx + 8u + at, words[i]);
        at += 4u;
        if (at >= r.txBytes) at -= r.txBytes;
    }
    ringBarrier(ops);

    at = out.head_before;
    for (uint32_t i = 0u; i < bytes / 4u; ++i) {
        if (ringRead32(ops, r.tx + 8u + at) != words[i]) {
            out.reason = RpmTxReason::WriteVerifyFailed;
            out.legacy_code = 1u;
            return out;
        }
        at += 4u;
        if (at >= r.txBytes) at -= r.txBytes;
    }
    if (ringRead32(ops, r.tx + 4u) != out.head_before) {
        out.reason = RpmTxReason::HeadChangedBeforePublish;
        return out;
    }

    out.new_head = wrapOffset(out.head_before, bytes, r.txBytes);
    out.head_attempted = true;
    ringWrite32(ops, r.tx + 4u, out.new_head);
    ringBarrier(ops);
    if (ringRead32(ops, r.tx + 4u) != out.new_head) {
        out.reason = RpmTxReason::PublishReadbackFailed;
        out.publish_unknown = true;
        out.legacy_code = 2u;
        return out;
    }
    out.head_published = true;
    ringBarrier(ops);
    out.irq_attempted = true;
    out.irq_ok = ringNotifyIrq(ops);
    if (!out.irq_ok) {
        out.reason = RpmTxReason::PublishedIrqFailed;
        out.legacy_code = 4u;
        return out;
    }
    out.reason = RpmTxReason::Published;
    out.legacy_code = 3u;
    return out;
}

static inline bool txPublished(const RpmTxResult &result)
{
    return result.reason == RpmTxReason::Published;
}

static inline bool txHeadPossiblyPublished(const RpmTxResult &result)
{
    return result.head_published || result.publish_unknown ||
           result.head_attempted;
}

enum class RpmRxCommitStatus : uint8_t {
    Committed = 0,
    InvalidArgument,
    InvalidIndices,
    StaleTail,
    ReadbackFailed,
};

struct RpmRxCommitResult {
    RpmRxCommitStatus status;
    uint32_t prior_tail;
    uint32_t new_tail;
    bool tail_attempted;
    bool tail_unknown;
};

// Advance the RX tail exactly once for one previously copied frame.  If the
// tail readback is uncertain the caller must stop rather than replay the frame.
static inline RpmRxCommitResult commitRxTail(const RpmRingOps &ops,
                                             const cb_smem::RpmLayout &r,
                                             uint32_t expected_tail,
                                             uint32_t frame_bytes)
{
    RpmRxCommitResult out = {};
    out.prior_tail = expected_tail;
    if (!validOps(ops) || !cb_smem::rpmPvt1(r) || frame_bytes == 0u ||
        (frame_bytes & 7u) != 0u || expected_tail >= r.rxBytes ||
        frame_bytes > r.rxBytes) {
        out.status = RpmRxCommitStatus::InvalidArgument;
        return out;
    }
    if (ringRead32(ops, r.rx) != expected_tail) {
        out.status = RpmRxCommitStatus::StaleTail;
        return out;
    }
    out.new_tail = wrapOffset(expected_tail, frame_bytes, r.rxBytes);
    out.tail_attempted = true;
    ringWrite32(ops, r.rx, out.new_tail);
    ringBarrier(ops);
    if (ringRead32(ops, r.rx) != out.new_tail) {
        out.status = RpmRxCommitStatus::ReadbackFailed;
        out.tail_unknown = true;
        return out;
    }
    out.status = RpmRxCommitStatus::Committed;
    return out;
}

}  // namespace cheeseburger_rpm_ring