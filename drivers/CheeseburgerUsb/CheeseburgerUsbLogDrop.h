// SPDX-License-Identifier: BSD-2-Clause
// R2.102 USB log loss accounting and first-loss source report core.
//
// The UXNL1 wire format is unchanged: its uint32_t dropped_bytes field still
// carries the cumulative, saturating total.  The three source counters are
// monotonic and are sampled independently, so callers must treat a snapshot
// as a monotonic interval view rather than a cross-counter atomic transaction.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerUsbLogLock.h"

#define CHEESEBURGER_USB_LOG_DROP_CAUSE_RING    1u
#define CHEESEBURGER_USB_LOG_DROP_CAUSE_MARKER  2u
#define CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK    4u
#define CHEESEBURGER_USB_LOG_DROP_TEXT_MAX      384u

struct CheeseburgerUsbLogDropSnapshot {
    uint64_t ring_bytes;
    uint64_t marker_bytes;
    uint64_t lock_bytes;
    uint64_t total_bytes;
    /* R2.104: when lock_split_valid is set, lock_bytes is the saturating sum
       of these two producer-lock failure buckets.  The legacy Sample() helper
       leaves them zero so old single-lock callers keep the old marker shape. */
    uint64_t lock_ring_bytes;
    uint64_t lock_marker_bytes;
    uint32_t lock_split_valid;
    /* R2.108: six bounded held-role buckets inside the two aggregate
       ring/marker lock buckets.  lock_role_valid is set only when all six
       counters were sampled and their saturating sums equal the aggregate
       per-lock totals. */
    uint64_t lock_ring_writer_bytes;
    uint64_t lock_ring_drainer_bytes;
    uint64_t lock_ring_unknown_bytes;
    uint64_t lock_marker_writer_bytes;
    uint64_t lock_marker_drainer_bytes;
    uint64_t lock_marker_unknown_bytes;
    uint32_t lock_role_valid;
};

struct CheeseburgerUsbLogDropReportState {
    uint64_t ring_bytes;
    uint64_t marker_bytes;
    uint64_t lock_bytes;
    uint64_t total_bytes;
    uint64_t lock_ring_bytes;
    uint64_t lock_marker_bytes;
    uint32_t lock_split_valid;
    uint64_t lock_ring_writer_bytes;
    uint64_t lock_ring_drainer_bytes;
    uint64_t lock_ring_unknown_bytes;
    uint64_t lock_marker_writer_bytes;
    uint64_t lock_marker_drainer_bytes;
    uint64_t lock_marker_unknown_bytes;
    uint32_t lock_role_valid;
    uint32_t session;
    uint32_t initialized;
};

static inline uint64_t
CheeseburgerUsbLogDropSatAdd(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

static inline uint32_t
CheeseburgerUsbLogDropClamp32(uint64_t value)
{
    return value > UINT32_MAX ? UINT32_MAX : (uint32_t)value;
}

static inline uint64_t
CheeseburgerUsbLogDropCounterAdd(volatile uint64_t *counter, uint64_t amount)
{
    if (counter == NULL || amount == 0u) {
        return counter == NULL ? 0u : __atomic_load_n(counter, __ATOMIC_RELAXED);
    }
    return __atomic_add_fetch(counter, amount, __ATOMIC_RELAXED);
}

static inline void
CheeseburgerUsbLogDropAccountLockFailure(
    volatile uint64_t *writer_bucket,
    volatile uint64_t *drainer_bucket,
    volatile uint64_t *unknown_bucket,
    volatile uint64_t *aggregate,
    uint32_t observed,
    uint64_t bytes)
{
    volatile uint64_t *bucket = unknown_bucket;
    switch (CheeseburgerUsbLogLockHeldClass(observed)) {
        case CHEESEBURGER_USB_LOG_LOCK_HELD_WRITER:
            bucket = writer_bucket;
            break;
        case CHEESEBURGER_USB_LOG_LOCK_HELD_DRAINER:
            bucket = drainer_bucket;
            break;
        default:
            bucket = unknown_bucket;
            break;
    }
    /* Bucket first, aggregate second: a concurrent snapshot can briefly
       mark the role split invalid, but cannot see a changed total without a
       matching role bucket. */
    CheeseburgerUsbLogDropCounterAdd(bucket, bytes);
    CheeseburgerUsbLogDropCounterAdd(aggregate, bytes);
}

static inline void
CheeseburgerUsbLogDropSample(volatile uint64_t *ring_counter,
                               volatile uint64_t *marker_counter,
                               volatile uint64_t *lock_counter,
                               struct CheeseburgerUsbLogDropSnapshot *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (ring_counter != NULL) {
        out->ring_bytes = __atomic_load_n(ring_counter, __ATOMIC_RELAXED);
    }
    if (marker_counter != NULL) {
        out->marker_bytes = __atomic_load_n(marker_counter, __ATOMIC_RELAXED);
    }
    if (lock_counter != NULL) {
        out->lock_bytes = __atomic_load_n(lock_counter, __ATOMIC_RELAXED);
    }
    out->total_bytes = CheeseburgerUsbLogDropSatAdd(
        CheeseburgerUsbLogDropSatAdd(out->ring_bytes, out->marker_bytes),
        out->lock_bytes);
}

/* R2.104 production sampler: ringLock failures and markerLock failures are
   counted independently, while lock_bytes remains their saturating total so
   header/legacy drop accounting does not change. */
static inline void
CheeseburgerUsbLogDropSampleSplit(volatile uint64_t *ring_counter,
                                  volatile uint64_t *marker_counter,
                                  volatile uint64_t *ring_lock_counter,
                                  volatile uint64_t *marker_lock_counter,
                                  struct CheeseburgerUsbLogDropSnapshot *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (ring_counter != NULL) {
        out->ring_bytes = __atomic_load_n(ring_counter, __ATOMIC_RELAXED);
    }
    if (marker_counter != NULL) {
        out->marker_bytes = __atomic_load_n(marker_counter, __ATOMIC_RELAXED);
    }
    if (ring_lock_counter != NULL) {
        out->lock_ring_bytes = __atomic_load_n(ring_lock_counter, __ATOMIC_RELAXED);
    }
    if (marker_lock_counter != NULL) {
        out->lock_marker_bytes = __atomic_load_n(marker_lock_counter, __ATOMIC_RELAXED);
    }
    out->lock_bytes = CheeseburgerUsbLogDropSatAdd(
        out->lock_ring_bytes, out->lock_marker_bytes);
    out->total_bytes = CheeseburgerUsbLogDropSatAdd(
        CheeseburgerUsbLogDropSatAdd(out->ring_bytes, out->marker_bytes),
        out->lock_bytes);
    out->lock_split_valid = 1u;
}

/* R2.108 production sampler.  The aggregate counters remain the source of the
   legacy lock/dl totals.  Six held-role counters split those totals without
   changing their byte accounting. */
static inline void
CheeseburgerUsbLogDropSampleClassified(
    volatile uint64_t *ring_counter,
    volatile uint64_t *marker_counter,
    volatile uint64_t *ring_lock_counter,
    volatile uint64_t *marker_lock_counter,
    volatile uint64_t *ring_writer_counter,
    volatile uint64_t *ring_drainer_counter,
    volatile uint64_t *ring_unknown_counter,
    volatile uint64_t *marker_writer_counter,
    volatile uint64_t *marker_drainer_counter,
    volatile uint64_t *marker_unknown_counter,
    struct CheeseburgerUsbLogDropSnapshot *out)
{
    uint64_t ring_role_sum;
    uint64_t marker_role_sum;
    int role_complete;

    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (ring_counter != NULL) {
        out->ring_bytes = __atomic_load_n(ring_counter, __ATOMIC_RELAXED);
    }
    if (marker_counter != NULL) {
        out->marker_bytes = __atomic_load_n(marker_counter, __ATOMIC_RELAXED);
    }
    if (ring_lock_counter != NULL) {
        out->lock_ring_bytes = __atomic_load_n(ring_lock_counter, __ATOMIC_RELAXED);
    }
    if (marker_lock_counter != NULL) {
        out->lock_marker_bytes = __atomic_load_n(marker_lock_counter, __ATOMIC_RELAXED);
    }
    role_complete = (ring_writer_counter != NULL) &&
        (ring_drainer_counter != NULL) && (ring_unknown_counter != NULL) &&
        (marker_writer_counter != NULL) &&
        (marker_drainer_counter != NULL) && (marker_unknown_counter != NULL);
    if (ring_writer_counter != NULL) {
        out->lock_ring_writer_bytes = __atomic_load_n(ring_writer_counter, __ATOMIC_RELAXED);
    }
    if (ring_drainer_counter != NULL) {
        out->lock_ring_drainer_bytes = __atomic_load_n(ring_drainer_counter, __ATOMIC_RELAXED);
    }
    if (ring_unknown_counter != NULL) {
        out->lock_ring_unknown_bytes = __atomic_load_n(ring_unknown_counter, __ATOMIC_RELAXED);
    }
    if (marker_writer_counter != NULL) {
        out->lock_marker_writer_bytes = __atomic_load_n(marker_writer_counter, __ATOMIC_RELAXED);
    }
    if (marker_drainer_counter != NULL) {
        out->lock_marker_drainer_bytes = __atomic_load_n(marker_drainer_counter, __ATOMIC_RELAXED);
    }
    if (marker_unknown_counter != NULL) {
        out->lock_marker_unknown_bytes = __atomic_load_n(marker_unknown_counter, __ATOMIC_RELAXED);
    }
    ring_role_sum = CheeseburgerUsbLogDropSatAdd(
        CheeseburgerUsbLogDropSatAdd(out->lock_ring_writer_bytes,
                                     out->lock_ring_drainer_bytes),
        out->lock_ring_unknown_bytes);
    marker_role_sum = CheeseburgerUsbLogDropSatAdd(
        CheeseburgerUsbLogDropSatAdd(out->lock_marker_writer_bytes,
                                     out->lock_marker_drainer_bytes),
        out->lock_marker_unknown_bytes);
    out->lock_bytes = CheeseburgerUsbLogDropSatAdd(
        out->lock_ring_bytes, out->lock_marker_bytes);
    out->total_bytes = CheeseburgerUsbLogDropSatAdd(
        CheeseburgerUsbLogDropSatAdd(out->ring_bytes, out->marker_bytes),
        out->lock_bytes);
    out->lock_split_valid = 1u;
    out->lock_role_valid = (role_complete &&
                            ring_role_sum == out->lock_ring_bytes &&
                            marker_role_sum == out->lock_marker_bytes) ? 1u : 0u;
}

static inline int
CheeseburgerUsbLogDropNeedsReport(
    const struct CheeseburgerUsbLogDropReportState *state,
    const struct CheeseburgerUsbLogDropSnapshot *now,
    uint32_t session)
{
    if (state == NULL || now == NULL) {
        return 0;
    }
    if (state->initialized == 0u) {
        return now->total_bytes != 0u ? 1 : 0;
    }
    if (state->session != session) {
        return 1;
    }
    return now->total_bytes != state->total_bytes ? 1 : 0;
}

static inline uint32_t
CheeseburgerUsbLogDropCause(const struct CheeseburgerUsbLogDropSnapshot *before,
                            const struct CheeseburgerUsbLogDropSnapshot *now)
{
    uint32_t cause = 0u;
    if (before == NULL || now == NULL) {
        return 0u;
    }
    if (now->ring_bytes > before->ring_bytes) {
        cause |= CHEESEBURGER_USB_LOG_DROP_CAUSE_RING;
    }
    if (now->marker_bytes > before->marker_bytes) {
        cause |= CHEESEBURGER_USB_LOG_DROP_CAUSE_MARKER;
    }
    if (now->lock_bytes > before->lock_bytes) {
        cause |= CHEESEBURGER_USB_LOG_DROP_CAUSE_LOCK;
    }
    return cause;
}

static inline void
CheeseburgerUsbLogDropAcceptReport(
    struct CheeseburgerUsbLogDropReportState *state,
    const struct CheeseburgerUsbLogDropSnapshot *now,
    uint32_t session)
{
    if (state == NULL || now == NULL) {
        return;
    }
    state->ring_bytes = now->ring_bytes;
    state->marker_bytes = now->marker_bytes;
    state->lock_bytes = now->lock_bytes;
    state->total_bytes = now->total_bytes;
    state->lock_ring_bytes = now->lock_ring_bytes;
    state->lock_marker_bytes = now->lock_marker_bytes;
    state->lock_split_valid = now->lock_split_valid;
    state->lock_ring_writer_bytes = now->lock_ring_writer_bytes;
    state->lock_ring_drainer_bytes = now->lock_ring_drainer_bytes;
    state->lock_ring_unknown_bytes = now->lock_ring_unknown_bytes;
    state->lock_marker_writer_bytes = now->lock_marker_writer_bytes;
    state->lock_marker_drainer_bytes = now->lock_marker_drainer_bytes;
    state->lock_marker_unknown_bytes = now->lock_marker_unknown_bytes;
    state->lock_role_valid = now->lock_role_valid;
    state->session = session;
    state->initialized = 1u;
}

static inline uint32_t
CheeseburgerUsbLogDropHeaderDropped(
    const struct CheeseburgerUsbLogDropReportState *state)
{
    return state == NULL ? 0u : CheeseburgerUsbLogDropClamp32(state->total_bytes);
}

static inline void
CheeseburgerUsbLogDropPrevious(
    const struct CheeseburgerUsbLogDropReportState *state,
    struct CheeseburgerUsbLogDropSnapshot *out)
{
    memset(out, 0, sizeof(*out));
    if (state == NULL || state->initialized == 0u) {
        return;
    }
    out->ring_bytes = state->ring_bytes;
    out->marker_bytes = state->marker_bytes;
    out->lock_bytes = state->lock_bytes;
    out->total_bytes = state->total_bytes;
    out->lock_ring_bytes = state->lock_ring_bytes;
    out->lock_marker_bytes = state->lock_marker_bytes;
    out->lock_split_valid = state->lock_split_valid;
    out->lock_ring_writer_bytes = state->lock_ring_writer_bytes;
    out->lock_ring_drainer_bytes = state->lock_ring_drainer_bytes;
    out->lock_ring_unknown_bytes = state->lock_ring_unknown_bytes;
    out->lock_marker_writer_bytes = state->lock_marker_writer_bytes;
    out->lock_marker_drainer_bytes = state->lock_marker_drainer_bytes;
    out->lock_marker_unknown_bytes = state->lock_marker_unknown_bytes;
    out->lock_role_valid = state->lock_role_valid;
}

static inline char *
CheeseburgerUsbLogDropAppendText(char *p, char *end, const char *text)
{
    while (p < end && *text != 0) {
        *p++ = *text++;
    }
    return p;
}

static inline char *
CheeseburgerUsbLogDropAppendU64(char *p, char *end, uint64_t value)
{
    char digits[20];
    unsigned count = 0u;
    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u && count < sizeof(digits));
    while (p < end && count != 0u) {
        *p++ = digits[--count];
    }
    return p;
}

static inline char *
CheeseburgerUsbLogDropAppendHex32(char *p, char *end, uint32_t value)
{
    static const char hex[] = "0123456789abcdef";
    for (int shift = 28; shift >= 0; shift -= 4) {
        if (p < end) {
            *p++ = hex[(value >> shift) & 15u];
        }
    }
    return p;
}

static inline char *
CheeseburgerUsbLogDropAppendHex8(char *p, char *end, uint32_t value)
{
    static const char hex[] = "0123456789abcdef";
    if (p < end) {
        *p++ = hex[(value >> 4) & 15u];
    }
    if (p < end) {
        *p++ = hex[value & 15u];
    }
    return p;
}

static inline size_t
CheeseburgerUsbLogDropFormatMarker(
    char *out, size_t capacity, uint64_t time_us, uint32_t session,
    uint32_t boot_id, uint32_t cause,
    const struct CheeseburgerUsbLogDropSnapshot *previous,
    const struct CheeseburgerUsbLogDropSnapshot *now)
{
    struct CheeseburgerUsbLogDropSnapshot zero;
    const struct CheeseburgerUsbLogDropSnapshot *before = previous;
    uint64_t delta_ring, delta_marker, delta_lock, delta_total;
    uint64_t delta_lock_ring, delta_lock_marker;
    uint64_t delta_ring_writer, delta_ring_drainer, delta_ring_unknown;
    uint64_t delta_marker_writer, delta_marker_drainer, delta_marker_unknown;
    uint32_t role_mask = 0u;
    int split_ok;
    int role_ok;
    int before_role_ok;
    char *p = out;
    char *end;

    if (out == NULL || capacity < 2u || now == NULL) {
        return 0u;
    }
    if (before == NULL) {
        memset(&zero, 0, sizeof(zero));
        before = &zero;
    }
    delta_ring = now->ring_bytes >= before->ring_bytes
        ? now->ring_bytes - before->ring_bytes : 0u;
    delta_marker = now->marker_bytes >= before->marker_bytes
        ? now->marker_bytes - before->marker_bytes : 0u;
    delta_lock = now->lock_bytes >= before->lock_bytes
        ? now->lock_bytes - before->lock_bytes : 0u;
    delta_total = now->total_bytes >= before->total_bytes
        ? now->total_bytes - before->total_bytes : 0u;
    split_ok = now->lock_split_valid != 0u &&
        now->lock_bytes == CheeseburgerUsbLogDropSatAdd(
            now->lock_ring_bytes, now->lock_marker_bytes);
    role_ok = now->lock_role_valid != 0u &&
        now->lock_ring_writer_bytes <= now->lock_ring_bytes &&
        now->lock_ring_drainer_bytes <= now->lock_ring_bytes &&
        now->lock_ring_unknown_bytes <= now->lock_ring_bytes &&
        now->lock_marker_writer_bytes <= now->lock_marker_bytes &&
        now->lock_marker_drainer_bytes <= now->lock_marker_bytes &&
        now->lock_marker_unknown_bytes <= now->lock_marker_bytes &&
        CheeseburgerUsbLogDropSatAdd(
            CheeseburgerUsbLogDropSatAdd(now->lock_ring_writer_bytes,
                                         now->lock_ring_drainer_bytes),
            now->lock_ring_unknown_bytes) == now->lock_ring_bytes &&
        CheeseburgerUsbLogDropSatAdd(
            CheeseburgerUsbLogDropSatAdd(now->lock_marker_writer_bytes,
                                         now->lock_marker_drainer_bytes),
            now->lock_marker_unknown_bytes) == now->lock_marker_bytes;
    before_role_ok = before->lock_role_valid != 0u &&
        before->lock_ring_writer_bytes <= before->lock_ring_bytes &&
        before->lock_ring_drainer_bytes <= before->lock_ring_bytes &&
        before->lock_ring_unknown_bytes <= before->lock_ring_bytes &&
        before->lock_marker_writer_bytes <= before->lock_marker_bytes &&
        before->lock_marker_drainer_bytes <= before->lock_marker_bytes &&
        before->lock_marker_unknown_bytes <= before->lock_marker_bytes &&
        CheeseburgerUsbLogDropSatAdd(
            CheeseburgerUsbLogDropSatAdd(before->lock_ring_writer_bytes,
                                         before->lock_ring_drainer_bytes),
            before->lock_ring_unknown_bytes) == before->lock_ring_bytes &&
        CheeseburgerUsbLogDropSatAdd(
            CheeseburgerUsbLogDropSatAdd(before->lock_marker_writer_bytes,
                                         before->lock_marker_drainer_bytes),
            before->lock_marker_unknown_bytes) == before->lock_marker_bytes;
    if (role_ok && before_role_ok) {
        delta_ring_writer = now->lock_ring_writer_bytes >=
            before->lock_ring_writer_bytes ? now->lock_ring_writer_bytes -
            before->lock_ring_writer_bytes : 0u;
        delta_ring_drainer = now->lock_ring_drainer_bytes >=
            before->lock_ring_drainer_bytes ? now->lock_ring_drainer_bytes -
            before->lock_ring_drainer_bytes : 0u;
        delta_ring_unknown = now->lock_ring_unknown_bytes >=
            before->lock_ring_unknown_bytes ? now->lock_ring_unknown_bytes -
            before->lock_ring_unknown_bytes : 0u;
        delta_marker_writer = now->lock_marker_writer_bytes >=
            before->lock_marker_writer_bytes ? now->lock_marker_writer_bytes -
            before->lock_marker_writer_bytes : 0u;
        delta_marker_drainer = now->lock_marker_drainer_bytes >=
            before->lock_marker_drainer_bytes ? now->lock_marker_drainer_bytes -
            before->lock_marker_drainer_bytes : 0u;
        delta_marker_unknown = now->lock_marker_unknown_bytes >=
            before->lock_marker_unknown_bytes ? now->lock_marker_unknown_bytes -
            before->lock_marker_unknown_bytes : 0u;
    } else {
        delta_ring_writer = role_ok ? now->lock_ring_writer_bytes : 0u;
        delta_ring_drainer = role_ok ? now->lock_ring_drainer_bytes : 0u;
        delta_ring_unknown = role_ok ? now->lock_ring_unknown_bytes : 0u;
        delta_marker_writer = role_ok ? now->lock_marker_writer_bytes : 0u;
        delta_marker_drainer = role_ok ? now->lock_marker_drainer_bytes : 0u;
        delta_marker_unknown = role_ok ? now->lock_marker_unknown_bytes : 0u;
    }
    if (delta_ring_writer != 0u) role_mask |= 0x01u;
    if (delta_ring_drainer != 0u) role_mask |= 0x02u;
    if (delta_ring_unknown != 0u) role_mask |= 0x04u;
    if (delta_marker_writer != 0u) role_mask |= 0x08u;
    if (delta_marker_drainer != 0u) role_mask |= 0x10u;
    if (delta_marker_unknown != 0u) role_mask |= 0x20u;
    if (split_ok && before->lock_split_valid != 0u &&
        before->lock_bytes == CheeseburgerUsbLogDropSatAdd(
            before->lock_ring_bytes, before->lock_marker_bytes)) {
        delta_lock_ring = now->lock_ring_bytes >= before->lock_ring_bytes
            ? now->lock_ring_bytes - before->lock_ring_bytes : 0u;
        delta_lock_marker = now->lock_marker_bytes >= before->lock_marker_bytes
            ? now->lock_marker_bytes - before->lock_marker_bytes : 0u;
    } else {
        delta_lock_ring = split_ok ? now->lock_ring_bytes : 0u;
        delta_lock_marker = split_ok ? now->lock_marker_bytes : 0u;
    }
    end = out + capacity - 1u;

#define USB_DROP_LITERAL(s) do { p = CheeseburgerUsbLogDropAppendText(p, end, (s)); } while (0)
#define USB_DROP_U64(v) do { p = CheeseburgerUsbLogDropAppendU64(p, end, (uint64_t)(v)); } while (0)
    USB_DROP_LITERAL("t="); USB_DROP_U64(time_us);
    USB_DROP_LITERAL(" R2102DROP v=1 sess="); USB_DROP_U64(session);
    USB_DROP_LITERAL(" boot=0x"); p = CheeseburgerUsbLogDropAppendHex32(p, end, boot_id);
    USB_DROP_LITERAL(" cause="); USB_DROP_U64(cause);
    USB_DROP_LITERAL(" hdr="); USB_DROP_U64(CheeseburgerUsbLogDropClamp32(now->total_bytes));
    USB_DROP_LITERAL(" ring="); USB_DROP_U64(now->ring_bytes);
    USB_DROP_LITERAL(" marker="); USB_DROP_U64(now->marker_bytes);
    USB_DROP_LITERAL(" lock="); USB_DROP_U64(now->lock_bytes);
    USB_DROP_LITERAL(" total="); USB_DROP_U64(now->total_bytes);
    USB_DROP_LITERAL(" dr="); USB_DROP_U64(delta_ring);
    USB_DROP_LITERAL(" dm="); USB_DROP_U64(delta_marker);
    USB_DROP_LITERAL(" dl="); USB_DROP_U64(delta_lock);
    USB_DROP_LITERAL(" dt="); USB_DROP_U64(delta_total);
    if (split_ok) {
        USB_DROP_LITERAL(" dlr="); USB_DROP_U64(delta_lock_ring);
        USB_DROP_LITERAL(" dlm="); USB_DROP_U64(delta_lock_marker);
    }
    if (role_ok) {
        USB_DROP_LITERAL(" lh=");
        p = CheeseburgerUsbLogDropAppendHex8(p, end, role_mask);
    }
    USB_DROP_LITERAL("\n");
#undef USB_DROP_U64
#undef USB_DROP_LITERAL
    if (p >= end || p == out) {
        out[0] = 0;
        return 0u;
    }
    *p = 0;
    return (size_t)(p - out);
}