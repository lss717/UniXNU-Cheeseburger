#ifndef UNIXNU_LOG_RING_H
#define UNIXNU_LOG_RING_H

#include "UniXNULogFormat.h"

/* Consumer copy quantum used by the live USB sender.  Keeping the ring lock
 * hold to 512 bytes shortens the no-wait producer contention window without
 * changing the UXNL1 stream or the 1984-byte frame payload ceiling. */
#define UNIXNU_LOG_DRAIN_CHUNK_BYTES 512u

#ifdef __cplusplus
extern "C" {
#endif

/* Byte-oriented ring used by the live USB sender.  When full it drops the
 * oldest bytes and accounts only those ring-overflow bytes in dropped_bytes;
 * marker eviction and lock failure are accounted separately by the USB
 * producer so R2.102 can attribute losses without changing the wire total. */
struct UniXNULogRing {
    uint8_t *storage;
    size_t capacity;
    size_t head;
    size_t used;
    uint64_t dropped_bytes;
};

static inline int
UniXNULogRingInit(struct UniXNULogRing *ring, uint8_t *storage, size_t capacity)
{
    if (ring == 0 || storage == 0 || capacity == 0) {
        return 0;
    }
    ring->storage = storage;
    ring->capacity = capacity;
    ring->head = 0;
    ring->used = 0;
    ring->dropped_bytes = 0;
    return 1;
}

static inline size_t
UniXNULogRingWrite(struct UniXNULogRing *ring, const uint8_t *data, size_t length)
{
    if (ring == 0 || data == 0 || length == 0) {
        return 0;
    }
    if (length >= ring->capacity) {
        const uint8_t *tail = data + (length - ring->capacity);
        memcpy(ring->storage, tail, ring->capacity);
        __atomic_add_fetch(&ring->dropped_bytes,
            (uint64_t)(ring->used + (length - ring->capacity)),
            __ATOMIC_RELAXED);
        ring->head = 0;
        ring->used = ring->capacity;
        return length;
    }
    const size_t overflow = ring->used + length > ring->capacity
        ? ring->used + length - ring->capacity : 0;
    if (overflow != 0) {
        ring->head = (ring->head + overflow) % ring->capacity;
        ring->used -= overflow;
        __atomic_add_fetch(&ring->dropped_bytes, (uint64_t)overflow,
            __ATOMIC_RELAXED);
    }
    const size_t tail = (ring->head + ring->used) % ring->capacity;
    const size_t first = ring->capacity - tail;
    const size_t copied_first = length < first ? length : first;
    memcpy(ring->storage + tail, data, copied_first);
    if (copied_first < length) {
        memcpy(ring->storage, data + copied_first, length - copied_first);
    }
    ring->used += length;
    return length;
}

static inline size_t
UniXNULogRingPeek(const struct UniXNULogRing *ring, uint8_t *out, size_t length)
{
    if (ring == 0 || out == 0 || ring->used == 0 || length == 0) {
        return 0;
    }
    if (length > ring->used) {
        length = ring->used;
    }
    const size_t first = ring->capacity - ring->head;
    const size_t copied_first = length < first ? length : first;
    memcpy(out, ring->storage + ring->head, copied_first);
    if (copied_first < length) {
        memcpy(out + copied_first, ring->storage, length - copied_first);
    }
    return length;
}

static inline void
UniXNULogRingConsume(struct UniXNULogRing *ring, size_t length)
{
    if (ring == 0 || length == 0) {
        return;
    }
    if (length >= ring->used) {
        ring->head = (ring->head + ring->used) % ring->capacity;
        ring->used = 0;
        return;
    }
    ring->head = (ring->head + length) % ring->capacity;
    ring->used -= length;
}

/* Build one UXNL1 log frame without consuming it; the caller consumes
 * `consumed` bytes after the transport reports a completed Bulk-IN. */
static inline size_t
UniXNULogRingFrame(struct UniXNULogRing *ring, uint32_t boot_id,
                   uint32_t sequence, uint8_t *frame, size_t frame_capacity,
                   size_t *consumed)
{
    uint8_t payload[UNIXNU_LOG_USB_MAX_PAYLOAD];
    size_t length = ring == 0 ? 0 : ring->used;
    if (length > UNIXNU_LOG_USB_MAX_PAYLOAD) {
        length = UNIXNU_LOG_USB_MAX_PAYLOAD;
    }
    if (consumed != 0) {
        *consumed = 0;
    }
    if (length == 0 || frame == 0) {
        return 0;
    }
    if (UniXNULogRingPeek(ring, payload, length) != length) {
        return 0;
    }
    const uint64_t dropped = __atomic_load_n(&ring->dropped_bytes,
        __ATOMIC_RELAXED);
    const size_t frame_length = unixnu_log_encode_usb(frame, frame_capacity,
        UNIXNU_LOG_USB_TYPE_LOG, 0, boot_id, sequence,
        (uint32_t)(dropped > 0xffffffffu ? 0xffffffffu : dropped),
        payload, length);
    if (frame_length != 0 && consumed != 0) {
        *consumed = length;
    }
    return frame_length;
}

#ifdef __cplusplus
}
#endif

#endif