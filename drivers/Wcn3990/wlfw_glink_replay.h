#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "wlfw_ipcrtr_replay.h"

/* Host replay for the MPSS GLINK SMEM transport -> IPCRTR v1 control path.
 *
 * Reference: LineageOS 18.1 (9932c9e3)
 *   drivers/soc/qcom/glink_smem_native_xprt.c
 *     TX_DATA_CMD / TX_DATA_CONT_CMD wire commands and FIFO_ALIGNMENT 8
 *     process_rx_data() for fragment size, size_left and padding
 *   drivers/soc/qcom/glink.c
 *     rx intent lifetime and completion into one notify_rxv packet
 *   drivers/soc/qcom/ipc_router_glink_xprt.c
 *     LO_RX_INTENT_SIZE 2048 and glink_xprt_copy_data() iovec walk
 *
 * A GLINK transport fragment is not an IPCRTR message and an iovec is not a
 * transport fragment. The native transport writes multiple wire fragments into
 * one RX intent and notifies the IPC Router only when size_left reaches zero.
 * ipc_router_glink_xprt then walks the iovec/scatter buffers of that one
 * completed packet. This host replay flattens only transport fragments into one
 * complete packet and passes that packet, never a fragment or an iovec slice,
 * to wlfw_observe_ipcrtr_v1().
 *
 * The bound mirrors the five initial IPCRTR LO RX intents (5 * 2048 bytes).
 * Larger real intents exist (MD/HI), but an IPCRTR v1 NEW_SERVER/REMOVE_SERVER
 * control message is only 52 bytes. Oversized host packets fail closed.
 */
#define WLFW_GLINK_RX_HEADER_BYTES          16u
#define WLFW_GLINK_FIFO_ALIGNMENT           8u
#define WLFW_GLINK_CMD_TX_DATA              9u
#define WLFW_GLINK_CMD_TX_DATA_CONT         12u
#define WLFW_GLINK_REPLAY_SLOTS             5u
#define WLFW_GLINK_REPLAY_MAX_PACKET        2048u

enum wlfw_glink_result {
    WLFW_GLINK_INVALID = -13,
    WLFW_GLINK_NO_SLOT = -12,
    WLFW_GLINK_TRUNCATED = -11,
    WLFW_GLINK_TRAILING = -10,
    WLFW_GLINK_STALE_GENERATION = -9,
    WLFW_GLINK_WRONG_CHANNEL = -8,
    WLFW_GLINK_NO_ACTIVE = -7,
    WLFW_GLINK_DUPLICATE_START = -6,
    WLFW_GLINK_REMAINING_MISMATCH = -5,
    WLFW_GLINK_OVERFLOW = -4,
    WLFW_GLINK_SKIP = 0,
    WLFW_GLINK_FRAGMENT = 1,
    WLFW_GLINK_PACKET = 2
};

struct wlfw_glink_slot {
    uint32_t intent;
    uint32_t remaining;
    uint32_t used;
    int active;
    uint8_t data[WLFW_GLINK_REPLAY_MAX_PACKET];
};

struct wlfw_glink_replayer {
    uint32_t channel;
    uint32_t remote_node;
    uint32_t expected_instance;
    uint32_t generation;
    struct wlfw_glink_slot slots[WLFW_GLINK_REPLAY_SLOTS];
};

static inline uint16_t wlfw_glink_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline void wlfw_glink_clear_slot(struct wlfw_glink_slot *slot)
{
    memset(slot, 0, sizeof(*slot));
}

/* The generation is host/session metadata, not a GLINK wire field. A callback
 * owner that queues work must capture the generation with that work item. */
static inline void wlfw_glink_replayer_init(struct wlfw_glink_replayer *r,
                                            uint32_t channel,
                                            uint32_t remote_node,
                                            uint32_t expected_instance)
{
    if (!r)
        return;
    memset(r, 0, sizeof(*r));
    r->channel = channel;
    r->remote_node = remote_node;
    r->expected_instance = expected_instance;
    r->generation = 1u;
}

/* Call only after an observed channel disconnect or confirmed remote restart.
 * It invalidates queued callbacks carrying an older ingress generation, clears
 * partial packets and clears the discovered peer. Timeouts alone must not call
 * this function. */
static inline enum wlfw_event
wlfw_glink_replayer_reset(struct wlfw_glink_replayer *r,
                          struct wlfw_peer *peer)
{
    if (!r || !peer)
        return WLFW_INVALID;
    for (size_t i = 0; i < WLFW_GLINK_REPLAY_SLOTS; i++)
        wlfw_glink_clear_slot(&r->slots[i]);
    r->generation++;
    if (!r->generation)
        r->generation = 1u;
    return wlfw_transport_reset(peer);
}

static inline struct wlfw_glink_slot *
wlfw_glink_find_active(struct wlfw_glink_replayer *r, uint32_t intent)
{
    for (size_t i = 0; i < WLFW_GLINK_REPLAY_SLOTS; i++) {
        if (r->slots[i].active && r->slots[i].intent == intent)
            return &r->slots[i];
    }
    return NULL;
}

static inline struct wlfw_glink_slot *
wlfw_glink_find_free(struct wlfw_glink_replayer *r)
{
    for (size_t i = 0; i < WLFW_GLINK_REPLAY_SLOTS; i++) {
        if (!r->slots[i].active)
            return &r->slots[i];
    }
    return NULL;
}

static inline enum wlfw_glink_result
wlfw_glink_complete(struct wlfw_glink_replayer *r, struct wlfw_peer *peer,
                    struct wlfw_glink_slot *slot,
                    enum wlfw_event *out_event)
{
    enum wlfw_event event = wlfw_observe_ipcrtr_v1(
        peer, r->remote_node, r->expected_instance, slot->data, slot->used);
    if (out_event)
        *out_event = event;
    wlfw_glink_clear_slot(slot);
    return WLFW_GLINK_PACKET;
}

/* Consume one complete SMEM-native data fragment:
 *   u16 id, u16 lcid, u32 riid, u32 size, u32 size_left, payload, 8-byte pad
 *
 * lcid is the received peer/local channel id (called rcid after receive).
 * riid is the receiver's local RX intent id. size_left is bytes still expected
 * after this fragment. Padding is required for framing but discarded and not
 * appended to the packet; the native receiver does not authenticate its value.
 *
 * The native receiver trusts FIFO ordering and does not compare a continuation
 * against the prior size_left. This host replay additionally rejects duplicate
 * starts, continuations without an active start, and inconsistent length
 * sequences. The wire has no sequence number or checksum, so an internally
 * consistent duplicate or stale complete message may still be indistinguishable.
 */
static inline enum wlfw_glink_result
wlfw_glink_feed(struct wlfw_glink_replayer *r, struct wlfw_peer *peer,
                uint32_t ingress_generation, const uint8_t *fragment,
                size_t size, enum wlfw_event *out_event)
{
    if (out_event)
        *out_event = WLFW_INVALID;
    if (!r || !peer || !fragment)
        return WLFW_GLINK_INVALID;
    if (ingress_generation != r->generation)
        return WLFW_GLINK_STALE_GENERATION;
    if (size < WLFW_GLINK_RX_HEADER_BYTES)
        return WLFW_GLINK_TRUNCATED;

    uint32_t cmd = wlfw_glink_le16(fragment + 0);
    if (cmd != WLFW_GLINK_CMD_TX_DATA &&
        cmd != WLFW_GLINK_CMD_TX_DATA_CONT)
        return WLFW_GLINK_SKIP;

    uint32_t channel = wlfw_glink_le16(fragment + 2);
    uint32_t intent = wlfw_le32(fragment + 4);
    uint32_t frag_size = wlfw_le32(fragment + 8);
    uint32_t size_left = wlfw_le32(fragment + 12);
    if (channel != r->channel)
        return WLFW_GLINK_WRONG_CHANNEL;
    if (!intent || !frag_size)
        return WLFW_GLINK_INVALID;
    if (frag_size > WLFW_GLINK_REPLAY_MAX_PACKET ||
        size_left > WLFW_GLINK_REPLAY_MAX_PACKET - frag_size)
        return WLFW_GLINK_OVERFLOW;

    uint32_t pad = (WLFW_GLINK_FIFO_ALIGNMENT -
                    (frag_size & (WLFW_GLINK_FIFO_ALIGNMENT - 1u))) &
                   (WLFW_GLINK_FIFO_ALIGNMENT - 1u);
    size_t expected = (size_t)WLFW_GLINK_RX_HEADER_BYTES + frag_size + pad;
    if (size < expected)
        return WLFW_GLINK_TRUNCATED;
    if (size > expected)
        return WLFW_GLINK_TRAILING;

    const uint8_t *payload = fragment + WLFW_GLINK_RX_HEADER_BYTES;
    if (cmd == WLFW_GLINK_CMD_TX_DATA) {
        if (wlfw_glink_find_active(r, intent)) {
            for (size_t i = 0; i < WLFW_GLINK_REPLAY_SLOTS; i++) {
                if (r->slots[i].active && r->slots[i].intent == intent)
                    wlfw_glink_clear_slot(&r->slots[i]);
            }
            return WLFW_GLINK_DUPLICATE_START;
        }
        struct wlfw_glink_slot *slot = wlfw_glink_find_free(r);
        if (!slot)
            return WLFW_GLINK_NO_SLOT;
        slot->active = 1;
        slot->intent = intent;
        slot->used = frag_size;
        slot->remaining = size_left;
        memcpy(slot->data, payload, frag_size);
        if (!size_left)
            return wlfw_glink_complete(r, peer, slot, out_event);
        return WLFW_GLINK_FRAGMENT;
    }

    struct wlfw_glink_slot *slot = wlfw_glink_find_active(r, intent);
    if (!slot)
        return WLFW_GLINK_NO_ACTIVE;
    if (frag_size > slot->remaining ||
        size_left != slot->remaining - frag_size ||
        frag_size > WLFW_GLINK_REPLAY_MAX_PACKET - slot->used) {
        wlfw_glink_clear_slot(slot);
        return WLFW_GLINK_REMAINING_MISMATCH;
    }
    memcpy(slot->data + slot->used, payload, frag_size);
    slot->used += frag_size;
    slot->remaining = size_left;
    if (!slot->remaining)
        return wlfw_glink_complete(r, peer, slot, out_event);
    return WLFW_GLINK_FRAGMENT;
}