#pragma once
#include <stddef.h>
#include <stdint.h>

#include "wlfw_discovery.h"

/* Host replay for one complete, already-reassembled MPSS IPCRTR v1 frame.
 *
 * The 8998 reference is LineageOS 18.1 (9932c9e3):
 *   include/linux/ipc_router_xprt.h  struct rr_header_v1 (8 x little-endian u32)
 *   include/linux/ipc_router.h       union rr_control_msg
 *   net/ipc_router/ipc_router_core.c extract_header_v1 / process_control_msg
 *
 * Input is a 32-byte rr_header_v1 followed by exactly one 20-byte control
 * payload. It is not a raw GLINK fragment and no GLINK reassembly is done.
 * Header src/dst node and control-port IDs are not service ownership: the
 * reference control sender uses local/control addresses in the header and the
 * semantic server node/port is carried in the NEW_SERVER/REMOVE_SERVER payload.
 */
#define WLFW_IPCRTR_V1                       1u
#define WLFW_IPCRTR_V2                       3u
#define WLFW_IPCRTR_HEADER_BYTES             32u
#define WLFW_IPCRTR_CONTROL_BYTES            20u
#define WLFW_IPCRTR_CONTROL_FRAME_BYTES      (WLFW_IPCRTR_HEADER_BYTES + WLFW_IPCRTR_CONTROL_BYTES)
#define WLFW_IPCRTR_CTRL_NEW_SERVER          4u
#define WLFW_IPCRTR_CTRL_REMOVE_SERVER       5u

static inline enum wlfw_event
wlfw_observe_ipcrtr_v1(struct wlfw_peer *peer, uint32_t remote,
                       uint32_t expected_instance, const uint8_t *frame,
                       size_t size)
{
    if (!peer || !frame || size < WLFW_IPCRTR_HEADER_BYTES)
        return WLFW_INVALID;

    const uint32_t version = wlfw_le32(frame + 0);
    if (version == WLFW_IPCRTR_V2)
        return WLFW_SKIP; /* valid v2 framing, outside this v1-only replay */
    if (version != WLFW_IPCRTR_V1)
        return WLFW_INVALID;

    const uint32_t type = wlfw_le32(frame + 4);
    if (type != WLFW_IPCRTR_CTRL_NEW_SERVER &&
        type != WLFW_IPCRTR_CTRL_REMOVE_SERVER)
        return WLFW_SKIP; /* DATA and unrelated control messages are not discovery */

    if (size != WLFW_IPCRTR_CONTROL_FRAME_BYTES)
        return WLFW_INVALID; /* truncated or trailing bytes after reassembly */

    const uint32_t control_flag = wlfw_le32(frame + 16);
    const uint32_t declared_size = wlfw_le32(frame + 20);
    if (control_flag != 0u)
        return WLFW_SKIP; /* no v1 optional/flow-control framing is consumed */
    if (declared_size != WLFW_IPCRTR_CONTROL_BYTES)
        return WLFW_INVALID;

    const uint8_t *payload = frame + WLFW_IPCRTR_HEADER_BYTES;
    if (wlfw_le32(payload) != type)
        return WLFW_INVALID;

    return wlfw_observe(peer, remote, expected_instance,
                        payload, WLFW_IPCRTR_CONTROL_BYTES);
}