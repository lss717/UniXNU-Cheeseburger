#pragma once
#include <stdint.h>
#include <stddef.h>

/* Serialized by the caller. Reset on transport loss. Discovery only:
 * a matching announcement does not establish QMI or firmware readiness. */
struct wlfw_peer {
    uint32_t node, port, instance;
    int announced;
};

enum wlfw_event { WLFW_INVALID = -1, WLFW_SKIP, WLFW_FOUND, WLFW_LOST };

static inline uint32_t wlfw_le32(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/* Reset only on observed transport loss or a confirmed remote restart.
 * This helper does not infer death from timeouts or stale packets. */
static inline enum wlfw_event
wlfw_transport_reset(struct wlfw_peer *peer)
{
    if (!peer)
        return WLFW_INVALID;
    int announced = peer->announced;
    *peer = (struct wlfw_peer){0};
    return announced ? WLFW_LOST : WLFW_SKIP;
}

/* One reassembled QRTR control payload from the bound MPSS channel.
 * Linux include/uapi/linux/qrtr.h and include/linux/soc/qcom/qmi.h.
 * Track one caller-selected instance. Never consume raw GLINK fragments. */
static inline enum wlfw_event
wlfw_observe(struct wlfw_peer *peer, uint32_t remote, uint32_t instance,
             const uint8_t *data, size_t size)
{
    if (!peer || !data || size < 4)
        return WLFW_INVALID;
    uint32_t cmd = wlfw_le32(data);
    if (cmd != 4 && cmd != 5)
        return WLFW_SKIP;
    if (size != 20)
        return WLFW_INVALID;
    uint32_t version_instance = wlfw_le32(data + 8);
    uint32_t node = wlfw_le32(data + 12);
    uint32_t port = wlfw_le32(data + 16);
    if (wlfw_le32(data + 4) != 0x45 || (version_instance & 255) != 1 ||
        (version_instance >> 8) != instance || node != remote)
        return WLFW_SKIP;
    if (!port || port >= 0xfffffffeu || node == 0xffffffffu)
        return WLFW_INVALID;
    int match = peer->announced && peer->node == node &&
                peer->port == port && peer->instance == instance;
    if (cmd == 5) {
        if (!match)
            return WLFW_SKIP;
        *peer = (struct wlfw_peer){0};
        return WLFW_LOST;
    }
    if (match)
        return WLFW_SKIP;
    *peer = (struct wlfw_peer){node, port, instance, 1};
    return WLFW_FOUND;
}
