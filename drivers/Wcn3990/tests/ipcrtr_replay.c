/* Host replay only: complete IPCRTR v1 control frames into wlfw_discovery.h.
 * No GLINK transport, reassembly, QMI exchange, device state or readiness. */
#include "../wlfw_ipcrtr_replay.h"

#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void make_frame(uint8_t frame[WLFW_IPCRTR_CONTROL_FRAME_BYTES],
                       uint32_t cmd, uint32_t service,
                       uint32_t version_instance, uint32_t node,
                       uint32_t port)
{
    memset(frame, 0, WLFW_IPCRTR_CONTROL_FRAME_BYTES);
    put32(frame + 0, WLFW_IPCRTR_V1);
    put32(frame + 4, cmd);
    /* The reference control sender uses local/dummy header addresses; the
       semantic server node/port lives in the control payload. */
    put32(frame + 8, 1u);
    put32(frame + 12, 0xffffu);
    put32(frame + 16, 0u);
    put32(frame + 20, WLFW_IPCRTR_CONTROL_BYTES);
    put32(frame + 24, 1u);
    put32(frame + 28, 0xffffu);
    put32(frame + 32, cmd);
    put32(frame + 36, service);
    put32(frame + 40, version_instance);
    put32(frame + 44, node);
    put32(frame + 48, port);
}

int main(void)
{
    struct wlfw_peer peer = {0};
    uint8_t frame[WLFW_IPCRTR_CONTROL_FRAME_BYTES];
    const uint32_t node = 3u;
    const uint32_t port = 7u;
    /* OnePlus 5 ICNSS uses WLFW_SERVICE_ID_V01=0x45, version=1, instance=0. */
    const uint32_t version_instance_8998 = 0x0001u;

    make_frame(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u,
               version_instance_8998, node, port);

    for (size_t n = 0; n < WLFW_IPCRTR_CONTROL_FRAME_BYTES; n++)
        CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame, n) == WLFW_INVALID);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES + 1u) == WLFW_INVALID);
    CHECK(!peer.announced);

    put32(frame + 0, WLFW_IPCRTR_V2);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    put32(frame + 0, 2u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_INVALID);
    put32(frame + 0, WLFW_IPCRTR_V1);

    put32(frame + 4, 1u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    put32(frame + 4, WLFW_IPCRTR_CTRL_NEW_SERVER);

    put32(frame + 20, WLFW_IPCRTR_CONTROL_BYTES - 1u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_INVALID);
    put32(frame + 20, WLFW_IPCRTR_CONTROL_BYTES);

    put32(frame + 16, 1u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    put32(frame + 16, 0u);

    put32(frame + 32, WLFW_IPCRTR_CTRL_REMOVE_SERVER);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_INVALID);
    put32(frame + 32, WLFW_IPCRTR_CTRL_NEW_SERVER);

    put32(frame + 36, 0x46u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    put32(frame + 36, 0x45u);

    put32(frame + 40, 0x0002u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    put32(frame + 40, 0x0101u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    put32(frame + 40, version_instance_8998);

    put32(frame + 44, 4u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    CHECK(!peer.announced);
    put32(frame + 44, node);

    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_FOUND);
    CHECK(peer.announced && peer.node == node && peer.port == port && peer.instance == 0u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);

    put32(frame + 48, 8u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_FOUND);
    CHECK(peer.port == 8u);

    put32(frame + 32, WLFW_IPCRTR_CTRL_REMOVE_SERVER);
    put32(frame + 4, WLFW_IPCRTR_CTRL_REMOVE_SERVER);
    put32(frame + 48, port);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_SKIP);
    CHECK(peer.announced && peer.port == 8u);
    put32(frame + 48, 8u);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_LOST);
    CHECK(!peer.announced);

    make_frame(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u,
               version_instance_8998, node, port);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_FOUND);
    CHECK(wlfw_transport_reset(&peer) == WLFW_LOST);
    CHECK(!peer.announced && peer.node == 0u && peer.port == 0u && peer.instance == 0u);
    CHECK(wlfw_transport_reset(&peer) == WLFW_SKIP);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_FOUND);

    CHECK(wlfw_observe_ipcrtr_v1(NULL, node, 0u, frame,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_INVALID);
    CHECK(wlfw_observe_ipcrtr_v1(&peer, node, 0u, NULL,
                                 WLFW_IPCRTR_CONTROL_FRAME_BYTES) == WLFW_INVALID);
    return 0;
}