#include "../wlfw_discovery.h"
#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
int main(void)
{
    struct wlfw_peer peer = {0};
    uint8_t packet[21] = {4,0,0,0, 0x45,0,0,0, 1,2,0,0, 3,0,0,0, 7};
#define OBS(n) wlfw_observe(&peer, 3, 2, packet, n)
    for (size_t n = 0; n < 20; n++)
        CHECK(OBS(n) == WLFW_INVALID);
    CHECK(OBS(21) == WLFW_INVALID);
    CHECK(wlfw_observe(&peer, 4, 2, packet, 20) == WLFW_SKIP);
    CHECK(wlfw_observe(&peer, 3, 1, packet, 20) == WLFW_SKIP);
    packet[4] = 1;
    CHECK(OBS(20) == WLFW_SKIP);
    packet[4] = 0x45;
    packet[8] = 2;
    CHECK(OBS(20) == WLFW_SKIP && !peer.announced);
    packet[8] = 1;
    CHECK(OBS(20) == WLFW_FOUND && peer.port == 7);
    CHECK(OBS(20) == WLFW_SKIP);
    packet[16] = 8;
    CHECK(OBS(20) == WLFW_FOUND);
    packet[0] = 5;
    packet[16] = 7;
    CHECK(OBS(20) == WLFW_SKIP && peer.port == 8);
    packet[16] = 8;
    CHECK(OBS(20) == WLFW_LOST && !peer.announced);
    return 0;
}
