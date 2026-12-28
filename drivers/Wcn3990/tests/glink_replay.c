/* Host replay only: MPSS GLINK SMEM data fragments -> complete IPCRTR v1
 * control frame -> wlfw_discovery.h. No device GLINK, QMI or readiness. */
#include "../wlfw_glink_replay.h"

#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
#define CHANNEL 5u
#define NODE 3u
#define INTENT 1u
#define FRAME_BYTES WLFW_IPCRTR_CONTROL_FRAME_BYTES
#define FRAG_CAP (WLFW_GLINK_RX_HEADER_BYTES + WLFW_GLINK_REPLAY_MAX_PACKET + \
                  WLFW_GLINK_FIFO_ALIGNMENT)

static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static void make_ipcrtr(uint8_t frame[FRAME_BYTES], uint32_t cmd,
                        uint32_t service, uint32_t version_instance,
                        uint32_t node, uint32_t port)
{
    memset(frame, 0, FRAME_BYTES);
    put32(frame + 0, WLFW_IPCRTR_V1);
    put32(frame + 4, cmd);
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

static size_t make_fragment(uint8_t *out, uint32_t cmd, uint32_t channel,
                            uint32_t intent, const uint8_t *src, size_t offset,
                            uint32_t frag_size, uint32_t size_left,
                            uint8_t pad_fill)
{
    uint32_t pad = (WLFW_GLINK_FIFO_ALIGNMENT -
                    (frag_size & (WLFW_GLINK_FIFO_ALIGNMENT - 1u))) &
                   (WLFW_GLINK_FIFO_ALIGNMENT - 1u);
    size_t total = (size_t)WLFW_GLINK_RX_HEADER_BYTES + frag_size + pad;
    memset(out, pad_fill, total);
    put16(out + 0, (uint16_t)cmd);
    put16(out + 2, (uint16_t)channel);
    put32(out + 4, intent);
    put32(out + 8, frag_size);
    put32(out + 12, size_left);
    if (frag_size)
        memcpy(out + WLFW_GLINK_RX_HEADER_BYTES, src + offset, frag_size);
    return total;
}

static int test_split_header_and_wrong_channel(void)
{
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

    /* First fragment stops inside the 32-byte IPCRTR header. Nonzero padding
       must be consumed and discarded, not appended. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, 8u, FRAME_BYTES - 8u, 0xaau);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    CHECK(!peer.announced && event == WLFW_INVALID);

    /* A fragment for another GLINK channel must not touch the active intent. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL + 1u, INTENT,
                      frame, 8u, 20u, 24u, 0xbbu);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_WRONG_CHANNEL);
    CHECK(!peer.announced);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                      frame, 8u, 20u, 24u, 0xbbu);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    CHECK(!peer.announced);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                      frame, 28u, 24u, 0u, 0xccu);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.announced && peer.port == 7u &&
          peer.node == NODE && peer.instance == 0u);

    /* A repeated complete announcement is legal GLINK/IPCRTR and is ignored
       by discovery, rather than being confused with a new port. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, FRAME_BYTES, 0u, 0x55u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_SKIP);
    return 0;
}

static int test_all_header_split_points(void)
{
    static const uint32_t splits[] = {1u, 15u, 31u, 32u, 33u, 51u};
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP];
    size_t n;

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    for (size_t i = 0; i < sizeof(splits) / sizeof(splits[0]); i++) {
        struct wlfw_glink_replayer r;
        struct wlfw_peer peer = {0};
        enum wlfw_event event = WLFW_INVALID;
        uint32_t first = splits[i];
        uint32_t rest = FRAME_BYTES - first;
        wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                          frame, 0u, first, rest, 0xa5u);
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_FRAGMENT);
        CHECK(!peer.announced);

        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                          frame, first, rest, 0u, 0x5au);
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_PACKET);
        CHECK(event == WLFW_FOUND && peer.announced && peer.port == 7u);
    }

    /* A single data fragment with zero size_left completes immediately. */
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, FRAME_BYTES, 0u, 0xffu);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 7u);
    return 0;
}

static int test_duplicates_out_of_order_and_wrong_intent(void)
{
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

    /* Duplicate start clears the partial intent so the following continuation
       cannot be appended to a mixed message. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, 8u, FRAME_BYTES - 8u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_DUPLICATE_START);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                      frame, 8u, FRAME_BYTES - 8u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_NO_ACTIVE);
    CHECK(!peer.announced);

    /* Continuation with a size_left that does not match the start is dropped. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, 10u, FRAME_BYTES - 10u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                      frame, 10u, 20u, 10u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_REMAINING_MISMATCH);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                      frame, 30u, 22u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_NO_ACTIVE);

    /* A continuation for another intent cannot consume this intent's bytes. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, 8u, FRAME_BYTES - 8u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT + 1u,
                      frame, 8u, FRAME_BYTES - 8u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_NO_ACTIVE);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT,
                      frame, 8u, FRAME_BYTES - 8u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 7u);
    return 0;
}

static int test_bounds_and_malformed_lengths(void)
{
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, 15u, &event) ==
          WLFW_GLINK_TRUNCATED);
    memset(frag, 0, sizeof(frag));
    put16(frag + 0, WLFW_GLINK_CMD_TX_DATA);
    put16(frag + 2, CHANNEL);
    put32(frag + 4, INTENT);
    put32(frag + 8, 0xfffffff0u);
    put32(frag + 12, 0x100u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, 16u, &event) ==
          WLFW_GLINK_OVERFLOW);
    put32(frag + 8, WLFW_GLINK_REPLAY_MAX_PACKET - 8u);
    put32(frag + 12, 9u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, 16u, &event) ==
          WLFW_GLINK_OVERFLOW);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, 8u, FRAME_BYTES - 8u, 0x77u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n - 1u, &event) ==
          WLFW_GLINK_TRUNCATED);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n + 1u, &event) ==
          WLFW_GLINK_TRAILING);

    /* Unrelated GLINK commands are ignored, and zero-length / zero-intent
       data fragments never enter reassembly. */
    put16(frag + 0, 2u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_SKIP);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 0u,
                      frame, 0u, 8u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_INVALID);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, 0u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_INVALID);
    CHECK(!peer.announced);

    /* Five LO intents may be active; the sixth is rejected rather than
       overwriting an in-flight message. */
    for (uint32_t intent = 1u; intent <= WLFW_GLINK_REPLAY_SLOTS; intent++) {
        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, intent,
                          frame, 0u, 8u, FRAME_BYTES - 8u, 0u);
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_FRAGMENT);
    }
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL,
                      WLFW_GLINK_REPLAY_SLOTS + 1u, frame, 0u, 8u,
                      FRAME_BYTES - 8u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_NO_SLOT);
    CHECK(!peer.announced);
    return 0;
}

static int test_interleaved_intents_do_not_concatenate(void)
{
    uint8_t a[FRAME_BYTES], b[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;

    make_ipcrtr(a, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    make_ipcrtr(b, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 8u);
    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 1u,
                      a, 0u, 8u, FRAME_BYTES - 8u, 0x11u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 2u,
                      b, 0u, 20u, FRAME_BYTES - 20u, 0x22u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    CHECK(!peer.announced);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, 1u,
                      a, 8u, FRAME_BYTES - 8u, 0u, 0x33u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 7u);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, 2u,
                      b, 20u, FRAME_BYTES - 20u, 0u, 0x44u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 8u);
    return 0;
}

static int test_reset_generation_and_reannounce(void)
{
    uint8_t old_frame[FRAME_BYTES], new_frame[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;
    uint32_t old_generation;

    make_ipcrtr(old_frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    make_ipcrtr(new_frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 8u);
    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      old_frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 7u);
    old_generation = r.generation;

    /* Start another message, then observe disconnect/SSR. Partial bytes and
       announced peer state must both be gone. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT + 1u,
                      new_frame, 0u, 8u, FRAME_BYTES - 8u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_FRAGMENT);
    CHECK(wlfw_glink_replayer_reset(&r, &peer) == WLFW_LOST);
    CHECK(!peer.announced && r.generation == old_generation + 1u);

    /* A queued callback captured in the old generation is rejected. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      old_frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, old_generation, frag, n, &event) ==
          WLFW_GLINK_STALE_GENERATION);
    CHECK(!peer.announced);

    /* A continuation from the old partial packet is not accepted after reset. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, INTENT + 1u,
                      new_frame, 8u, FRAME_BYTES - 8u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_NO_ACTIVE);
    CHECK(!peer.announced);

    /* Fresh announcement after reset is seen once; a duplicate is ignored. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      new_frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 8u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_SKIP && peer.port == 8u);

    /* GLINK and IPCRTR carry no generation or sequence field. If an old complete
       frame is retagged with the current ingress generation, it is byte-for-byte
       indistinguishable from a fresh announcement and can update the peer. This
       negative property is the protocol limit; only the transport/session
       owner's generation tag can reject such a queued callback. */
    CHECK(wlfw_glink_replayer_reset(&r, &peer) == WLFW_LOST);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      old_frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 7u);
    return 0;
}

static int test_only_valid_ipcrtr_updates_peer(void)
{
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;

    wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

    /* A complete GLINK message that is not an IPCRTR v1 server control frame
       reaches the IPCRTR observer but cannot announce a peer. */
    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x46u, 0x0001u,
                NODE, 7u);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_SKIP && !peer.announced);

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, FRAME_BYTES - 1u, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_INVALID && !peer.announced);

    /* Raw IPCRTR bytes are not a GLINK transport fragment and must not be fed
       to the transport replayer directly. */
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frame, sizeof(frame),
                          &event) == WLFW_GLINK_SKIP);
    CHECK(!peer.announced);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, INTENT,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.announced && peer.port == 7u);
    return 0;
}

static int test_bad_continuation_clears_only_its_intent(void)
{
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP], bad[FRAG_CAP];
    size_t n;

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);

    for (unsigned kind = 0; kind < 4u; kind++) {
        struct wlfw_glink_replayer r;
        struct wlfw_peer peer = {0};
        enum wlfw_event event = WLFW_INVALID;
        wlfw_glink_replayer_init(&r, CHANNEL, NODE, 0u);

        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 1u,
                          frame, 0u, 8u, FRAME_BYTES - 8u, 0u);
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_FRAGMENT);
        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 2u,
                          frame, 0u, 8u, FRAME_BYTES - 8u, 0u);
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_FRAGMENT);

        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, 1u,
                          frame, 8u, FRAME_BYTES - 8u, 0u, 0u);
        if (kind == 0u) {
            /* Truncated tail. */
            CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n - 1u,
                                  &event) == WLFW_GLINK_TRUNCATED);
        } else if (kind == 1u) {
            /* Trailing bytes after a complete tail. */
            CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n + 1u,
                                  &event) == WLFW_GLINK_TRAILING);
        } else if (kind == 2u) {
            /* Overflow header for the already active intent. */
            memset(bad, 0, sizeof(bad));
            put16(bad + 0, WLFW_GLINK_CMD_TX_DATA_CONT);
            put16(bad + 2, CHANNEL);
            put32(bad + 4, 1u);
            put32(bad + 8, WLFW_GLINK_REPLAY_MAX_PACKET - 8u);
            put32(bad + 12, 9u);
            CHECK(wlfw_glink_feed(&r, &peer, r.generation, bad, 16u,
                                  &event) == WLFW_GLINK_OVERFLOW);
        } else {
            /* Header cut after id/lcid/riid. Channel and intent are known. */
            CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, 12u,
                                  &event) == WLFW_GLINK_TRUNCATED);
        }

        /* The late tail for the damaged intent cannot complete the old packet. */
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_NO_ACTIVE);
        CHECK(!peer.announced);

        /* The other active intent was not disturbed and completes normally. */
        n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, CHANNEL, 2u,
                          frame, 8u, FRAME_BYTES - 8u, 0u, 0u);
        CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
              WLFW_GLINK_PACKET);
        CHECK(event == WLFW_FOUND && peer.port == 7u);
    }
    return 0;
}

static int test_strict_intent_binding_and_capacity(void)
{
    uint8_t frame[FRAME_BYTES], frag[FRAG_CAP];
    struct wlfw_glink_replayer r;
    struct wlfw_peer peer = {0};
    enum wlfw_event event = WLFW_INVALID;
    size_t n;

    make_ipcrtr(frame, WLFW_IPCRTR_CTRL_NEW_SERVER, 0x45u, 0x0001u,
                NODE, 7u);
    wlfw_glink_replayer_init_strict(&r, CHANNEL, NODE, 0u);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 1u,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_UNPUBLISHED_INTENT);
    CHECK(!peer.announced);

    CHECK(wlfw_glink_replayer_publish_intent(&r, 0u, 64u) ==
          WLFW_GLINK_INTENT_INVALID);
    CHECK(wlfw_glink_replayer_publish_intent(
              &r, 1u, WLFW_GLINK_REPLAY_MAX_PACKET + 1u) ==
          WLFW_GLINK_INTENT_INVALID);
    CHECK(wlfw_glink_replayer_publish_intent(&r, 7u, 52u) ==
          WLFW_GLINK_INTENT_OK);
    CHECK(wlfw_glink_replayer_publish_intent(&r, 7u, 52u) ==
          WLFW_GLINK_INTENT_DUPLICATE);
    CHECK(wlfw_glink_replayer_publish_intent(&r, 8u, 51u) ==
          WLFW_GLINK_INTENT_OK);

    /* A fragment total larger than the published intent capacity is rejected
       even when it fits the global host bound. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 8u,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_OVERFLOW);
    CHECK(!peer.announced);

    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 7u,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && peer.port == 7u);

    /* Disconnect/restart clears the published intent table as well as partial
       frames and peer state; strict mode remains enabled. */
    CHECK(wlfw_glink_replayer_reset(&r, &peer) == WLFW_LOST);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_UNPUBLISHED_INTENT);
    CHECK(wlfw_glink_replayer_publish_intent(&r, 9u, 52u) ==
          WLFW_GLINK_INTENT_OK);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL, 9u,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&r, &peer, r.generation, frag, n, &event) ==
          WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND);

    /* Published ids are a separate table: ten ids may be published even though
       there are only five concurrent reassembly slots. */
    struct wlfw_glink_replayer full;
    struct wlfw_peer full_peer = {0};
    wlfw_glink_replayer_init_strict(&full, CHANNEL, NODE, 0u);
    for (uint32_t i = 0; i < WLFW_GLINK_REPLAY_MAX_PUBLISHED_INTENTS; i++) {
        CHECK(wlfw_glink_replayer_publish_intent(&full, 100u + i, 64u) ==
              WLFW_GLINK_INTENT_OK);
    }
    CHECK(wlfw_glink_replayer_publish_intent(&full, 200u, 64u) ==
          WLFW_GLINK_INTENT_TABLE_FULL);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, CHANNEL,
                      100u + WLFW_GLINK_REPLAY_MAX_PUBLISHED_INTENTS - 1u,
                      frame, 0u, FRAME_BYTES, 0u, 0u);
    CHECK(wlfw_glink_feed(&full, &full_peer, full.generation, frag, n,
                          &event) == WLFW_GLINK_PACKET);
    CHECK(event == WLFW_FOUND && full_peer.port == 7u);
    return 0;
}
int main(void)
{
    int ret;
    if ((ret = test_split_header_and_wrong_channel()) != 0) return ret;
    if ((ret = test_all_header_split_points()) != 0) return ret;
    if ((ret = test_duplicates_out_of_order_and_wrong_intent()) != 0) return ret;
    if ((ret = test_bounds_and_malformed_lengths()) != 0) return ret;
    if ((ret = test_interleaved_intents_do_not_concatenate()) != 0) return ret;
    if ((ret = test_reset_generation_and_reannounce()) != 0) return ret;
    if ((ret = test_only_valid_ipcrtr_updates_peer()) != 0) return ret;
    if ((ret = test_bad_continuation_clears_only_its_intent()) != 0) return ret;
    if ((ret = test_strict_intent_binding_and_capacity()) != 0) return ret;
    return 0;
}