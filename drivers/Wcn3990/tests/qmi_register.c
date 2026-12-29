/* Host-only IND_REGISTER closure. Reference vectors are fixed bytes derived
 * from the WLFW v01 TLV definitions and qmi_encdec wire order, not produced by
 * the encoder under test. No hardware, MSA allocation or network readiness. */
#include "../wlfw_qmi_register.h"

#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
#define CHANNEL 5u
#define NODE 3u
#define INTENT 1u
#define LOCAL_NODE 1u
#define LOCAL_PORT 0x1000u
#define FRAG_CAP 256u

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

static size_t make_fragment(uint8_t *out, uint32_t cmd, uint32_t intent,
                            const uint8_t *src, size_t offset,
                            uint32_t frag_size, uint32_t size_left)
{
    uint32_t pad = (WLFW_GLINK_FIFO_ALIGNMENT -
                    (frag_size & (WLFW_GLINK_FIFO_ALIGNMENT - 1u))) &
                   (WLFW_GLINK_FIFO_ALIGNMENT - 1u);
    size_t total = (size_t)WLFW_GLINK_RX_HEADER_BYTES + frag_size + pad;
    memset(out, 0, total);
    put16(out + 0, (uint16_t)cmd);
    put16(out + 2, CHANNEL);
    put32(out + 4, intent);
    put32(out + 8, frag_size);
    put32(out + 12, size_left);
    memcpy(out + WLFW_GLINK_RX_HEADER_BYTES, src + offset, frag_size);
    return total;
}

static void make_new_server(uint8_t frame[WLFW_IPCRTR_CONTROL_FRAME_BYTES],
                            uint32_t port)
{
    memset(frame, 0, WLFW_IPCRTR_CONTROL_FRAME_BYTES);
    put32(frame + 0, WLFW_IPCRTR_V1);
    put32(frame + 4, WLFW_IPCRTR_CTRL_NEW_SERVER);
    put32(frame + 8, 1u);
    put32(frame + 12, 0xffffu);
    put32(frame + 16, 0u);
    put32(frame + 20, WLFW_IPCRTR_CONTROL_BYTES);
    put32(frame + 24, 1u);
    put32(frame + 28, 0xffffu);
    put32(frame + 32, WLFW_IPCRTR_CTRL_NEW_SERVER);
    put32(frame + 36, 0x45u);
    put32(frame + 40, 0x0001u);
    put32(frame + 44, NODE);
    put32(frame + 48, port);
}

/* Independent reference: icnss default request, QMI txn 1, service 0x45,
 * msg 0x0020, TLVs 0x10/0x13/0x14/0x15/0x19 in wlan_firmware_service_v01
 * order. Layout: QMI 7-byte header + 26-byte TLV payload. */
static const uint8_t expected_qmi_request[] = {
    0x00, 0x01, 0x00, 0x20, 0x00, 0x1a, 0x00,
    0x10, 0x01, 0x00, 0x01,
    0x13, 0x01, 0x00, 0x01,
    0x14, 0x01, 0x00, 0x01,
    0x15, 0x04, 0x00, 0x4c, 0x45, 0x4e, 0x4b,
    0x19, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00
};

static const uint8_t expected_ipcrtr_request[] = {
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x20, 0x00, 0x1a, 0x00,
    0x10, 0x01, 0x00, 0x01,
    0x13, 0x01, 0x00, 0x01,
    0x14, 0x01, 0x00, 0x01,
    0x15, 0x04, 0x00, 0x4c, 0x45, 0x4e, 0x4b,
    0x19, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00
};

/* Independent reference: successful IND_REGISTER response (txn 1) with
 * mandatory result TLV 0x02 and optional fw_status TLV 0x10 = 0x1122334455667788. */
static const uint8_t success_ipcrtr[] = {
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    0x02, 0x01, 0x00, 0x20, 0x00, 0x12, 0x00,
    0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x10, 0x08, 0x00, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11
};

/* Independent reference: valid QMI result=failure/error=0x005e response. */
static const uint8_t rejected_ipcrtr[] = {
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    0x02, 0x01, 0x00, 0x20, 0x00, 0x07, 0x00,
    0x02, 0x04, 0x00, 0x01, 0x00, 0x5e, 0x00
};

/* Independent reference: FW_READY indication, not an IND_REGISTER response. */
static const uint8_t fw_ready_indication[] = {
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
    0x04, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00
};

static int make_new_server_event(struct wlfw_glink_replayer *glink,
                                 struct wlfw_peer *peer, uint32_t port,
                                 enum wlfw_event *event)
{
    uint8_t frame[WLFW_IPCRTR_CONTROL_FRAME_BYTES], frag[FRAG_CAP];
    size_t n;
    make_new_server(frame, port);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, INTENT,
                      frame, 0u, 16u,
                      WLFW_IPCRTR_CONTROL_FRAME_BYTES - 16u);
    CHECK(wlfw_glink_feed(glink, peer, glink->generation, frag, n,
                          event) == WLFW_GLINK_FRAGMENT);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, INTENT,
                      frame, 16u,
                      WLFW_IPCRTR_CONTROL_FRAME_BYTES - 16u, 0u);
    CHECK(wlfw_glink_feed(glink, peer, glink->generation, frag, n,
                          event) == WLFW_GLINK_PACKET);
    return 0;
}

static int prepare_active_registration(struct wlfw_glink_replayer *glink,
                                       struct wlfw_peer *peer,
                                       struct wlfw_qmi_register_state *qmi,
                                       uint8_t *request, size_t *request_len,
                                       uint64_t now, uint64_t timeout)
{
    enum wlfw_event event = WLFW_INVALID;
    wlfw_glink_replayer_init_strict(glink, CHANNEL, NODE, 0u);
    CHECK(wlfw_glink_replayer_publish_intent(
              glink, INTENT, WLFW_GLINK_REPLAY_MAX_PACKET) ==
          WLFW_GLINK_INTENT_OK);
    memset(peer, 0, sizeof(*peer));
    wlfw_qmi_register_init(qmi, LOCAL_NODE, LOCAL_PORT);
    wlfw_glink_replayer_set_packet_cb(
        glink, wlfw_qmi_register_glink_packet, qmi);

    CHECK(make_new_server_event(glink, peer, 7u, &event) == 0);
    CHECK(event == WLFW_FOUND && peer->announced);
    CHECK(wlfw_qmi_register_service_found(
              qmi, peer, glink->generation) == WLFW_QMI_OK);
    uint8_t precheck[128];
    size_t precheck_len = 0;
    CHECK(wlfw_qmi_register_start(qmi, now, timeout, precheck,
                                  sizeof(precheck), &precheck_len) ==
          WLFW_QMI_ERR_STATE);
    CHECK(wlfw_qmi_register_connect(qmi) == WLFW_QMI_OK);
    CHECK(wlfw_qmi_register_start(qmi, now, timeout, precheck,
                                  sizeof(precheck), &precheck_len) ==
          WLFW_QMI_ERR_STATE);
    CHECK(wlfw_qmi_register_power_on(qmi) == WLFW_QMI_OK);
    CHECK(wlfw_qmi_register_start(qmi, now, timeout, request, 256u,
                                  request_len) == WLFW_QMI_OK);
    return 0;
}

static int feed_complete_packet(struct wlfw_glink_replayer *glink,
                                struct wlfw_peer *peer,
                                const uint8_t *packet, size_t size,
                                enum wlfw_event *event)
{
    uint8_t frag[FRAG_CAP];
    size_t n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, INTENT,
                             packet, 0u, (uint32_t)size, 0u);
    return wlfw_glink_feed(glink, peer, glink->generation, frag, n, event);
}

static int test_ind_register_end_to_end(void)
{
    struct wlfw_glink_replayer glink;
    struct wlfw_peer peer;
    struct wlfw_qmi_register_state qmi;
    uint8_t request[256], frag[FRAG_CAP];
    size_t request_len = 0, n;
    enum wlfw_event event = WLFW_INVALID;

    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 1000u, 10000u) == 0);
    CHECK(request_len == sizeof(expected_ipcrtr_request));
    CHECK(memcmp(request, expected_ipcrtr_request, request_len) == 0);
    CHECK(memcmp(request + WLFW_IPCRTR_HEADER_BYTES,
                 expected_qmi_request, sizeof(expected_qmi_request)) == 0);
    CHECK(qmi.active && qmi.phase == WLFW_QMI_PHASE_REGISTER_SENT);
    CHECK(qmi.active_txn_id == 1u && qmi.active_msg_id == 0x0020u);

    /* Response is split inside the 7-byte QMI header: 32-byte IPCRTR header
       plus three QMI bytes in the first GLINK fragment. */
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA, INTENT,
                      success_ipcrtr, 0u, 35u,
                      (uint32_t)sizeof(success_ipcrtr) - 35u);
    CHECK(wlfw_glink_feed(&glink, &peer, glink.generation, frag, n,
                          &event) == WLFW_GLINK_FRAGMENT);
    CHECK(qmi.active && qmi.phase == WLFW_QMI_PHASE_REGISTER_SENT);
    n = make_fragment(frag, WLFW_GLINK_CMD_TX_DATA_CONT, INTENT,
                      success_ipcrtr, 35u,
                      (uint32_t)sizeof(success_ipcrtr) - 35u, 0u);
    CHECK(wlfw_glink_feed(&glink, &peer, glink.generation, frag, n,
                          &event) == WLFW_GLINK_PACKET);
    CHECK(event == WLFW_SKIP);
    CHECK(qmi.last_rx_result == WLFW_QMI_REGISTERED);
    CHECK(qmi.phase == WLFW_QMI_PHASE_REGISTERED && qmi.registered);
    CHECK(!qmi.active && qmi.last_qmi_result == WLFW_QMI_RESULT_SUCCESS);
    CHECK(qmi.last_qmi_error == 0u && qmi.has_fw_status);
    CHECK(qmi.fw_status == 0x1122334455667788ULL);

    /* Duplicate response after registration is not another success event. */
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_DUPLICATE_REPLY &&
          qmi.phase == WLFW_QMI_PHASE_REGISTERED && qmi.registered);

    /* FW_READY is an indication and cannot be mistaken for registration or
       network readiness. Registration state remains unchanged. */
    CHECK(feed_complete_packet(&glink, &peer, fw_ready_indication,
                               sizeof(fw_ready_indication), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_INDICATION);
    CHECK(qmi.ignored_indications == 1u);
    CHECK(qmi.phase == WLFW_QMI_PHASE_REGISTERED && qmi.registered);
    return 0;
}

static int test_rejected_timeout_and_old_reply(void)
{
    struct wlfw_glink_replayer glink;
    struct wlfw_peer peer;
    struct wlfw_qmi_register_state qmi;
    uint8_t request[256], variant[sizeof(success_ipcrtr)];
    size_t request_len = 0;
    enum wlfw_event event = WLFW_INVALID;

    /* Valid QMI result failure is stored as a rejection, not a decode error. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 10u) == 0);
    CHECK(feed_complete_packet(&glink, &peer, rejected_ipcrtr,
                               sizeof(rejected_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_REJECTED);
    CHECK(qmi.phase == WLFW_QMI_PHASE_REJECTED && !qmi.registered);
    CHECK(qmi.last_qmi_result == WLFW_QMI_RESULT_FAILURE);
    CHECK(qmi.last_qmi_error == 0x005eu);

    /* Logical timeout is explicit and a later response is late, not success. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 100u, 50u) == 0);
    CHECK(wlfw_qmi_register_tick(&qmi, 149u) == WLFW_QMI_OK);
    CHECK(wlfw_qmi_register_tick(&qmi, 150u) == WLFW_QMI_TIMED_OUT);
    CHECK(qmi.phase == WLFW_QMI_PHASE_TIMED_OUT && !qmi.active &&
          !qmi.registered);
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_LATE_REPLY);
    CHECK(qmi.phase == WLFW_QMI_PHASE_TIMED_OUT && !qmi.registered);

    /* A response with the wrong transaction id cannot complete the active
       transaction, but the later matching response still can. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 100u) == 0);
    memcpy(variant, success_ipcrtr, sizeof(variant));
    variant[33] = 0x02u;
    variant[34] = 0x00u;
    CHECK(feed_complete_packet(&glink, &peer, variant, sizeof(variant),
                               &event) == WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_TXN_MISMATCH);
    CHECK(qmi.active && qmi.phase == WLFW_QMI_PHASE_REGISTER_SENT &&
          !qmi.registered);
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_REGISTERED && qmi.registered);
    return 0;
}

static int test_endpoint_msgid_length_and_tlv_validation(void)
{
    struct wlfw_glink_replayer glink;
    struct wlfw_peer peer;
    struct wlfw_qmi_register_state qmi;
    uint8_t request[256], variant[sizeof(success_ipcrtr)];
    size_t request_len = 0;
    enum wlfw_event event = WLFW_INVALID;

    /* Wrong source endpoint is rejected without poisoning the active txn. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 100u) == 0);
    memcpy(variant, success_ipcrtr, sizeof(variant));
    put32(variant + 12, 8u);
    CHECK(feed_complete_packet(&glink, &peer, variant, sizeof(variant),
                               &event) == WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_WRONG_ENDPOINT);
    CHECK(qmi.active && !qmi.registered);
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_REGISTERED && qmi.registered);

    /* Wrong QMI message id is rejected and does not complete registration. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 100u) == 0);
    memcpy(variant, success_ipcrtr, sizeof(variant));
    put16(variant + 35, 0x0021u); /* QMI msg_id */
    CHECK(feed_complete_packet(&glink, &peer, variant, sizeof(variant),
                               &event) == WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_MSG_ID_MISMATCH);
    CHECK(qmi.active && !qmi.registered &&
          qmi.phase == WLFW_QMI_PHASE_REGISTER_SENT);
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_REGISTERED && qmi.registered);

    /* QMI msg_len inconsistent with the IPCRTR payload fails closed. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 100u) == 0);
    memcpy(variant, success_ipcrtr, sizeof(variant));
    put16(variant + 37, 0x0011u); /* QMI msg_len should be 18 */
    CHECK(feed_complete_packet(&glink, &peer, variant, sizeof(variant),
                               &event) == WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_BAD_LENGTH);
    CHECK(qmi.phase == WLFW_QMI_PHASE_PROTOCOL_ERROR && !qmi.active &&
          !qmi.registered);

    /* Unknown mandatory TLV type (<0x10) is malformed. */
    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 100u) == 0);
    memcpy(variant, success_ipcrtr, sizeof(variant));
    variant[39] = 0x03u; /* result TLV type 0x02 -> unknown mandatory 0x03 */
    CHECK(feed_complete_packet(&glink, &peer, variant, sizeof(variant),
                               &event) == WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_BAD_TLV);
    CHECK(qmi.phase == WLFW_QMI_PHASE_PROTOCOL_ERROR && !qmi.active &&
          !qmi.registered);
    return 0;
}

static int test_remove_restart_and_stale_generation(void)
{
    struct wlfw_glink_replayer glink;
    struct wlfw_peer peer;
    struct wlfw_qmi_register_state qmi;
    uint8_t request[256], new_response[sizeof(success_ipcrtr)];
    size_t request_len = 0;
    enum wlfw_event event = WLFW_INVALID;
    uint32_t old_generation;

    CHECK(prepare_active_registration(&glink, &peer, &qmi, request,
                                      &request_len, 0u, 100u) == 0);
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_REGISTERED && qmi.registered);
    old_generation = glink.generation;

    CHECK(wlfw_qmi_register_service_removed(&qmi) == WLFW_QMI_OK);
    CHECK(qmi.phase == WLFW_QMI_PHASE_LOST && !qmi.registered &&
          !qmi.active && qmi.remote_node == 0u && qmi.remote_port == 0u);
    CHECK(feed_complete_packet(&glink, &peer, success_ipcrtr,
                               sizeof(success_ipcrtr), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_ERR_WRONG_ENDPOINT &&
          qmi.phase == WLFW_QMI_PHASE_LOST);

    /* Transport restart clears peer, generation, partials and published
       intents. Republish the simulated intent, then a new service announcement
       and a new registration transaction are required. */
    CHECK(wlfw_glink_replayer_reset(&glink, &peer) == WLFW_LOST);
    CHECK(glink.generation == old_generation + 1u);
    CHECK(wlfw_glink_replayer_publish_intent(
              &glink, INTENT, WLFW_GLINK_REPLAY_MAX_PACKET) ==
          WLFW_GLINK_INTENT_OK);
    CHECK(make_new_server_event(&glink, &peer, 8u, &event) == 0);
    CHECK(event == WLFW_FOUND && peer.port == 8u);
    CHECK(wlfw_qmi_register_service_found(
              &qmi, &peer, glink.generation) == WLFW_QMI_OK);
    CHECK(wlfw_qmi_register_connect(&qmi) == WLFW_QMI_OK);
    CHECK(wlfw_qmi_register_power_on(&qmi) == WLFW_QMI_OK);
    CHECK(wlfw_qmi_register_start(&qmi, 200u, 100u, request, 256u,
                                  &request_len) == WLFW_QMI_OK);
    CHECK(qmi.active_txn_id == 1u);

    /* A response tagged with the previous generation is stale. */
    CHECK(wlfw_qmi_register_ingest_ipcrtr_data(
              &qmi, old_generation, success_ipcrtr,
              sizeof(success_ipcrtr)) == WLFW_QMI_ERR_STALE_GENERATION);
    CHECK(qmi.active && !qmi.registered &&
          qmi.phase == WLFW_QMI_PHASE_REGISTER_SENT);

    /* The new endpoint/port response completes the new registration. */
    memcpy(new_response, success_ipcrtr, sizeof(new_response));
    put32(new_response + 12, 8u);
    CHECK(feed_complete_packet(&glink, &peer, new_response,
                               sizeof(new_response), &event) ==
          WLFW_GLINK_PACKET);
    CHECK(qmi.last_rx_result == WLFW_QMI_REGISTERED && qmi.registered);
    CHECK(qmi.phase == WLFW_QMI_PHASE_REGISTERED);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_ind_register_end_to_end()) != 0) return ret;
    if ((ret = test_rejected_timeout_and_old_reply()) != 0) return ret;
    if ((ret = test_endpoint_msgid_length_and_tlv_validation()) != 0) return ret;
    if ((ret = test_remove_restart_and_stale_generation()) != 0) return ret;
    return 0;
}