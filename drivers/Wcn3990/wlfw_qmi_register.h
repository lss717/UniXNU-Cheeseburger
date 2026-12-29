#pragma once
#include <stddef.h>
#include <stdint.h>

#include "wlfw_glink_replay.h"

/* Host closure for the first WLFW v01 QMI transaction.
 *
 * References: LineageOS 18.1 9932c9e3
 *   drivers/soc/qcom/icnss.c:2136-2188
 *     server arrive -> qmi_connect_to_service -> hw power on -> IND_REGISTER,
 *     then MSA_MEM_INFO
 *   drivers/soc/qcom/icnss.c:1395-1456
 *     IND_REGISTER request fields, client id, default rejuvenate quirk
 *   drivers/soc/qcom/qmi_interface.c:900-1002,1596-1656
 *     QMI header, transaction id and response matching
 *   include/linux/qmi_encdec.h and lib/qmi_encdec.c
 *     7-byte packed header and little-endian TLV encoding
 *   drivers/soc/qcom/wlan_firmware_service_v01.h/.c
 *     WLFW_SERVICE_ID_V01=0x45, version=1, instance=0,
 *     QMI_WLFW_IND_REGISTER_REQ/RESP_V01=0x0020, TLVs and response fields
 *
 * This stops at registration completion. It deliberately does not build or
 * send MSA_MEM_INFO, does not handle FW_READY as registration success and has
 * no network readiness state.
 */
#define WLFW_QMI_SERVICE_ID              0x45u
#define WLFW_QMI_SERVICE_VERSION         0x01u
#define WLFW_QMI_SERVICE_INSTANCE        0x00u
#define WLFW_QMI_CLIENT_ID               0x4b4e454cu
#define WLFW_QMI_IND_REGISTER_MSG_ID     0x0020u
#define WLFW_QMI_FW_READY_IND_MSG_ID     0x0021u
#define WLFW_QMI_MSA_INFO_REQ_MSG_ID     0x002du
#define WLFW_QMI_CTL_REQUEST             0x00u
#define WLFW_QMI_CTL_RESPONSE            0x02u
#define WLFW_QMI_CTL_INDICATION          0x04u
#define WLFW_QMI_HEADER_BYTES            7u
#define WLFW_QMI_RESULT_SUCCESS          0u
#define WLFW_QMI_RESULT_FAILURE          1u
#define WLFW_QMI_TLV_RESULT              0x02u
#define WLFW_QMI_TLV_FW_STATUS           0x10u
#define WLFW_QMI_IND_REGISTER_PAYLOAD_BYTES 26u
#define WLFW_QMI_IND_REGISTER_MESSAGE_BYTES 33u
#define WLFW_IPCRTR_VERSION_V1           1u
#define WLFW_IPCRTR_TYPE_DATA            1u
#define WLFW_IPCRTR_HEADER_BYTES         32u

enum wlfw_qmi_phase {
    WLFW_QMI_PHASE_IDLE = 0,
    WLFW_QMI_PHASE_SERVICE_KNOWN,
    WLFW_QMI_PHASE_CONNECTED,
    WLFW_QMI_PHASE_POWERED,
    WLFW_QMI_PHASE_REGISTER_SENT,
    WLFW_QMI_PHASE_REGISTERED,
    WLFW_QMI_PHASE_REJECTED,
    WLFW_QMI_PHASE_TIMED_OUT,
    WLFW_QMI_PHASE_LOST,
    WLFW_QMI_PHASE_PROTOCOL_ERROR
};

enum wlfw_qmi_code {
    WLFW_QMI_ERR_INVALID = -20,
    WLFW_QMI_ERR_STATE = -19,
    WLFW_QMI_ERR_BUFFER = -18,
    WLFW_QMI_ERR_STALE_GENERATION = -17,
    WLFW_QMI_ERR_WRONG_ENDPOINT = -16,
    WLFW_QMI_ERR_BAD_IPCRTR = -15,
    WLFW_QMI_ERR_BAD_QMI = -14,
    WLFW_QMI_ERR_NOT_RESPONSE = -13,
    WLFW_QMI_ERR_NO_ACTIVE = -12,
    WLFW_QMI_ERR_LATE_REPLY = -11,
    WLFW_QMI_ERR_DUPLICATE_REPLY = -10,
    WLFW_QMI_ERR_TXN_MISMATCH = -9,
    WLFW_QMI_ERR_MSG_ID_MISMATCH = -8,
    WLFW_QMI_ERR_BAD_LENGTH = -7,
    WLFW_QMI_ERR_BAD_TLV = -6,
    WLFW_QMI_ERR_INDICATION = -5,
    WLFW_QMI_OK = 0,
    WLFW_QMI_REGISTERED = 1,
    WLFW_QMI_REJECTED = 2,
    WLFW_QMI_TIMED_OUT = 3,
    WLFW_QMI_INDICATION = 4
};

struct wlfw_ipcrtr_data_view {
    uint32_t src_node;
    uint32_t src_port;
    uint32_t dst_node;
    uint32_t dst_port;
    const uint8_t *payload;
    size_t payload_len;
};

struct wlfw_qmi_ind_register_response {
    uint16_t result;
    uint16_t error;
    int has_fw_status;
    uint64_t fw_status;
};

struct wlfw_qmi_register_state {
    uint32_t local_node;
    uint32_t local_port;
    uint32_t remote_node;
    uint32_t remote_port;
    uint32_t transport_generation;
    uint16_t next_txn_id;
    uint16_t active_txn_id;
    uint16_t active_msg_id;
    uint16_t last_qmi_result;
    uint16_t last_qmi_error;
    uint64_t deadline_tick;
    uint64_t fw_status;
    int active;
    int registered;
    int has_fw_status;
    uint32_t ignored_indications;
    int last_rx_result;
    enum wlfw_qmi_phase phase;
};

static inline void wlfw_qmi_put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

static inline void wlfw_qmi_put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static inline void wlfw_qmi_put64(uint8_t *p, uint64_t value)
{
    wlfw_qmi_put32(p, (uint32_t)value);
    wlfw_qmi_put32(p + 4, (uint32_t)(value >> 32));
}

static inline uint16_t wlfw_qmi_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint64_t wlfw_qmi_le64(const uint8_t *p)
{
    return (uint64_t)wlfw_le32(p) | ((uint64_t)wlfw_le32(p + 4) << 32);
}

/* Default icnss quirks enable FW rejuvenation. The request therefore includes
 * fw_ready(0x10), msa_ready(0x13), pin_connect(0x14), client_id(0x15) and
 * rejuvenate(0x19). request_mem/fw_init_done/etc. are not enabled here. */
static inline int
wlfw_qmi_encode_ind_register_request(uint16_t txn_id, uint8_t *out,
                                     size_t capacity, size_t *out_len)
{
    if (!out || !out_len || !txn_id ||
        capacity < WLFW_QMI_IND_REGISTER_MESSAGE_BYTES)
        return WLFW_QMI_ERR_BUFFER;
    out[0] = WLFW_QMI_CTL_REQUEST;
    wlfw_qmi_put16(out + 1, txn_id);
    wlfw_qmi_put16(out + 3, WLFW_QMI_IND_REGISTER_MSG_ID);
    wlfw_qmi_put16(out + 5, WLFW_QMI_IND_REGISTER_PAYLOAD_BYTES);
    size_t p = WLFW_QMI_HEADER_BYTES;
    out[p++] = 0x10; wlfw_qmi_put16(out + p, 1u); p += 2; out[p++] = 1u;
    out[p++] = 0x13; wlfw_qmi_put16(out + p, 1u); p += 2; out[p++] = 1u;
    out[p++] = 0x14; wlfw_qmi_put16(out + p, 1u); p += 2; out[p++] = 1u;
    out[p++] = 0x15; wlfw_qmi_put16(out + p, 4u); p += 2;
    wlfw_qmi_put32(out + p, WLFW_QMI_CLIENT_ID); p += 4;
    out[p++] = 0x19; wlfw_qmi_put16(out + p, 4u); p += 2;
    wlfw_qmi_put32(out + p, 1u); p += 4;
    *out_len = p;
    return WLFW_QMI_OK;
}

static inline int
wlfw_ipcrtr_encode_data(uint32_t src_node, uint32_t src_port,
                        uint32_t dst_node, uint32_t dst_port,
                        const uint8_t *payload, size_t payload_len,
                        uint8_t *out, size_t capacity, size_t *out_len)
{
    if (!payload || !out || !out_len || payload_len > UINT32_MAX ||
        capacity < WLFW_IPCRTR_HEADER_BYTES + payload_len)
        return WLFW_QMI_ERR_BUFFER;
    wlfw_qmi_put32(out + 0, WLFW_IPCRTR_VERSION_V1);
    wlfw_qmi_put32(out + 4, WLFW_IPCRTR_TYPE_DATA);
    wlfw_qmi_put32(out + 8, src_node);
    wlfw_qmi_put32(out + 12, src_port);
    wlfw_qmi_put32(out + 16, 0u);
    wlfw_qmi_put32(out + 20, (uint32_t)payload_len);
    wlfw_qmi_put32(out + 24, dst_node);
    wlfw_qmi_put32(out + 28, dst_port);
    memcpy(out + WLFW_IPCRTR_HEADER_BYTES, payload, payload_len);
    *out_len = WLFW_IPCRTR_HEADER_BYTES + payload_len;
    return WLFW_QMI_OK;
}

static inline int
wlfw_ipcrtr_parse_data(const uint8_t *packet, size_t size,
                       struct wlfw_ipcrtr_data_view *view)
{
    if (!packet || !view || size < WLFW_IPCRTR_HEADER_BYTES ||
        wlfw_le32(packet + 0) != WLFW_IPCRTR_VERSION_V1 ||
        wlfw_le32(packet + 4) != WLFW_IPCRTR_TYPE_DATA ||
        wlfw_le32(packet + 16) != 0u)
        return WLFW_QMI_ERR_BAD_IPCRTR;
    uint32_t payload_len = wlfw_le32(packet + 20);
    if ((size_t)payload_len != size - WLFW_IPCRTR_HEADER_BYTES)
        return WLFW_QMI_ERR_BAD_LENGTH;
    view->src_node = wlfw_le32(packet + 8);
    view->src_port = wlfw_le32(packet + 12);
    view->dst_node = wlfw_le32(packet + 24);
    view->dst_port = wlfw_le32(packet + 28);
    view->payload = packet + WLFW_IPCRTR_HEADER_BYTES;
    view->payload_len = payload_len;
    return WLFW_QMI_OK;
}

static inline int
wlfw_qmi_parse_ind_register_response_tlvs(
    const uint8_t *tlv, size_t len,
    struct wlfw_qmi_ind_register_response *response)
{
    if (!tlv || !response || !len)
        return WLFW_QMI_ERR_BAD_TLV;
    *response = (struct wlfw_qmi_ind_register_response){0};
    int seen_result = 0;
    size_t pos = 0;
    while (pos < len) {
        if (len - pos < 3u)
            return WLFW_QMI_ERR_BAD_TLV;
        uint8_t type = tlv[pos];
        uint16_t value_len = wlfw_qmi_le16(tlv + pos + 1);
        pos += 3u;
        if ((size_t)value_len > len - pos)
            return WLFW_QMI_ERR_BAD_TLV;
        const uint8_t *value = tlv + pos;
        if (type == WLFW_QMI_TLV_RESULT) {
            if (seen_result || value_len != 4u)
                return WLFW_QMI_ERR_BAD_TLV;
            response->result = wlfw_qmi_le16(value);
            response->error = wlfw_qmi_le16(value + 2);
            seen_result = 1;
        } else if (type == WLFW_QMI_TLV_FW_STATUS) {
            if (response->has_fw_status || value_len != 8u)
                return WLFW_QMI_ERR_BAD_TLV;
            response->has_fw_status = 1;
            response->fw_status = wlfw_qmi_le64(value);
        } else if (type < 0x10u) {
            return WLFW_QMI_ERR_BAD_TLV;
        }
        pos += value_len;
    }
    if (!seen_result)
        return WLFW_QMI_ERR_BAD_TLV;
    return WLFW_QMI_OK;
}

static inline void
wlfw_qmi_register_init(struct wlfw_qmi_register_state *state,
                       uint32_t local_node, uint32_t local_port)
{
    if (!state)
        return;
    *state = (struct wlfw_qmi_register_state){0};
    state->local_node = local_node;
    state->local_port = local_port;
}

static inline int
wlfw_qmi_register_service_found(struct wlfw_qmi_register_state *state,
                                const struct wlfw_peer *peer,
                                uint32_t transport_generation)
{
    if (!state || !peer || !peer->announced || !transport_generation ||
        peer->instance != WLFW_QMI_SERVICE_INSTANCE || !peer->node ||
        !peer->port)
        return WLFW_QMI_ERR_INVALID;
    state->remote_node = peer->node;
    state->remote_port = peer->port;
    state->transport_generation = transport_generation;
    state->next_txn_id = 0u;
    state->active = 0;
    state->registered = 0;
    state->active_txn_id = 0u;
    state->active_msg_id = 0u;
    state->last_qmi_result = 0u;
    state->last_qmi_error = 0u;
    state->deadline_tick = 0u;
    state->fw_status = 0u;
    state->has_fw_status = 0;
    state->last_rx_result = WLFW_QMI_OK;
    state->phase = WLFW_QMI_PHASE_SERVICE_KNOWN;
    return WLFW_QMI_OK;
}

static inline int
wlfw_qmi_register_connect(struct wlfw_qmi_register_state *state)
{
    if (!state || state->phase != WLFW_QMI_PHASE_SERVICE_KNOWN)
        return WLFW_QMI_ERR_STATE;
    state->phase = WLFW_QMI_PHASE_CONNECTED;
    return WLFW_QMI_OK;
}

static inline int
wlfw_qmi_register_power_on(struct wlfw_qmi_register_state *state)
{
    if (!state || state->phase != WLFW_QMI_PHASE_CONNECTED)
        return WLFW_QMI_ERR_STATE;
    state->phase = WLFW_QMI_PHASE_POWERED;
    return WLFW_QMI_OK;
}

static inline int
wlfw_qmi_register_start(struct wlfw_qmi_register_state *state,
                        uint64_t now_tick, uint64_t timeout_ticks,
                        uint8_t *ipcrtr_out, size_t capacity, size_t *out_len)
{
    if (!state || !ipcrtr_out || !out_len || !timeout_ticks ||
        state->phase != WLFW_QMI_PHASE_POWERED || state->active ||
        state->registered)
        return WLFW_QMI_ERR_STATE;

    uint8_t qmi[WLFW_QMI_IND_REGISTER_MESSAGE_BYTES];
    size_t qmi_len = 0;
    uint16_t txn_id = state->next_txn_id;
    if (!txn_id)
        txn_id = 1u;
    int rc = wlfw_qmi_encode_ind_register_request(
        txn_id, qmi, sizeof(qmi), &qmi_len);
    if (rc != WLFW_QMI_OK)
        return rc;
    rc = wlfw_ipcrtr_encode_data(
        state->local_node, state->local_port, state->remote_node,
        state->remote_port, qmi, qmi_len, ipcrtr_out, capacity, out_len);
    if (rc != WLFW_QMI_OK)
        return rc;

    state->next_txn_id = (uint16_t)(txn_id + 1u);
    state->active = 1;
    state->active_txn_id = txn_id;
    state->active_msg_id = WLFW_QMI_IND_REGISTER_MSG_ID;
    state->last_qmi_result = 0u;
    state->last_qmi_error = 0u;
    state->has_fw_status = 0;
    state->fw_status = 0u;
    state->last_rx_result = WLFW_QMI_OK;
    if (now_tick > UINT64_MAX - timeout_ticks)
        state->deadline_tick = UINT64_MAX;
    else
        state->deadline_tick = now_tick + timeout_ticks;
    state->phase = WLFW_QMI_PHASE_REGISTER_SENT;
    return WLFW_QMI_OK;
}

static inline int
wlfw_qmi_register_tick(struct wlfw_qmi_register_state *state,
                       uint64_t now_tick)
{
    if (!state)
        return WLFW_QMI_ERR_INVALID;
    if (state->active && state->phase == WLFW_QMI_PHASE_REGISTER_SENT &&
        now_tick >= state->deadline_tick) {
        state->active = 0;
        state->registered = 0;
        state->phase = WLFW_QMI_PHASE_TIMED_OUT;
        return WLFW_QMI_TIMED_OUT;
    }
    return WLFW_QMI_OK;
}

static inline int
wlfw_qmi_register_rx_result(struct wlfw_qmi_register_state *state, int result)
{
    if (state)
        state->last_rx_result = result;
    return result;
}

static inline int
wlfw_qmi_register_ingest_ipcrtr_data(
    struct wlfw_qmi_register_state *state, uint32_t ingress_generation,
    const uint8_t *packet, size_t size)
{
    if (!state || !packet)
        return WLFW_QMI_ERR_INVALID;
    if (!state->transport_generation ||
        ingress_generation != state->transport_generation)
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_STALE_GENERATION);

    struct wlfw_ipcrtr_data_view view;
    int rc = wlfw_ipcrtr_parse_data(packet, size, &view);
    if (rc != WLFW_QMI_OK)
        return wlfw_qmi_register_rx_result(state, rc);
    if (view.src_node != state->remote_node ||
        view.src_port != state->remote_port ||
        view.dst_node != state->local_node ||
        view.dst_port != state->local_port)
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_WRONG_ENDPOINT);
    if (view.payload_len < WLFW_QMI_HEADER_BYTES)
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_BAD_LENGTH);

    const uint8_t *qmi = view.payload;
    uint8_t control_flag = qmi[0];
    uint16_t txn_id = wlfw_qmi_le16(qmi + 1);
    uint16_t msg_id = wlfw_qmi_le16(qmi + 3);
    uint16_t msg_len = wlfw_qmi_le16(qmi + 5);

    if (control_flag == WLFW_QMI_CTL_INDICATION) {
        state->ignored_indications++;
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_INDICATION);
    }
    if (control_flag != WLFW_QMI_CTL_RESPONSE)
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_NOT_RESPONSE);
    if (msg_id != WLFW_QMI_IND_REGISTER_MSG_ID) {
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_MSG_ID_MISMATCH);
    }
    if (!state->active) {
        if (state->phase == WLFW_QMI_PHASE_TIMED_OUT)
            return wlfw_qmi_register_rx_result(
                state, WLFW_QMI_ERR_LATE_REPLY);
        if (state->phase == WLFW_QMI_PHASE_REGISTERED)
            return wlfw_qmi_register_rx_result(
                state, WLFW_QMI_ERR_DUPLICATE_REPLY);
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_NO_ACTIVE);
    }
    if (txn_id != state->active_txn_id)
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_TXN_MISMATCH);

    if ((size_t)msg_len != view.payload_len - WLFW_QMI_HEADER_BYTES) {
        state->active = 0;
        state->registered = 0;
        state->phase = WLFW_QMI_PHASE_PROTOCOL_ERROR;
        return wlfw_qmi_register_rx_result(
            state, WLFW_QMI_ERR_BAD_LENGTH);
    }

    struct wlfw_qmi_ind_register_response response;
    rc = wlfw_qmi_parse_ind_register_response_tlvs(
        qmi + WLFW_QMI_HEADER_BYTES, msg_len, &response);
    if (rc != WLFW_QMI_OK) {
        state->active = 0;
        state->registered = 0;
        state->phase = WLFW_QMI_PHASE_PROTOCOL_ERROR;
        return wlfw_qmi_register_rx_result(state, rc);
    }

    state->active = 0;
    state->last_qmi_result = response.result;
    state->last_qmi_error = response.error;
    state->has_fw_status = response.has_fw_status;
    state->fw_status = response.fw_status;
    if (response.result != WLFW_QMI_RESULT_SUCCESS) {
        state->registered = 0;
        state->phase = WLFW_QMI_PHASE_REJECTED;
        return wlfw_qmi_register_rx_result(state, WLFW_QMI_REJECTED);
    }
    state->registered = 1;
    state->phase = WLFW_QMI_PHASE_REGISTERED;
    return wlfw_qmi_register_rx_result(state, WLFW_QMI_REGISTERED);
}

/* Explicit removal of the QMI service. Reconnect requires a new service
 * announcement and a new QMI transaction; old replies cannot complete it. */
static inline int
wlfw_qmi_register_service_removed(struct wlfw_qmi_register_state *state)
{
    if (!state)
        return WLFW_QMI_ERR_INVALID;
    state->active = 0;
    state->registered = 0;
    state->remote_node = 0u;
    state->remote_port = 0u;
    state->phase = WLFW_QMI_PHASE_LOST;
    return WLFW_QMI_OK;
}

/* Packet-sink adapter for wlfw_glink_replayer_set_packet_cb(). Control packets
 * remain owned by the existing discovery observer; only IPCRTR DATA is offered
 * to the QMI state. */
static inline void
wlfw_qmi_register_glink_packet(void *context, uint32_t generation,
                               const uint8_t *packet, size_t size)
{
    struct wlfw_qmi_register_state *state =
        (struct wlfw_qmi_register_state *)context;
    if (!state || !packet || size < 8u ||
        wlfw_le32(packet + 0) != WLFW_IPCRTR_VERSION_V1 ||
        wlfw_le32(packet + 4) != WLFW_IPCRTR_TYPE_DATA)
        return;
    (void)wlfw_qmi_register_ingest_ipcrtr_data(
        state, generation, packet, size);
}