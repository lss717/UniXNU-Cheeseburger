#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hci_h4.h"
#include "hci_version.h"

/* Host-side B1/B4 identification of a Qualcomm WCN3990 Bluetooth controller.
 *
 * The standard HCI Read Local Version (0x1001, see hci_version.h) only gives
 * the HCI/LMP version and manufacturer; it cannot choose a QCA patch.  The
 * WCN3990 answers the vendor EDL command 0xFC00/0x19 with a vendor event
 * 0xFF whose payload is EDL_CMD_REQ_RES_EVT(0x00), EDL_APP_VER_RES_EVT(0x02)
 * and a 12-byte qca_btsoc_version:
 *   le32 product_id, le16 patch_ver, le16 rom_ver, le32 soc_id
 * This mirrors mainline btqca.c qca_read_soc_version()/struct qca_btsoc_version
 * (local reference copy img/b0-bt-analysis/btqca.c).  No hardware is touched
 * here. */

#define HCI_OP_QCA_EDL_PATCH 0xFC00u
#define HCI_EV_VENDOR 0xFFu
#define QCA_EDL_PATCH_VER_REQ 0x19u
#define QCA_EDL_CMD_REQ_RES_EVT 0x00u
#define QCA_EDL_APP_VER_RES_EVT 0x02u
#define QCA_WCN3990_VERSION_EVENT_PARAM_BYTES 14u
#define QCA_WCN3990_VERSION_PAYLOAD_BYTES 12u
#define QCA_TLV_HEADER_BYTES 4u
#define QCA_TLV_PATCH_HEADER_BYTES 24u
#define QCA_TLV_PATCH_BYTES (QCA_TLV_HEADER_BYTES + QCA_TLV_PATCH_HEADER_BYTES)

struct qca_soc_version {
    uint32_t product_id;
    uint16_t patch_ver;
    uint16_t rom_ver;
    uint32_t soc_id;
};

struct qca_tlv_patch_info {
    uint32_t type_len;
    uint32_t total_size;
    uint32_t data_length;
    uint8_t format_version;
    uint8_t signature;
    uint8_t download_mode;
    uint8_t reserved1;
    uint16_t product_id;
    uint16_t rom_build;
    uint16_t patch_version;
    uint16_t reserved2;
    uint32_t entry;
};

enum qca_version_result {
    QCA_VERSION_ERR_INVALID = -11,
    QCA_VERSION_ERR_STATE = -10,
    QCA_VERSION_ERR_UART = -9,
    QCA_VERSION_ERR_CTS_TIMEOUT = -8,
    QCA_VERSION_ERR_RESPONSE_TIMEOUT = -7,
    QCA_VERSION_ERR_H4 = -6,
    QCA_VERSION_ERR_BAD_LENGTH = -5,
    QCA_VERSION_ERR_COMMAND_STATUS = -4,
    QCA_VERSION_ERR_STALE_CALLBACK = -3,
    QCA_VERSION_ERR_DISCONNECTED = -2,
    QCA_VERSION_ERR_UNKNOWN_VERSION = -1,
    QCA_VERSION_NEED_MORE = 0,
    QCA_VERSION_COMPLETE = 1,
    QCA_VERSION_ASYNC_EVENT = 2,
    QCA_VERSION_WRONG_RESPONSE = 3
};

struct qca_version_request {
    const struct uartdm_transport *uart;
    enum hci_version_phase phase;   /* same IDLE/WAIT_CTS/.../FAILED shape */
    uint32_t generation;
    uint32_t phase_started_ms;
    uint32_t cts_timeout_ms;
    uint32_t response_timeout_ms;
    uint8_t tx[HCI_H4_MAX_PACKET];
    size_t tx_len;
    size_t tx_off;
    struct hci_h4_parser h4;
    struct qca_soc_version version;
    unsigned async_events;
    unsigned wrong_response_events;
    int error;
};

static inline uint16_t qca_version_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t qca_version_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* WCN3990 rom_ver -> firmware suffix, from btqca.c qca_uart_setup():
 *   soc_ver = (soc_id << 16) | rom_ver
 *   rom_ver_index = ((soc_ver & 0x0f00) >> 4) | (soc_ver & 0x000f)
 * Only the low 16 bits (rom_ver) take part, so the doc name is derived from
 * that field alone. */
static inline uint8_t qca_wcn3990_rom_index(uint16_t rom_ver)
{
    return (uint8_t)(((rom_ver & 0x0F00u) >> 4) | (rom_ver & 0x000Fu));
}

static inline int qca_wcn3990_firmware_names(
    uint16_t rom_ver, char *patch, size_t patch_size,
    char *nvm, size_t nvm_size)
{
    if (!patch || !nvm || patch_size < 13u || nvm_size < 11u)
        return 0;
    uint8_t index = qca_wcn3990_rom_index(rom_ver);
    static const char hex[] = "0123456789abcdef";
    memcpy(patch, "crbtfw", 6u);
    patch[6] = hex[index >> 4];
    patch[7] = hex[index & 0x0Fu];
    memcpy(patch + 8, ".tlv", 4u);
    patch[12] = '\0';
    memcpy(nvm, "crnv", 4u);
    nvm[4] = hex[index >> 4];
    nvm[5] = hex[index & 0x0Fu];
    memcpy(nvm + 6, ".bin", 4u);
    nvm[10] = '\0';
    return 1;
}

/* Parse the 12-byte version payload (after product/soc fields? no: exactly as
 * the controller returns it) from a vendor event parameter block of 14
 * bytes: cresp, rtype, qca_btsoc_version.  Anything else is rejected. */
static inline int qca_parse_version_event(const uint8_t *payload, size_t size,
                                          struct qca_soc_version *out)
{
    if (!payload || !out || size != QCA_WCN3990_VERSION_EVENT_PARAM_BYTES)
        return QCA_VERSION_ERR_BAD_LENGTH;
    if (payload[0] != QCA_EDL_CMD_REQ_RES_EVT ||
        payload[1] != QCA_EDL_APP_VER_RES_EVT)
        return QCA_VERSION_ERR_COMMAND_STATUS;
    out->product_id = qca_version_le32(payload + 2);
    out->patch_ver = qca_version_le16(payload + 6);
    out->rom_ver = qca_version_le16(payload + 8);
    out->soc_id = qca_version_le32(payload + 10);
    if (out->soc_id == 0u || out->rom_ver == 0u)
        return QCA_VERSION_ERR_UNKNOWN_VERSION;
    return QCA_VERSION_COMPLETE;
}

/* Parse the QCA patch TLV header (type 1).  The first word is type_len with
 * the TLV type in the low byte and its byte length in the upper 24 bits; the
 * patch header is the 24 bytes that follow.  Validates that the declared
 * sizes are self-consistent and contained in the supplied buffer. */
static inline int qca_parse_tlv_patch(const uint8_t *data, size_t size,
                                      struct qca_tlv_patch_info *out)
{
    if (!data || !out || size < QCA_TLV_PATCH_BYTES)
        return QCA_VERSION_ERR_BAD_LENGTH;
    uint32_t type_len = qca_version_le32(data);
    if ((type_len & 0xFFu) != 1u)
        return QCA_VERSION_ERR_INVALID;
    uint32_t payload_bytes = type_len >> 8;
    if (payload_bytes < QCA_TLV_PATCH_HEADER_BYTES ||
        (size_t)payload_bytes + QCA_TLV_HEADER_BYTES > size)
        return QCA_VERSION_ERR_BAD_LENGTH;
    const uint8_t *p = data + QCA_TLV_HEADER_BYTES;
    uint32_t total_size = qca_version_le32(p);
    uint32_t data_length = qca_version_le32(p + 4);
    if (data_length > total_size ||
        total_size - data_length < QCA_TLV_PATCH_HEADER_BYTES ||
        total_size > payload_bytes)
        return QCA_VERSION_ERR_BAD_LENGTH;
    memset(out, 0, sizeof(*out));
    out->type_len = type_len;
    out->total_size = total_size;
    out->data_length = data_length;
    out->format_version = p[8];
    out->signature = p[9];
    out->download_mode = p[10];
    out->reserved1 = p[11];
    out->product_id = qca_version_le16(p + 12);
    out->rom_build = qca_version_le16(p + 14);
    out->patch_version = qca_version_le16(p + 16);
    out->reserved2 = qca_version_le16(p + 18);
    out->entry = qca_version_le32(p + 20);
    return QCA_VERSION_COMPLETE;
}

/* Board-reviewed mapping of a measured controller version to exactly one
 * offline-verified firmware pair.  Unknown/ambiguous versions are rejected;
 * suffix "largest wins" selection is intentionally not implemented. */
struct qca_bt_firmware_binding {
    uint32_t product_id;
    uint16_t rom_build;
    uint16_t patch_version;
    const char *patch_name;
    const char *nvm_name;
};

static inline int qca_binding_matches_version(
    const struct qca_soc_version *ver, const struct qca_bt_firmware_binding *binding)
{
    if (!ver || !binding || !binding->patch_name || !binding->nvm_name)
        return 0;
    if (ver->soc_id == 0u || ver->rom_ver == 0u)
        return 0;
    if (binding->product_id != ver->product_id)
        return 0;
    if (binding->rom_build != ver->rom_ver)
        return 0;
    char patch[16], nvm[16];
    if (!qca_wcn3990_firmware_names(ver->rom_ver, patch, sizeof(patch),
                                    nvm, sizeof(nvm)))
        return 0;
    if (strcmp(binding->patch_name, patch) != 0)
        return 0;
    if (strcmp(binding->nvm_name, nvm) != 0)
        return 0;
    return 1;
}

static inline int qca_select_binding(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *bindings, size_t count,
    size_t *selected)
{
    if (!ver || !bindings || !count || !selected)
        return 0;
    size_t match = 0;
    unsigned matches = 0;
    for (size_t i = 0; i < count; i++) {
        if (qca_binding_matches_version(ver, &bindings[i])) {
            match = i;
            matches++;
        }
    }
    if (matches != 1u)
        return 0;
    *selected = match;
    return 1;
}

/* Cross-check a parsed patch TLV against the selected binding and measured
 * version.  The TLV product_id is 16-bit while the version event carries 32. */
static inline int qca_binding_matches_tlv(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *binding,
    const struct qca_tlv_patch_info *tlv)
{
    if (!ver || !binding || !tlv)
        return 0;
    if (!qca_binding_matches_version(ver, binding))
        return 0;
    if (ver->product_id > 0xFFFFu)
        return 0;
    if ((uint32_t)tlv->product_id != ver->product_id)
        return 0;
    if (tlv->rom_build != binding->rom_build)
        return 0;
    if (tlv->patch_version != binding->patch_version)
        return 0;
    return 1;
}

static inline int qca_version_request_start(
    struct qca_version_request *request,
    const struct uartdm_transport *uart, uint32_t generation,
    uint32_t now_ms, uint32_t cts_timeout_ms, uint32_t response_timeout_ms)
{
    if (!request || !uartdm_valid(uart) || !generation || !cts_timeout_ms ||
        !response_timeout_ms)
        return QCA_VERSION_ERR_INVALID;
    memset(request, 0, sizeof(*request));
    request->uart = uart;
    request->generation = generation;
    request->cts_timeout_ms = cts_timeout_ms;
    request->response_timeout_ms = response_timeout_ms;
    const uint8_t param = QCA_EDL_PATCH_VER_REQ;
    request->tx_len = hci_h4_encode_command(
        HCI_OP_QCA_EDL_PATCH, &param, 1u, request->tx, sizeof(request->tx));
    if (request->tx_len != 5u)
        return QCA_VERSION_ERR_INVALID;
    hci_h4_reset(&request->h4);
    request->phase = HCI_VERSION_PHASE_WAIT_CTS;
    request->phase_started_ms = now_ms;
    return QCA_VERSION_NEED_MORE;
}

static inline int qca_version_request_fail(struct qca_version_request *request,
                                           int error)
{
    request->phase = HCI_VERSION_PHASE_FAILED;
    request->error = error;
    return error;
}

static inline int qca_version_request_poll(struct qca_version_request *request,
                                           uint32_t now_ms)
{
    if (!request)
        return QCA_VERSION_ERR_INVALID;
    if (request->phase == HCI_VERSION_PHASE_COMPLETE)
        return QCA_VERSION_COMPLETE;
    if (request->phase == HCI_VERSION_PHASE_FAILED)
        return request->error;

    if (request->phase == HCI_VERSION_PHASE_WAIT_CTS) {
        if (uartdm_cts_asserted(request->uart)) {
            size_t written = 0;
            enum uartdm_result rc = uartdm_write(
                request->uart, request->tx + request->tx_off,
                request->tx_len - request->tx_off, &written);
            if (rc == UARTDM_OK)
                request->tx_off += written;
            else if (rc != UARTDM_WOULD_BLOCK)
                return qca_version_request_fail(request, QCA_VERSION_ERR_UART);
            if (request->tx_off == request->tx_len) {
                request->phase = HCI_VERSION_PHASE_WAIT_RESPONSE;
                request->phase_started_ms = now_ms;
                return QCA_VERSION_NEED_MORE;
            }
        }
        if (now_ms - request->phase_started_ms >= request->cts_timeout_ms)
            return qca_version_request_fail(request, QCA_VERSION_ERR_CTS_TIMEOUT);
        return QCA_VERSION_NEED_MORE;
    }

    if (request->phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
        now_ms - request->phase_started_ms >= request->response_timeout_ms)
        return qca_version_request_fail(request, QCA_VERSION_ERR_RESPONSE_TIMEOUT);
    return QCA_VERSION_NEED_MORE;
}

static inline int qca_version_request_rx(
    struct qca_version_request *request, uint32_t callback_generation,
    const uint8_t *data, size_t size, uint32_t now_ms)
{
    if (!request || !data)
        return QCA_VERSION_ERR_INVALID;
    if (callback_generation != request->generation)
        return QCA_VERSION_ERR_STALE_CALLBACK;
    if (request->phase == HCI_VERSION_PHASE_COMPLETE)
        return QCA_VERSION_COMPLETE;
    if (request->phase == HCI_VERSION_PHASE_FAILED)
        return request->error;
    if (request->phase != HCI_VERSION_PHASE_WAIT_RESPONSE)
        return QCA_VERSION_ERR_STATE;

    int observation = QCA_VERSION_NEED_MORE;
    for (size_t i = 0; i < size; i++) {
        const uint8_t *packet = NULL;
        size_t packet_len = 0;
        enum hci_h4_result h4 = hci_h4_feed_byte(
            &request->h4, data[i], &packet, &packet_len);
        if (h4 == HCI_H4_NEED_MORE)
            continue;
        if (h4 != HCI_H4_PACKET)
            return qca_version_request_fail(request, QCA_VERSION_ERR_H4);
        if (packet_len < 3u || packet[0] != HCI_H4_PKT_EVENT) {
            request->async_events++;
            observation = QCA_VERSION_ASYNC_EVENT;
            continue;
        }
        uint8_t event = packet[1];
        uint8_t param_len = packet[2];
        if (packet_len != (size_t)param_len + 3u)
            return qca_version_request_fail(request, QCA_VERSION_ERR_BAD_LENGTH);
        if (event != HCI_EV_VENDOR) {
            request->async_events++;
            observation = QCA_VERSION_ASYNC_EVENT;
            continue;
        }
        if (param_len < 2u || packet[4] != QCA_EDL_APP_VER_RES_EVT) {
            request->wrong_response_events++;
            observation = QCA_VERSION_WRONG_RESPONSE;
            continue;
        }
        if (param_len != QCA_WCN3990_VERSION_EVENT_PARAM_BYTES)
            return qca_version_request_fail(request, QCA_VERSION_ERR_BAD_LENGTH);
        if (packet[3] != QCA_EDL_CMD_REQ_RES_EVT)
            return qca_version_request_fail(
                request, QCA_VERSION_ERR_COMMAND_STATUS);
        int parsed = qca_parse_version_event(
            packet + 3, param_len, &request->version);
        if (parsed != QCA_VERSION_COMPLETE)
            return qca_version_request_fail(request, parsed);
        request->phase = HCI_VERSION_PHASE_COMPLETE;
        request->error = 0;
        return QCA_VERSION_COMPLETE;
    }

    if (request->phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
        now_ms - request->phase_started_ms >= request->response_timeout_ms)
        return qca_version_request_fail(request, QCA_VERSION_ERR_RESPONSE_TIMEOUT);
    return observation;
}

static inline int qca_version_request_disconnect(
    struct qca_version_request *request)
{
    if (!request)
        return QCA_VERSION_ERR_INVALID;
    request->generation++;
    if (!request->generation)
        request->generation = 1u;
    hci_h4_reset(&request->h4);
    return qca_version_request_fail(request, QCA_VERSION_ERR_DISCONNECTED);
}
