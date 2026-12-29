#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hci_h4.h"
#include "uartdm_backend.h"

/* Independent host-side B1/B4 read of HCI Read Local Version (opcode 0x1001).
 * The command is H4 command packet 01 01 10 00. A matching Command Complete
 * event has event code 0x0e, num_hci_command_packets=1, matching opcode and nine
 * return bytes. Other events and other opcodes are observed but cannot complete
 * this transaction. No hardware address or runtime state is touched here. */
#define HCI_OP_READ_LOCAL_VERSION 0x1001u
#define HCI_EV_COMMAND_COMPLETE 0x0eu
#define HCI_EV_COMMAND_STATUS 0x0fu
#define HCI_READ_LOCAL_VERSION_RETURN_BYTES 9u

struct hci_version_info {
    uint8_t status;
    uint8_t hci_version;
    uint16_t hci_revision;
    uint8_t lmp_version;
    uint16_t manufacturer;
    uint16_t lmp_subversion;
};

struct hci_version_policy {
    uint16_t manufacturer;
    uint8_t min_hci_version;
    uint8_t min_lmp_version;
};

enum hci_version_phase {
    HCI_VERSION_PHASE_IDLE = 0,
    HCI_VERSION_PHASE_WAIT_CTS,
    HCI_VERSION_PHASE_WAIT_RESPONSE,
    HCI_VERSION_PHASE_COMPLETE,
    HCI_VERSION_PHASE_FAILED
};

enum hci_version_result {
    HCI_VERSION_ERR_INVALID = -11,
    HCI_VERSION_ERR_STATE = -10,
    HCI_VERSION_ERR_UART = -9,
    HCI_VERSION_ERR_CTS_TIMEOUT = -8,
    HCI_VERSION_ERR_RESPONSE_TIMEOUT = -7,
    HCI_VERSION_ERR_H4 = -6,
    HCI_VERSION_ERR_BAD_LENGTH = -5,
    HCI_VERSION_ERR_COMMAND_STATUS = -4,
    HCI_VERSION_ERR_STALE_CALLBACK = -3,
    HCI_VERSION_ERR_DISCONNECTED = -2,
    HCI_VERSION_ERR_UNKNOWN_VERSION = -1,
    HCI_VERSION_NEED_MORE = 0,
    HCI_VERSION_COMPLETE = 1,
    HCI_VERSION_ASYNC_EVENT = 2,
    HCI_VERSION_WRONG_OPCODE = 3
};

struct hci_version_request {
    const struct uartdm_transport *uart;
    enum hci_version_phase phase;
    uint32_t generation;
    uint32_t phase_started_ms;
    uint32_t cts_timeout_ms;
    uint32_t response_timeout_ms;
    uint8_t tx[HCI_H4_MAX_PACKET];
    size_t tx_len;
    size_t tx_off;
    struct hci_h4_parser h4;
    struct hci_version_info info;
    unsigned async_events;
    unsigned wrong_opcode_events;
    int error;
};

static inline uint16_t hci_version_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline int hci_version_request_start(
    struct hci_version_request *request,
    const struct uartdm_transport *uart, uint32_t generation,
    uint32_t now_ms, uint32_t cts_timeout_ms, uint32_t response_timeout_ms)
{
    if (!request || !uartdm_valid(uart) || !generation || !cts_timeout_ms ||
        !response_timeout_ms)
        return HCI_VERSION_ERR_INVALID;
    memset(request, 0, sizeof(*request));
    request->uart = uart;
    request->generation = generation;
    request->cts_timeout_ms = cts_timeout_ms;
    request->response_timeout_ms = response_timeout_ms;
    request->tx_len = hci_h4_encode_command(
        HCI_OP_READ_LOCAL_VERSION, NULL, 0u, request->tx,
        sizeof(request->tx));
    if (request->tx_len != 4u)
        return HCI_VERSION_ERR_INVALID;
    hci_h4_reset(&request->h4);
    request->phase = HCI_VERSION_PHASE_WAIT_CTS;
    request->phase_started_ms = now_ms;
    return HCI_VERSION_NEED_MORE;
}

static inline int hci_version_request_fail(struct hci_version_request *request,
                                           int error)
{
    request->phase = HCI_VERSION_PHASE_FAILED;
    request->error = error;
    return error;
}

static inline int hci_version_request_disconnect(
    struct hci_version_request *request);

static inline int hci_version_request_poll(
    struct hci_version_request *request, uint32_t now_ms)
{
    if (!request)
        return HCI_VERSION_ERR_INVALID;
    if (request->phase == HCI_VERSION_PHASE_COMPLETE)
        return HCI_VERSION_COMPLETE;
    if (request->phase == HCI_VERSION_PHASE_FAILED)
        return request->error;

    if (request->phase == HCI_VERSION_PHASE_WAIT_CTS) {
        /* Deadline is checked before CTS or write: no command byte may be
         * emitted at/after the CTS deadline. */
        if ((uint32_t)(now_ms - request->phase_started_ms) >=
            request->cts_timeout_ms)
            return hci_version_request_fail(
                request, HCI_VERSION_ERR_CTS_TIMEOUT);

        enum uartdm_cts_state cts = uartdm_cts_state(request->uart);
        if (cts == UARTDM_CTS_ERROR)
            return hci_version_request_fail(request, HCI_VERSION_ERR_UART);
        if (cts == UARTDM_CTS_DISCONNECTED)
            return hci_version_request_disconnect(request);

        if (cts == UARTDM_CTS_ASSERTED) {
            if (request->tx_off > request->tx_len)
                return hci_version_request_fail(
                    request, HCI_VERSION_ERR_UART);
            if (request->tx_off == request->tx_len) {
                request->phase = HCI_VERSION_PHASE_WAIT_RESPONSE;
                request->phase_started_ms = now_ms;
                return HCI_VERSION_NEED_MORE;
            }
            const size_t pending = request->tx_len - request->tx_off;
            size_t written = 0;
            enum uartdm_result rc = uartdm_write(
                request->uart, request->tx + request->tx_off,
                pending, &written);
            if (written > pending)
                return hci_version_request_fail(request,
                                                HCI_VERSION_ERR_UART);
            request->tx_off += written;
            if (rc == UARTDM_OK || rc == UARTDM_WOULD_BLOCK) {
                if (request->tx_off == request->tx_len) {
                    request->phase = HCI_VERSION_PHASE_WAIT_RESPONSE;
                    request->phase_started_ms = now_ms;
                }
                return HCI_VERSION_NEED_MORE;
            }
            if (rc == UARTDM_DISCONNECTED)
                return hci_version_request_disconnect(request);
            return hci_version_request_fail(request, HCI_VERSION_ERR_UART);
        }
        return HCI_VERSION_NEED_MORE;
    }

    if (request->phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
        (uint32_t)(now_ms - request->phase_started_ms) >=
            request->response_timeout_ms)
        return hci_version_request_fail(
            request, HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    return HCI_VERSION_NEED_MORE;
}

/* Receive path for a real byte-stream owner.  *consumed reports exactly how
 * many prefix bytes belong to this parser so the caller can pass the remaining
 * suffix to the normal HCI stack/next consumer.  A successful version event
 * stops at its own last byte; a trailing full frame or partial frame is not
 * consumed.  Timeout is checked before any byte is fed, so bytes arriving at
 * or after the deadline cannot complete the request and leave consumed=0. */
static inline int hci_version_request_rx_consumed(
    struct hci_version_request *request, uint32_t callback_generation,
    const uint8_t *data, size_t size, uint32_t now_ms, size_t *consumed)
{
    if (consumed)
        *consumed = 0u;
    if (!request || !data)
        return HCI_VERSION_ERR_INVALID;
    if (callback_generation != request->generation)
        return HCI_VERSION_ERR_STALE_CALLBACK;
    if (request->phase == HCI_VERSION_PHASE_COMPLETE)
        return HCI_VERSION_COMPLETE;
    if (request->phase == HCI_VERSION_PHASE_FAILED)
        return request->error;
    if (request->phase != HCI_VERSION_PHASE_WAIT_RESPONSE)
        return HCI_VERSION_ERR_STATE;
    if ((uint32_t)(now_ms - request->phase_started_ms) >=
        request->response_timeout_ms)
        return hci_version_request_fail(
            request, HCI_VERSION_ERR_RESPONSE_TIMEOUT);

    int observation = HCI_VERSION_NEED_MORE;
    for (size_t i = 0; i < size; i++) {
        const uint8_t *packet = NULL;
        size_t packet_len = 0;
        if (consumed)
            *consumed = i + 1u;
        enum hci_h4_result h4 = hci_h4_feed_byte(
            &request->h4, data[i], &packet, &packet_len);
        if (h4 == HCI_H4_NEED_MORE)
            continue;
        if (h4 != HCI_H4_PACKET)
            return hci_version_request_fail(request, HCI_VERSION_ERR_H4);
        if (packet_len < 3u || packet[0] != HCI_H4_PKT_EVENT) {
            request->async_events++;
            observation = HCI_VERSION_ASYNC_EVENT;
            continue;
        }
        uint8_t event = packet[1];
        uint8_t param_len = packet[2];
        if (event != HCI_EV_COMMAND_COMPLETE) {
            request->async_events++;
            observation = HCI_VERSION_ASYNC_EVENT;
            continue;
        }
        if (param_len < 3u || packet_len != (size_t)param_len + 3u)
            return hci_version_request_fail(
                request, HCI_VERSION_ERR_BAD_LENGTH);
        uint16_t opcode = hci_version_le16(packet + 4);
        if (opcode != HCI_OP_READ_LOCAL_VERSION) {
            request->wrong_opcode_events++;
            observation = HCI_VERSION_WRONG_OPCODE;
            continue;
        }
        if (param_len != 3u + HCI_READ_LOCAL_VERSION_RETURN_BYTES)
            return hci_version_request_fail(
                request, HCI_VERSION_ERR_BAD_LENGTH);

        request->info.status = packet[6];
        if (request->info.status != 0u)
            return hci_version_request_fail(
                request, HCI_VERSION_ERR_COMMAND_STATUS);
        request->info.hci_version = packet[7];
        request->info.hci_revision = hci_version_le16(packet + 8);
        request->info.lmp_version = packet[10];
        request->info.manufacturer = hci_version_le16(packet + 11);
        request->info.lmp_subversion = hci_version_le16(packet + 13);
        request->phase = HCI_VERSION_PHASE_COMPLETE;
        request->error = 0;
        return HCI_VERSION_COMPLETE;
    }
    return observation;
}

/* Legacy single-packet convenience wrapper.  It fails closed if this call had
 * to discard a suffix after a completed event; real batch receivers must use
 * hci_version_request_rx_consumed() and forward the unconsumed suffix. */
static inline int hci_version_request_rx(
    struct hci_version_request *request, uint32_t callback_generation,
    const uint8_t *data, size_t size, uint32_t now_ms)
{
    if (!request)
        return HCI_VERSION_ERR_INVALID;
    const int already_complete =
        request->phase == HCI_VERSION_PHASE_COMPLETE;
    size_t consumed = 0u;
    const int result = hci_version_request_rx_consumed(
        request, callback_generation, data, size, now_ms, &consumed);
    if (result == HCI_VERSION_COMPLETE && !already_complete &&
        consumed != size)
        return hci_version_request_fail(request, HCI_VERSION_ERR_STATE);
    return result;
}
static inline int hci_version_request_disconnect(
    struct hci_version_request *request)
{
    if (!request)
        return HCI_VERSION_ERR_INVALID;
    request->generation++;
    if (!request->generation)
        request->generation = 1u;
    hci_h4_reset(&request->h4);
    return hci_version_request_fail(
        request, HCI_VERSION_ERR_DISCONNECTED);
}

/* Version selection is deliberately a policy check, not an inferred WCN3990
 * firmware claim. Zero/unknown versions and non-matching manufacturers fail
 * closed; a real B4/B5 caller must supply the board's reviewed policy. */
static inline int hci_version_is_supported(
    const struct hci_version_info *info, const struct hci_version_policy *policy)
{
    if (!info || !policy || !policy->manufacturer)
        return 0;
    if (info->manufacturer != policy->manufacturer)
        return 0;
    if (!info->hci_version || !info->lmp_version)
        return 0;
    if (info->hci_version < policy->min_hci_version ||
        info->lmp_version < policy->min_lmp_version)
        return 0;
    return 1;
}