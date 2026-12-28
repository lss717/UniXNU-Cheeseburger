#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Bounded H4 transport framing for the B1/B4 host path. */
#define HCI_H4_PKT_COMMAND 0x01u
#define HCI_H4_PKT_ACL     0x02u
#define HCI_H4_PKT_SCO     0x03u
#define HCI_H4_PKT_EVENT   0x04u
#define HCI_H4_PKT_ISO     0x05u
#define HCI_H4_MAX_PACKET  4096u

enum hci_h4_result {
    HCI_H4_ERR_INVALID_TYPE = -3,
    HCI_H4_ERR_TOO_LARGE = -2,
    HCI_H4_ERR_INVALID = -1,
    HCI_H4_NEED_MORE = 0,
    HCI_H4_PACKET = 1
};

struct hci_h4_parser {
    uint8_t buf[HCI_H4_MAX_PACKET];
    size_t header_end;
    size_t expected;
    size_t received;
    uint8_t type;
    int error;
};

static inline void hci_h4_reset(struct hci_h4_parser *parser)
{
    if (!parser)
        return;
    memset(parser, 0, sizeof(*parser));
}

static inline size_t hci_h4_header_end(uint8_t type)
{
    switch (type) {
    case HCI_H4_PKT_COMMAND: return 4u;
    case HCI_H4_PKT_ACL: return 5u;
    case HCI_H4_PKT_SCO: return 4u;
    case HCI_H4_PKT_EVENT: return 3u;
    case HCI_H4_PKT_ISO: return 5u;
    default: return 0u;
    }
}

static inline size_t hci_h4_payload_length(const uint8_t *buf, uint8_t type)
{
    switch (type) {
    case HCI_H4_PKT_COMMAND:
    case HCI_H4_PKT_SCO:
        return buf[3];
    case HCI_H4_PKT_EVENT:
        return buf[2];
    case HCI_H4_PKT_ACL:
    case HCI_H4_PKT_ISO:
        return (size_t)buf[3] | ((size_t)buf[4] << 8);
    default:
        return 0;
    }
}

static inline enum hci_h4_result
hci_h4_feed_byte(struct hci_h4_parser *parser, uint8_t byte,
                 const uint8_t **packet, size_t *packet_len)
{
    if (packet)
        *packet = NULL;
    if (packet_len)
        *packet_len = 0;
    if (!parser)
        return HCI_H4_ERR_INVALID;
    if (parser->error)
        return (enum hci_h4_result)parser->error;

    if (parser->received == 0u) {
        size_t header_end = hci_h4_header_end(byte);
        if (!header_end) {
            parser->error = HCI_H4_ERR_INVALID_TYPE;
            return HCI_H4_ERR_INVALID_TYPE;
        }
        parser->type = byte;
        parser->header_end = header_end;
        parser->expected = header_end;
        parser->buf[0] = byte;
        parser->received = 1u;
        return HCI_H4_NEED_MORE;
    }

    if (parser->received >= sizeof(parser->buf)) {
        parser->error = HCI_H4_ERR_TOO_LARGE;
        return HCI_H4_ERR_TOO_LARGE;
    }
    parser->buf[parser->received++] = byte;

    if (parser->received == parser->header_end &&
        parser->expected == parser->header_end) {
        size_t payload = hci_h4_payload_length(parser->buf, parser->type);
        size_t total = parser->header_end + payload;
        if (total > sizeof(parser->buf)) {
            parser->error = HCI_H4_ERR_TOO_LARGE;
            return HCI_H4_ERR_TOO_LARGE;
        }
        parser->expected = total;
    }

    if (parser->received == parser->expected) {
        size_t complete = parser->expected;
        if (packet)
            *packet = parser->buf;
        if (packet_len)
            *packet_len = complete;
        parser->header_end = 0u;
        parser->expected = 0u;
        parser->received = 0u;
        parser->type = 0u;
        return HCI_H4_PACKET;
    }
    return HCI_H4_NEED_MORE;
}

static inline size_t
hci_h4_encode_command(uint16_t opcode, const uint8_t *params, size_t params_len,
                      uint8_t *out, size_t capacity)
{
    if (!out || params_len > 255u || (params_len && !params) ||
        capacity < 4u + params_len)
        return 0;
    out[0] = HCI_H4_PKT_COMMAND;
    out[1] = (uint8_t)opcode;
    out[2] = (uint8_t)(opcode >> 8);
    out[3] = (uint8_t)params_len;
    if (params_len)
        memcpy(out + 4, params, params_len);
    return 4u + params_len;
}