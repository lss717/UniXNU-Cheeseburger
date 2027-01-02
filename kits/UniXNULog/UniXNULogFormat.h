#ifndef UNIXNU_LOG_FORMAT_H
#define UNIXNU_LOG_FORMAT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Live USB CDC ACM framing.  The device keeps only a bounded memory ring;
 * this format does not define a persistent storage window. */
#define UNIXNU_LOG_USB_VERSION 1u
#define UNIXNU_LOG_USB_HEADER_BYTES 32u
#define UNIXNU_LOG_USB_MAX_PAYLOAD 1984u
#define UNIXNU_LOG_USB_MAX_FRAME (UNIXNU_LOG_USB_HEADER_BYTES + UNIXNU_LOG_USB_MAX_PAYLOAD)
#define UNIXNU_LOG_USB_MAGIC "UXNL"

enum {
    UNIXNU_LOG_FLAG_INCREMENTAL = 1u << 0,
    UNIXNU_LOG_FLAG_FULL = 1u << 1,
    UNIXNU_LOG_FLAG_PANIC = 1u << 2,
    UNIXNU_LOG_FLAG_GAP = 1u << 3,
};

enum {
    UNIXNU_LOG_USB_TYPE_LOG = 1,
    UNIXNU_LOG_USB_TYPE_MARKER = 2,
    UNIXNU_LOG_USB_TYPE_STATUS = 3,
    UNIXNU_LOG_USB_TYPE_DEBUG_CAL = 4,
    UNIXNU_LOG_USB_TYPE_RPM_BUNDLE = 5,
    UNIXNU_LOG_USB_TYPE_RPM_TAIL_DIAG = 6,
};

enum {
    UNIXNU_LOG_SINK_USB = 1u << 1,
};

#if defined(__GNUC__) || defined(__clang__)
#define UNIXNU_LOG_PACKED __attribute__((packed))
#else
#pragma pack(push, 1)
#define UNIXNU_LOG_PACKED
#endif

/* Fixed 32-byte USB CDC frame header.  The payload CRC is CRC-16/CCITT-FALSE
 * so it fits the u16 field. */
struct UniXNULogUsbHeader {
    uint8_t magic[4];
    uint16_t version;
    uint16_t header_size;
    uint16_t type;
    uint16_t flags;
    uint32_t boot_id;
    uint32_t sequence;
    uint32_t dropped_bytes;
    uint16_t payload_length;
    uint16_t payload_crc16;
    uint8_t reserved[4];
} UNIXNU_LOG_PACKED;

#if defined(__GNUC__) || defined(__clang__)
#undef UNIXNU_LOG_PACKED
#else
#pragma pack(pop)
#undef UNIXNU_LOG_PACKED
#endif

#if defined(__cplusplus)
static_assert(sizeof(UniXNULogUsbHeader) == UNIXNU_LOG_USB_HEADER_BYTES,
              "UXNL1 header must be 32 bytes");
extern "C" {
#endif

static inline uint16_t unixnu_get_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t unixnu_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void unixnu_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void unixnu_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint16_t unixnu_log_crc16(const uint8_t *data, size_t length)
{
    uint16_t crc = 0xffffu;
    for (size_t i = 0; i < length; ++i) {
        crc ^= (uint16_t)data[i] << 8;
        for (unsigned bit = 0; bit < 8; ++bit) {
            const uint16_t shifted = (uint16_t)(crc << 1);
            crc = (crc & 0x8000u) != 0 ? (uint16_t)(shifted ^ 0x1021u) : shifted;
        }
    }
    return crc;
}

static inline size_t unixnu_log_encode_usb(uint8_t *out, size_t capacity,
    uint16_t type, uint16_t flags, uint32_t boot_id, uint32_t sequence,
    uint32_t dropped_bytes, const void *payload, size_t payload_length)
{
    if (out == NULL || capacity < UNIXNU_LOG_USB_HEADER_BYTES ||
        payload_length > UNIXNU_LOG_USB_MAX_PAYLOAD ||
        (payload_length != 0 && payload == NULL) ||
        capacity < UNIXNU_LOG_USB_HEADER_BYTES + payload_length) {
        return 0;
    }
    memset(out, 0, UNIXNU_LOG_USB_HEADER_BYTES);
    memcpy(out, UNIXNU_LOG_USB_MAGIC, 4);
    unixnu_put_le16(out + 4, UNIXNU_LOG_USB_VERSION);
    unixnu_put_le16(out + 6, UNIXNU_LOG_USB_HEADER_BYTES);
    unixnu_put_le16(out + 8, type);
    unixnu_put_le16(out + 10, flags);
    unixnu_put_le32(out + 12, boot_id);
    unixnu_put_le32(out + 16, sequence);
    unixnu_put_le32(out + 20, dropped_bytes);
    unixnu_put_le16(out + 24, (uint16_t)payload_length);
    if (payload_length != 0) {
        memcpy(out + UNIXNU_LOG_USB_HEADER_BYTES, payload, payload_length);
    }
    unixnu_put_le16(out + 26,
        unixnu_log_crc16(out + UNIXNU_LOG_USB_HEADER_BYTES, payload_length));
    return UNIXNU_LOG_USB_HEADER_BYTES + payload_length;
}

static inline int unixnu_log_decode_usb(const uint8_t *frame, size_t available,
    struct UniXNULogUsbHeader *header_out, const uint8_t **payload)
{
    uint16_t payload_length;
    if (frame == NULL || available < UNIXNU_LOG_USB_HEADER_BYTES ||
        memcmp(frame, UNIXNU_LOG_USB_MAGIC, 4) != 0 ||
        unixnu_get_le16(frame + 4) != UNIXNU_LOG_USB_VERSION ||
        unixnu_get_le16(frame + 6) != UNIXNU_LOG_USB_HEADER_BYTES) {
        return 0;
    }
    payload_length = unixnu_get_le16(frame + 24);
    if (payload_length > UNIXNU_LOG_USB_MAX_PAYLOAD ||
        available < (size_t)UNIXNU_LOG_USB_HEADER_BYTES + payload_length) {
        return 0;
    }
    if (unixnu_log_crc16(frame + UNIXNU_LOG_USB_HEADER_BYTES, payload_length) !=
        unixnu_get_le16(frame + 26)) {
        return 0;
    }
    if (header_out != NULL) {
        memcpy(header_out, frame, sizeof(*header_out));
    }
    if (payload != NULL) {
        *payload = frame + UNIXNU_LOG_USB_HEADER_BYTES;
    }
    return (int)(UNIXNU_LOG_USB_HEADER_BYTES + payload_length);
}

#if defined(__cplusplus)
}
#endif

#endif
