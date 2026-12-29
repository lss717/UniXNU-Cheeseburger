#pragma once
#include <stddef.h>
#include <stdint.h>

/* Host-side abstraction for the WCN3990 BLSP1 UARTDM path.
 * It deliberately does not assume GENI, DMA rings, or a serial driver.
 * B4 can bind this interface to the real UARTDM implementation; B1 uses a
 * fake bounded backend. */
enum uartdm_result {
    UARTDM_ERR_INVALID = -2,
    UARTDM_ERR_IO = -1,
    UARTDM_OK = 0,
    UARTDM_WOULD_BLOCK = 1,
    UARTDM_DISCONNECTED = 2
};

/* cts_asserted callback contract: exactly ASSERTED (1) allows a write;
 * BLOCKED (0) waits; DISCONNECTED (2) invalidates the caller's generation;
 * every other value (including negatives and values above 2) is an error and
 * is never truthy permission to transmit. */
enum uartdm_cts_state {
    UARTDM_CTS_ERROR = -1,
    UARTDM_CTS_BLOCKED = 0,
    UARTDM_CTS_ASSERTED = 1,
    UARTDM_CTS_DISCONNECTED = 2
};

struct uartdm_ops {
    int (*cts_asserted)(void *ctx);
    enum uartdm_result (*write)(void *ctx, const uint8_t *data,
                                size_t size, size_t *written);
    enum uartdm_result (*set_flow_control)(void *ctx, int enabled);
    enum uartdm_result (*flush_tx)(void *ctx);
};

struct uartdm_transport {
    const struct uartdm_ops *ops;
    void *ctx;
};

static inline int uartdm_valid(const struct uartdm_transport *transport)
{
    return transport && transport->ops && transport->ops->cts_asserted &&
           transport->ops->write && transport->ops->set_flow_control &&
           transport->ops->flush_tx;
}

static inline enum uartdm_cts_state
uartdm_cts_state(const struct uartdm_transport *transport)
{
    if (!uartdm_valid(transport))
        return UARTDM_CTS_ERROR;
    int state = transport->ops->cts_asserted(transport->ctx);
    if (state == UARTDM_CTS_ASSERTED)
        return UARTDM_CTS_ASSERTED;
    if (state == UARTDM_CTS_BLOCKED)
        return UARTDM_CTS_BLOCKED;
    if (state == UARTDM_CTS_DISCONNECTED)
        return UARTDM_CTS_DISCONNECTED;
    return UARTDM_CTS_ERROR;
}

static inline int uartdm_cts_asserted(const struct uartdm_transport *transport)
{
    return uartdm_cts_state(transport) == UARTDM_CTS_ASSERTED;
}

static inline enum uartdm_result
uartdm_write(const struct uartdm_transport *transport, const uint8_t *data,
             size_t size, size_t *written)
{
    if (written)
        *written = 0;
    if (!uartdm_valid(transport) || !data || !size || !written)
        return UARTDM_ERR_INVALID;
    size_t accepted = 0;
    enum uartdm_result rc =
        transport->ops->write(transport->ctx, data, size, &accepted);
    /* No result may claim more bytes than were offered. */
    if (accepted > size)
        return UARTDM_ERR_IO;
    switch (rc) {
    case UARTDM_OK:
        /* Short writes are legal and must advance by accepted bytes.  An OK
         * with no progress is a backend fault and must not spin the caller. */
        if (accepted == 0u)
            return UARTDM_ERR_IO;
        *written = accepted;
        return rc;
    case UARTDM_WOULD_BLOCK:
        /* WOULD_BLOCK may report a partial prefix already accepted; the
         * caller must advance by that count and never replay that prefix. */
        *written = accepted;
        return rc;
    case UARTDM_DISCONNECTED:
    case UARTDM_ERR_IO:
        /* Preserve an honest partial count for diagnostics, but callers fail
         * the request and never retry or issue evidence after this result. */
        *written = accepted;
        return rc;
    case UARTDM_ERR_INVALID:
        if (accepted != 0u)
            return UARTDM_ERR_IO;
        return rc;
    default:
        *written = 0;
        return UARTDM_ERR_IO;
    }
}

static inline enum uartdm_result
uartdm_set_flow_control(const struct uartdm_transport *transport, int enabled)
{
    if (!uartdm_valid(transport))
        return UARTDM_ERR_INVALID;
    return transport->ops->set_flow_control(transport->ctx, enabled ? 1 : 0);
}

static inline enum uartdm_result
uartdm_flush_tx(const struct uartdm_transport *transport)
{
    if (!uartdm_valid(transport))
        return UARTDM_ERR_INVALID;
    return transport->ops->flush_tx(transport->ctx);
}