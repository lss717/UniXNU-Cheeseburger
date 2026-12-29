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

static inline int uartdm_cts_asserted(const struct uartdm_transport *transport)
{
    if (!uartdm_valid(transport))
        return 0;
    return transport->ops->cts_asserted(transport->ctx) ? 1 : 0;
}

static inline enum uartdm_result
uartdm_write(const struct uartdm_transport *transport, const uint8_t *data,
             size_t size, size_t *written)
{
    if (written)
        *written = 0;
    if (!uartdm_valid(transport) || !data || !size || !written)
        return UARTDM_ERR_INVALID;
    return transport->ops->write(transport->ctx, data, size, written);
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