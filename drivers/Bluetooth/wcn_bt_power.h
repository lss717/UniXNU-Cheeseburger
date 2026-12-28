#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Shared WCN power vote and reverse-order rollback model for B0/B1.
 * The B3 board implementation must bind these abstract operations to the
 * actual PM8998/RPM paths; this header never touches hardware. */
enum wcn_bt_owner {
    WCN_BT_OWNER_WIFI = 0,
    WCN_BT_OWNER_BT = 1,
    WCN_BT_OWNER_COUNT = 2
};

struct wcn_power_gate {
    uint32_t holders;
    int powered;
    uint32_t on_calls;
    uint32_t off_calls;
    int (*set_power)(void *ctx, int on);
    void *ctx;
};

static inline void wcn_power_gate_init(struct wcn_power_gate *gate,
                                       int (*set_power)(void *, int),
                                       void *ctx)
{
    if (!gate)
        return;
    *gate = (struct wcn_power_gate){0};
    gate->set_power = set_power;
    gate->ctx = ctx;
}

static inline int wcn_power_acquire(struct wcn_power_gate *gate,
                                    enum wcn_bt_owner owner)
{
    if (!gate || !gate->set_power || owner < 0 ||
        owner >= WCN_BT_OWNER_COUNT)
        return -1;
    uint32_t bit = 1u << (unsigned)owner;
    if (gate->holders & bit)
        return -2;
    if (!gate->powered) {
        if (gate->set_power(gate->ctx, 1))
            return -3;
        gate->powered = 1;
        gate->on_calls++;
    }
    gate->holders |= bit;
    return 0;
}

static inline int wcn_power_release(struct wcn_power_gate *gate,
                                    enum wcn_bt_owner owner)
{
    if (!gate || !gate->set_power || owner < 0 ||
        owner >= WCN_BT_OWNER_COUNT)
        return -1;
    uint32_t bit = 1u << (unsigned)owner;
    if (!(gate->holders & bit))
        return -2;
    gate->holders &= ~bit;
    if (!gate->holders && gate->powered) {
        if (gate->set_power(gate->ctx, 0))
            return -3;
        gate->powered = 0;
        gate->off_calls++;
    }
    return 0;
}

#define WCN_BT_RESOURCE_COUNT 6u

struct wcn_bt_resources {
    uint8_t acquired[WCN_BT_RESOURCE_COUNT];
    uint8_t order[WCN_BT_RESOURCE_COUNT];
    size_t count;
};

typedef int (*wcn_bt_release_fn)(void *ctx, unsigned resource);

static inline void wcn_bt_resources_init(struct wcn_bt_resources *resources)
{
    if (resources)
        memset(resources, 0, sizeof(*resources));
}

static inline int wcn_bt_resource_acquire(struct wcn_bt_resources *resources,
                                          unsigned resource)
{
    if (!resources || resource >= WCN_BT_RESOURCE_COUNT ||
        resources->acquired[resource] || resources->count >= WCN_BT_RESOURCE_COUNT)
        return -1;
    resources->acquired[resource] = 1u;
    resources->order[resources->count++] = (uint8_t)resource;
    return 0;
}

/* Release every acquired resource in strict reverse acquisition order.
 * A failed release is reported after continuing to release older resources;
 * no acquired bit is left active. */
static inline int wcn_bt_resources_release_all(
    struct wcn_bt_resources *resources, wcn_bt_release_fn release, void *ctx)
{
    if (!resources || !release)
        return -1;
    int first_error = 0;
    while (resources->count) {
        unsigned resource = resources->order[--resources->count];
        if (!resources->acquired[resource])
            continue;
        int rc = release(ctx, resource);
        if (rc && !first_error)
            first_error = rc;
        resources->acquired[resource] = 0u;
    }
    return first_error;
}