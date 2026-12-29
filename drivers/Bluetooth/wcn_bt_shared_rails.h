#pragma once
#include <stdint.h>
#include <stddef.h>

#include "wcn_bt_power.h"

/*
 * Shared RPM regulator / clock consumer model (host-only, offline).
 *
 * Potential consumers come from the PVT1 DTB and offline audit
 * (tools/rpm-trace-probe/wlan-bt-dependency-audit-20261229.json).  The
 * actual held state is tracked separately per potential consumer so a
 * known relationship never implies that the other consumer currently votes.
 *
 * This header never touches hardware and does not claim a hardware state;
 * it is a pure aggregation model for regression tests.
 */

enum wcn_shared_consumer {
    WCN_SHARED_CONSUMER_BT = 0,
    WCN_SHARED_CONSUMER_ICNSS,
    WCN_SHARED_CONSUMER_WIGIG,
    WCN_SHARED_CONSUMER_CAMERA,
    WCN_SHARED_CONSUMER_COUNT
};

enum wcn_shared_rail_state {
    WCN_SHARED_RAIL_UNKNOWN = 0,
    WCN_SHARED_RAIL_OFF = 1,
    WCN_SHARED_RAIL_ON = 2
};

struct wcn_shared_consumer_state {
    uint8_t state;       /* enum wcn_shared_rail_state */
    uint32_t voltage_uv; /* last requested voltage of this consumer, 0 if n/a */
    uint32_t load_ua;    /* last requested load of this consumer */
};

struct wcn_shared_rail {
    uint8_t potential_mask; /* bit per enum wcn_shared_consumer */
    struct wcn_shared_consumer_state consumers[WCN_SHARED_CONSUMER_COUNT];
};

struct wcn_shared_rail_model {
    struct wcn_shared_rail rails[WCN_BT_B3D_RESOURCE_COUNT];
};

struct wcn_shared_aggregate {
    uint8_t enable;      /* ON, OFF only if everything known off, else UNKNOWN */
    uint8_t any_on;
    uint8_t any_unknown;
    uint32_t voltage_uv; /* max of ON consumers' requested voltages */
    uint32_t load_ua;    /* sum of ON consumers' loads */
};

#define WCN_SHARED_BIT(c) (1u << (unsigned)(c))

/*
 * Potential dependency masks per PVT1 DTB / B3d audit:
 *   S3:  BT vdd-io + camera custom/vdig supplies
 *   S5:  BT vdd-xtal + msm_11ad_proxy/wil6210 vddio
 *   L7:  BT vdd-core + icnss regulator-l7-pin-ctrl (same ldoa7 RPM resource)
 *   L17: BT vdd-pa   + icnss regulator-l17-pin-ctrl (same ldoa17)
 *   L25: BT vdd-ldo  + icnss regulator-l25-pin-ctrl (same ldoa25)
 *   BOB: BT chip-pwd only
 *   RF_CLK2_PIN: BT rf_clk2 + icnss cxo_ref_clk_pin
 */
#define WCN_SHARED_POT_S3    (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) | \
                              WCN_SHARED_BIT(WCN_SHARED_CONSUMER_CAMERA))
#define WCN_SHARED_POT_S5    (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) | \
                              WCN_SHARED_BIT(WCN_SHARED_CONSUMER_WIGIG))
#define WCN_SHARED_POT_L7    (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) | \
                              WCN_SHARED_BIT(WCN_SHARED_CONSUMER_ICNSS))
#define WCN_SHARED_POT_L17   WCN_SHARED_POT_L7
#define WCN_SHARED_POT_L25   WCN_SHARED_POT_L7
#define WCN_SHARED_POT_BOB   (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT))
#define WCN_SHARED_POT_CLK2  WCN_SHARED_POT_L7

static inline uint8_t wcn_shared_potential_mask(unsigned resource)
{
    switch (resource) {
    case WCN_BT_B3D_RES_S3:          return WCN_SHARED_POT_S3;
    case WCN_BT_B3D_RES_S5:          return WCN_SHARED_POT_S5;
    case WCN_BT_B3D_RES_L7:          return WCN_SHARED_POT_L7;
    case WCN_BT_B3D_RES_L17:         return WCN_SHARED_POT_L17;
    case WCN_BT_B3D_RES_L25:         return WCN_SHARED_POT_L25;
    case WCN_BT_B3D_RES_BOB_PIN1:    return WCN_SHARED_POT_BOB;
    case WCN_BT_B3D_RES_RF_CLK2_PIN: return WCN_SHARED_POT_CLK2;
    default:                         return 0u;
    }
}

static inline void wcn_shared_rails_init(struct wcn_shared_rail_model *model)
{
    unsigned r, c;

    for (r = 0; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        model->rails[r].potential_mask = wcn_shared_potential_mask(r);
        for (c = 0; c < WCN_SHARED_CONSUMER_COUNT; ++c) {
            model->rails[r].consumers[c].state = WCN_SHARED_RAIL_UNKNOWN;
            model->rails[r].consumers[c].voltage_uv = 0u;
            model->rails[r].consumers[c].load_ua = 0u;
        }
    }
}

/* Explicit known-off baseline for tests/offline comparisons only. */
static inline void wcn_shared_rails_init_known_off(
    struct wcn_shared_rail_model *model)
{
    unsigned r;

    wcn_shared_rails_init(model);
    for (r = 0; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        for (unsigned c = 0; c < WCN_SHARED_CONSUMER_COUNT; ++c)
            model->rails[r].consumers[c].state = WCN_SHARED_RAIL_OFF;
    }
}

static inline int wcn_shared_set(struct wcn_shared_rail_model *model,
                                 unsigned resource,
                                 unsigned consumer,
                                 uint8_t state,
                                 uint32_t voltage_uv,
                                 uint32_t load_ua)
{
    struct wcn_shared_rail *rail;

    if (model == NULL || resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        consumer >= WCN_SHARED_CONSUMER_COUNT)
        return -1;
    rail = &model->rails[resource];
    if ((rail->potential_mask & WCN_SHARED_BIT(consumer)) == 0u)
        return -1; /* not a documented potential consumer of this rail */
    if (state != WCN_SHARED_RAIL_UNKNOWN && state != WCN_SHARED_RAIL_OFF &&
        state != WCN_SHARED_RAIL_ON)
        return -1;
    rail->consumers[consumer].state = state;
    rail->consumers[consumer].voltage_uv = voltage_uv;
    rail->consumers[consumer].load_ua = load_ua;
    return 0;
}

static inline int wcn_shared_set_bt(struct wcn_shared_rail_model *model,
                                    unsigned resource, uint8_t state,
                                    uint32_t voltage_uv, uint32_t load_ua)
{
    return wcn_shared_set(model, resource, WCN_SHARED_CONSUMER_BT,
                          state, voltage_uv, load_ua);
}

/* BT releasing its own vote only clears the BT slot.  Other consumers keep
 * whatever state/vote they held. */
static inline int wcn_shared_bt_release(struct wcn_shared_rail_model *model,
                                        unsigned resource)
{
    return wcn_shared_set_bt(model, resource, WCN_SHARED_RAIL_OFF, 0u, 0u);
}

/* True only if every OTHER potential consumer is known OFF.  UNKNOWN is
 * conservative (false) and never treated as released. */
static inline int wcn_shared_bt_release_safe(
    const struct wcn_shared_rail_model *model, unsigned resource)
{
    const struct wcn_shared_rail *rail;
    unsigned c;

    if (model == NULL || resource >= WCN_BT_B3D_RESOURCE_COUNT)
        return 0;
    rail = &model->rails[resource];
    for (c = 0; c < WCN_SHARED_CONSUMER_COUNT; ++c) {
        if (c == WCN_SHARED_CONSUMER_BT)
            continue;
        if ((rail->potential_mask & WCN_SHARED_BIT(c)) == 0u)
            continue;
        if (rail->consumers[c].state != WCN_SHARED_RAIL_OFF)
            return 0;
    }
    return 1;
}

/* Aggregate only potential consumers.  Any UNKNOWN other consumer keeps the
 * aggregate UNKNOWN (never OFF) because it may still hold a vote. */
static inline int wcn_shared_aggregate(
    const struct wcn_shared_rail_model *model, unsigned resource,
    struct wcn_shared_aggregate *out)
{
    const struct wcn_shared_rail *rail;
    unsigned c;

    if (model == NULL || out == NULL ||
        resource >= WCN_BT_B3D_RESOURCE_COUNT)
        return -1;
    rail = &model->rails[resource];
    out->any_on = 0u;
    out->any_unknown = 0u;
    out->voltage_uv = 0u;
    out->load_ua = 0u;
    for (c = 0; c < WCN_SHARED_CONSUMER_COUNT; ++c) {
        const struct wcn_shared_consumer_state *st;

        if ((rail->potential_mask & WCN_SHARED_BIT(c)) == 0u)
            continue;
        st = &rail->consumers[c];
        if (st->state == WCN_SHARED_RAIL_ON) {
            out->any_on = 1u;
            if (st->voltage_uv > out->voltage_uv)
                out->voltage_uv = st->voltage_uv;
            out->load_ua += st->load_ua;
        } else if (st->state == WCN_SHARED_RAIL_UNKNOWN) {
            out->any_unknown = 1u;
        }
    }
    if (out->any_on)
        out->enable = WCN_SHARED_RAIL_ON;
    else if (out->any_unknown)
        out->enable = WCN_SHARED_RAIL_UNKNOWN;
    else
        out->enable = WCN_SHARED_RAIL_OFF;
    return 0;
}
