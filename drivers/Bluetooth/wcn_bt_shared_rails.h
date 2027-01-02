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

/*
 * Host-side BT admission/submission checks built on the same per-consumer
 * model.  These do not synthesize hardware state: they only answer whether a
 * BT active transaction would disable/lower a rail while another potential
 * consumer is still ON or UNKNOWN.  UNKNOWN is never treated as OFF.
 */
enum wcn_shared_blocker {
    WCN_SHARED_BLOCK_NONE = 0,
    WCN_SHARED_BLOCK_RESOURCE_INVALID,
    WCN_SHARED_BLOCK_OTHER_UNKNOWN,
    WCN_SHARED_BLOCK_OTHER_ON_RELEASE,
    WCN_SHARED_BLOCK_OTHER_ON_DISABLE,
    WCN_SHARED_BLOCK_OTHER_ON_VOLTAGE_DOWN,
    WCN_SHARED_BLOCK_OTHER_ON_LOAD_DOWN,
    WCN_SHARED_BLOCK_OTHER_ON_TARGET_VOLTAGE,
    WCN_SHARED_BLOCK_OTHER_ON_TARGET_LOAD,
    WCN_SHARED_BLOCK_MODEL_MISSING,
    WCN_SHARED_BLOCK_TXN_NULL,
    WCN_SHARED_BLOCK_KVP_COUNT,
    WCN_SHARED_BLOCK_CLIENT,
    WCN_SHARED_BLOCK_SET,
    WCN_SHARED_BLOCK_KIND,
    WCN_SHARED_BLOCK_FIELD,
    WCN_SHARED_BLOCK_KEY,
    WCN_SHARED_BLOCK_VALUE,
    WCN_SHARED_BLOCK_DUPLICATE_FIELD
};

static inline const char *wcn_shared_blocker_name(unsigned blocker)
{
    switch (blocker) {
    case WCN_SHARED_BLOCK_NONE: return "none";
    case WCN_SHARED_BLOCK_RESOURCE_INVALID: return "resource-invalid";
    case WCN_SHARED_BLOCK_OTHER_UNKNOWN: return "other-unknown";
    case WCN_SHARED_BLOCK_OTHER_ON_RELEASE: return "other-on-release";
    case WCN_SHARED_BLOCK_OTHER_ON_DISABLE: return "other-on-disable";
    case WCN_SHARED_BLOCK_OTHER_ON_VOLTAGE_DOWN:
        return "other-on-voltage-down";
    case WCN_SHARED_BLOCK_OTHER_ON_LOAD_DOWN:
        return "other-on-load-down";
    case WCN_SHARED_BLOCK_OTHER_ON_TARGET_VOLTAGE:
        return "other-on-target-voltage";
    case WCN_SHARED_BLOCK_OTHER_ON_TARGET_LOAD:
        return "other-on-target-load";
    case WCN_SHARED_BLOCK_MODEL_MISSING: return "model-missing";
    case WCN_SHARED_BLOCK_TXN_NULL: return "txn-null";
    case WCN_SHARED_BLOCK_KVP_COUNT: return "kvp-count";
    case WCN_SHARED_BLOCK_CLIENT: return "client";
    case WCN_SHARED_BLOCK_SET: return "set";
    case WCN_SHARED_BLOCK_KIND: return "kind";
    case WCN_SHARED_BLOCK_FIELD: return "field";
    case WCN_SHARED_BLOCK_KEY: return "key";
    case WCN_SHARED_BLOCK_VALUE: return "value";
    case WCN_SHARED_BLOCK_DUPLICATE_FIELD: return "duplicate-field";
    default: return "invalid";
    }
}

struct wcn_shared_other_summary {
    uint8_t any_on;
    uint8_t any_unknown;
    uint8_t first_on;      /* enum wcn_shared_consumer, 0xff if none */
    uint8_t first_unknown; /* enum wcn_shared_consumer, 0xff if none */
    uint32_t max_voltage_uv;
    uint32_t total_load_ua;
};

struct wcn_shared_bt_check {
    uint8_t allowed;
    uint8_t blocker;       /* enum wcn_shared_blocker */
    uint8_t resource;
    uint8_t consumer;      /* offending other consumer, 0xff if n/a */
    uint32_t other_voltage_uv;
    uint32_t other_load_ua;
};

static inline void wcn_shared_other_summary(
    const struct wcn_shared_rail_model *model, unsigned resource,
    struct wcn_shared_other_summary *out)
{
    unsigned c;
    if (out == NULL)
        return;
    out->any_on = 0u;
    out->any_unknown = 0u;
    out->first_on = 0xffu;
    out->first_unknown = 0xffu;
    out->max_voltage_uv = 0u;
    out->total_load_ua = 0u;
    if (model == NULL || resource >= WCN_BT_B3D_RESOURCE_COUNT)
        return;
    for (c = 0u; c < WCN_SHARED_CONSUMER_COUNT; ++c) {
        const struct wcn_shared_consumer_state *st;
        if (c == WCN_SHARED_CONSUMER_BT)
            continue;
        if ((model->rails[resource].potential_mask & WCN_SHARED_BIT(c)) == 0u)
            continue;
        st = &model->rails[resource].consumers[c];
        if (st->state == WCN_SHARED_RAIL_ON) {
            out->any_on = 1u;
            if (out->first_on == 0xffu) out->first_on = (uint8_t)c;
            if (st->voltage_uv > out->max_voltage_uv)
                out->max_voltage_uv = st->voltage_uv;
            out->total_load_ua += st->load_ua;
        } else if (st->state != WCN_SHARED_RAIL_OFF) {
            /* UNKNOWN (and any invalid value) is conservative, never OFF. */
            out->any_unknown = 1u;
            if (out->first_unknown == 0xffu)
                out->first_unknown = (uint8_t)c;
        }
    }
}

static inline void wcn_shared_bt_check_init(
    struct wcn_shared_bt_check *out, unsigned resource)
{
    if (out == NULL) return;
    out->allowed = 0u;
    out->blocker = WCN_SHARED_BLOCK_NONE;
    out->resource = (uint8_t)resource;
    out->consumer = 0xffu;
    out->other_voltage_uv = 0u;
    out->other_load_ua = 0u;
}

/* A BT OFF/rollback sequence is admissible only when every other potential
 * consumer of every shared rail is explicitly known OFF. */
static inline int wcn_shared_check_bt_release(
    const struct wcn_shared_rail_model *model, unsigned resource,
    struct wcn_shared_bt_check *out)
{
    struct wcn_shared_other_summary summary;
    if (out == NULL) return -1;
    wcn_shared_bt_check_init(out, resource);
    if (model == NULL) {
        out->blocker = WCN_SHARED_BLOCK_MODEL_MISSING;
        return -1;
    }
    if (resource >= WCN_BT_B3D_RESOURCE_COUNT) {
        out->blocker = WCN_SHARED_BLOCK_RESOURCE_INVALID;
        return -1;
    }
    wcn_shared_other_summary(model, resource, &summary);
    out->other_voltage_uv = summary.max_voltage_uv;
    out->other_load_ua = summary.total_load_ua;
    if (summary.any_unknown) {
        out->blocker = WCN_SHARED_BLOCK_OTHER_UNKNOWN;
        out->consumer = summary.first_unknown;
        return -1;
    }
    if (summary.any_on) {
        out->blocker = WCN_SHARED_BLOCK_OTHER_ON_RELEASE;
        out->consumer = summary.first_on;
        return -1;
    }
    out->allowed = 1u;
    return 0;
}

/* BT acquisition may proceed with another consumer ON only when the BT target
 * does not ask for a lower voltage/load than the other consumer already holds.
 * Unknown other consumers are rejected. */
static inline int wcn_shared_check_bt_acquire(
    const struct wcn_shared_rail_model *model, unsigned resource,
    struct wcn_shared_bt_check *out)
{
    struct wcn_shared_other_summary summary;
    const struct wcn_bt_b3d_resource_desc *desc;
    if (out == NULL) return -1;
    wcn_shared_bt_check_init(out, resource);
    if (model == NULL) {
        out->blocker = WCN_SHARED_BLOCK_MODEL_MISSING;
        return -1;
    }
    if (resource >= WCN_BT_B3D_RESOURCE_COUNT) {
        out->blocker = WCN_SHARED_BLOCK_RESOURCE_INVALID;
        return -1;
    }
    wcn_shared_other_summary(model, resource, &summary);
    out->other_voltage_uv = summary.max_voltage_uv;
    out->other_load_ua = summary.total_load_ua;
    if (summary.any_unknown) {
        out->blocker = WCN_SHARED_BLOCK_OTHER_UNKNOWN;
        out->consumer = summary.first_unknown;
        return -1;
    }
    if (summary.any_on) {
        desc = wcn_bt_b3d_resource_desc(resource);
        if (desc != NULL &&
            (desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE) &&
            desc->bt_voltage_uv < summary.max_voltage_uv) {
            out->blocker = WCN_SHARED_BLOCK_OTHER_ON_TARGET_VOLTAGE;
            out->consumer = summary.first_on;
            return -1;
        }
        if (desc != NULL &&
            (desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) &&
            desc->bt_has_load &&
            desc->bt_load_ua < summary.total_load_ua) {
            out->blocker = WCN_SHARED_BLOCK_OTHER_ON_TARGET_LOAD;
            out->consumer = summary.first_on;
            return -1;
        }
    }
    out->allowed = 1u;
    return 0;
}

/* Structural validation of one B3e transaction.  This is deliberately kept
 * separate from the shared-other-consumer state check because both check and
 * apply must reject the same ambiguous/mismatched wire shape.
 *
 * Rules:
 *  - model, txn, resource, set and kind must be valid;
 *  - kvp_count is checked before walking any KVP array;
 *  - only WCN_BT_B3E_CLIENT_BT is accepted by this BT-only adapter;
 *  - every field must be supported by the resource descriptor;
 *  - every field's wire key must equal wcn_bt_b3e_key_for_field(desc, field);
 *  - duplicate fields are ambiguous and rejected;
 *  - values obey ENABLE/mode/voltage(microvolt)/current(mA) units.
 * Sleep transactions and the clock's single ENABLE KVP remain valid special
 * cases; active regulator/clock semantics are checked by the caller. */
static inline int wcn_shared_validate_bt_txn(
    const struct wcn_shared_rail_model *model,
    const struct wcn_bt_b3e_txn *txn,
    struct wcn_shared_bt_check *out)
{
    const struct wcn_bt_b3d_resource_desc *desc;
    unsigned seen_fields = 0u;
    unsigned i;
    if (out == NULL) return -1;
    if (txn != NULL)
        wcn_shared_bt_check_init(out, txn->resource);
    else
        wcn_shared_bt_check_init(out, 0xffu);
    if (model == NULL) {
        out->blocker = WCN_SHARED_BLOCK_MODEL_MISSING;
        return -1;
    }
    if (txn == NULL) {
        out->blocker = WCN_SHARED_BLOCK_TXN_NULL;
        return -1;
    }
    if (txn->resource >= WCN_BT_B3D_RESOURCE_COUNT) {
        out->blocker = WCN_SHARED_BLOCK_RESOURCE_INVALID;
        return -1;
    }
    if (txn->kvp_count == 0u ||
        txn->kvp_count > WCN_BT_B3E_MAX_KVP) {
        out->blocker = WCN_SHARED_BLOCK_KVP_COUNT;
        return -1;
    }
    if (txn->client != WCN_BT_B3E_CLIENT_BT) {
        out->blocker = WCN_SHARED_BLOCK_CLIENT;
        return -1;
    }
    if (txn->set >= WCN_BT_B3D_SET_COUNT) {
        out->blocker = WCN_SHARED_BLOCK_SET;
        return -1;
    }
    desc = wcn_bt_b3d_resource_desc(txn->resource);
    if (desc == NULL || (desc->qcom_set & (1u << txn->set)) == 0u) {
        out->blocker = WCN_SHARED_BLOCK_SET;
        return -1;
    }
    const uint8_t expected_kind = desc->is_clock
                                      ? WCN_BT_B3E_TXN_CLOCK
                                      : WCN_BT_B3E_TXN_REGULATOR;
    if (txn->kind != expected_kind) {
        out->blocker = WCN_SHARED_BLOCK_KIND;
        return -1;
    }
    if (txn->buffered_sleep && txn->set != WCN_BT_B3D_SET_SLEEP) {
        out->blocker = WCN_SHARED_BLOCK_SET;
        return -1;
    }
    for (i = 0u; i < txn->kvp_count; ++i) {
        const struct wcn_bt_b3e_kvp *kvp = &txn->kvp[i];
        if (kvp->field >= WCN_BT_B3D_FIELD_COUNT) {
            out->blocker = WCN_SHARED_BLOCK_FIELD;
            return -1;
        }
        const unsigned bit = WCN_BT_B3D_BIT(kvp->field);
        if ((desc->supported_mask & bit) == 0u) {
            out->blocker = WCN_SHARED_BLOCK_FIELD;
            return -1;
        }
        if ((seen_fields & bit) != 0u) {
            out->blocker = WCN_SHARED_BLOCK_DUPLICATE_FIELD;
            return -1;
        }
        seen_fields |= bit;
        const uint32_t expected_key =
            wcn_bt_b3e_key_for_field(desc, kvp->field);
        if (expected_key == 0u || kvp->key != expected_key) {
            out->blocker = WCN_SHARED_BLOCK_KEY;
            return -1;
        }
        switch (kvp->field) {
        case WCN_BT_B3D_FIELD_ENABLE:
            if (kvp->value > 1u) {
                out->blocker = WCN_SHARED_BLOCK_VALUE;
                return -1;
            }
            break;
        case WCN_BT_B3D_FIELD_VOLTAGE:
            if (kvp->value < desc->min_microvolt ||
                kvp->value > desc->max_microvolt) {
                out->blocker = WCN_SHARED_BLOCK_VALUE;
                return -1;
            }
            break;
        case WCN_BT_B3D_FIELD_CURRENT:
            if ((uint64_t)kvp->value * 1000u >
                (uint64_t)WCN_BT_B3D_CURRENT_MAX_UA) {
                out->blocker = WCN_SHARED_BLOCK_VALUE;
                return -1;
            }
            break;
        case WCN_BT_B3D_FIELD_MODE:
            if (kvp->value > desc->mode_max) {
                out->blocker = WCN_SHARED_BLOCK_VALUE;
                return -1;
            }
            break;
        default:
            out->blocker = WCN_SHARED_BLOCK_FIELD;
            return -1;
        }
    }
    out->allowed = 1u;
    return 0;
}

/* Check one actual B3e transaction before it reaches RpmSharedEntry.  The
 * structural validator above runs first; only then are the other shared
 * consumers inspected.  Valid sleep-set transactions and valid clock ENABLE
 * requests are accepted special cases and never touch active shared rails. */
static inline int wcn_shared_check_bt_txn(
    const struct wcn_shared_rail_model *model,
    const struct wcn_bt_b3e_txn *txn,
    struct wcn_shared_bt_check *out)
{
    struct wcn_shared_other_summary summary;
    unsigned i;
    if (wcn_shared_validate_bt_txn(model, txn, out) != 0)
        return -1;
    if (txn->set != WCN_BT_B3D_SET_ACTIVE || txn->buffered_sleep) {
        out->allowed = 1u;
        return 0;
    }
    // Validation passed; the shared-other-consumer gate is still pending.
    out->allowed = 0u;
    wcn_shared_other_summary(model, txn->resource, &summary);
    out->other_voltage_uv = summary.max_voltage_uv;
    out->other_load_ua = summary.total_load_ua;
    if (summary.any_unknown) {
        out->blocker = WCN_SHARED_BLOCK_OTHER_UNKNOWN;
        out->consumer = summary.first_unknown;
        return -1;
    }
    if (!summary.any_on) {
        out->allowed = 1u;
        return 0;
    }
    for (i = 0u; i < txn->kvp_count; ++i) {
        const struct wcn_bt_b3e_kvp *kvp = &txn->kvp[i];
        if (kvp->field == WCN_BT_B3D_FIELD_ENABLE && kvp->value == 0u) {
            out->blocker = WCN_SHARED_BLOCK_OTHER_ON_DISABLE;
            out->consumer = summary.first_on;
            return -1;
        }
        if (kvp->field == WCN_BT_B3D_FIELD_VOLTAGE &&
            kvp->value < summary.max_voltage_uv) {
            out->blocker = WCN_SHARED_BLOCK_OTHER_ON_VOLTAGE_DOWN;
            out->consumer = summary.first_on;
            return -1;
        }
        if (kvp->field == WCN_BT_B3D_FIELD_CURRENT &&
            (uint64_t)kvp->value * 1000u < (uint64_t)summary.total_load_ua) {
            out->blocker = WCN_SHARED_BLOCK_OTHER_ON_LOAD_DOWN;
            out->consumer = summary.first_on;
            return -1;
        }
    }
    out->allowed = 1u;
    return 0;
}

/* Apply an accepted BT active transaction to the shared model.  Only the BT
 * consumer slot is ever changed.  A NoWait/uncertain publish passes
 * confirmed=0, which records BT as UNKNOWN rather than synthesizing OFF. */
static inline int wcn_shared_apply_bt_txn(
    struct wcn_shared_rail_model *model,
    const struct wcn_bt_b3e_txn *txn, int confirmed)
{
    unsigned resource;
    struct wcn_shared_consumer_state *st;
    struct wcn_shared_bt_check check;
    uint8_t state;
    uint32_t voltage;
    uint32_t load;
    unsigned i;
    if (wcn_shared_validate_bt_txn(model, txn, &check) != 0)
        return -1;
    resource = txn->resource;
    if (txn->set != WCN_BT_B3D_SET_ACTIVE || txn->buffered_sleep)
        return 0;
    if (!confirmed) {
        return wcn_shared_set_bt(model, resource, WCN_SHARED_RAIL_UNKNOWN,
                                 0u, 0u);
    }
    st = &model->rails[resource].consumers[WCN_SHARED_CONSUMER_BT];
    state = st->state;
    voltage = st->voltage_uv;
    load = st->load_ua;
    if (state != WCN_SHARED_RAIL_ON && state != WCN_SHARED_RAIL_OFF)
        state = WCN_SHARED_RAIL_UNKNOWN;
    for (i = 0u; i < txn->kvp_count; ++i) {
        const struct wcn_bt_b3e_kvp *kvp = &txn->kvp[i];
        if (kvp->field == WCN_BT_B3D_FIELD_ENABLE) {
            if (kvp->value == 0u) {
                state = WCN_SHARED_RAIL_OFF;
                voltage = 0u;
                load = 0u;
            } else if (kvp->value == 1u) {
                state = WCN_SHARED_RAIL_ON;
            }
        } else if (kvp->field == WCN_BT_B3D_FIELD_VOLTAGE) {
            voltage = kvp->value;
        } else if (kvp->field == WCN_BT_B3D_FIELD_CURRENT) {
            load = kvp->value * 1000u;
        }
    }
    return wcn_shared_set_bt(model, resource, state, voltage, load);
}
