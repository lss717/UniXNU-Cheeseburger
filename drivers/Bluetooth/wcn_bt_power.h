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

/* set_power() callback contract. 0 means the request completed; FAILED means
 * it definitely did not take effect; UNKNOWN means the transport timed out or
 * lost its acknowledgement so the rail state cannot be inferred. Any other
 * non-zero return is treated as a definite failure. */
enum wcn_power_call_result {
    WCN_POWER_CALL_OK = 0,
    WCN_POWER_CALL_FAILED = -1,
    WCN_POWER_CALL_UNKNOWN = -2
};

enum wcn_power_state {
    WCN_POWER_STATE_OFF = 0,
    WCN_POWER_STATE_ON = 1,
    WCN_POWER_STATE_UNKNOWN = 2
};

enum wcn_power_result {
    WCN_POWER_OK = 0,
    WCN_POWER_ERR_ARG = -1,
    WCN_POWER_ERR_NOT_HELD = -2,
    WCN_POWER_ERR_DUPLICATE = -3,
    WCN_POWER_ERR_ON_FAILED = -4,
    WCN_POWER_ERR_ON_UNKNOWN = -5,
    WCN_POWER_ERR_STATE_UNKNOWN = -6,
    WCN_POWER_ERR_OFF_FAILED = -7,
    WCN_POWER_ERR_OFF_UNKNOWN = -8,
    WCN_POWER_ERR_BUSY = -9,
    WCN_POWER_ERR_UNKNOWN_RECOVERY = -10
};

struct wcn_power_gate {
    uint32_t holders;
    int state;      /* enum wcn_power_state */
    int powered;    /* compatibility mirror: 1 only when state == ON */
    uint8_t allow_off_recovery; /* 0 = shared rail: never force off to clear UNKNOWN */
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
    gate->state = WCN_POWER_STATE_OFF;
    gate->allow_off_recovery = 0u;   /* shared rail by default */
    gate->set_power = set_power;
    gate->ctx = ctx;
}

/* Shared rails (PM8998 S3/S5/L7/L17/L25/BOB have other consumers) must keep
 * this 0. An UNKNOWN result then requires an independent state readback;
 * it must never be converted into a real "drive the rail off" retry.
 * Only a board-reviewed, exclusively owned rail may set allowed = 1. */
static inline void wcn_power_gate_allow_off_recovery(struct wcn_power_gate *gate,
                                                     int allowed)
{
    if (gate)
        gate->allow_off_recovery = allowed ? 1u : 0u;
}

/* Acquire a holder bit.  The rail is only switched on when it is known OFF.
 * An UNKNOWN rail state refuses new holders until recover_off() proves the
 * baseline again; it is never guessed on. */
static inline int wcn_power_acquire(struct wcn_power_gate *gate,
                                    enum wcn_bt_owner owner)
{
    if (!gate || !gate->set_power || owner < 0 ||
        owner >= WCN_BT_OWNER_COUNT)
        return WCN_POWER_ERR_ARG;
    uint32_t bit = 1u << (unsigned)owner;
    if (gate->holders & bit)
        return WCN_POWER_ERR_DUPLICATE;
    if (gate->state == WCN_POWER_STATE_UNKNOWN)
        return WCN_POWER_ERR_STATE_UNKNOWN;
    if (gate->state != WCN_POWER_STATE_ON) {
        int rc = gate->set_power(gate->ctx, 1);
        gate->on_calls++;
        if (rc == WCN_POWER_CALL_UNKNOWN) {
            gate->state = WCN_POWER_STATE_UNKNOWN;
            gate->powered = 0;
            return WCN_POWER_ERR_ON_UNKNOWN;
        }
        if (rc != WCN_POWER_CALL_OK)
            return WCN_POWER_ERR_ON_FAILED;
        gate->state = WCN_POWER_STATE_ON;
        gate->powered = 1;
    }
    gate->holders |= bit;
    return WCN_POWER_OK;
}

/* Release one holder.  The last holder is cleared only after set_power(0)
 * succeeds.  A definite failure keeps the holder and ON state so the caller
 * can retry; an unknown outcome keeps the holder and latches UNKNOWN so the
 * caller cannot report the rail off or grant new holders.  For a shared rail
 * (allow_off_recovery == 0) a retry while UNKNOWN is refused with
 * WCN_POWER_ERR_UNKNOWN_RECOVERY: an unclear outcome is not permission to
 * send another off request.  Releasing a non-final holder never touches the
 * rail. */
static inline int wcn_power_release(struct wcn_power_gate *gate,
                                    enum wcn_bt_owner owner)
{
    if (!gate || !gate->set_power || owner < 0 ||
        owner >= WCN_BT_OWNER_COUNT)
        return WCN_POWER_ERR_ARG;
    uint32_t bit = 1u << (unsigned)owner;
    if (!(gate->holders & bit))
        return WCN_POWER_ERR_NOT_HELD;
    if (gate->holders != bit) {
        gate->holders &= ~bit;
        return WCN_POWER_OK;
    }
    if (gate->state == WCN_POWER_STATE_OFF) {
        /* No rail action is needed; drop a holder that never turned it on. */
        gate->holders = 0;
        return WCN_POWER_OK;
    }
    int prior_state = gate->state;
    if (prior_state == WCN_POWER_STATE_UNKNOWN && !gate->allow_off_recovery)
        return WCN_POWER_ERR_UNKNOWN_RECOVERY;
    int rc = gate->set_power(gate->ctx, 0);
    gate->off_calls++;
    if (rc == WCN_POWER_CALL_OK) {
        gate->holders &= ~bit;
        gate->state = WCN_POWER_STATE_OFF;
        gate->powered = 0;
        return WCN_POWER_OK;
    }
    if (rc == WCN_POWER_CALL_UNKNOWN) {
        gate->state = WCN_POWER_STATE_UNKNOWN;
        gate->powered = 0;
        return WCN_POWER_ERR_OFF_UNKNOWN;
    }
    if (prior_state == WCN_POWER_STATE_UNKNOWN) {
        /* The earlier attempt is still unresolved; a definite failure of a
         * retry does not prove the rail is on. */
        gate->powered = 0;
        return WCN_POWER_ERR_OFF_UNKNOWN;
    }
    gate->state = WCN_POWER_STATE_ON;
    gate->powered = 1;
    return WCN_POWER_ERR_OFF_FAILED;
}

/* Recovery path for an UNKNOWN rail with no recorded holder.  It is only
 * permitted for an exclusively owned rail (allow_off_recovery == 1); for a
 * shared rail it returns WCN_POWER_ERR_UNKNOWN_RECOVERY without touching the
 * hardware, because an UNKNOWN outcome must not become a blind off retry.
 * When permitted it drives the rail off and requires an acknowledged result
 * before returning to a known OFF state. */
static inline int wcn_power_recover_off(struct wcn_power_gate *gate)
{
    if (!gate || !gate->set_power)
        return WCN_POWER_ERR_ARG;
    if (gate->holders)
        return WCN_POWER_ERR_BUSY;
    if (gate->state == WCN_POWER_STATE_OFF)
        return WCN_POWER_OK;
    if (!gate->allow_off_recovery)
        return WCN_POWER_ERR_UNKNOWN_RECOVERY;
    int rc = gate->set_power(gate->ctx, 0);
    gate->off_calls++;
    gate->powered = 0;
    if (rc != WCN_POWER_CALL_OK) {
        gate->state = WCN_POWER_STATE_UNKNOWN;
        return WCN_POWER_ERR_OFF_UNKNOWN;
    }
    gate->state = WCN_POWER_STATE_OFF;
    return WCN_POWER_OK;
}

#define WCN_BT_RESOURCE_COUNT 6u

/* Release callback contract. 0 means the resource was released. Any other
 * non-zero value keeps the resource acquired; WCN_BT_RELEASE_UNKNOWN is
 * recorded separately from a definite failure. */
enum wcn_bt_release_result {
    WCN_BT_RELEASE_OK = 0,
    WCN_BT_RELEASE_FAILED = -1,
    WCN_BT_RELEASE_UNKNOWN = -2
};

struct wcn_bt_resources {
    uint8_t acquired[WCN_BT_RESOURCE_COUNT];
    uint8_t order[WCN_BT_RESOURCE_COUNT];
    uint8_t depends[WCN_BT_RESOURCE_COUNT]; /* bitmask of prerequisites */
    size_t count;
    uint8_t needs_recovery;
};

struct wcn_bt_release_report {
    int first_error;
    unsigned released_mask;
    unsigned failed_mask;   /* definite failure, still acquired */
    unsigned unknown_mask;  /* outcome unknown, still acquired */
    unsigned held_mask;     /* every resource still acquired afterwards */
    unsigned skipped_mask;  /* kept only because of a dependency/other failure */
};

typedef int (*wcn_bt_release_fn)(void *ctx, unsigned resource);

static inline void wcn_bt_resources_init(struct wcn_bt_resources *resources)
{
    if (resources)
        memset(resources, 0, sizeof(*resources));
}

/* Acquire a resource.  depends_mask lists already acquired resources that
 * this resource needs; they are kept whenever this resource cannot be
 * released.  A stack waiting for recovery refuses new acquisitions so a
 * failed release can never be hidden behind a fresh acquire of the same or a
 * dependent resource. */
static inline int wcn_bt_resource_acquire_dep(
    struct wcn_bt_resources *resources, unsigned resource,
    unsigned depends_mask)
{
    if (!resources || resource >= WCN_BT_RESOURCE_COUNT ||
        resources->acquired[resource] ||
        resources->count >= WCN_BT_RESOURCE_COUNT)
        return -1;
    if (resources->needs_recovery)
        return -2;
    if (depends_mask & ~((1u << WCN_BT_RESOURCE_COUNT) - 1u))
        return -1;
    if (depends_mask & (1u << resource))
        return -1;
    for (unsigned i = 0; i < WCN_BT_RESOURCE_COUNT; i++) {
        if ((depends_mask & (1u << i)) && !resources->acquired[i])
            return -1;
    }
    resources->acquired[resource] = 1u;
    resources->depends[resource] = (uint8_t)depends_mask;
    resources->order[resources->count++] = (uint8_t)resource;
    return 0;
}

static inline int wcn_bt_resource_acquire(struct wcn_bt_resources *resources,
                                          unsigned resource)
{
    return wcn_bt_resource_acquire_dep(resources, resource, 0u);
}

static inline unsigned wcn_bt_resources_acquired_mask(
    const struct wcn_bt_resources *resources)
{
    unsigned mask = 0;
    for (unsigned i = 0; i < WCN_BT_RESOURCE_COUNT; i++) {
        if (resources->acquired[i])
            mask |= 1u << i;
    }
    return mask;
}

/* Undirected dependency component of a resource among the currently held
 * entries.  A failed release keeps the whole component: the failed item, its
 * prerequisites, and anything still held that depends on it. */
static inline unsigned wcn_bt_resource_component(
    const struct wcn_bt_resources *resources, unsigned seed)
{
    unsigned component = 1u << seed;
    const unsigned acquired = wcn_bt_resources_acquired_mask(resources);
    int changed = 1;
    while (changed) {
        changed = 0;
        for (unsigned i = 0; i < WCN_BT_RESOURCE_COUNT; i++) {
            if (!resources->acquired[i])
                continue;
            unsigned deps = (unsigned)resources->depends[i] & acquired;
            int member = (component & (1u << i)) != 0u;
            int dep_member = (deps & component) != 0u;
            if (member && (deps & ~component)) {
                component |= deps;
                changed = 1;
            } else if (!member && dep_member) {
                component |= 1u << i;
                changed = 1;
            }
        }
    }
    return component & acquired;
}

/* Release acquired resources in strict reverse acquisition order.
 *
 * A release that returns success clears only that resource.  A definite
 * failure or an unknown outcome keeps the resource acquired and preserves
 * its still-held dependency component; independent entries continue to be
 * released in reverse order.  The stack never claims a failed or unknown
 * release succeeded and refuses new acquisitions until a later call clears
 * every held entry.  A later call retries the retained entries. */
static inline int wcn_bt_resources_release_all_ex(
    struct wcn_bt_resources *resources, wcn_bt_release_fn release, void *ctx,
    struct wcn_bt_release_report *report)
{
    struct wcn_bt_release_report local;
    if (!report)
        report = &local;
    memset(report, 0, sizeof(*report));
    if (!resources || !release) {
        report->first_error = -1;
        return -1;
    }
    if (!resources->count) {
        resources->needs_recovery = 0;
        return 0;
    }

    unsigned keep = 0;
    for (size_t index = resources->count; index > 0; index--) {
        unsigned resource = resources->order[index - 1];
        if (!resources->acquired[resource])
            continue;
        if (keep & (1u << resource)) {
            report->skipped_mask |= 1u << resource;
            continue;
        }
        int rc = release(ctx, resource);
        if (rc == WCN_BT_RELEASE_OK) {
            resources->acquired[resource] = 0;
            report->released_mask |= 1u << resource;
            continue;
        }
        keep |= wcn_bt_resource_component(resources, resource);
        if (rc == WCN_BT_RELEASE_UNKNOWN)
            report->unknown_mask |= 1u << resource;
        else
            report->failed_mask |= 1u << resource;
        if (!report->first_error)
            report->first_error = rc;
    }

    size_t remaining = 0;
    for (size_t i = 0; i < resources->count; i++) {
        unsigned resource = resources->order[i];
        if (resources->acquired[resource])
            resources->order[remaining++] = (uint8_t)resource;
    }
    resources->count = remaining;
    report->held_mask = wcn_bt_resources_acquired_mask(resources);
    report->skipped_mask &= ~(report->failed_mask | report->unknown_mask);
    resources->needs_recovery = remaining ? 1u : 0u;
    return report->first_error;
}

static inline int wcn_bt_resources_release_all(
    struct wcn_bt_resources *resources, wcn_bt_release_fn release, void *ctx)
{
    return wcn_bt_resources_release_all_ex(resources, release, ctx, NULL);
}
