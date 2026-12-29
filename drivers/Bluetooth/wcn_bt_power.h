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


/* -------------------------------------------------------------------------
 * B3d: host-verified PM8998/RPM power request model.
 *
 * This section models the resources actually referenced by the PVT1
 * /vendor/bt_wcn3990 node.  It is deliberately separate from the older
 * six-slot generic release stack above.
 *
 * Resource provenance (LineageOS 9932c9e3):
 *   - rpm-smd-regulator.c: resource-name is packed little-endian ASCII;
 *     qcom,resource-id and qcom,regulator-type are as in vendor-kernel.dtb;
 *     qcom,set=3 means active+sleep.  rpm_vreg_aggregate_params() aggregates
 *     enable/voltage/mode by max and current by sum; RPM-KVP current is mA
 *     after MICRO_TO_MILLI(), so a BT load request of 1 uA contributes zero
 *     unless other consumers make the integer sum cross a milliampere.
 *   - S3/S5 are smpa id 3/5, type 1 (SMPS); L7/L17/L25 are ldoa id 7/17/25,
 *     type 0 (LDO); BOB pin1 is bobb id 1, type 4, with qcom,use-pin-ctrl-
 *     voltage1 so its voltage index is pcv1, and qcom,init-bob-mode=2.
 *   - RF_CLK2_PIN is not a regulator and not TLMM pinmux.  It is an RPM
 *     clock-buffer resource: resource type clka, id 5, key pccb; clock-rpm.c
 *     sends 1/0 to active and sleep for the non-active-only clock.
 *   - S5 also has qcom,init-pin-ctrl-mode=8 and qcom,send-defaults; that is
 *     an RPM regulator parameter pcmd, not a TLMM pin control.  It is kept
 *     as descriptor metadata and is never overwritten by this model.
 *
 * The model has no MMIO/RPM transport.  apply() is a host callback carrying
 * the exact (type, id, set, key, wire value) tuple.  No executable request is
 * emitted until an owner-boot/reconciled baseline is installed.  Android
 * off-state observations are an explicit non-authoritative baseline source
 * and are rejected; a disabled rail's voltage readback is not an enable state
 * or an XNU write-back value.
 */

#define WCN_BT_B3D_RESOURCE_COUNT 7u
#define WCN_BT_B3D_CONSUMER_COUNT 8u
#define WCN_BT_B3D_SET_COUNT 2u
#define WCN_BT_B3D_FIELD_COUNT 4u
#define WCN_BT_B3D_BT_CONSUMER 0u
#define WCN_BT_B3D_CURRENT_MAX_UA (0x1FFFu * 1000u)

enum wcn_bt_b3d_resource_id {
    WCN_BT_B3D_RES_S3 = 0,
    WCN_BT_B3D_RES_S5,
    WCN_BT_B3D_RES_L7,
    WCN_BT_B3D_RES_L17,
    WCN_BT_B3D_RES_L25,
    WCN_BT_B3D_RES_BOB_PIN1,
    WCN_BT_B3D_RES_RF_CLK2_PIN,
    WCN_BT_B3D_RESOURCE_END
};

enum wcn_bt_b3d_set_id {
    WCN_BT_B3D_SET_ACTIVE = 0,
    WCN_BT_B3D_SET_SLEEP = 1
};

enum wcn_bt_b3d_field_id {
    WCN_BT_B3D_FIELD_ENABLE = 0,
    WCN_BT_B3D_FIELD_VOLTAGE,
    WCN_BT_B3D_FIELD_CURRENT,
    WCN_BT_B3D_FIELD_MODE
};

#define WCN_BT_B3D_BIT(field) (1u << (unsigned)(field))
#define WCN_BT_B3D_MASK_ENABLE WCN_BT_B3D_BIT(WCN_BT_B3D_FIELD_ENABLE)
#define WCN_BT_B3D_MASK_VOLTAGE WCN_BT_B3D_BIT(WCN_BT_B3D_FIELD_VOLTAGE)
#define WCN_BT_B3D_MASK_CURRENT WCN_BT_B3D_BIT(WCN_BT_B3D_FIELD_CURRENT)
#define WCN_BT_B3D_MASK_MODE WCN_BT_B3D_BIT(WCN_BT_B3D_FIELD_MODE)
#define WCN_BT_B3D_MASK_REGULATOR (WCN_BT_B3D_MASK_ENABLE | \
                                    WCN_BT_B3D_MASK_VOLTAGE | \
                                    WCN_BT_B3D_MASK_CURRENT | \
                                    WCN_BT_B3D_MASK_MODE)

/* Packed little-endian strings used by the vendor RPM-SMD ABI. */
#define WCN_BT_B3D_RTYPE_SMPA 0x61706d73u  /* "smpa" */
#define WCN_BT_B3D_RTYPE_LDOA 0x616f646cu  /* "ldoa" */
#define WCN_BT_B3D_RTYPE_BOBB 0x62626f62u  /* "bobb" */
#define WCN_BT_B3D_RTYPE_CLKA 0x616b6c63u  /* "clka" (RPM clock buffer A) */
#define WCN_BT_B3D_KEY_SWEN 0x6e657773u    /* enable */
#define WCN_BT_B3D_KEY_UV 0x00007675u      /* voltage in microvolts */
#define WCN_BT_B3D_KEY_MA 0x0000616du      /* current in milliamps */
#define WCN_BT_B3D_KEY_SSMD 0x646d7373u    /* SMPS mode */
#define WCN_BT_B3D_KEY_LSMD 0x646d736cu    /* LDO mode */
#define WCN_BT_B3D_KEY_PCMD 0x646d6370u    /* RPM pin-control mode */
#define WCN_BT_B3D_KEY_BOBM 0x6d626f62u    /* BOB mode */
#define WCN_BT_B3D_KEY_PCV1 0x31766370u    /* BOB pin-ctrl voltage 1 */
#define WCN_BT_B3D_KEY_PCCB 0x62636370u    /* clock buffer pin-ctrl enable */

struct wcn_bt_b3d_resource_desc {
    const char *name;
    const char *parent;
    uint32_t resource_type;
    uint32_t resource_id;
    uint32_t regulator_type;       /* 0 LDO, 1 SMPS, 4 BOB, 0xff clock */
    uint8_t qcom_set;              /* bit0 active, bit1 sleep */
    uint8_t is_clock;
    uint8_t supported_mask;        /* enum wcn_bt_b3d_field_id bits */
    uint8_t mode_max;
    uint32_t enable_key;
    uint32_t voltage_key;
    uint32_t current_key;
    uint32_t mode_key;
    uint32_t min_microvolt;
    uint32_t max_microvolt;
    uint32_t bt_voltage_uv;
    uint32_t bt_load_ua;
    uint8_t bt_has_load;
    uint32_t default_key;          /* non-BT probe/default parameter */
    uint32_t default_value;
    uint8_t has_default;
    uint8_t send_defaults;
    uint32_t pwm_threshold_current_ua;
};

static inline const struct wcn_bt_b3d_resource_desc *
wcn_bt_b3d_resource_desc(unsigned resource)
{
    static const struct wcn_bt_b3d_resource_desc table[] = {
        {
            "pm8998_s3", "rpm-smd/rpm_requests (no parent-supply in DT)",
            WCN_BT_B3D_RTYPE_SMPA, 3u, 1u, 3u, 0u,
            WCN_BT_B3D_MASK_REGULATOR, 2u,
            WCN_BT_B3D_KEY_SWEN, WCN_BT_B3D_KEY_UV, WCN_BT_B3D_KEY_MA,
            WCN_BT_B3D_KEY_SSMD, 1352000u, 1352000u, 1352000u, 1u, 1u,
            0u, 0u, 0u, 0u, 0u
        },
        {
            "pm8998_s5", "rpm-smd/rpm_requests (no parent-supply in DT)",
            WCN_BT_B3D_RTYPE_SMPA, 5u, 1u, 3u, 0u,
            WCN_BT_B3D_MASK_REGULATOR, 2u,
            WCN_BT_B3D_KEY_SWEN, WCN_BT_B3D_KEY_UV, WCN_BT_B3D_KEY_MA,
            WCN_BT_B3D_KEY_SSMD, 1904000u, 2040000u, 2040000u, 1u, 1u,
            WCN_BT_B3D_KEY_PCMD, 8u, 1u, 1u, 0u
        },
        {
            "pm8998_l7", "rpm-smd/rpm_requests (no parent-supply in DT)",
            WCN_BT_B3D_RTYPE_LDOA, 7u, 0u, 3u, 0u,
            WCN_BT_B3D_MASK_REGULATOR, 1u,
            WCN_BT_B3D_KEY_SWEN, WCN_BT_B3D_KEY_UV, WCN_BT_B3D_KEY_MA,
            WCN_BT_B3D_KEY_LSMD, 1800000u, 1800000u, 1800000u, 1u, 1u,
            0u, 0u, 0u, 0u, 0u
        },
        {
            "pm8998_l17", "rpm-smd/rpm_requests (no parent-supply in DT)",
            WCN_BT_B3D_RTYPE_LDOA, 17u, 0u, 3u, 0u,
            WCN_BT_B3D_MASK_REGULATOR, 1u,
            WCN_BT_B3D_KEY_SWEN, WCN_BT_B3D_KEY_UV, WCN_BT_B3D_KEY_MA,
            WCN_BT_B3D_KEY_LSMD, 1304000u, 1304000u, 1304000u, 1u, 1u,
            0u, 0u, 0u, 0u, 0u
        },
        {
            "pm8998_l25", "rpm-smd/rpm_requests (no parent-supply in DT)",
            WCN_BT_B3D_RTYPE_LDOA, 25u, 0u, 3u, 0u,
            WCN_BT_B3D_MASK_REGULATOR, 1u,
            WCN_BT_B3D_KEY_SWEN, WCN_BT_B3D_KEY_UV, WCN_BT_B3D_KEY_MA,
            WCN_BT_B3D_KEY_LSMD, 3104000u, 3312000u, 3312000u, 1u, 1u,
            0u, 0u, 0u, 0u, 0u
        },
        {
            "pm8998_bob_pin1", "rpm-smd/rpm_requests (no parent-supply in DT)",
            WCN_BT_B3D_RTYPE_BOBB, 1u, 4u, 3u, 0u,
            WCN_BT_B3D_MASK_ENABLE | WCN_BT_B3D_MASK_VOLTAGE |
                WCN_BT_B3D_MASK_MODE, 3u,
            WCN_BT_B3D_KEY_SWEN, WCN_BT_B3D_KEY_PCV1, 0u,
            WCN_BT_B3D_KEY_BOBM, 3312000u, 3600000u, 3600000u, 0u, 0u,
            WCN_BT_B3D_KEY_BOBM, 2u, 1u, 0u, 2000000u
        },
        {
            "clk_rf_clk2_pin",
            "rpm-smd/rpm_requests clka id5 (peer rf_clk2_pin_ao; no parent vote in BT DT)",
            WCN_BT_B3D_RTYPE_CLKA, 5u, 0xffu, 3u, 1u,
            WCN_BT_B3D_MASK_ENABLE, 0u,
            WCN_BT_B3D_KEY_PCCB, 0u, 0u, 0u,
            0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u
        },
    };
    if (resource >= WCN_BT_B3D_RESOURCE_COUNT)
        return NULL;
    return &table[resource];
}

/* -------------------------------------------------------------------------
 * B3e: transaction-level PVT1 RPM power model.
 *
 * Stage 1 (above) maps the seven resources named by the PVT1 WCN3990 node.
 * This section models request *transactions*, not independent field writes:
 * an rpm-smd-regulator call may defer voltage/load in the child request,
 * merge those dirty fields into a later enable/disable aggregate, send active
 * before sleep, and choose acked versus no-ACK delivery per request.  The
 * RF_CLK2_PIN path is separate: rpm_clk_prepare/unprepare sends active and
 * sleep as two one-KVP ACK-waiting messages.
 *
 * This remains host-only.  submit() is a transport boundary; nothing here
 * maps RPM memory, touches ranges, or calls SCM/RPM.
 */

#define WCN_BT_B3E_MAX_KVP 4u
#define WCN_BT_B3E_CLIENT_BT 1u
#define WCN_BT_B3E_CLIENT_OTHER 2u

enum wcn_bt_b3e_status {
    WCN_BT_B3E_OK = 0,
    WCN_BT_B3E_ERR_ARG = -1,
    WCN_BT_B3E_ERR_SESSION = -2,
    WCN_BT_B3E_ERR_GENERATION = -3,
    WCN_BT_B3E_ERR_BASELINE_SOURCE = -4,
    WCN_BT_B3E_ERR_BASELINE_UNKNOWN = -5,
    WCN_BT_B3E_ERR_SLEEP_UNKNOWN = -6,
    WCN_BT_B3E_ERR_INVALID = -7,
    WCN_BT_B3E_ERR_BUSY = -8,
    WCN_BT_B3E_ERR_DUPLICATE = -9,
    WCN_BT_B3E_ERR_NOT_HELD = -10,
    WCN_BT_B3E_ERR_DELIVERY_FAILED = -11,
    WCN_BT_B3E_ERR_DELIVERY_UNKNOWN = -12,
    WCN_BT_B3E_ERR_ACK_CORRELATION = -13,
    WCN_BT_B3E_ERR_ACK_STALE = -14,
    WCN_BT_B3E_ERR_ACK_DUPLICATE = -15,
    WCN_BT_B3E_ERR_ROLLBACK_FAILED = -16,
    WCN_BT_B3E_ERR_ROLLBACK_UNKNOWN = -17,
    WCN_BT_B3E_ERR_UNKNOWN_STATE = -18,
    WCN_BT_B3E_ERR_UNCONFIRMED = -19,
    WCN_BT_B3E_ERR_CONFIRMATION_MISMATCH = -20,
    WCN_BT_B3E_ERR_CONFIRMATION_NOT_PENDING = -21,
    WCN_BT_B3E_ERR_CONFIRMATION_SOURCE = -22,
    WCN_BT_B3E_ERR_CONFIRMATION_STALE = -23
};

enum wcn_bt_b3e_baseline_source {
    WCN_BT_B3E_BASELINE_UNKNOWN = 0,
    WCN_BT_B3E_BASELINE_ANDROID_SNAPSHOT,
    WCN_BT_B3E_BASELINE_OWNER_BOOT,
    WCN_BT_B3E_BASELINE_OWNER_RECONCILED
};

enum wcn_bt_b3e_sleep_state {
    WCN_BT_B3E_SLEEP_UNKNOWN = 0,
    WCN_BT_B3E_SLEEP_INHERITS_ACTIVE = 1, /* no independent sleep request sent */
    WCN_BT_B3E_SLEEP_EXPLICIT = 2        /* independent sleep was historically flushed/accepted in the owner cache */
};

enum wcn_bt_b3e_cell_state {
    WCN_BT_B3E_CELL_UNKNOWN = 0,
    WCN_BT_B3E_CELL_CACHED_LOCAL = 1,   /* owner baseline/vendor cache, never a staged transmit intent */
    WCN_BT_B3E_CELL_BUFFERED_SLEEP = 2, /* handed to rpm-smd sleep tree; not cancelable here */
    WCN_BT_B3E_CELL_QUEUED_NO_ACK = 3,  /* immediate request queued without waitable ACK */
    WCN_BT_B3E_CELL_REMOTE_CONFIRMED = 4
};
enum wcn_bt_b3e_observation_source {
    WCN_BT_B3E_OBS_UNKNOWN = 0,
    WCN_BT_B3E_OBS_LOCAL_CACHE = 1,          /* explicitly rejected */
    WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK = 2
};
enum wcn_bt_b3e_txn_kind {
    WCN_BT_B3E_TXN_REGULATOR = 0,
    WCN_BT_B3E_TXN_CLOCK = 1
};

/* Delivery values are returned by submit() in delivery.status.  A successful
 * no-ACK submit means the local sender accepted/queued the message and the
 * vendor driver marks its local request cache valid.  It is not evidence that
 * RPM executed it.  rpm-smd.c allocates a delete_on_ack wait-list node even
 * for noack=true, but no completion/query handle remains for the caller. */
enum wcn_bt_b3e_delivery_status {
    WCN_BT_B3E_DELIVERY_ACKED = 1,
    WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK = 2,
    /* The callback has accepted the sleep KVP in the rpm-smd coalescing tree.
     * No owner-local cancel state exists in this interface: the vendor tree
     * has no per-client removal operation and flush is not owner-gated. */
    WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP = 3,
    WCN_BT_B3E_DELIVERY_FAILED = -1,
    WCN_BT_B3E_DELIVERY_UNKNOWN = -2,
    WCN_BT_B3E_DELIVERY_STALE_ACK = -3,
    WCN_BT_B3E_DELIVERY_DUPLICATE_ACK = -4
};

struct wcn_bt_b3e_kvp {
    uint8_t field;
    uint32_t key;
    uint32_t value;
};

struct wcn_bt_b3e_txn {
    uint64_t request_id;
    uint32_t owner_session;
    uint32_t owner_generation;
    uint8_t client;
    uint8_t resource;
    uint8_t set;
    uint8_t kind;
    uint8_t ack_requested;  /* vendor driver requested/asked to wait */
    uint8_t force_ack;      /* host policy requires ACK on a waitable direct txn */
    uint8_t buffered_sleep; /* rpm-smd sleep tree: no per-txn ACK possible */
    uint8_t ack_required;   /* effective immediate ACK wait (never 1 for buffered) */
    uint8_t kvp_count;
    struct wcn_bt_b3e_kvp kvp[WCN_BT_B3E_MAX_KVP];
};

struct wcn_bt_b3e_delivery {
    int status;
    uint32_t owner_session;
    uint32_t owner_generation;
    uint64_t request_id;
};

typedef int (*wcn_bt_b3e_submit_fn)(void *ctx,
                                    const struct wcn_bt_b3e_txn *txn,
                                    struct wcn_bt_b3e_delivery *delivery);

struct wcn_bt_b3d_setpoint {
    uint8_t valid_mask;
    uint8_t enable;
    uint32_t voltage_uv;
    uint32_t load_ua;
    uint8_t mode;
};
struct wcn_bt_b3e_baseline {
    struct wcn_bt_b3d_setpoint active;
    struct wcn_bt_b3d_setpoint sleep;
    uint8_t active_valid_mask;   /* fields previously valid/sent in active */
    uint8_t sleep_valid_mask;    /* meaningful only for EXPLICIT */
    uint8_t startup_pending_mask;/* e.g. BOB bobm=2 before first aggregate */
    uint8_t sleep_pending_mask;  /* vendor aggr_req_sleep.modified cache */
    uint8_t sleep_state;         /* enum wcn_bt_b3e_sleep_state */
    uint8_t wait_for_ack_active;
    uint8_t wait_for_ack_sleep;
};

struct wcn_bt_b3e_cell {
    uint8_t known;
    uint32_t wire;
};

struct wcn_bt_b3e_counters {
    uint64_t transactions;
    uint64_t ack_required;
    uint64_t queued_no_ack;
    uint64_t buffered_sleep;
    uint64_t definite_failed;
    uint64_t unknown;
    uint64_t stale_ack;
    uint64_t duplicate_ack;
};

struct wcn_bt_b3e_model {
    wcn_bt_b3e_submit_fn submit;
    void *ctx;
    uint8_t in_operation;
    uint8_t force_ack_on_active;
    uint32_t owner_session;
    uint32_t owner_generation;
    uint64_t next_request_id;

    struct wcn_bt_b3e_baseline baseline[WCN_BT_B3D_RESOURCE_COUNT];
    uint8_t baseline_known[WCN_BT_B3D_RESOURCE_COUNT];
    uint8_t baseline_source[WCN_BT_B3D_RESOURCE_COUNT];
    uint32_t baseline_session[WCN_BT_B3D_RESOURCE_COUNT];
    uint32_t baseline_generation[WCN_BT_B3D_RESOURCE_COUNT];

    struct wcn_bt_b3d_setpoint consumer[WCN_BT_B3D_CONSUMER_COUNT]
                                               [WCN_BT_B3D_RESOURCE_COUNT]
                                               [WCN_BT_B3D_SET_COUNT];
    struct wcn_bt_b3e_cell current[WCN_BT_B3D_RESOURCE_COUNT]
                                         [WCN_BT_B3D_SET_COUNT]
                                         [WCN_BT_B3D_FIELD_COUNT];
    uint8_t valid_mask[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT];
    uint8_t confirmed_mask[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT];
    uint64_t last_commit_id[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT]
                            [WCN_BT_B3D_FIELD_COUNT];
    uint64_t unconfirmed_mask;
    uint8_t local_release_complete;
    uint8_t release_unconfirmed;
    uint8_t modified_mask[WCN_BT_B3D_RESOURCE_COUNT];
    uint8_t sleep_pending_mask[WCN_BT_B3D_RESOURCE_COUNT];
    uint8_t sleep_sent[WCN_BT_B3D_RESOURCE_COUNT];
    uint8_t wait_for_ack[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT];

    uint8_t bt_held;
    uint8_t bt_demand_installed;
    uint8_t bt_on_mask;
    uint8_t bt_touch_mask;
    uint8_t clock_on;
    uint64_t unknown_mask;
    struct wcn_bt_b3e_counters counters;
};

static inline uint64_t wcn_bt_b3e_cell_bit(unsigned resource, unsigned set,
                                            unsigned field)
{
    unsigned index = ((resource * WCN_BT_B3D_SET_COUNT) + set) *
                     WCN_BT_B3D_FIELD_COUNT + field;
    return 1ULL << index;
}

static inline int wcn_bt_b3e_source_is_owner(unsigned source)
{
    return source == WCN_BT_B3E_BASELINE_OWNER_BOOT ||
           source == WCN_BT_B3E_BASELINE_OWNER_RECONCILED;
}

static inline int wcn_bt_b3d_setpoint_equal(
    const struct wcn_bt_b3d_resource_desc *desc,
    const struct wcn_bt_b3d_setpoint *a,
    const struct wcn_bt_b3d_setpoint *b)
{
    if ((desc->supported_mask & WCN_BT_B3D_MASK_ENABLE) &&
        a->enable != b->enable)
        return 0;
    if ((desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE) &&
        a->voltage_uv != b->voltage_uv)
        return 0;
    if ((desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) &&
        a->load_ua != b->load_ua)
        return 0;
    if ((desc->supported_mask & WCN_BT_B3D_MASK_MODE) &&
        a->mode != b->mode)
        return 0;
    return 1;
}

static inline uint32_t wcn_bt_b3e_wire_value(
    const struct wcn_bt_b3d_resource_desc *desc, unsigned field,
    const struct wcn_bt_b3d_setpoint *point)
{
    switch (field) {
    case WCN_BT_B3D_FIELD_ENABLE: return point->enable;
    case WCN_BT_B3D_FIELD_VOLTAGE: return point->voltage_uv;
    case WCN_BT_B3D_FIELD_CURRENT: {
        uint32_t value = point->load_ua / 1000u;
        uint32_t max = desc->supported_mask & WCN_BT_B3D_MASK_CURRENT ?
            0x1FFFu : 0u;
        return value > max ? max : value;
    }
    case WCN_BT_B3D_FIELD_MODE: return point->mode;
    default: return 0u;
    }
}

static inline int wcn_bt_b3d_validate_point(
    const struct wcn_bt_b3d_resource_desc *desc,
    const struct wcn_bt_b3d_setpoint *point, int exact)
{
    if (!desc || !point)
        return 0;
    if (point->valid_mask & (uint8_t)~desc->supported_mask)
        return 0;
    if (exact && point->valid_mask != desc->supported_mask)
        return 0;
    if ((point->valid_mask & WCN_BT_B3D_MASK_ENABLE) && point->enable > 1u)
        return 0;
    if ((point->valid_mask & WCN_BT_B3D_MASK_VOLTAGE) &&
        (point->voltage_uv < desc->min_microvolt ||
         point->voltage_uv > desc->max_microvolt))
        return 0;
    if ((point->valid_mask & WCN_BT_B3D_MASK_CURRENT) &&
        point->load_ua > WCN_BT_B3D_CURRENT_MAX_UA)
        return 0;
    if ((point->valid_mask & WCN_BT_B3D_MASK_MODE) &&
        point->mode > desc->mode_max)
        return 0;
    return 1;
}

static inline void wcn_bt_power_b3e_init(
    struct wcn_bt_b3e_model *model, wcn_bt_b3e_submit_fn submit, void *ctx)
{
    if (!model)
        return;
    memset(model, 0, sizeof(*model));
    model->submit = submit;
    model->ctx = ctx;
    model->next_request_id = 1u;
}

static inline int wcn_bt_power_b3e_bind_owner(
    struct wcn_bt_b3e_model *model, uint32_t session, uint32_t generation)
{
    if (!model || !session || !generation)
        return WCN_BT_B3E_ERR_ARG;
    if (model->owner_session || model->owner_generation)
        return WCN_BT_B3E_ERR_BUSY;
    model->owner_session = session;
    model->owner_generation = generation;
    return WCN_BT_B3E_OK;
}

/* Host policy only: this does not edit DT.  It promotes every immediate,
 * waitable active transaction to a matching ACK request, including valid
 * decreases/withdrawals for diagnostics.  rpm-smd sleep-set requests are
 * buffered before transmission, so force_ack is intentionally 0 there. */
static inline int wcn_bt_power_b3e_set_force_ack_policy(
    struct wcn_bt_b3e_model *model, int enabled)
{
    if (!model)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    model->force_ack_on_active = enabled ? 1u : 0u;
    return WCN_BT_B3E_OK;
}
static inline int wcn_bt_power_b3e_set_baseline(
    struct wcn_bt_b3e_model *model, unsigned resource,
    const struct wcn_bt_b3e_baseline *baseline, unsigned source,
    uint32_t session, uint32_t generation)
{
    if (!model || !baseline || resource >= WCN_BT_B3D_RESOURCE_COUNT)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (!model->owner_session || !model->owner_generation)
        return WCN_BT_B3E_ERR_BASELINE_UNKNOWN;
    if (session != model->owner_session)
        return WCN_BT_B3E_ERR_SESSION;
    if (generation != model->owner_generation)
        return WCN_BT_B3E_ERR_GENERATION;
    if (!wcn_bt_b3e_source_is_owner(source))
        return WCN_BT_B3E_ERR_BASELINE_SOURCE;
    if (model->baseline_known[resource])
        return WCN_BT_B3E_ERR_DUPLICATE;

    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc)
        return WCN_BT_B3E_ERR_ARG;
    if (!wcn_bt_b3d_validate_point(desc, &baseline->active, 1) ||
        !wcn_bt_b3d_validate_point(desc, &baseline->sleep, 1))
        return WCN_BT_B3E_ERR_INVALID;
    if (baseline->active_valid_mask & (uint8_t)~desc->supported_mask)
        return WCN_BT_B3E_ERR_INVALID;
    if (baseline->sleep_valid_mask & (uint8_t)~desc->supported_mask)
        return WCN_BT_B3E_ERR_INVALID;
    if (baseline->startup_pending_mask & (uint8_t)~desc->supported_mask)
        return WCN_BT_B3E_ERR_INVALID;
    if (baseline->sleep_pending_mask & (uint8_t)~desc->supported_mask)
        return WCN_BT_B3E_ERR_INVALID;
    if (baseline->wait_for_ack_active > 1u ||
        baseline->wait_for_ack_sleep > 1u)
        return WCN_BT_B3E_ERR_INVALID;

    if (baseline->sleep_state == WCN_BT_B3E_SLEEP_UNKNOWN)
        return WCN_BT_B3E_ERR_SLEEP_UNKNOWN;
    if (baseline->sleep_state == WCN_BT_B3E_SLEEP_INHERITS_ACTIVE) {
        if (baseline->sleep_valid_mask != 0u)
            return WCN_BT_B3E_ERR_INVALID;
        if (!wcn_bt_b3d_setpoint_equal(desc, &baseline->active,
                                       &baseline->sleep))
            return WCN_BT_B3E_ERR_INVALID;
    } else if (baseline->sleep_state != WCN_BT_B3E_SLEEP_EXPLICIT) {
        return WCN_BT_B3E_ERR_INVALID;
    }

    if (desc->is_clock) {
        /* rpm_clk_prepare's last-active/last-sleep votes are only safe to
         * override when both cache values are known. */
        if (baseline->sleep_state != WCN_BT_B3E_SLEEP_EXPLICIT ||
            !(baseline->active_valid_mask & WCN_BT_B3D_MASK_ENABLE) ||
            !(baseline->sleep_valid_mask & WCN_BT_B3D_MASK_ENABLE))
            return WCN_BT_B3E_ERR_SLEEP_UNKNOWN;
    }

    model->baseline[resource] = *baseline;
    model->baseline_known[resource] = 1u;
    model->baseline_source[resource] = (uint8_t)source;
    model->baseline_session[resource] = session;
    model->baseline_generation[resource] = generation;
    model->valid_mask[resource][WCN_BT_B3D_SET_ACTIVE] =
        baseline->active_valid_mask;
    model->valid_mask[resource][WCN_BT_B3D_SET_SLEEP] =
        baseline->sleep_state == WCN_BT_B3E_SLEEP_EXPLICIT ?
            baseline->sleep_valid_mask : 0u;
    model->modified_mask[resource] = baseline->startup_pending_mask;
    model->sleep_pending_mask[resource] = baseline->sleep_pending_mask;
    model->sleep_sent[resource] =
        baseline->sleep_state == WCN_BT_B3E_SLEEP_EXPLICIT ? 1u : 0u;
    model->wait_for_ack[resource][WCN_BT_B3D_SET_ACTIVE] =
        baseline->wait_for_ack_active;
    model->wait_for_ack[resource][WCN_BT_B3D_SET_SLEEP] =
        baseline->wait_for_ack_sleep;

    for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
        const struct wcn_bt_b3d_setpoint *point = set ==
            WCN_BT_B3D_SET_ACTIVE ? &baseline->active : &baseline->sleep;
        for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT; field++) {
            if (!(desc->supported_mask & WCN_BT_B3D_BIT(field)))
                continue;
            model->current[resource][set][field].known = 1u;
            model->current[resource][set][field].wire =
                wcn_bt_b3e_wire_value(desc, field, point);
        }
    }
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_power_b3e_set_consumer(
    struct wcn_bt_b3e_model *model, unsigned consumer, unsigned resource,
    unsigned set, const struct wcn_bt_b3d_setpoint *point)
{
    if (!model || !point || consumer == WCN_BT_B3D_BT_CONSUMER ||
        consumer >= WCN_BT_B3D_CONSUMER_COUNT ||
        resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (model->unknown_mask)
        return WCN_BT_B3E_ERR_UNKNOWN_STATE;
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->qcom_set & (1u << set)))
        return WCN_BT_B3E_ERR_ARG;
    if (!model->baseline_known[resource])
        return WCN_BT_B3E_ERR_BASELINE_UNKNOWN;
    if (!wcn_bt_b3d_validate_point(desc, point, 0))
        return WCN_BT_B3E_ERR_INVALID;
    model->consumer[consumer][resource][set] = *point;
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_power_b3e_clear_consumer(
    struct wcn_bt_b3e_model *model, unsigned consumer, unsigned resource,
    unsigned set)
{
    if (!model || consumer == WCN_BT_B3D_BT_CONSUMER ||
        consumer >= WCN_BT_B3D_CONSUMER_COUNT ||
        resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (model->unknown_mask)
        return WCN_BT_B3E_ERR_UNKNOWN_STATE;
    memset(&model->consumer[consumer][resource][set], 0,
           sizeof(model->consumer[consumer][resource][set]));
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_desired(
    const struct wcn_bt_b3e_model *model, unsigned resource, unsigned set,
    uint32_t desired[WCN_BT_B3D_FIELD_COUNT])
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !model->baseline_known[resource])
        return WCN_BT_B3E_ERR_BASELINE_UNKNOWN;
    const struct wcn_bt_b3d_setpoint *base = set == WCN_BT_B3D_SET_ACTIVE ?
        &model->baseline[resource].active : &model->baseline[resource].sleep;
    uint32_t enable = base->enable;
    uint32_t voltage = base->voltage_uv;
    uint32_t mode = base->mode;
    uint64_t total_load_ua = base->load_ua;

    for (unsigned consumer = 0; consumer < WCN_BT_B3D_CONSUMER_COUNT;
         consumer++) {
        const struct wcn_bt_b3d_setpoint *point =
            &model->consumer[consumer][resource][set];
        if (!wcn_bt_b3d_validate_point(desc, point, 0))
            return WCN_BT_B3E_ERR_INVALID;
        if ((point->valid_mask & WCN_BT_B3D_MASK_ENABLE) &&
            point->enable > enable)
            enable = point->enable;
        if ((point->valid_mask & WCN_BT_B3D_MASK_VOLTAGE) &&
            point->voltage_uv > voltage)
            voltage = point->voltage_uv;
        if (point->valid_mask & WCN_BT_B3D_MASK_CURRENT)
            total_load_ua += point->load_ua;
        if ((point->valid_mask & WCN_BT_B3D_MASK_MODE) &&
            point->mode > mode)
            mode = point->mode;
    }

    uint64_t current_ma64 = total_load_ua / 1000u;
    uint32_t current_ma = current_ma64 > 0x1FFFu ?
        0x1FFFu : (uint32_t)current_ma64;
    desired[WCN_BT_B3D_FIELD_ENABLE] = enable;
    desired[WCN_BT_B3D_FIELD_VOLTAGE] = voltage;
    desired[WCN_BT_B3D_FIELD_CURRENT] = current_ma;
    desired[WCN_BT_B3D_FIELD_MODE] = mode;
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_all_baselines_ready(
    const struct wcn_bt_b3e_model *model)
{
    if (!model || !model->owner_session || !model->owner_generation)
        return 0;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        if (!model->baseline_known[resource] ||
            !wcn_bt_b3e_source_is_owner(model->baseline_source[resource]) ||
            model->baseline_session[resource] != model->owner_session ||
            model->baseline_generation[resource] != model->owner_generation)
            return 0;
    }
    return 1;
}

static inline uint32_t wcn_bt_b3e_key_for_field(
    const struct wcn_bt_b3d_resource_desc *desc, unsigned field)
{
    switch (field) {
    case WCN_BT_B3D_FIELD_ENABLE: return desc->enable_key;
    case WCN_BT_B3D_FIELD_VOLTAGE: return desc->voltage_key;
    case WCN_BT_B3D_FIELD_CURRENT: return desc->current_key;
    case WCN_BT_B3D_FIELD_MODE: return desc->mode_key;
    default: return 0u;
    }
}

static inline int wcn_bt_b3e_is_power_level_field(
    const struct wcn_bt_b3d_resource_desc *desc, unsigned field)
{
    /* rpm_vreg_ack_required() treats its power-level mask as ENABLE,
     * VOLTAGE, CURRENT (plus corner/bypass/level fields outside this model).
     * BOB pin1 maps the model's VOLTAGE field to pcv1 = pin-ctrl voltage 1,
     * which is a separate vendor parameter and not in that mask.  Downward
     * BOB pcv1 changes therefore still wait for ACK; the 2026-12-29 Android
     * capture shows DEADFEED on both OFF-phase pcv1 decreases. */
    if (desc && desc->regulator_type == 4u &&
        field == WCN_BT_B3D_FIELD_VOLTAGE)
        return 0;
    return field == WCN_BT_B3D_FIELD_ENABLE ||
           field == WCN_BT_B3D_FIELD_VOLTAGE ||
           field == WCN_BT_B3D_FIELD_CURRENT;
}

/* rpm_vreg_check_modified_requests(): only changed values or previously
 * invalid fields survive into the wire request. */
static inline unsigned wcn_bt_b3e_filter_modified(
    const struct wcn_bt_b3e_model *model,
    const struct wcn_bt_b3d_resource_desc *desc, unsigned resource,
    unsigned set, const uint32_t desired[WCN_BT_B3D_FIELD_COUNT],
    unsigned modified)
{
    unsigned out = 0u;
    for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT; field++) {
        unsigned bit = WCN_BT_B3D_BIT(field);
        if (!(desc->supported_mask & bit) || !(modified & bit))
            continue;
        if (!(model->valid_mask[resource][set] & bit) ||
            model->current[resource][set][field].wire != desired[field])
            out |= bit;
    }
    return out;
}

static inline int wcn_bt_b3e_ack_required(
    const struct wcn_bt_b3e_model *model,
    const struct wcn_bt_b3d_resource_desc *desc, unsigned resource,
    unsigned set, unsigned changed,
    const uint32_t desired[WCN_BT_B3D_FIELD_COUNT])
{
    (void)desc;
    if (model->wait_for_ack[resource][set])
        return 1;
    for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT; field++) {
        unsigned bit = WCN_BT_B3D_BIT(field);
        if (!(changed & bit))
            continue;
        if ((model->valid_mask[resource][set] & bit) &&
            wcn_bt_b3e_is_power_level_field(desc, field) &&
            desired[field] <=
                model->current[resource][set][field].wire)
            continue;
        return 1;
    }
    return 0;
}

static inline int wcn_bt_b3e_build_regulator_txn(
    const struct wcn_bt_b3e_model *model, unsigned resource, unsigned set,
    unsigned changed, const uint32_t desired[WCN_BT_B3D_FIELD_COUNT],
    uint8_t client, struct wcn_bt_b3e_txn *txn)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    static const uint8_t smps_order[] = {
        WCN_BT_B3D_FIELD_ENABLE, WCN_BT_B3D_FIELD_VOLTAGE,
        WCN_BT_B3D_FIELD_CURRENT, WCN_BT_B3D_FIELD_MODE
    };
    static const uint8_t bob_order[] = {
        WCN_BT_B3D_FIELD_ENABLE, WCN_BT_B3D_FIELD_MODE,
        WCN_BT_B3D_FIELD_VOLTAGE
    };
    if (!desc || !txn)
        return WCN_BT_B3E_ERR_ARG;
    memset(txn, 0, sizeof(*txn));
    txn->owner_session = model->owner_session;
    txn->owner_generation = model->owner_generation;
    txn->client = client;
    txn->resource = (uint8_t)resource;
    txn->set = (uint8_t)set;
    txn->kind = WCN_BT_B3E_TXN_REGULATOR;
    unsigned vendor_ack = wcn_bt_b3e_ack_required(
        model, desc, resource, set, changed, desired);
    txn->ack_requested = (uint8_t)vendor_ack;
    txn->buffered_sleep = set == WCN_BT_B3D_SET_SLEEP ? 1u : 0u;
    txn->force_ack = (!txn->buffered_sleep && model->force_ack_on_active) ?
        1u : 0u;
    txn->ack_required = (!txn->buffered_sleep &&
                         (txn->ack_requested || txn->force_ack)) ? 1u : 0u;

    const uint8_t *order = desc->regulator_type == 4u ? bob_order : smps_order;
    unsigned order_count = desc->regulator_type == 4u ? 3u : 4u;
    for (unsigned i = 0; i < order_count; i++) {
        unsigned field = order[i];
        unsigned bit = WCN_BT_B3D_BIT(field);
        if (!(desc->supported_mask & bit) || !(changed & bit))
            continue;
        if (txn->kvp_count >= WCN_BT_B3E_MAX_KVP)
            return WCN_BT_B3E_ERR_INVALID;
        struct wcn_bt_b3e_kvp *kvp = &txn->kvp[txn->kvp_count++];
        kvp->field = (uint8_t)field;
        kvp->key = wcn_bt_b3e_key_for_field(desc, field);
        kvp->value = desired[field];
    }
    return txn->kvp_count ? WCN_BT_B3E_OK : WCN_BT_B3E_ERR_ARG;
}

static inline void wcn_bt_b3e_mark_unknown(
    struct wcn_bt_b3e_model *model, const struct wcn_bt_b3e_txn *txn)
{
    for (unsigned i = 0; i < txn->kvp_count; i++) {
        model->unknown_mask |= wcn_bt_b3e_cell_bit(
            txn->resource, txn->set, txn->kvp[i].field);
        model->valid_mask[txn->resource][txn->set] &=
            (uint8_t)~WCN_BT_B3D_BIT(txn->kvp[i].field);
        model->confirmed_mask[txn->resource][txn->set] &=
            (uint8_t)~WCN_BT_B3D_BIT(txn->kvp[i].field);
        model->unconfirmed_mask &=
            ~wcn_bt_b3e_cell_bit(txn->resource, txn->set,
                                 txn->kvp[i].field);
        model->current[txn->resource][txn->set][txn->kvp[i].field].known = 0u;
    }
}

/* Submit one already-formed RPM transaction.
 *
 * Active/direct transactions are waitable when ack_required=1; an ACK must
 * echo this transaction's session/generation/request id.  Sleep-set messages
 * take rpm-smd.c's sleep tree: submit() reports BUFFERED_SLEEP after local
 * coalescing/acceptance, never an ACK.  A fake ACK on that path is rejected.
 * Definite failure leaves committed state unchanged.  Unknown, stale,
 * duplicate or correlated-wrong delivery poisons the affected cells.
 */
static inline int wcn_bt_b3e_submit_txn(
    struct wcn_bt_b3e_model *model, struct wcn_bt_b3e_txn *txn)
{
    if (!model || !txn || !model->submit)
        return WCN_BT_B3E_ERR_ARG;
    if (txn->buffered_sleep && txn->ack_required)
        return WCN_BT_B3E_ERR_ARG;
    txn->request_id = model->next_request_id++;
    model->counters.transactions++;
    if (txn->ack_required)
        model->counters.ack_required++;

    struct wcn_bt_b3e_delivery delivery;
    memset(&delivery, 0, sizeof(delivery));
    delivery.status = WCN_BT_B3E_DELIVERY_UNKNOWN;
    int rc = model->submit(model->ctx, txn, &delivery);
    if (rc != 0) {
        model->counters.unknown++;
        wcn_bt_b3e_mark_unknown(model, txn);
        return WCN_BT_B3E_ERR_DELIVERY_UNKNOWN;
    }

    if (delivery.status == WCN_BT_B3E_DELIVERY_STALE_ACK) {
        model->counters.stale_ack++;
        wcn_bt_b3e_mark_unknown(model, txn);
        return WCN_BT_B3E_ERR_ACK_STALE;
    }
    if (delivery.status == WCN_BT_B3E_DELIVERY_DUPLICATE_ACK) {
        model->counters.duplicate_ack++;
        wcn_bt_b3e_mark_unknown(model, txn);
        return WCN_BT_B3E_ERR_ACK_DUPLICATE;
    }
    if (delivery.status == WCN_BT_B3E_DELIVERY_FAILED) {
        model->counters.definite_failed++;
        return WCN_BT_B3E_ERR_DELIVERY_FAILED;
    }

    int remote_confirmed = 0;
    if (txn->buffered_sleep) {
        if (delivery.status != WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP) {
            model->counters.unknown++;
            wcn_bt_b3e_mark_unknown(model, txn);
            return WCN_BT_B3E_ERR_DELIVERY_UNKNOWN;
        }
        model->counters.buffered_sleep++;
    } else if (txn->ack_required) {
        if (delivery.status != WCN_BT_B3E_DELIVERY_ACKED) {
            model->counters.unknown++;
            wcn_bt_b3e_mark_unknown(model, txn);
            return WCN_BT_B3E_ERR_DELIVERY_UNKNOWN;
        }
        if (delivery.owner_session != txn->owner_session ||
            delivery.owner_generation != txn->owner_generation ||
            delivery.request_id != txn->request_id) {
            model->counters.unknown++;
            wcn_bt_b3e_mark_unknown(model, txn);
            return WCN_BT_B3E_ERR_ACK_CORRELATION;
        }
        remote_confirmed = 1;
    } else {
        if (delivery.status != WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK) {
            model->counters.unknown++;
            wcn_bt_b3e_mark_unknown(model, txn);
            return WCN_BT_B3E_ERR_DELIVERY_UNKNOWN;
        }
        model->counters.queued_no_ack++;
    }

    for (unsigned i = 0; i < txn->kvp_count; i++) {
        const struct wcn_bt_b3e_kvp *kvp = &txn->kvp[i];
        model->current[txn->resource][txn->set][kvp->field].known = 1u;
        model->current[txn->resource][txn->set][kvp->field].wire = kvp->value;
        model->valid_mask[txn->resource][txn->set] |=
            (uint8_t)WCN_BT_B3D_BIT(kvp->field);
        model->last_commit_id[txn->resource][txn->set][kvp->field] =
            txn->request_id;
        uint64_t cell_bit = wcn_bt_b3e_cell_bit(
            txn->resource, txn->set, kvp->field);
        if (remote_confirmed) {
            model->confirmed_mask[txn->resource][txn->set] |=
                (uint8_t)WCN_BT_B3D_BIT(kvp->field);
            model->unconfirmed_mask &= ~cell_bit;
        } else {
            model->confirmed_mask[txn->resource][txn->set] &=
                (uint8_t)~WCN_BT_B3D_BIT(kvp->field);
            model->unconfirmed_mask |= cell_bit;
        }
    }
    model->wait_for_ack[txn->resource][txn->set] = 0u;
    if (txn->client == WCN_BT_B3E_CLIENT_BT)
        model->bt_touch_mask |= (uint8_t)(1u << txn->resource);
    return WCN_BT_B3E_OK;
}
static inline enum wcn_bt_b3e_cell_state wcn_bt_b3e_cell_state(
    const struct wcn_bt_b3e_model *model, unsigned resource, unsigned set,
    unsigned field)
{
    if (!model || resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT || field >= WCN_BT_B3D_FIELD_COUNT)
        return WCN_BT_B3E_CELL_UNKNOWN;
    uint64_t bit64 = wcn_bt_b3e_cell_bit(resource, set, field);
    uint8_t bit = (uint8_t)WCN_BT_B3D_BIT(field);
    if (model->unknown_mask & bit64)
        return WCN_BT_B3E_CELL_UNKNOWN;
    if (model->confirmed_mask[resource][set] & bit)
        return WCN_BT_B3E_CELL_REMOTE_CONFIRMED;
    if (model->unconfirmed_mask & bit64)
        return set == WCN_BT_B3D_SET_SLEEP ?
            WCN_BT_B3E_CELL_BUFFERED_SLEEP : WCN_BT_B3E_CELL_QUEUED_NO_ACK;
    if (model->valid_mask[resource][set] & bit)
        return WCN_BT_B3E_CELL_CACHED_LOCAL;
    return WCN_BT_B3E_CELL_UNKNOWN;
}

/* Confirm one cell only from an explicit post-commit owner observation.  The
 * observation must target a currently pending cell, carry the same
 * session/generation, identify an owner readback (not the local cache), and
 * be ordered at or after the cell's latest accepted submit id.  This rejects
 * stale same-value observations and duplicate confirmations. */
static inline int wcn_bt_power_b3e_confirm_cell(
    struct wcn_bt_b3e_model *model, unsigned resource, unsigned set,
    unsigned field, uint32_t observed_wire, uint32_t session,
    uint32_t generation, uint64_t observed_after_request_id,
    unsigned source)
{
    if (!model || resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT || field >= WCN_BT_B3D_FIELD_COUNT)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (session != model->owner_session)
        return WCN_BT_B3E_ERR_SESSION;
    if (generation != model->owner_generation)
        return WCN_BT_B3E_ERR_GENERATION;
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->supported_mask & WCN_BT_B3D_BIT(field)))
        return WCN_BT_B3E_ERR_INVALID;
    uint64_t bit64 = wcn_bt_b3e_cell_bit(resource, set, field);
    if ((model->unknown_mask & bit64) ||
        !model->current[resource][set][field].known)
        return WCN_BT_B3E_ERR_UNKNOWN_STATE;
    if (!(model->unconfirmed_mask & bit64))
        return WCN_BT_B3E_ERR_CONFIRMATION_NOT_PENDING;
    if (source != WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK)
        return WCN_BT_B3E_ERR_CONFIRMATION_SOURCE;
    if (observed_after_request_id <
        model->last_commit_id[resource][set][field])
        return WCN_BT_B3E_ERR_CONFIRMATION_STALE;
    if (model->current[resource][set][field].wire != observed_wire)
        return WCN_BT_B3E_ERR_CONFIRMATION_MISMATCH;
    model->confirmed_mask[resource][set] |=
        (uint8_t)WCN_BT_B3D_BIT(field);
    model->unconfirmed_mask &= ~bit64;
    if (model->local_release_complete && !model->unconfirmed_mask &&
        !model->unknown_mask)
        model->release_unconfirmed = 0u;
    return WCN_BT_B3E_OK;
}
/* A local no-ACK release is not recovery proof.  True only after a locally
 * completed release whose every queued-no-ACK cell was independently
 * confirmed for this session and whose session has no unknown cell. */
static inline int wcn_bt_power_b3e_recovery_confirmed(
    const struct wcn_bt_b3e_model *model)
{
    return model && model->local_release_complete &&
           !model->bt_held && !model->release_unconfirmed &&
           model->unconfirmed_mask == 0u && model->unknown_mask == 0u;
}
static inline int wcn_bt_b3e_enabled(const struct wcn_bt_b3e_model *model,
                                     unsigned resource)
{
    for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
        if ((model->valid_mask[resource][set] & WCN_BT_B3D_MASK_ENABLE) &&
            model->current[resource][set][WCN_BT_B3D_FIELD_ENABLE].wire == 1u)
            return 1;
    }
    return 0;
}

static inline int wcn_bt_b3e_shared_valid(
    const struct wcn_bt_b3e_model *model, unsigned resource)
{
    return (model->valid_mask[resource][WCN_BT_B3D_SET_ACTIVE] &
            WCN_BT_B3D_MASK_ENABLE) ||
           (model->valid_mask[resource][WCN_BT_B3D_SET_SLEEP] &
            WCN_BT_B3D_MASK_ENABLE);
}

static inline int wcn_bt_b3e_sleep_differs(
    const struct wcn_bt_b3d_resource_desc *desc,
    const uint32_t active[WCN_BT_B3D_FIELD_COUNT],
    const uint32_t sleep[WCN_BT_B3D_FIELD_COUNT], unsigned modified)
{
    for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT; field++) {
        unsigned bit = WCN_BT_B3D_BIT(field);
        if ((desc->supported_mask & bit) && (modified & bit) &&
            active[field] != sleep[field])
            return 1;
    }
    return 0;
}

/* Mirrors rpm_vreg_aggregate_requests() at the transaction boundary. */
static inline int wcn_bt_b3e_aggregate(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc)
        return WCN_BT_B3E_ERR_ARG;
    uint32_t active[WCN_BT_B3D_FIELD_COUNT] = {0};
    uint32_t sleep[WCN_BT_B3D_FIELD_COUNT] = {0};
    int rc = wcn_bt_b3e_desired(model, resource,
                                WCN_BT_B3D_SET_ACTIVE, active);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    rc = wcn_bt_b3e_desired(model, resource,
                            WCN_BT_B3D_SET_SLEEP, sleep);
    if (rc != WCN_BT_B3E_OK)
        return rc;

    unsigned child_modified = model->modified_mask[resource];
    unsigned sleep_input = model->sleep_pending_mask[resource] |
                           child_modified;
    unsigned active_changed = wcn_bt_b3e_filter_modified(
        model, desc, resource, WCN_BT_B3D_SET_ACTIVE, active,
        child_modified);
    int sleep_context = model->sleep_sent[resource] ||
        wcn_bt_b3e_sleep_differs(desc, active, sleep, sleep_input);
    unsigned sleep_changed = sleep_context ?
        wcn_bt_b3e_filter_modified(model, desc, resource,
                                   WCN_BT_B3D_SET_SLEEP, sleep,
                                   sleep_input) : 0u;

    if (active_changed) {
        struct wcn_bt_b3e_txn txn;
        rc = wcn_bt_b3e_build_regulator_txn(
            model, resource, WCN_BT_B3D_SET_ACTIVE, active_changed,
            active, client, &txn);
        if (rc != WCN_BT_B3E_OK)
            return rc;
        rc = wcn_bt_b3e_submit_txn(model, &txn);
        if (rc != WCN_BT_B3E_OK)
            return rc;
    }

    if (sleep_changed) {
        struct wcn_bt_b3e_txn txn;
        rc = wcn_bt_b3e_build_regulator_txn(
            model, resource, WCN_BT_B3D_SET_SLEEP, sleep_changed,
            sleep, client, &txn);
        if (rc != WCN_BT_B3E_OK)
            return rc;
        rc = wcn_bt_b3e_submit_txn(model, &txn);
        if (rc != WCN_BT_B3E_OK)
            return rc;
        model->sleep_sent[resource] = 1u;
    }

    /* Vendor behavior: when sleep is suppressed, aggr_req_sleep.modified
     * retains the dirty bits even though no request was sent.  Once sleep is
     * actually considered, a filtered result replaces that cache. */
    model->sleep_pending_mask[resource] = sleep_context ? 0u :
        (uint8_t)sleep_input;
    model->modified_mask[resource] = 0u;
    return WCN_BT_B3E_OK;
}

/* Simulate one rpm-smd-regulator setter call.  Voltage/load are deliberately
 * mark-then-maybe-aggregate: while disabled and without a valid enable cache
 * they stay merged in the child request until enable/disable aggregates. */
static inline int wcn_bt_b3e_set_voltage(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE))
        return WCN_BT_B3E_OK;
    model->modified_mask[resource] |= WCN_BT_B3D_MASK_VOLTAGE;
    if (wcn_bt_b3e_enabled(model, resource) ||
        wcn_bt_b3e_shared_valid(model, resource))
        return wcn_bt_b3e_aggregate(model, resource, client);
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_set_load(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->supported_mask & WCN_BT_B3D_MASK_CURRENT))
        return WCN_BT_B3E_OK;
    model->modified_mask[resource] |= WCN_BT_B3D_MASK_CURRENT;
    if (wcn_bt_b3e_enabled(model, resource) ||
        wcn_bt_b3e_shared_valid(model, resource))
        return wcn_bt_b3e_aggregate(model, resource, client);
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_set_mode(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->supported_mask & WCN_BT_B3D_MASK_MODE))
        return WCN_BT_B3E_OK;
    model->modified_mask[resource] |= WCN_BT_B3D_MASK_MODE;
    return wcn_bt_b3e_aggregate(model, resource, client);
}

static inline int wcn_bt_b3e_enable(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    model->modified_mask[resource] |= WCN_BT_B3D_MASK_ENABLE;
    return wcn_bt_b3e_aggregate(model, resource, client);
}

static inline int wcn_bt_b3e_disable(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    model->modified_mask[resource] |= WCN_BT_B3D_MASK_ENABLE;
    return wcn_bt_b3e_aggregate(model, resource, client);
}

/* Direct rpm_clk_prepare/unprepare model: active then sleep, each a separate
 * one-KVP message with mandatory ACK.  The last vote is only advanced after a
 * correlated ACK. */
static inline int wcn_bt_b3e_clock_vote(
    struct wcn_bt_b3e_model *model, unsigned resource, uint32_t value,
    uint8_t client)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !desc->is_clock)
        return WCN_BT_B3E_ERR_ARG;
    for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
        if (!(desc->qcom_set & (1u << set)))
            continue;
        if ((model->valid_mask[resource][set] & WCN_BT_B3D_MASK_ENABLE) &&
            model->current[resource][set][WCN_BT_B3D_FIELD_ENABLE].wire == value)
            continue;
        struct wcn_bt_b3e_txn txn;
        memset(&txn, 0, sizeof(txn));
        txn.owner_session = model->owner_session;
        txn.owner_generation = model->owner_generation;
        txn.client = client;
        txn.resource = (uint8_t)resource;
        txn.set = (uint8_t)set;
        txn.kind = WCN_BT_B3E_TXN_CLOCK;
        txn.ack_requested = 1u;
        txn.buffered_sleep = set == WCN_BT_B3D_SET_SLEEP ? 1u : 0u;
        txn.force_ack = (!txn.buffered_sleep && model->force_ack_on_active) ?
            1u : 0u;
        txn.ack_required = txn.buffered_sleep ? 0u : 1u;
        txn.kvp_count = 1u;
        txn.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
        txn.kvp[0].key = desc->enable_key;
        txn.kvp[0].value = value;
        int rc = wcn_bt_b3e_submit_txn(model, &txn);
        if (rc != WCN_BT_B3E_OK)
            return rc;
    }
    return WCN_BT_B3E_OK;
}

static inline unsigned wcn_bt_b3e_needed_mask(
    const struct wcn_bt_b3e_model *model, unsigned resource,
    const uint32_t active[WCN_BT_B3D_FIELD_COUNT],
    const uint32_t sleep[WCN_BT_B3D_FIELD_COUNT])
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    unsigned mask = model->modified_mask[resource];
    for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT; field++) {
        unsigned bit = WCN_BT_B3D_BIT(field);
        if (!(desc->supported_mask & bit))
            continue;
        if (model->current[resource][WCN_BT_B3D_SET_ACTIVE][field].wire !=
                active[field] ||
            model->current[resource][WCN_BT_B3D_SET_SLEEP][field].wire !=
                sleep[field])
            mask |= bit;
    }
    return mask;
}

/* Generic consumer delta path.  It preserves the same safe operation order:
 * voltage/load/mode first on enable, disable first on disable.  Bluetooth's
 * own acquire/release below uses the stricter vendor call sequence. */
static inline int wcn_bt_b3e_transition_resource(
    struct wcn_bt_b3e_model *model, unsigned resource, uint8_t client)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    uint32_t active[WCN_BT_B3D_FIELD_COUNT] = {0};
    uint32_t sleep[WCN_BT_B3D_FIELD_COUNT] = {0};
    int rc = wcn_bt_b3e_desired(model, resource,
                                WCN_BT_B3D_SET_ACTIVE, active);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    rc = wcn_bt_b3e_desired(model, resource,
                            WCN_BT_B3D_SET_SLEEP, sleep);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    unsigned need = wcn_bt_b3e_needed_mask(model, resource, active, sleep);
    if (!need)
        return WCN_BT_B3E_OK;

    int want_enable = active[WCN_BT_B3D_FIELD_ENABLE] != 0u;
    int current_enabled = wcn_bt_b3e_enabled(model, resource);
    if (want_enable && !current_enabled) {
        need |= WCN_BT_B3D_MASK_VOLTAGE | WCN_BT_B3D_MASK_CURRENT;
        need &= desc->supported_mask;
        if (need & WCN_BT_B3D_MASK_VOLTAGE) {
            rc = wcn_bt_b3e_set_voltage(model, resource, client);
            if (rc != WCN_BT_B3E_OK) return rc;
        }
        if (need & WCN_BT_B3D_MASK_CURRENT) {
            rc = wcn_bt_b3e_set_load(model, resource, client);
            if (rc != WCN_BT_B3E_OK) return rc;
        }
        if (need & WCN_BT_B3D_MASK_MODE) {
            rc = wcn_bt_b3e_set_mode(model, resource, client);
            if (rc != WCN_BT_B3E_OK) return rc;
        }
        return wcn_bt_b3e_enable(model, resource, client);
    }

    if (!want_enable && current_enabled) {
        rc = wcn_bt_b3e_disable(model, resource, client);
        if (rc != WCN_BT_B3E_OK) return rc;
    }
    if (need & WCN_BT_B3D_MASK_VOLTAGE) {
        rc = wcn_bt_b3e_set_voltage(model, resource, client);
        if (rc != WCN_BT_B3E_OK) return rc;
    }
    if (need & WCN_BT_B3D_MASK_CURRENT) {
        rc = wcn_bt_b3e_set_load(model, resource, client);
        if (rc != WCN_BT_B3E_OK) return rc;
    }
    if (need & WCN_BT_B3D_MASK_MODE) {
        rc = wcn_bt_b3e_set_mode(model, resource, client);
        if (rc != WCN_BT_B3E_OK) return rc;
    }
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_reconcile_impl(
    struct wcn_bt_b3e_model *model, int reverse_resources)
{
    if (!wcn_bt_b3e_all_baselines_ready(model))
        return WCN_BT_B3E_ERR_BASELINE_UNKNOWN;
    for (unsigned ordinal = 0; ordinal < WCN_BT_B3D_RESOURCE_COUNT;
         ordinal++) {
        unsigned resource = reverse_resources ?
            (WCN_BT_B3D_RESOURCE_COUNT - 1u - ordinal) : ordinal;
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        if (!desc || desc->is_clock)
            continue;
        int rc = wcn_bt_b3e_transition_resource(
            model, resource, WCN_BT_B3E_CLIENT_OTHER);
        if (rc != WCN_BT_B3E_OK)
            return rc;
    }
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_power_b3e_reconcile(
    struct wcn_bt_b3e_model *model, int reverse_resources)
{
    if (!model)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (model->unknown_mask)
        return WCN_BT_B3E_ERR_UNKNOWN_STATE;
    if (model->release_unconfirmed)
        return WCN_BT_B3E_ERR_UNCONFIRMED;
    model->in_operation = 1u;
    int rc = wcn_bt_b3e_reconcile_impl(model, reverse_resources);
    model->in_operation = 0u;
    return rc;
}

static inline void wcn_bt_b3e_clear_bt_demand(
    struct wcn_bt_b3e_model *model)
{
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            memset(&model->consumer[WCN_BT_B3D_BT_CONSUMER]
                                   [resource][set], 0,
                   sizeof(model->consumer[WCN_BT_B3D_BT_CONSUMER]
                                          [resource][set]));
        }
    }
}

static inline int wcn_bt_b3e_is_unknown_rc(int rc)
{
    return rc == WCN_BT_B3E_ERR_DELIVERY_UNKNOWN ||
           rc == WCN_BT_B3E_ERR_ACK_CORRELATION ||
           rc == WCN_BT_B3E_ERR_ACK_STALE ||
           rc == WCN_BT_B3E_ERR_ACK_DUPLICATE;
}

static inline int wcn_bt_b3e_run_bt_on(struct wcn_bt_b3e_model *model)
{
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        if (desc->is_clock)
            continue;
        int rc = WCN_BT_B3E_OK;
        rc = wcn_bt_b3e_set_voltage(model, resource,
                                    WCN_BT_B3E_CLIENT_BT);
        if (rc != WCN_BT_B3E_OK) return rc;
        if ((desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) &&
            desc->bt_has_load) {
            rc = wcn_bt_b3e_set_load(model, resource,
                                     WCN_BT_B3E_CLIENT_BT);
            if (rc != WCN_BT_B3E_OK) return rc;
        }
        rc = wcn_bt_b3e_enable(model, resource, WCN_BT_B3E_CLIENT_BT);
        if (rc != WCN_BT_B3E_OK) return rc;
        model->bt_on_mask |= (uint8_t)(1u << resource);
    }
    const unsigned clock_resource = WCN_BT_B3D_RES_RF_CLK2_PIN;
    int rc = wcn_bt_b3e_clock_vote(model, clock_resource, 1u,
                                   WCN_BT_B3E_CLIENT_BT);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    model->clock_on = 1u;
    return WCN_BT_B3E_OK;
}

/* Reverse of bluetooth_power(on): clock first, then BOB..IO; for each rail,
 * disable then lower voltage and clear load.  A rail bit remains set until all
 * its cleanup operations complete, so a definite retry has no hidden state. */
static inline int wcn_bt_b3e_run_bt_off(struct wcn_bt_b3e_model *model)
{
    const unsigned clock_resource = WCN_BT_B3D_RES_RF_CLK2_PIN;
    int rc = wcn_bt_b3e_clock_vote(model, clock_resource, 0u,
                                   WCN_BT_B3E_CLIENT_BT);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    model->clock_on = 0u;
    model->bt_touch_mask &= (uint8_t)~(1u << clock_resource);

    for (unsigned ordinal = 0; ordinal < WCN_BT_B3D_RESOURCE_COUNT;
         ordinal++) {
        unsigned resource = WCN_BT_B3D_RESOURCE_COUNT - 1u - ordinal;
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        if (!desc || desc->is_clock)
            continue;
        uint8_t bit = (uint8_t)(1u << resource);
        if (model->bt_on_mask & bit) {
            rc = wcn_bt_b3e_disable(model, resource,
                                    WCN_BT_B3E_CLIENT_BT);
            if (rc != WCN_BT_B3E_OK)
                return rc;
        }
        if ((model->bt_on_mask | model->bt_touch_mask) & bit) {
            rc = wcn_bt_b3e_set_voltage(model, resource,
                                        WCN_BT_B3E_CLIENT_BT);
            if (rc != WCN_BT_B3E_OK)
                return rc;
            if (desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) {
                rc = wcn_bt_b3e_set_load(model, resource,
                                         WCN_BT_B3E_CLIENT_BT);
                if (rc != WCN_BT_B3E_OK)
                    return rc;
            }
        }
        model->bt_on_mask &= (uint8_t)~bit;
        model->bt_touch_mask &= (uint8_t)~bit;
    }
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_install_bt_demand(
    struct wcn_bt_b3e_model *model)
{
    wcn_bt_b3e_clear_bt_demand(model);
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)))
                continue;
            struct wcn_bt_b3d_setpoint *point =
                &model->consumer[WCN_BT_B3D_BT_CONSUMER][resource][set];
            point->valid_mask = WCN_BT_B3D_MASK_ENABLE;
            point->enable = 1u;
            if (desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE) {
                point->valid_mask |= WCN_BT_B3D_MASK_VOLTAGE;
                point->voltage_uv = desc->bt_voltage_uv;
            }
            if ((desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) &&
                desc->bt_has_load) {
                point->valid_mask |= WCN_BT_B3D_MASK_CURRENT;
                point->load_ua = desc->bt_load_ua;
            }
        }
    }
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_finish_local_release(
    struct wcn_bt_b3e_model *model)
{
    model->local_release_complete = 1u;
    model->bt_held = 0u;
    if (model->unconfirmed_mask) {
        model->release_unconfirmed = 1u;
        return WCN_BT_B3E_ERR_UNCONFIRMED;
    }
    model->release_unconfirmed = 0u;
    return WCN_BT_B3E_OK;
}

static inline int wcn_bt_b3e_bt_acquire_impl(struct wcn_bt_b3e_model *model)
{
    model->local_release_complete = 0u;
    model->release_unconfirmed = 0u;
    wcn_bt_b3e_install_bt_demand(model);
    model->bt_held = 1u;
    model->bt_demand_installed = 1u;
    model->bt_on_mask = 0u;
    model->bt_touch_mask = 0u;
    model->clock_on = 0u;

    int rc = wcn_bt_b3e_run_bt_on(model);
    if (rc == WCN_BT_B3E_OK || wcn_bt_b3e_is_unknown_rc(rc))
        return rc;

    wcn_bt_b3e_clear_bt_demand(model);
    model->bt_demand_installed = 0u;
    if (rc != WCN_BT_B3E_ERR_DELIVERY_FAILED) {
        model->bt_held = 0u;
        return rc;
    }
    int rollback = wcn_bt_b3e_run_bt_off(model);
    if (rollback == WCN_BT_B3E_OK) {
        int released = wcn_bt_b3e_finish_local_release(model);
        return released == WCN_BT_B3E_OK ?
            WCN_BT_B3E_ERR_DELIVERY_FAILED :
            WCN_BT_B3E_ERR_ROLLBACK_UNKNOWN;
    }
    return wcn_bt_b3e_is_unknown_rc(rollback) ?
        WCN_BT_B3E_ERR_ROLLBACK_UNKNOWN :
        WCN_BT_B3E_ERR_ROLLBACK_FAILED;
}

static inline int wcn_bt_power_b3e_bt_acquire(
    struct wcn_bt_b3e_model *model)
{
    if (!model)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (model->unknown_mask)
        return WCN_BT_B3E_ERR_UNKNOWN_STATE;
    if (model->release_unconfirmed ||
        (!model->bt_held && model->unconfirmed_mask))
        return WCN_BT_B3E_ERR_UNCONFIRMED;
    if (model->bt_held)
        return WCN_BT_B3E_ERR_DUPLICATE;
    if (!wcn_bt_b3e_all_baselines_ready(model))
        return WCN_BT_B3E_ERR_BASELINE_UNKNOWN;
    model->in_operation = 1u;
    int rc = wcn_bt_b3e_bt_acquire_impl(model);
    model->in_operation = 0u;
    return rc;
}

static inline int wcn_bt_b3e_bt_release_impl(struct wcn_bt_b3e_model *model)
{
    if (model->bt_demand_installed) {
        wcn_bt_b3e_clear_bt_demand(model);
        model->bt_demand_installed = 0u;
    }
    int rc = wcn_bt_b3e_run_bt_off(model);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    return wcn_bt_b3e_finish_local_release(model);
}

static inline int wcn_bt_power_b3e_bt_release(
    struct wcn_bt_b3e_model *model)
{
    if (!model)
        return WCN_BT_B3E_ERR_ARG;
    if (model->in_operation)
        return WCN_BT_B3E_ERR_BUSY;
    if (model->unknown_mask)
        return WCN_BT_B3E_ERR_UNKNOWN_STATE;
    if (!model->bt_held) {
        if (model->local_release_complete &&
            (model->unconfirmed_mask || model->release_unconfirmed))
            return WCN_BT_B3E_ERR_UNCONFIRMED;
        return WCN_BT_B3E_ERR_NOT_HELD;
    }
    model->in_operation = 1u;
    int rc = wcn_bt_b3e_bt_release_impl(model);
    model->in_operation = 0u;
    return rc;
}
