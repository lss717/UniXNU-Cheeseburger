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

/* Return values from a host apply callback.  Any value other than OK or
 * UNKNOWN is treated as a definite failure (the request did not take effect). */
enum wcn_bt_b3d_apply_result {
    WCN_BT_B3D_APPLY_OK = 0,
    WCN_BT_B3D_APPLY_FAILED = -1,
    WCN_BT_B3D_APPLY_UNKNOWN = -2
};

/* Android observations are intentionally representable so tests can prove
 * that they are rejected.  Only an explicitly established owner-boot or
 * owner-reconciled value is allowed to become an executable baseline. */
enum wcn_bt_b3d_baseline_source {
    WCN_BT_B3D_BASELINE_UNKNOWN = 0,
    WCN_BT_B3D_BASELINE_ANDROID_SNAPSHOT,
    WCN_BT_B3D_BASELINE_OWNER_BOOT,
    WCN_BT_B3D_BASELINE_OWNER_RECONCILED
};

enum wcn_bt_b3d_status {
    WCN_BT_B3D_OK = 0,
    WCN_BT_B3D_ERR_ARG = -1,
    WCN_BT_B3D_ERR_BASELINE_SOURCE = -2,
    WCN_BT_B3D_ERR_BASELINE_UNKNOWN = -3,
    WCN_BT_B3D_ERR_INVALID = -4,
    WCN_BT_B3D_ERR_BUSY = -5,
    WCN_BT_B3D_ERR_DUPLICATE = -6,
    WCN_BT_B3D_ERR_NOT_HELD = -7,
    WCN_BT_B3D_ERR_APPLY_FAILED = -8,
    WCN_BT_B3D_ERR_APPLY_UNKNOWN = -9,
    WCN_BT_B3D_ERR_ROLLBACK_FAILED = -10,
    WCN_BT_B3D_ERR_ROLLBACK_UNKNOWN = -11,
    WCN_BT_B3D_ERR_UNKNOWN_STATE = -12
};

struct wcn_bt_b3d_setpoint {
    uint8_t valid_mask;     /* field bits present in this request */
    uint8_t enable;
    uint32_t voltage_uv;
    uint32_t load_ua;       /* regulator core/driver input in microamps */
    uint8_t mode;
};

struct wcn_bt_b3d_action {
    uint8_t resource;
    uint8_t set;
    uint8_t field;
    uint8_t reserved;
    uint32_t resource_type;  /* packed RPM resource-name string */
    uint32_t resource_id;
    uint32_t regulator_type; /* 0 LDO, 1 SMPS, 4 BOB, 0xff clock */
    uint32_t key;            /* packed RPM KVP key */
    uint32_t value;          /* enable or mode, uV, or mA as named by field */
};

struct wcn_bt_b3d_cell {
    uint8_t known;
    uint32_t wire;
};

typedef int (*wcn_bt_b3d_apply_fn)(void *ctx,
                                    const struct wcn_bt_b3d_action *action);

/* All state is host-only.  owner_session is an opaque, already-verified
 * identity supplied by the caller; binding it does not prove that an owner
 * exists on hardware.  A new boot must reinitialise the model. */
struct wcn_bt_b3d_model {
    wcn_bt_b3d_apply_fn apply;
    void *ctx;
    uint32_t owner_session;
    uint8_t baseline_known[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT];
    uint8_t baseline_source[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT];
    uint8_t sleep_sent[WCN_BT_B3D_RESOURCE_COUNT];
    struct wcn_bt_b3d_setpoint baseline[
        WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT];
    struct wcn_bt_b3d_setpoint consumer[
        WCN_BT_B3D_CONSUMER_COUNT][WCN_BT_B3D_RESOURCE_COUNT]
        [WCN_BT_B3D_SET_COUNT];
    struct wcn_bt_b3d_cell current[
        WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT]
        [WCN_BT_B3D_FIELD_COUNT];
    uint8_t bt_held;
    uint8_t bt_demand_installed;
    uint64_t unknown_mask;
    uint64_t apply_calls;
};

static inline int wcn_bt_b3d_source_is_owner(unsigned source)
{
    return source == WCN_BT_B3D_BASELINE_OWNER_BOOT ||
           source == WCN_BT_B3D_BASELINE_OWNER_RECONCILED;
}

static inline uint64_t wcn_bt_b3d_unknown_bit(unsigned resource,
                                                unsigned set,
                                                unsigned field)
{
    unsigned index = ((resource * WCN_BT_B3D_SET_COUNT) + set) *
                     WCN_BT_B3D_FIELD_COUNT + field;
    return 1ULL << index;
}

static inline int wcn_bt_b3d_validate_setpoint(
    const struct wcn_bt_b3d_resource_desc *desc,
    const struct wcn_bt_b3d_setpoint *point, int exact)
{
    if (!desc || !point)
        return 0;
    if (point->valid_mask & (uint8_t)~desc->supported_mask)
        return 0;
    if (exact && point->valid_mask != desc->supported_mask)
        return 0;
    if ((point->valid_mask & WCN_BT_B3D_MASK_ENABLE) &&
        point->enable > 1u)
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

static inline struct wcn_bt_b3d_setpoint wcn_bt_b3d_clean_point(
    const struct wcn_bt_b3d_resource_desc *desc,
    const struct wcn_bt_b3d_setpoint *point)
{
    struct wcn_bt_b3d_setpoint clean;
    memset(&clean, 0, sizeof(clean));
    if (!desc || !point)
        return clean;
    clean.valid_mask = (uint8_t)(point->valid_mask & desc->supported_mask);
    if (clean.valid_mask & WCN_BT_B3D_MASK_ENABLE)
        clean.enable = point->enable;
    if (clean.valid_mask & WCN_BT_B3D_MASK_VOLTAGE)
        clean.voltage_uv = point->voltage_uv;
    if (clean.valid_mask & WCN_BT_B3D_MASK_CURRENT)
        clean.load_ua = point->load_ua;
    if (clean.valid_mask & WCN_BT_B3D_MASK_MODE)
        clean.mode = point->mode;
    return clean;
}

static inline void wcn_bt_power_b3d_init(
    struct wcn_bt_b3d_model *model, wcn_bt_b3d_apply_fn apply, void *ctx)
{
    if (!model)
        return;
    memset(model, 0, sizeof(*model));
    model->apply = apply;
    model->ctx = ctx;
}

/* Bind the verified owner/session before installing any baseline.  Binding is
 * deliberately one-shot in this offline model.  It is a host precondition,
 * not evidence that the production system actually satisfies global RPM
 * single-owner requirements. */
static inline int wcn_bt_power_b3d_bind_owner_session(
    struct wcn_bt_b3d_model *model, uint32_t session)
{
    if (!model || session == 0u)
        return WCN_BT_B3D_ERR_ARG;
    if (model->owner_session != 0u)
        return WCN_BT_B3D_ERR_BUSY;
    model->owner_session = session;
    return WCN_BT_B3D_OK;
}

static inline int wcn_bt_b3d_any_consumer_for_set(
    const struct wcn_bt_b3d_model *model, unsigned resource, unsigned set)
{
    for (unsigned consumer = 0; consumer < WCN_BT_B3D_CONSUMER_COUNT;
         consumer++) {
        if (model->consumer[consumer][resource][set].valid_mask)
            return 1;
    }
    return 0;
}

static inline int wcn_bt_power_b3d_set_baseline(
    struct wcn_bt_b3d_model *model, unsigned resource, unsigned set,
    const struct wcn_bt_b3d_setpoint *point, unsigned source)
{
    if (!model || !point || resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT)
        return WCN_BT_B3D_ERR_ARG;
    if (model->unknown_mask)
        return WCN_BT_B3D_ERR_UNKNOWN_STATE;
    if (!wcn_bt_b3d_source_is_owner(source))
        return WCN_BT_B3D_ERR_BASELINE_SOURCE;
    if (!model->owner_session)
        return WCN_BT_B3D_ERR_BASELINE_UNKNOWN;
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->qcom_set & (1u << set)))
        return WCN_BT_B3D_ERR_ARG;
    if (!wcn_bt_b3d_validate_setpoint(desc, point, 1))
        return WCN_BT_B3D_ERR_INVALID;
    if (model->baseline_known[resource][set])
        return WCN_BT_B3D_ERR_DUPLICATE;
    if (wcn_bt_b3d_any_consumer_for_set(model, resource, set))
        return WCN_BT_B3D_ERR_BUSY;

    model->baseline[resource][set] =
        wcn_bt_b3d_clean_point(desc, point);
    model->baseline_known[resource][set] = 1u;
    model->baseline_source[resource][set] = (uint8_t)source;

    const struct wcn_bt_b3d_setpoint *base =
        &model->baseline[resource][set];
    if (desc->supported_mask & WCN_BT_B3D_MASK_ENABLE) {
        model->current[resource][set][WCN_BT_B3D_FIELD_ENABLE].known = 1u;
        model->current[resource][set][WCN_BT_B3D_FIELD_ENABLE].wire =
            base->enable;
    }
    if (desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE) {
        model->current[resource][set][WCN_BT_B3D_FIELD_VOLTAGE].known = 1u;
        model->current[resource][set][WCN_BT_B3D_FIELD_VOLTAGE].wire =
            base->voltage_uv;
    }
    if (desc->supported_mask & WCN_BT_B3D_MASK_CURRENT) {
        uint32_t milliamp = base->load_ua / 1000u;
        if (milliamp > 0x1FFFu)
            milliamp = 0x1FFFu;
        model->current[resource][set][WCN_BT_B3D_FIELD_CURRENT].known = 1u;
        model->current[resource][set][WCN_BT_B3D_FIELD_CURRENT].wire =
            milliamp;
    }
    if (desc->supported_mask & WCN_BT_B3D_MASK_MODE) {
        model->current[resource][set][WCN_BT_B3D_FIELD_MODE].known = 1u;
        model->current[resource][set][WCN_BT_B3D_FIELD_MODE].wire =
            base->mode;
    }
    return WCN_BT_B3D_OK;
}

static inline int wcn_bt_power_b3d_set_consumer(
    struct wcn_bt_b3d_model *model, unsigned consumer, unsigned resource,
    unsigned set, const struct wcn_bt_b3d_setpoint *point)
{
    if (!model || !point || consumer == WCN_BT_B3D_BT_CONSUMER ||
        consumer >= WCN_BT_B3D_CONSUMER_COUNT ||
        resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT)
        return WCN_BT_B3D_ERR_ARG;
    if (model->unknown_mask)
        return WCN_BT_B3D_ERR_UNKNOWN_STATE;
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc || !(desc->qcom_set & (1u << set)))
        return WCN_BT_B3D_ERR_ARG;
    if (!model->baseline_known[resource][set] ||
        !wcn_bt_b3d_source_is_owner(
            model->baseline_source[resource][set]))
        return WCN_BT_B3D_ERR_BASELINE_UNKNOWN;
    if (!wcn_bt_b3d_validate_setpoint(desc, point, 0))
        return WCN_BT_B3D_ERR_INVALID;

    model->consumer[consumer][resource][set] =
        wcn_bt_b3d_clean_point(desc, point);
    return WCN_BT_B3D_OK;
}

static inline int wcn_bt_power_b3d_clear_consumer(
    struct wcn_bt_b3d_model *model, unsigned consumer, unsigned resource,
    unsigned set)
{
    if (!model || consumer == WCN_BT_B3D_BT_CONSUMER ||
        consumer >= WCN_BT_B3D_CONSUMER_COUNT ||
        resource >= WCN_BT_B3D_RESOURCE_COUNT ||
        set >= WCN_BT_B3D_SET_COUNT)
        return WCN_BT_B3D_ERR_ARG;
    if (model->unknown_mask)
        return WCN_BT_B3D_ERR_UNKNOWN_STATE;
    memset(&model->consumer[consumer][resource][set], 0,
           sizeof(model->consumer[consumer][resource][set]));
    return WCN_BT_B3D_OK;
}

static inline int wcn_bt_b3d_compute_desired(
    const struct wcn_bt_b3d_model *model, unsigned resource, unsigned set,
    uint32_t desired[WCN_BT_B3D_FIELD_COUNT])
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    if (!desc)
        return WCN_BT_B3D_ERR_ARG;
    const struct wcn_bt_b3d_setpoint *base =
        &model->baseline[resource][set];
    uint32_t enable = base->enable;
    uint32_t voltage = base->voltage_uv;
    uint32_t mode = base->mode;
    uint64_t total_load_ua = base->load_ua;

    for (unsigned consumer = 0; consumer < WCN_BT_B3D_CONSUMER_COUNT;
         consumer++) {
        const struct wcn_bt_b3d_setpoint *point =
            &model->consumer[consumer][resource][set];
        if (!wcn_bt_b3d_validate_setpoint(desc, point, 0))
            return WCN_BT_B3D_ERR_INVALID;
        if (!point->valid_mask)
            continue;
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

    uint32_t current_ma = (uint32_t)(total_load_ua / 1000u);
    if (total_load_ua / 1000u > 0x1FFFu)
        current_ma = 0x1FFFu;
    desired[WCN_BT_B3D_FIELD_ENABLE] = enable;
    desired[WCN_BT_B3D_FIELD_VOLTAGE] = voltage;
    desired[WCN_BT_B3D_FIELD_CURRENT] = current_ma;
    desired[WCN_BT_B3D_FIELD_MODE] = mode;
    return WCN_BT_B3D_OK;
}

static inline uint32_t wcn_bt_b3d_field_key(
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

/* Reconcile all model consumers to the RPM wire representation.
 *
 * Active is always considered first.  A regulator sleep set is sent only when
 * the vendor rpm-smd-regulator logic would send it: its target differs from
 * active, or a sleep request was already sent for that resource.  The direct
 * rpm clock-buffer path always votes both active and sleep.  This mirrors
 * LineageOS 9932c9e3 rather than inventing a fixed "both sets every time"
 * request sequence. */
static inline int wcn_bt_power_b3d_reconcile(
    struct wcn_bt_b3d_model *model, int reverse_resources)
{
    if (!model)
        return WCN_BT_B3D_ERR_ARG;
    if (model->unknown_mask)
        return WCN_BT_B3D_ERR_UNKNOWN_STATE;
    if (!model->owner_session)
        return WCN_BT_B3D_ERR_BASELINE_UNKNOWN;

    uint32_t desired[WCN_BT_B3D_RESOURCE_COUNT][WCN_BT_B3D_SET_COUNT]
                     [WCN_BT_B3D_FIELD_COUNT];
    uint8_t send_sleep[WCN_BT_B3D_RESOURCE_COUNT];
    memset(desired, 0, sizeof(desired));
    memset(send_sleep, 0, sizeof(send_sleep));

    /* Preflight every resource/set/field before invoking the callback. */
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        if (!desc)
            return WCN_BT_B3D_ERR_INVALID;
        unsigned participating = 0;
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)))
                continue;
            participating++;
            if (!model->baseline_known[resource][set] ||
                !wcn_bt_b3d_source_is_owner(
                    model->baseline_source[resource][set]))
                return WCN_BT_B3D_ERR_BASELINE_UNKNOWN;
            if (!wcn_bt_b3d_validate_setpoint(
                    desc, &model->baseline[resource][set], 1))
                return WCN_BT_B3D_ERR_INVALID;
            int rc = wcn_bt_b3d_compute_desired(
                model, resource, set, desired[resource][set]);
            if (rc != WCN_BT_B3D_OK)
                return rc;
            for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT;
                 field++) {
                if (!(desc->supported_mask & WCN_BT_B3D_BIT(field)))
                    continue;
                if (!model->current[resource][set][field].known)
                    return WCN_BT_B3D_ERR_UNKNOWN_STATE;
            }
        }
        if (!participating)
            return WCN_BT_B3D_ERR_INVALID;

        if (desc->is_clock) {
            send_sleep[resource] = 1u;
        } else if (desc->qcom_set & (1u << WCN_BT_B3D_SET_SLEEP)) {
            send_sleep[resource] = model->sleep_sent[resource];
            for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT;
                 field++) {
                if ((desc->supported_mask &
                     WCN_BT_B3D_BIT(field)) &&
                    desired[resource][WCN_BT_B3D_SET_ACTIVE][field] !=
                    desired[resource][WCN_BT_B3D_SET_SLEEP][field]) {
                    send_sleep[resource] = 1u;
                    break;
                }
            }
        }
    }

    int have_change = 0;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)) ||
                (set == WCN_BT_B3D_SET_SLEEP && !send_sleep[resource]))
                continue;
            for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT;
                 field++) {
                if (!(desc->supported_mask & WCN_BT_B3D_BIT(field)))
                    continue;
                if (model->current[resource][set][field].wire !=
                    desired[resource][set][field]) {
                    have_change = 1;
                    break;
                }
            }
            if (have_change)
                break;
        }
        if (have_change)
            break;
    }
    if (!have_change)
        return WCN_BT_B3D_OK;
    if (!model->apply)
        return WCN_BT_B3D_ERR_ARG;

    for (unsigned ordinal = 0; ordinal < WCN_BT_B3D_RESOURCE_COUNT;
         ordinal++) {
        unsigned resource = reverse_resources ?
            (WCN_BT_B3D_RESOURCE_COUNT - 1u - ordinal) : ordinal;
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)) ||
                (set == WCN_BT_B3D_SET_SLEEP && !send_sleep[resource]))
                continue;
            for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT;
                 field++) {
                if (!(desc->supported_mask & WCN_BT_B3D_BIT(field)))
                    continue;
                uint32_t wire = desired[resource][set][field];
                if (model->current[resource][set][field].wire == wire)
                    continue;
                struct wcn_bt_b3d_action action;
                memset(&action, 0, sizeof(action));
                action.resource = (uint8_t)resource;
                action.set = (uint8_t)set;
                action.field = (uint8_t)field;
                action.resource_type = desc->resource_type;
                action.resource_id = desc->resource_id;
                action.regulator_type = desc->regulator_type;
                action.key = wcn_bt_b3d_field_key(desc, field);
                action.value = wire;

                model->apply_calls++;
                int rc = model->apply(model->ctx, &action);
                if (rc == WCN_BT_B3D_APPLY_OK) {
                    model->current[resource][set][field].known = 1u;
                    model->current[resource][set][field].wire = wire;
                    if (set == WCN_BT_B3D_SET_SLEEP)
                        model->sleep_sent[resource] = 1u;
                    continue;
                }
                if (rc == WCN_BT_B3D_APPLY_UNKNOWN) {
                    model->current[resource][set][field].known = 0u;
                    model->unknown_mask |=
                        wcn_bt_b3d_unknown_bit(resource, set, field);
                    return WCN_BT_B3D_ERR_APPLY_UNKNOWN;
                }
                return WCN_BT_B3D_ERR_APPLY_FAILED;
            }
        }
    }
    return WCN_BT_B3D_OK;
}

static inline int wcn_bt_b3d_all_baselines_ready(
    const struct wcn_bt_b3d_model *model)
{
    if (!model || !model->owner_session)
        return 0;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        if (!desc)
            return 0;
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)))
                continue;
            if (!model->baseline_known[resource][set] ||
                !wcn_bt_b3d_source_is_owner(
                    model->baseline_source[resource][set]))
                return 0;
        }
    }
    return 1;
}

static inline void wcn_bt_b3d_clear_bt_demand(
    struct wcn_bt_b3d_model *model)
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

static inline int wcn_bt_power_b3d_bt_acquire(
    struct wcn_bt_b3d_model *model)
{
    if (!model)
        return WCN_BT_B3D_ERR_ARG;
    if (model->bt_held)
        return WCN_BT_B3D_ERR_DUPLICATE;
    if (model->unknown_mask)
        return WCN_BT_B3D_ERR_UNKNOWN_STATE;
    if (!wcn_bt_b3d_all_baselines_ready(model))
        return WCN_BT_B3D_ERR_BASELINE_UNKNOWN;

    wcn_bt_b3d_clear_bt_demand(model);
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
    model->bt_held = 1u;
    model->bt_demand_installed = 1u;

    int rc = wcn_bt_power_b3d_reconcile(model, 0);
    if (rc == WCN_BT_B3D_OK || rc == WCN_BT_B3D_ERR_APPLY_UNKNOWN)
        return rc;

    /* Preflight failures emitted no request.  A definite apply failure may
     * have changed a prefix, so remove only BT's demand and reconcile the
     * complete baseline-plus-other-consumers state in reverse resource order. */
    wcn_bt_b3d_clear_bt_demand(model);
    model->bt_demand_installed = 0u;
    if (rc != WCN_BT_B3D_ERR_APPLY_FAILED) {
        model->bt_held = 0u;
        return rc;
    }
    int rollback = wcn_bt_power_b3d_reconcile(model, 1);
    if (rollback == WCN_BT_B3D_OK) {
        model->bt_held = 0u;
        return WCN_BT_B3D_ERR_APPLY_FAILED;
    }
    if (rollback == WCN_BT_B3D_ERR_APPLY_UNKNOWN)
        return WCN_BT_B3D_ERR_ROLLBACK_UNKNOWN;
    return WCN_BT_B3D_ERR_ROLLBACK_FAILED;
}

static inline int wcn_bt_power_b3d_bt_release(
    struct wcn_bt_b3d_model *model)
{
    if (!model)
        return WCN_BT_B3D_ERR_ARG;
    if (!model->bt_held)
        return WCN_BT_B3D_ERR_NOT_HELD;
    if (model->unknown_mask)
        return WCN_BT_B3D_ERR_UNKNOWN_STATE;

    if (model->bt_demand_installed) {
        wcn_bt_b3d_clear_bt_demand(model);
        model->bt_demand_installed = 0u;
    }
    int rc = wcn_bt_power_b3d_reconcile(model, 1);
    if (rc == WCN_BT_B3D_OK) {
        model->bt_held = 0u;
        return WCN_BT_B3D_OK;
    }
    /* A definite failure keeps the ticket so a later call can finish the
     * withdrawal.  Unknown remains pinned and blocks every further write. */
    return rc;
}
