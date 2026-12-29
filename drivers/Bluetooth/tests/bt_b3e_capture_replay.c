/* Host-only replay of the sanitized 2026-12-29 Android Bluetooth capture.
 *
 * This file contains no raw log, PID, boot id, timestamp or msg_id.  It is a
 * sanitized resource/key/value/order/wait-policy vector from:
 *   OFF(initialized ON -> OFF) -> ON -> OFF
 *
 * Important distinction: this is an initialized Android incremental replay,
 * not a cold-boot owner baseline.  The test primes held/ON state in a fresh
 * model because the capture contains no per-cell owner readback confirmations
 * and cannot establish a cold-start baseline.  Fake submit() ACK statuses are
 * host-simulation only; captured DEADFEED markers are compared only with the
 * vendor wait/no-ACK policy and are NOT treated as ACK success.
 */
#include "../wcn_bt_power.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
#define MAX_RECORDS 64

struct rec {
    struct wcn_bt_b3e_txn txn;
    struct wcn_bt_b3e_delivery delivery;
};

struct fake {
    struct rec records[MAX_RECORDS];
    int count;
};

static int fake_submit(void *ctx, const struct wcn_bt_b3e_txn *txn,
                       struct wcn_bt_b3e_delivery *delivery)
{
    struct fake *fake = ctx;
    memset(delivery, 0, sizeof(*delivery));
    if (fake->count < MAX_RECORDS)
        fake->records[fake->count].txn = *txn;

    /* Simulation only: this does not claim any captured ACK. */
    if (txn->buffered_sleep) {
        delivery->status = WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP;
    } else if (txn->ack_required) {
        delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
        delivery->owner_session = txn->owner_session;
        delivery->owner_generation = txn->owner_generation;
        delivery->request_id = txn->request_id;
    } else {
        delivery->status = WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK;
    }
    if (fake->count < MAX_RECORDS)
        fake->records[fake->count].delivery = *delivery;
    fake->count++;
    return 0;
}

static struct wcn_bt_b3d_setpoint off_point(unsigned resource)
{
    struct wcn_bt_b3d_setpoint point;
    memset(&point, 0, sizeof(point));
    switch (resource) {
    case WCN_BT_B3D_RES_S3:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1352000u;
        break;
    case WCN_BT_B3D_RES_S5:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1904000u;
        break;
    case WCN_BT_B3D_RES_L7:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1800000u;
        break;
    case WCN_BT_B3D_RES_L17:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1304000u;
        break;
    case WCN_BT_B3D_RES_L25:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 3104000u;
        break;
    case WCN_BT_B3D_RES_BOB_PIN1:
        point.valid_mask = WCN_BT_B3D_MASK_ENABLE |
                           WCN_BT_B3D_MASK_VOLTAGE |
                           WCN_BT_B3D_MASK_MODE;
        point.voltage_uv = 3312000u;
        point.mode = 2u;
        break;
    case WCN_BT_B3D_RES_RF_CLK2_PIN:
        point.valid_mask = WCN_BT_B3D_MASK_ENABLE;
        break;
    default:
        break;
    }
    return point;
}

static int setup_warm_off(struct wcn_bt_b3e_model *model, struct fake *fake)
{
    memset(fake, 0, sizeof(*fake));
    wcn_bt_power_b3e_init(model, fake_submit, fake);
    int rc = wcn_bt_power_b3e_bind_owner(model, 0x20261229u, 1u);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        struct wcn_bt_b3e_baseline base;
        memset(&base, 0, sizeof(base));
        base.active = off_point(resource);
        base.sleep = base.active;
        unsigned source;
        if (desc->is_clock) {
            base.active_valid_mask = WCN_BT_B3D_MASK_ENABLE;
            base.sleep_valid_mask = WCN_BT_B3D_MASK_ENABLE;
            base.sleep_state = WCN_BT_B3E_SLEEP_EXPLICIT;
            source = WCN_BT_B3E_BASELINE_OWNER_RECONCILED;
        } else {
            /* Warm initialized Android caches, not a cold boot proof. */
            base.active_valid_mask = desc->supported_mask;
            base.sleep_valid_mask = 0u;
            base.sleep_state = WCN_BT_B3E_SLEEP_INHERITS_ACTIVE;
            source = WCN_BT_B3E_BASELINE_OWNER_BOOT;
        }
        rc = wcn_bt_power_b3e_set_baseline(model, resource, &base, source,
                                           0x20261229u, 1u);
        if (rc != WCN_BT_B3E_OK)
            return rc;
    }
    return WCN_BT_B3E_OK;
}

struct expected_step {
    unsigned resource;
    unsigned set;
    uint32_t key;
    uint32_t value;
    unsigned ack_required;
};

/* Active (non-buffered) ON sequence from the sanitized capture.  Expected
 * ack_required below comes from vendor rpm_vreg_ack_required()/field type,
 * NOT from treating absent DEADFEED as no-ACK.  DEADFEED presence in the
 * capture is corroborating wait-policy evidence only.  The independent
 * clk2/id0 KHz request and buffered clock-sleep vote are omitted here: clk2
 * is not one of the B3d BT power resources, and sleep never has a per-txn ACK. */
static const struct expected_step expected_on[] = {
    {WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 1u, 1u},
    {WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_UV, 2040000u, 1u},
    {WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 1u, 1u},
    {WCN_BT_B3D_RES_L7, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 1u, 1u},
    {WCN_BT_B3D_RES_L17, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 1u, 1u},
    {WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_UV, 3312000u, 1u},
    {WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 1u, 1u},
    {WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_PCV1, 3600000u, 1u},
    {WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 1u, 1u},
    {WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_PCCB, 1u, 1u},
};

/* Both OFF phases had this active order/policy.  BOB pcv1 downward remains
 * vendor-ACKed (DEADFEED observed in both OFF phases); BOB swen=0 is no-ACK. */
static const struct expected_step expected_off[] = {
    {WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_PCCB, 0u, 1u},
    {WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 0u, 0u},
    {WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_PCV1, 3312000u, 1u},
    {WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 0u, 0u},
    {WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_UV, 3104000u, 0u},
    {WCN_BT_B3D_RES_L17, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 0u, 0u},
    {WCN_BT_B3D_RES_L7, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 0u, 0u},
    {WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 0u, 0u},
    {WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_UV, 1904000u, 0u},
    {WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_KEY_SWEN, 0u, 0u},
};

static int compare_visible(const struct fake *fake,
                           const struct expected_step *expected,
                           unsigned expected_count,
                           unsigned clock_sleep_value)
{
    unsigned visible = 0;
    unsigned buffered = 0;
    for (int i = 0; i < fake->count && i < MAX_RECORDS; i++) {
        const struct rec *rec = &fake->records[i];
        if (rec->txn.buffered_sleep) {
            CHECK(rec->txn.resource == WCN_BT_B3D_RES_RF_CLK2_PIN);
            CHECK(rec->txn.set == WCN_BT_B3D_SET_SLEEP);
            CHECK(rec->txn.kind == WCN_BT_B3E_TXN_CLOCK);
            CHECK(rec->txn.ack_required == 0u);
            CHECK(rec->txn.kvp_count == 1u);
            CHECK(rec->txn.kvp[0].key == WCN_BT_B3D_KEY_PCCB);
            CHECK(rec->txn.kvp[0].value == clock_sleep_value);
            buffered++;
            continue;
        }
        CHECK(visible < expected_count);
        const struct expected_step *want = &expected[visible++];
        CHECK(rec->txn.resource == want->resource);
        CHECK(rec->txn.set == want->set);
        CHECK(rec->txn.kind == (want->resource == WCN_BT_B3D_RES_RF_CLK2_PIN ?
                                WCN_BT_B3E_TXN_CLOCK : WCN_BT_B3E_TXN_REGULATOR));
        CHECK(rec->txn.kvp_count == 1u);
        CHECK(rec->txn.kvp[0].key == want->key);
        CHECK(rec->txn.kvp[0].value == want->value);
        CHECK(rec->txn.ack_required == want->ack_required);
        CHECK(rec->txn.ack_required || rec->delivery.status ==
              WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK);
        CHECK(!rec->txn.ack_required || rec->delivery.status ==
              WCN_BT_B3E_DELIVERY_ACKED);
    }
    CHECK(visible == expected_count);
    CHECK(buffered == 1u);
    return 0;
}

static int replay_off_transition(void)
{
    struct wcn_bt_b3e_model model;
    struct fake fake;
    CHECK(setup_warm_off(&model, &fake) == WCN_BT_B3E_OK);

    /* Prime the initialized ON state via host simulation and discard it; this
     * is the Android incremental-state fixture, not captured cold boot. */
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    memset(&fake, 0, sizeof(fake));

    int rc = wcn_bt_power_b3e_bt_release(&model);
    CHECK(rc == WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(compare_visible(&fake, expected_off,
                          (unsigned)(sizeof(expected_off) / sizeof(expected_off[0])),
                          0u) == 0);
    return 0;
}

static int replay_on_transition(void)
{
    struct wcn_bt_b3e_model model;
    struct fake fake;
    CHECK(setup_warm_off(&model, &fake) == WCN_BT_B3E_OK);
    int rc = wcn_bt_power_b3e_bt_acquire(&model);
    CHECK(rc == WCN_BT_B3E_OK);
    CHECK(compare_visible(&fake, expected_on,
                          (unsigned)(sizeof(expected_on) / sizeof(expected_on[0])),
                          1u) == 0);
    return 0;
}

int main(void)
{
    int rc = replay_off_transition();
    if (rc)
        return rc;
    rc = replay_on_transition();
    if (rc)
        return rc;
    rc = replay_off_transition();
    if (rc)
        return rc;
    return 0;
}