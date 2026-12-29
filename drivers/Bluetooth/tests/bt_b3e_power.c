/* Host-only B3e transaction tests for PVT1 WCN3990 power resources.
 * No RPM, MMIO, TLMM, UART, BAM or device operation is performed. */
#include "../wcn_bt_power.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
#define MAX_TRACE 256
#define SCRIPT_OK 0
#define SCRIPT_FAIL 1
#define SCRIPT_UNKNOWN 2
#define SCRIPT_STALE 3
#define SCRIPT_DUP 4
#define SCRIPT_BAD_ID 5
#define SCRIPT_BAD_SESSION 6
#define SCRIPT_BAD_GEN 7

struct tx_record {
    struct wcn_bt_b3e_txn txn;
    struct wcn_bt_b3e_delivery delivery;
};

struct fake {
    struct wcn_bt_b3e_model *model;
    struct tx_record rec[MAX_TRACE];
    int count;
    int script[MAX_TRACE + 1];
    int reenter_at;
    int reenter_kind;
    int reenter_rc;
    int reenter_calls;
};

static void fake_init(struct fake *fake)
{
    memset(fake, 0, sizeof(*fake));
}

static void fake_clear_trace(struct fake *fake)
{
    struct wcn_bt_b3e_model *model = fake->model;
    int script[MAX_TRACE + 1];
    int reenter_at = fake->reenter_at;
    int reenter_kind = fake->reenter_kind;
    memcpy(script, fake->script, sizeof(script));
    memset(fake, 0, sizeof(*fake));
    fake->model = model;
    memcpy(fake->script, script, sizeof(script));
    fake->reenter_at = reenter_at;
    fake->reenter_kind = reenter_kind;
}

static void fake_clear_script(struct fake *fake)
{
    memset(fake->script, 0, sizeof(fake->script));
}

static int fake_submit(void *ctx, const struct wcn_bt_b3e_txn *txn,
                       struct wcn_bt_b3e_delivery *delivery)
{
    struct fake *fake = ctx;
    fake->count++;
    int index = fake->count;
    if (index <= MAX_TRACE) {
        fake->rec[index - 1].txn = *txn;
        memset(&fake->rec[index - 1].delivery, 0,
               sizeof(fake->rec[index - 1].delivery));
    }

    memset(delivery, 0, sizeof(*delivery));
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

    int script = index <= MAX_TRACE ? fake->script[index] : SCRIPT_OK;
    switch (script) {
    case SCRIPT_FAIL:
        delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
        break;
    case SCRIPT_UNKNOWN:
        delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
        break;
    case SCRIPT_STALE:
        delivery->status = WCN_BT_B3E_DELIVERY_STALE_ACK;
        break;
    case SCRIPT_DUP:
        delivery->status = WCN_BT_B3E_DELIVERY_DUPLICATE_ACK;
        break;
    case SCRIPT_BAD_ID:
        delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
        delivery->request_id = txn->request_id + 1u;
        break;
    case SCRIPT_BAD_SESSION:
        delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
        delivery->owner_session = txn->owner_session ^ 1u;
        break;
    case SCRIPT_BAD_GEN:
        delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
        delivery->owner_generation = txn->owner_generation + 1u;
        break;
    default:
        break;
    }

    if (fake->reenter_at == index) {
        fake->reenter_calls++;
        if (fake->reenter_kind == 1)
            fake->reenter_rc = wcn_bt_power_b3e_bt_release(fake->model);
        else if (fake->reenter_kind == 2)
            fake->reenter_rc = wcn_bt_power_b3e_bt_acquire(fake->model);
        else if (fake->reenter_kind == 3)
            fake->reenter_rc = wcn_bt_power_b3e_reconcile(fake->model, 0);
    }
    if (index <= MAX_TRACE)
        fake->rec[index - 1].delivery = *delivery;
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

static struct wcn_bt_b3e_baseline make_baseline(unsigned resource, int warm)
{
    struct wcn_bt_b3e_baseline base;
    memset(&base, 0, sizeof(base));
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    base.active = off_point(resource);
    base.sleep = base.active;
    if (desc->is_clock) {
        base.active_valid_mask = WCN_BT_B3D_MASK_ENABLE;
        base.sleep_valid_mask = WCN_BT_B3D_MASK_ENABLE;
        base.sleep_state = WCN_BT_B3E_SLEEP_EXPLICIT;
        return base;
    }
    base.active_valid_mask = warm ? desc->supported_mask : 0u;
    base.sleep_valid_mask = 0u;
    base.sleep_state = WCN_BT_B3E_SLEEP_INHERITS_ACTIVE;
    if (!warm && resource == WCN_BT_B3D_RES_BOB_PIN1)
        base.startup_pending_mask = WCN_BT_B3D_MASK_MODE;
    return base;
}

static int setup_model(struct wcn_bt_b3e_model *model, struct fake *fake,
                       uint32_t session, uint32_t generation, int warm)
{
    fake_init(fake);
    wcn_bt_power_b3e_init(model, fake_submit, fake);
    fake->model = model;
    int rc = wcn_bt_power_b3e_bind_owner(model, session, generation);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        struct wcn_bt_b3e_baseline base = make_baseline(resource, warm);
        unsigned source = wcn_bt_b3d_resource_desc(resource)->is_clock ?
            WCN_BT_B3E_BASELINE_OWNER_RECONCILED :
            WCN_BT_B3E_BASELINE_OWNER_BOOT;
        rc = wcn_bt_power_b3e_set_baseline(
            model, resource, &base, source, session, generation);
        if (rc != WCN_BT_B3E_OK)
            return rc;
    }
    return WCN_BT_B3E_OK;
}

static const struct tx_record *tx_at(const struct fake *fake, int index)
{
    return index < fake->count && index < MAX_TRACE ?
        &fake->rec[index] : NULL;
}

static int txn_shape(const struct tx_record *rec, unsigned resource,
                     unsigned set, unsigned kind, unsigned ack_required,
                     unsigned kvp_count)
{
    return rec && rec->txn.resource == resource && rec->txn.set == set &&
           rec->txn.kind == kind &&
           rec->txn.ack_required == ack_required &&
           rec->txn.kvp_count == kvp_count;
}

static int kvp_is(const struct tx_record *rec, unsigned index,
                  unsigned field, uint32_t key, uint32_t value)
{
    return rec && index < rec->txn.kvp_count &&
           rec->txn.kvp[index].field == field &&
           rec->txn.kvp[index].key == key &&
           rec->txn.kvp[index].value == value;
}

static int trace_correlated(const struct fake *fake)
{
    for (int i = 0; i < fake->count && i < MAX_TRACE; i++) {
        const struct tx_record *rec = &fake->rec[i];
        CHECK(rec->txn.owner_session == fake->model->owner_session);
        CHECK(rec->txn.owner_generation == fake->model->owner_generation);
        if (rec->delivery.status == WCN_BT_B3E_DELIVERY_ACKED) {
            CHECK(!rec->txn.buffered_sleep && rec->txn.ack_required);
            CHECK(rec->delivery.owner_session ==
                  rec->txn.owner_session);
            CHECK(rec->delivery.owner_generation ==
                  rec->txn.owner_generation);
            CHECK(rec->delivery.request_id == rec->txn.request_id);
        } else if (rec->delivery.status ==
                   WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK) {
            CHECK(!rec->txn.buffered_sleep && !rec->txn.ack_required);
        } else if (rec->delivery.status ==
                   WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP) {
            CHECK(rec->txn.buffered_sleep && !rec->txn.ack_required);
        }
        if (i)
            CHECK(rec->txn.request_id > fake->rec[i - 1].txn.request_id);
    }
    return 0;
}

static int no_s4_or_extra_sleep(const struct fake *fake)
{
    int clock_tx = 0;
    for (int i = 0; i < fake->count && i < MAX_TRACE; i++) {
        const struct wcn_bt_b3e_txn *txn = &fake->rec[i].txn;
        if (txn->kind == WCN_BT_B3E_TXN_REGULATOR) {
            const struct wcn_bt_b3d_resource_desc *desc =
                wcn_bt_b3d_resource_desc(txn->resource);
            CHECK(desc && !(desc->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
                           desc->resource_id == 4u));
            CHECK(txn->set == WCN_BT_B3D_SET_ACTIVE);
        } else {
            CHECK(txn->resource == WCN_BT_B3D_RES_RF_CLK2_PIN);
            clock_tx++;
        }
    }
    return clock_tx;
}

static int confirm_all_unconfirmed(struct wcn_bt_b3e_model *model)
{
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            for (unsigned field = 0; field < WCN_BT_B3D_FIELD_COUNT;
                 field++) {
                uint64_t bit64 = wcn_bt_b3e_cell_bit(resource, set, field);
                if (!(model->unconfirmed_mask & bit64))
                    continue;
                int rc = wcn_bt_power_b3e_confirm_cell(
                    model, resource, set, field,
                    model->current[resource][set][field].wire,
                    model->owner_session, model->owner_generation,
                    model->last_commit_id[resource][set][field],
                    WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK);
                if (rc != WCN_BT_B3E_OK)
                    return rc;
            }
        }
    }
    return model->unconfirmed_mask == 0u ?
        WCN_BT_B3E_OK : WCN_BT_B3E_ERR_UNCONFIRMED;
}
static int test_cold_vendor_sequence_and_release(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x11112222u, 7u, 0) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    CHECK(fake.count == 8);
    CHECK(trace_correlated(&fake) == 0);
    CHECK(no_s4_or_extra_sleep(&fake) == 2);

    const struct tx_record *r = tx_at(&fake, 0);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 3u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(kvp_is(r, 1, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 1352000u));
    CHECK(kvp_is(r, 2, WCN_BT_B3D_FIELD_CURRENT,
                 WCN_BT_B3D_KEY_MA, 0u));

    r = tx_at(&fake, 1);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 3u));
    CHECK(kvp_is(r, 1, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 2040000u));

    r = tx_at(&fake, 2);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_L7, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 3u));
    r = tx_at(&fake, 3);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_L17, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 3u));
    r = tx_at(&fake, 4);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 3u));
    CHECK(kvp_is(r, 1, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 3312000u));

    /* BOB's init-bob-mode=2 is a pending dirty field on the first aggregate;
     * rpm-smd-regulator walks enum params, so bobm precedes pcv1. */
    r = tx_at(&fake, 5);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 3u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(kvp_is(r, 1, WCN_BT_B3D_FIELD_MODE,
                 WCN_BT_B3D_KEY_BOBM, 2u));
    CHECK(kvp_is(r, 2, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_PCV1, 3600000u));

    r = tx_at(&fake, 6);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_CLOCK, 1u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_PCCB, 1u));
    r = tx_at(&fake, 7);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_CLOCK, 0u, 1u));
    CHECK(r->txn.ack_requested == 1u && r->txn.buffered_sleep == 1u);
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_PCCB, 1u));

    for (unsigned resource = 0; resource <= WCN_BT_B3D_RES_BOB_PIN1;
         resource++) {
        CHECK(!model.sleep_sent[resource]);
        unsigned expected = wcn_bt_b3d_resource_desc(resource)->supported_mask;
        if (resource != WCN_BT_B3D_RES_BOB_PIN1)
            expected &= (unsigned)~WCN_BT_B3D_MASK_MODE;
        CHECK(model.valid_mask[resource][WCN_BT_B3D_SET_ACTIVE] == expected);
        CHECK(model.valid_mask[resource][WCN_BT_B3D_SET_SLEEP] == 0u);
    }
    CHECK(model.counters.transactions == 8u);
    CHECK(model.counters.ack_required == 7u);
    CHECK(model.counters.buffered_sleep == 1u);
    CHECK(model.counters.queued_no_ack == 0u);
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_RF_CLK2_PIN,
                                WCN_BT_B3D_SET_SLEEP,
                                WCN_BT_B3D_FIELD_ENABLE) ==
          WCN_BT_B3E_CELL_BUFFERED_SLEEP);
    CHECK(model.bt_held && model.bt_demand_installed);

    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) == WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(fake.count == 11);
    CHECK(trace_correlated(&fake) == 0);
    CHECK(no_s4_or_extra_sleep(&fake) == 2);

    r = tx_at(&fake, 0);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_CLOCK, 1u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_PCCB, 0u));
    r = tx_at(&fake, 1);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_CLOCK, 0u, 1u));
    CHECK(r->txn.ack_requested == 1u && r->txn.buffered_sleep == 1u);
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_PCCB, 0u));

    /* BOB disable is a downward ENABLE (no-ACK).  BOB pcv1 is the vendor's
     * PIN_CTRL_VOLTAGE1 parameter, not VOLTAGE in power_level_params, so its
     * downward change still waits for ACK (captured DEADFEED on both OFF
     * phases).  The same rule is checked by the captured-sequence replay. */
    r = tx_at(&fake, 2);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(r->txn.ack_requested == 0u && r->txn.force_ack == 0u &&
          r->txn.buffered_sleep == 0u);
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 0u));
    r = tx_at(&fake, 3);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(r->txn.ack_requested == 1u && r->txn.force_ack == 0u &&
          r->txn.buffered_sleep == 0u);
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_PCV1, 3312000u));

    r = tx_at(&fake, 4);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 0u));
    r = tx_at(&fake, 5);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_L25, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 3104000u));
    CHECK(txn_shape(tx_at(&fake, 6), WCN_BT_B3D_RES_L17,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(txn_shape(tx_at(&fake, 7), WCN_BT_B3D_RES_L7,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    r = tx_at(&fake, 8);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 0u));
    r = tx_at(&fake, 9);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 1904000u));
    r = tx_at(&fake, 10);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 0u));

    CHECK(!model.bt_held && !model.bt_demand_installed);
    CHECK(model.bt_on_mask == 0u && model.bt_touch_mask == 0u);
    CHECK(model.counters.ack_required == 9u);
    CHECK(model.counters.buffered_sleep == 2u);
    CHECK(model.counters.queued_no_ack == 8u);
    CHECK(model.counters.definite_failed == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 1904000u);
    CHECK(model.current[WCN_BT_B3D_RES_L25][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 3104000u);
    CHECK(model.current[WCN_BT_B3D_RES_BOB_PIN1][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 3312000u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 1352000u);
    return 0;
}

static int test_warm_sequence_separates_voltage_before_enable(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x22223333u, 8u, 1) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    CHECK(fake.count == 11);
    CHECK(trace_correlated(&fake) == 0);
    CHECK(no_s4_or_extra_sleep(&fake) == 2);

    CHECK(txn_shape(tx_at(&fake, 0), WCN_BT_B3D_RES_S3,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 0), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));

    /* S5/L25/BOB are disabled with valid active caches.  set_voltage is sent
     * immediately (ACKed increase), then set_load is a no-op, then enable is
     * a separate ACKed increase.  No transaction has enable before params. */
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 1), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 2040000u));
    CHECK(txn_shape(tx_at(&fake, 2), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 2), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(txn_shape(tx_at(&fake, 3), WCN_BT_B3D_RES_L7,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(txn_shape(tx_at(&fake, 4), WCN_BT_B3D_RES_L17,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(txn_shape(tx_at(&fake, 5), WCN_BT_B3D_RES_L25,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 5), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 3312000u));
    CHECK(txn_shape(tx_at(&fake, 6), WCN_BT_B3D_RES_L25,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 6), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(txn_shape(tx_at(&fake, 7), WCN_BT_B3D_RES_BOB_PIN1,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 7), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_PCV1, 3600000u));
    CHECK(txn_shape(tx_at(&fake, 8), WCN_BT_B3D_RES_BOB_PIN1,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 8), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(txn_shape(tx_at(&fake, 9), WCN_BT_B3D_RES_RF_CLK2_PIN,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_CLOCK, 1u, 1u));
    CHECK(txn_shape(tx_at(&fake, 10), WCN_BT_B3D_RES_RF_CLK2_PIN,
                    WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_CLOCK, 0u, 1u));
    CHECK(tx_at(&fake, 10)->txn.ack_requested == 1u &&
          tx_at(&fake, 10)->txn.buffered_sleep == 1u);
    CHECK(model.counters.ack_required == 10u);
    CHECK(model.counters.buffered_sleep == 1u);
    CHECK(model.counters.queued_no_ack == 0u);
    return 0;
}

static int test_sleep_inherit_first_divergence_and_reequal(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x33334444u, 9u, 1) ==
          WCN_BT_B3E_OK);
    fake_clear_trace(&fake);

    struct wcn_bt_b3d_setpoint active = {0};
    struct wcn_bt_b3d_setpoint sleep = {0};
    active.valid_mask = WCN_BT_B3D_MASK_VOLTAGE;
    active.voltage_uv = 2040000u;
    sleep.valid_mask = WCN_BT_B3D_MASK_VOLTAGE;
    sleep.voltage_uv = 1904000u;
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              &active) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
              &sleep) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) == WCN_BT_B3E_OK);
    CHECK(fake.count == 2);
    const struct tx_record *r = tx_at(&fake, 0);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 2040000u));
    r = tx_at(&fake, 1);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(r->txn.ack_requested == 1u && r->txn.buffered_sleep == 1u);
    /* Numerically equal to the preexisting inherited 1904 value, but the
     * first sleep context had no submitted value (valid bit == 0), so the
     * divergence must still send it explicitly. */
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 1904000u));
    CHECK(model.sleep_sent[WCN_BT_B3D_RES_S5] == 1u);
    CHECK(!(model.valid_mask[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_SLEEP] &
            WCN_BT_B3D_MASK_ENABLE));

    fake_clear_trace(&fake);
    active.voltage_uv = 2040000u;
    sleep.voltage_uv = 2040000u;
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              &active) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
              &sleep) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) == WCN_BT_B3E_OK);
    CHECK(fake.count == 1);
    r = tx_at(&fake, 0);
    CHECK(txn_shape(r, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(r->txn.ack_requested == 1u && r->txn.buffered_sleep == 1u);
    CHECK(kvp_is(r, 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 2040000u));

    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) == WCN_BT_B3E_OK);
    CHECK(fake.count == 2);
    CHECK(txn_shape(tx_at(&fake, 0), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(tx_at(&fake, 0), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 1904000u));
    CHECK(kvp_is(tx_at(&fake, 1), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 1904000u));
    CHECK(model.sleep_sent[WCN_BT_B3D_RES_S5] == 1u);
    return 0;
}

static int test_baseline_session_generation_and_sleep_unknown(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    fake_init(&fake);
    wcn_bt_power_b3e_init(&model, fake_submit, &fake);
    fake.model = &model;

    struct wcn_bt_b3e_baseline base = make_baseline(WCN_BT_B3D_RES_S5, 1);
    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &base,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445555u, 10u) == WCN_BT_B3E_ERR_BASELINE_UNKNOWN);
    CHECK(wcn_bt_power_b3e_bind_owner(&model, 0x44445555u, 10u) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &base,
              WCN_BT_B3E_BASELINE_ANDROID_SNAPSHOT,
              0x44445555u, 10u) == WCN_BT_B3E_ERR_BASELINE_SOURCE);
    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &base,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445556u, 10u) == WCN_BT_B3E_ERR_SESSION);
    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &base,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445555u, 11u) == WCN_BT_B3E_ERR_GENERATION);

    struct wcn_bt_b3e_baseline bad = base;
    bad.sleep_state = WCN_BT_B3E_SLEEP_UNKNOWN;
    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &bad,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445555u, 10u) == WCN_BT_B3E_ERR_SLEEP_UNKNOWN);
    bad = base;
    bad.sleep_valid_mask = WCN_BT_B3D_MASK_VOLTAGE;
    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &bad,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445555u, 10u) == WCN_BT_B3E_ERR_INVALID);

    CHECK(wcn_bt_power_b3e_set_baseline(
              &model, WCN_BT_B3D_RES_S5, &base,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445555u, 10u) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_BASELINE_UNKNOWN);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) ==
          WCN_BT_B3E_ERR_BASELINE_UNKNOWN);
    CHECK(fake.count == 0);

    struct wcn_bt_b3e_model reboot;
    struct fake reboot_fake;
    fake_init(&reboot_fake);
    wcn_bt_power_b3e_init(&reboot, fake_submit, &reboot_fake);
    reboot_fake.model = &reboot;
    CHECK(wcn_bt_power_b3e_bind_owner(&reboot, 0x44445556u, 11u) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_set_baseline(
              &reboot, WCN_BT_B3D_RES_S5, &base,
              WCN_BT_B3E_BASELINE_OWNER_BOOT,
              0x44445555u, 10u) == WCN_BT_B3E_ERR_SESSION);
    return 0;
}

static int test_definite_failure_rolls_back_committed_prefix(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x55556666u, 11u, 0) ==
          WCN_BT_B3E_OK);
    fake.script[2] = SCRIPT_FAIL;
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_ROLLBACK_UNKNOWN);
    CHECK(fake.count == 3);
    CHECK(trace_correlated(&fake) == 0);
    CHECK(fake.rec[1].delivery.status ==
          WCN_BT_B3E_DELIVERY_FAILED);
    CHECK(txn_shape(tx_at(&fake, 2), WCN_BT_B3D_RES_S3,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(tx_at(&fake, 2), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(!model.bt_held && !model.bt_demand_installed);
    CHECK(model.bt_on_mask == 0u && model.bt_touch_mask == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 1352000u);
    CHECK(model.unknown_mask == 0u);
    CHECK(model.unconfirmed_mask != 0u);
    CHECK(model.release_unconfirmed != 0u);
    CHECK(!wcn_bt_power_b3e_recovery_confirmed(&model));
    return 0;
}

static int test_rollback_failure_keeps_ticket_and_retry_finishes(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x66667777u, 12u, 0) ==
          WCN_BT_B3E_OK);
    fake.script[2] = SCRIPT_FAIL;
    fake.script[3] = SCRIPT_FAIL;
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_ROLLBACK_FAILED);
    CHECK(model.bt_held && !model.bt_demand_installed);
    CHECK((model.bt_on_mask & (1u << WCN_BT_B3D_RES_S3)) != 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);
    CHECK(model.unknown_mask == 0u);

    fake_clear_script(&fake);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) == WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(!model.bt_held);
    CHECK(model.bt_on_mask == 0u && model.bt_touch_mask == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    return 0;
}

static int test_release_failure_retries_then_unknown_isolates(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x77778888u, 13u, 0) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    fake_clear_trace(&fake);
    fake.script[1] = SCRIPT_FAIL;
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_DELIVERY_FAILED);
    CHECK(model.bt_held && !model.bt_demand_installed);
    fake_clear_script(&fake);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) == WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(!model.bt_held && !model.clock_on);

    CHECK(setup_model(&model, &fake, 0x88889999u, 14u, 0) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    fake_clear_trace(&fake);
    fake.script[1] = SCRIPT_UNKNOWN;
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    CHECK(model.bt_held && model.unknown_mask != 0u);
    fake_clear_script(&fake);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNKNOWN_STATE);
    CHECK(fake.count == 0);
    return 0;
}

static int test_clock_buffered_sleep_failure_does_not_advance_vote(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x9999aaaau, 15u, 0) ==
          WCN_BT_B3E_OK);
    fake.script[8] = SCRIPT_UNKNOWN; /* clock sleep, after active ACKed */
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    CHECK(fake.count == 8);
    CHECK(model.bt_held && model.bt_demand_installed);
    CHECK(model.unknown_mask != 0u);
    CHECK(model.current[WCN_BT_B3D_RES_RF_CLK2_PIN]
                       [WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);
    CHECK(model.current[WCN_BT_B3D_RES_RF_CLK2_PIN]
                       [WCN_BT_B3D_SET_SLEEP]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    CHECK((model.valid_mask[WCN_BT_B3D_RES_RF_CLK2_PIN]
                          [WCN_BT_B3D_SET_ACTIVE] &
           WCN_BT_B3D_MASK_ENABLE) != 0u);
    CHECK((model.valid_mask[WCN_BT_B3D_RES_RF_CLK2_PIN]
                          [WCN_BT_B3D_SET_SLEEP] &
           WCN_BT_B3D_MASK_ENABLE) == 0u);
    CHECK(model.clock_on == 0u);
    fake_clear_script(&fake);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNKNOWN_STATE);
    CHECK(fake.count == 0);
    return 0;
}

static int test_stale_duplicate_bad_ack_and_reentry(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;

    CHECK(setup_model(&model, &fake, 0xaaaabbbbu, 16u, 0) ==
          WCN_BT_B3E_OK);
    fake.script[1] = SCRIPT_BAD_ID;
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_ACK_CORRELATION);
    CHECK(fake.count == 1 && model.bt_held && model.unknown_mask != 0u);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNKNOWN_STATE);
    CHECK(fake.count == 0);

    CHECK(setup_model(&model, &fake, 0xbbbbccccu, 17u, 0) ==
          WCN_BT_B3E_OK);
    fake.script[1] = SCRIPT_STALE;
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_ACK_STALE);
    CHECK(model.counters.stale_ack == 1u && model.unknown_mask != 0u);

    CHECK(setup_model(&model, &fake, 0xccccddddu, 18u, 0) ==
          WCN_BT_B3E_OK);
    fake.script[1] = SCRIPT_DUP;
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_ACK_DUPLICATE);
    CHECK(model.counters.duplicate_ack == 1u && model.unknown_mask != 0u);

    CHECK(setup_model(&model, &fake, 0xddddeeeeu, 19u, 0) ==
          WCN_BT_B3E_OK);
    fake.reenter_at = 1;
    fake.reenter_kind = 1; /* release from inside submit must be refused */
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    CHECK(fake.reenter_calls == 1);
    CHECK(fake.reenter_rc == WCN_BT_B3E_ERR_BUSY);
    CHECK(fake.count == 8);
    CHECK(model.counters.transactions == 8u);
    return 0;
}

static int test_other_consumer_is_preserved_after_bt_release(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0xeeeeffffu, 20u, 1) ==
          WCN_BT_B3E_OK);
    fake_clear_trace(&fake);

    struct wcn_bt_b3d_setpoint other = {
        WCN_BT_B3D_MASK_REGULATOR, 1u, 2000000u, 250000u, 1u
    };
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              &other) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
              &other) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) == WCN_BT_B3E_OK);
    CHECK(fake.count == 4);
    CHECK(txn_shape(tx_at(&fake, 0), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 0), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 2000000u));
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 1), 0, WCN_BT_B3D_FIELD_CURRENT,
                 WCN_BT_B3D_KEY_MA, 250u));
    CHECK(txn_shape(tx_at(&fake, 2), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 2), 0, WCN_BT_B3D_FIELD_MODE,
                 WCN_BT_B3D_KEY_SSMD, 1u));
    CHECK(txn_shape(tx_at(&fake, 3), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 3), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 1u));

    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    /* S5 is already enabled by the other consumer; BT only raises 2000 to
     * 2040 mV.  The 1 uA BT load is absorbed by integer mA rounding. */
    CHECK(fake.count == 10);
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 1), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 2040000u));

    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) == WCN_BT_B3E_ERR_UNCONFIRMED);
    int s5_tx = 0;
    for (int i = 0; i < fake.count && i < MAX_TRACE; i++) {
        if (fake.rec[i].txn.resource == WCN_BT_B3D_RES_S5) {
            s5_tx++;
            CHECK(txn_shape(&fake.rec[i], WCN_BT_B3D_RES_S5,
                            WCN_BT_B3D_SET_ACTIVE,
                            WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
            CHECK(kvp_is(&fake.rec[i], 0, WCN_BT_B3D_FIELD_VOLTAGE,
                         WCN_BT_B3D_KEY_UV, 2000000u));
        }
    }
    CHECK(s5_tx == 1);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 2000000u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 250u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_MODE].wire == 1u);
    CHECK(!model.bt_held);
    CHECK(!wcn_bt_power_b3e_recovery_confirmed(&model));
    CHECK(confirm_all_unconfirmed(&model) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_recovery_confirmed(&model));

    CHECK(wcn_bt_power_b3e_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP) ==
          WCN_BT_B3E_OK);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) == WCN_BT_B3E_OK);
    CHECK(fake.count == 4);
    CHECK(txn_shape(tx_at(&fake, 0), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(tx_at(&fake, 0), 0, WCN_BT_B3D_FIELD_ENABLE,
                 WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(tx_at(&fake, 1), 0, WCN_BT_B3D_FIELD_VOLTAGE,
                 WCN_BT_B3D_KEY_UV, 1904000u));
    CHECK(txn_shape(tx_at(&fake, 2), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(kvp_is(tx_at(&fake, 2), 0, WCN_BT_B3D_FIELD_CURRENT,
                 WCN_BT_B3D_KEY_MA, 0u));
    CHECK(txn_shape(tx_at(&fake, 3), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(kvp_is(tx_at(&fake, 3), 0, WCN_BT_B3D_FIELD_MODE,
                 WCN_BT_B3D_KEY_SSMD, 0u));
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 1904000u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_MODE].wire == 0u);
    return 0;
}

static int test_sleep_lost_ack_keeps_sleep_unsent_and_isolated(void);
static int test_noack_confirmation_gate_old_receipt_and_reboot(void);

static int test_force_ack_policy_for_withdrawals_and_sleep_limit(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x20304050u, 31u, 0) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_set_force_ack_policy(&model, 1) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(fake.count == 11);

    /* Clock active is vendor-ACKed; clock sleep is still only buffered. */
    CHECK(txn_shape(tx_at(&fake, 0), WCN_BT_B3D_RES_RF_CLK2_PIN,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_CLOCK, 1u, 1u));
    CHECK(tx_at(&fake, 0)->txn.ack_requested == 1u &&
          tx_at(&fake, 0)->txn.force_ack == 1u);
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_RF_CLK2_PIN,
                    WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_CLOCK, 0u, 1u));
    CHECK(tx_at(&fake, 1)->txn.ack_requested == 1u &&
          tx_at(&fake, 1)->txn.force_ack == 0u &&
          tx_at(&fake, 1)->txn.buffered_sleep == 1u);

    /* Host policy promotes every immediate active request to ACK.  Vendor
     * ack_requested is 0 for downward power-level ENABLE/VOLTAGE/CURRENT
     * requests, except BOB pcv1 (PIN_CTRL_VOLTAGE1) which is outside that
     * mask and remains vendor-ACKed even on a decrease. */
    for (int i = 2; i < fake.count; i++) {
        const struct tx_record *rec = &fake.rec[i];
        int bob_pcv1 = rec->txn.resource == WCN_BT_B3D_RES_BOB_PIN1 &&
                       rec->txn.kvp_count == 1u &&
                       rec->txn.kvp[0].field == WCN_BT_B3D_FIELD_VOLTAGE;
        CHECK(txn_shape(rec, rec->txn.resource, WCN_BT_B3D_SET_ACTIVE,
                        WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
        CHECK(rec->txn.ack_requested == (bob_pcv1 ? 1u : 0u));
        CHECK(rec->txn.force_ack == 1u);
        CHECK(rec->txn.buffered_sleep == 0u);
        CHECK(rec->delivery.status == WCN_BT_B3E_DELIVERY_ACKED);
    }
    CHECK(model.counters.buffered_sleep == 2u); /* acquire + release clock sleep */
    CHECK(model.unconfirmed_mask ==
          wcn_bt_b3e_cell_bit(WCN_BT_B3D_RES_RF_CLK2_PIN,
                              WCN_BT_B3D_SET_SLEEP,
                              WCN_BT_B3D_FIELD_ENABLE));
    CHECK(!wcn_bt_power_b3e_recovery_confirmed(&model));
    return 0;
}
int main(void)
{
    int ret;
    if ((ret = test_cold_vendor_sequence_and_release()) != 0) return ret;
    if ((ret = test_warm_sequence_separates_voltage_before_enable()) != 0)
        return ret;
    if ((ret = test_sleep_inherit_first_divergence_and_reequal()) != 0)
        return ret;
    if ((ret = test_baseline_session_generation_and_sleep_unknown()) != 0)
        return ret;
    if ((ret = test_sleep_lost_ack_keeps_sleep_unsent_and_isolated()) != 0)
        return ret;
    if ((ret = test_force_ack_policy_for_withdrawals_and_sleep_limit()) != 0)
        return ret;
    if ((ret = test_noack_confirmation_gate_old_receipt_and_reboot()) != 0)
        return ret;
    if ((ret = test_definite_failure_rolls_back_committed_prefix()) != 0)
        return ret;
    if ((ret = test_rollback_failure_keeps_ticket_and_retry_finishes()) != 0)
        return ret;
    if ((ret = test_release_failure_retries_then_unknown_isolates()) != 0)
        return ret;
    if ((ret = test_clock_buffered_sleep_failure_does_not_advance_vote()) != 0)
        return ret;
    if ((ret = test_stale_duplicate_bad_ack_and_reentry()) != 0) return ret;
    if ((ret = test_other_consumer_is_preserved_after_bt_release()) != 0)
        return ret;
    return 0;
}

static int test_sleep_lost_ack_keeps_sleep_unsent_and_isolated(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x01020304u, 21u, 1) ==
          WCN_BT_B3E_OK);
    fake_clear_trace(&fake);
    fake.script[2] = SCRIPT_UNKNOWN;

    struct wcn_bt_b3d_setpoint active = {0};
    struct wcn_bt_b3d_setpoint sleep = {0};
    active.valid_mask = WCN_BT_B3D_MASK_VOLTAGE;
    active.voltage_uv = 2040000u;
    sleep.valid_mask = WCN_BT_B3D_MASK_VOLTAGE;
    sleep.voltage_uv = 1904000u;
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              &active) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
              &sleep) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) ==
          WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    CHECK(fake.count == 2);
    CHECK(txn_shape(tx_at(&fake, 0), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_ACTIVE,
                    WCN_BT_B3E_TXN_REGULATOR, 1u, 1u));
    CHECK(txn_shape(tx_at(&fake, 1), WCN_BT_B3D_RES_S5,
                    WCN_BT_B3D_SET_SLEEP,
                    WCN_BT_B3E_TXN_REGULATOR, 0u, 1u));
    CHECK(tx_at(&fake, 1)->txn.buffered_sleep == 1u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 2040000u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_SLEEP]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 1904000u);
    CHECK(model.sleep_sent[WCN_BT_B3D_RES_S5] == 0u);
    CHECK(model.unknown_mask != 0u);
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) ==
          WCN_BT_B3E_ERR_UNKNOWN_STATE);
    CHECK(fake.count == 0);
    return 0;
}

static int test_noack_confirmation_gate_old_receipt_and_reboot(void)
{
    struct fake fake;
    struct wcn_bt_b3e_model model;
    CHECK(setup_model(&model, &fake, 0x10203040u, 22u, 0) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_S5,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_ENABLE) ==
          WCN_BT_B3E_CELL_REMOTE_CONFIRMED);

    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(fake.count == 11);
    CHECK(!model.bt_held && model.local_release_complete &&
          model.release_unconfirmed && !wcn_bt_power_b3e_recovery_confirmed(&model));
    CHECK(model.unconfirmed_mask != 0u);
    /* Clock release was ACKed and is remotely confirmed; regulator valid
     * decreases were only queued no-ACK and cannot inherit that proof. */
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_RF_CLK2_PIN,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_ENABLE) ==
          WCN_BT_B3E_CELL_REMOTE_CONFIRMED);
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_S5,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_ENABLE) ==
          WCN_BT_B3E_CELL_QUEUED_NO_ACK);
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_S5,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_VOLTAGE) ==
          WCN_BT_B3E_CELL_QUEUED_NO_ACK);
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_S3,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_ENABLE) ==
          WCN_BT_B3E_CELL_QUEUED_NO_ACK);

    /* Disconnect/reboot cannot make a queued request confirmed.  No new
     * callback is allowed until every no-ACK cell is independently observed. */
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) ==
          WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(wcn_bt_power_b3e_reconcile(&model, 0) ==
          WCN_BT_B3E_ERR_UNCONFIRMED);
    CHECK(fake.count == 0);

    uint64_t s5_enable_commit = model.last_commit_id[WCN_BT_B3D_RES_S5]
                                                   [WCN_BT_B3D_SET_ACTIVE]
                                                   [WCN_BT_B3D_FIELD_ENABLE];
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 1u,
              model.owner_session, model.owner_generation,
              s5_enable_commit, WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_CONFIRMATION_MISMATCH);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session ^ 1u, model.owner_generation,
              s5_enable_commit, WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_SESSION);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session, model.owner_generation + 1u,
              s5_enable_commit, WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_GENERATION);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session, model.owner_generation,
              s5_enable_commit, WCN_BT_B3E_OBS_LOCAL_CACHE) ==
          WCN_BT_B3E_ERR_CONFIRMATION_SOURCE);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session, model.owner_generation,
              s5_enable_commit - 1u,
              WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_CONFIRMATION_STALE);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_VOLTAGE,
              model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                           [WCN_BT_B3D_FIELD_VOLTAGE].wire,
              model.owner_session, model.owner_generation,
              model.last_commit_id[WCN_BT_B3D_RES_S3]
                                  [WCN_BT_B3D_SET_ACTIVE]
                                  [WCN_BT_B3D_FIELD_VOLTAGE],
              WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_CONFIRMATION_NOT_PENDING);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session, model.owner_generation,
              s5_enable_commit, WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session, model.owner_generation,
              s5_enable_commit, WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_CONFIRMATION_NOT_PENDING);
    CHECK(model.unconfirmed_mask != 0u);
    CHECK(!wcn_bt_power_b3e_recovery_confirmed(&model));

    /* A reboot replaces the owner session.  Old queued state cannot be
     * carried into the new generation as a confirmation. */
    struct wcn_bt_b3e_model reboot;
    struct fake reboot_fake;
    fake_init(&reboot_fake);
    wcn_bt_power_b3e_init(&reboot, fake_submit, &reboot_fake);
    reboot_fake.model = &reboot;
    CHECK(wcn_bt_power_b3e_bind_owner(&reboot, 0x50607080u, 23u) ==
          WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_confirm_cell(
              &reboot, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              WCN_BT_B3D_FIELD_ENABLE, 0u,
              model.owner_session, model.owner_generation,
              s5_enable_commit, WCN_BT_B3E_OBS_OWNER_RUNTIME_READBACK) ==
          WCN_BT_B3E_ERR_SESSION);
    CHECK(reboot_fake.count == 0);

    CHECK(confirm_all_unconfirmed(&model) == WCN_BT_B3E_OK);
    CHECK(wcn_bt_power_b3e_recovery_confirmed(&model));
    fake_clear_trace(&fake);
    CHECK(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);

    /* An ACK-like response attached to a no-ACK release transaction, even
     * with a stale/other request id, cannot satisfy or confirm that cell. */
    fake_clear_trace(&fake);
    fake.script[3] = SCRIPT_BAD_ID; /* BOB disable: valid power-level decrease */
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    CHECK(fake.count == 3);
    CHECK(model.bt_held && model.unknown_mask != 0u);
    CHECK(wcn_bt_b3e_cell_state(&model, WCN_BT_B3D_RES_BOB_PIN1,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_ENABLE) ==
          WCN_BT_B3E_CELL_UNKNOWN);
    fake_clear_trace(&fake);
    fake_clear_script(&fake);
    CHECK(wcn_bt_power_b3e_bt_release(&model) ==
          WCN_BT_B3E_ERR_UNKNOWN_STATE);
    CHECK(fake.count == 0);
    return 0;
}
