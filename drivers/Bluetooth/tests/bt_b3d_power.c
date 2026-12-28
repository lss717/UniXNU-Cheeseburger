/* Host-only B3d tests for the PVT1 WCN3990 power resource model.
 * This file never talks to RPM, TLMM, UART, BAM or the device. */
#include "../wcn_bt_power.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)
#define MAX_TRACE 128

struct fake_record {
    struct wcn_bt_b3d_action action;
    int result;
};

struct fake {
    struct fake_record records[MAX_TRACE];
    int count;
    int attempts;
    int fail_kind[MAX_TRACE + 1];
};

static void fake_init(struct fake *fake)
{
    memset(fake, 0, sizeof(*fake));
}

static void fake_clear(struct fake *fake)
{
    int fail_kind[MAX_TRACE + 1];
    memcpy(fail_kind, fake->fail_kind, sizeof(fail_kind));
    memset(fake, 0, sizeof(*fake));
    memcpy(fake->fail_kind, fail_kind, sizeof(fail_kind));
}

static void fake_clear_failures(struct fake *fake)
{
    memset(fake->fail_kind, 0, sizeof(fake->fail_kind));
}

static int fake_apply(void *ctx, const struct wcn_bt_b3d_action *action)
{
    struct fake *fake = ctx;
    fake->attempts++;
    int result = WCN_BT_B3D_APPLY_OK;
    if (fake->attempts <= MAX_TRACE &&
        fake->fail_kind[fake->attempts] != 0)
        result = fake->fail_kind[fake->attempts];
    if (fake->count < MAX_TRACE) {
        fake->records[fake->count].action = *action;
        fake->records[fake->count].result = result;
    }
    fake->count++;
    return result;
}

static struct wcn_bt_b3d_setpoint baseline_for(unsigned resource)
{
    struct wcn_bt_b3d_setpoint point;
    memset(&point, 0, sizeof(point));
    switch (resource) {
    case WCN_BT_B3D_RES_S3:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1352000u;
        point.mode = 0u;
        break;
    case WCN_BT_B3D_RES_S5:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1904000u;
        point.mode = 0u;
        break;
    case WCN_BT_B3D_RES_L7:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1800000u;
        point.mode = 0u;
        break;
    case WCN_BT_B3D_RES_L17:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1304000u;
        point.mode = 0u;
        break;
    case WCN_BT_B3D_RES_L25:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 3104000u;
        point.mode = 0u;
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

static int install_baseline(struct wcn_bt_b3d_model *model)
{
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        struct wcn_bt_b3d_setpoint point = baseline_for(resource);
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)))
                continue;
            unsigned source = set == WCN_BT_B3D_SET_ACTIVE ?
                WCN_BT_B3D_BASELINE_OWNER_BOOT :
                WCN_BT_B3D_BASELINE_OWNER_RECONCILED;
            int rc = wcn_bt_power_b3d_set_baseline(
                model, resource, set, &point, source);
            if (rc != WCN_BT_B3D_OK)
                return rc;
        }
    }
    return WCN_BT_B3D_OK;
}

static int setup_model(struct wcn_bt_b3d_model *model, struct fake *fake,
                       uint32_t session)
{
    wcn_bt_power_b3d_init(model, fake_apply, fake);
    int rc = wcn_bt_power_b3d_bind_owner_session(model, session);
    if (rc != WCN_BT_B3D_OK)
        return rc;
    return install_baseline(model);
}

static int check_model_at_baseline(const struct wcn_bt_b3d_model *model)
{
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        for (unsigned set = 0; set < WCN_BT_B3D_SET_COUNT; set++) {
            if (!(desc->qcom_set & (1u << set)))
                continue;
            const struct wcn_bt_b3d_setpoint *base =
                &model->baseline[resource][set];
            if (desc->supported_mask & WCN_BT_B3D_MASK_ENABLE)
                CHECK(model->current[resource][set]
                    [WCN_BT_B3D_FIELD_ENABLE].wire == base->enable);
            if (desc->supported_mask & WCN_BT_B3D_MASK_VOLTAGE)
                CHECK(model->current[resource][set]
                    [WCN_BT_B3D_FIELD_VOLTAGE].wire == base->voltage_uv);
            if (desc->supported_mask & WCN_BT_B3D_MASK_CURRENT)
                CHECK(model->current[resource][set]
                    [WCN_BT_B3D_FIELD_CURRENT].wire ==
                    base->load_ua / 1000u);
            if (desc->supported_mask & WCN_BT_B3D_MASK_MODE)
                CHECK(model->current[resource][set]
                    [WCN_BT_B3D_FIELD_MODE].wire == base->mode);
        }
    }
    return 0;
}

static int action_matches(const struct fake_record *record,
                          unsigned resource, unsigned set, unsigned field,
                          uint32_t type, uint32_t id, uint32_t key,
                          uint32_t value)
{
    const struct wcn_bt_b3d_action *a = &record->action;
    return a->resource == resource && a->set == set &&
           a->field == field && a->resource_type == type &&
           a->resource_id == id && a->key == key && a->value == value;
}

static int count_actions_for(const struct fake *fake, unsigned resource,
                             unsigned set, unsigned field, uint32_t value)
{
    int count = 0;
    for (int i = 0; i < fake->count && i < MAX_TRACE; i++) {
        const struct wcn_bt_b3d_action *a = &fake->records[i].action;
        if (a->resource == resource && a->set == set &&
            a->field == field && a->value == value)
            count++;
    }
    return count;
}

static int no_s4_actions(const struct fake *fake)
{
    for (int i = 0; i < fake->count && i < MAX_TRACE; i++) {
        const struct wcn_bt_b3d_action *a = &fake->records[i].action;
        if (a->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
            a->resource_id == 4u)
            return 0;
    }
    return 1;
}

static int test_descriptors_and_reference(void)
{
    CHECK(WCN_BT_B3D_RESOURCE_COUNT == 7u);
    const struct wcn_bt_b3d_resource_desc *s3 =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_S3);
    const struct wcn_bt_b3d_resource_desc *s5 =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_S5);
    const struct wcn_bt_b3d_resource_desc *l7 =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_L7);
    const struct wcn_bt_b3d_resource_desc *l17 =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_L17);
    const struct wcn_bt_b3d_resource_desc *l25 =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_L25);
    const struct wcn_bt_b3d_resource_desc *bob =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_BOB_PIN1);
    const struct wcn_bt_b3d_resource_desc *clk =
        wcn_bt_b3d_resource_desc(WCN_BT_B3D_RES_RF_CLK2_PIN);
    CHECK(s3 && s5 && l7 && l17 && l25 && bob && clk);
    CHECK(wcn_bt_b3d_resource_desc(WCN_BT_B3D_RESOURCE_COUNT) == NULL);

    CHECK(s3->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
          s3->resource_id == 3u && s3->regulator_type == 1u);
    CHECK(s5->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
          s5->resource_id == 5u && s5->regulator_type == 1u);
    CHECK(l7->resource_type == WCN_BT_B3D_RTYPE_LDOA &&
          l7->resource_id == 7u && l7->regulator_type == 0u);
    CHECK(l17->resource_type == WCN_BT_B3D_RTYPE_LDOA &&
          l17->resource_id == 17u && l17->regulator_type == 0u);
    CHECK(l25->resource_type == WCN_BT_B3D_RTYPE_LDOA &&
          l25->resource_id == 25u && l25->regulator_type == 0u);
    CHECK(bob->resource_type == WCN_BT_B3D_RTYPE_BOBB &&
          bob->resource_id == 1u && bob->regulator_type == 4u);
    CHECK(clk->resource_type == WCN_BT_B3D_RTYPE_CLKA &&
          clk->resource_id == 5u && clk->is_clock == 1u &&
          clk->supported_mask == WCN_BT_B3D_MASK_ENABLE);
    CHECK(clk->enable_key == WCN_BT_B3D_KEY_PCCB);

    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         resource++) {
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(resource);
        CHECK(desc && desc->qcom_set == 3u);
        CHECK(!(desc->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
                desc->resource_id == 4u));
    }
    CHECK(s5->default_key == WCN_BT_B3D_KEY_PCMD &&
          s5->default_value == 8u && s5->send_defaults == 1u);
    CHECK(bob->voltage_key == WCN_BT_B3D_KEY_PCV1 &&
          bob->default_key == WCN_BT_B3D_KEY_BOBM &&
          bob->default_value == 2u &&
          bob->pwm_threshold_current_ua == 2000000u);

    /* B3c privileged off -> on -> off snapshot (desensitized reference).
     * S3 remains 1352 mV even while disabled; voltage is not enable state. */
    struct phase {
        int s3_enabled;
        int s3_use;
        uint32_t s3_mv, s5_mv, s5_use, l7_mv, l7_use;
        uint32_t l17_mv, l17_use, l25_mv, l25_use, bob_mv, bob_use;
    };
    const struct phase ref[3] = {
        {0, 0, 1352u, 1904u, 0u, 1800u, 0u, 1304u, 0u, 3104u, 0u,
         3312u, 0u},
        {1, 1, 1352u, 2040u, 1u, 1800u, 1u, 1304u, 1u, 3312u, 1u,
         3600u, 1u},
        {0, 0, 1352u, 1904u, 0u, 1800u, 0u, 1304u, 0u, 3104u, 0u,
         3312u, 0u},
    };
    CHECK(ref[0].s5_mv == 1904u && ref[1].s5_mv == 2040u &&
          ref[2].s5_mv == 1904u);
    CHECK(ref[0].l25_mv == 3104u && ref[1].l25_mv == 3312u &&
          ref[2].l25_mv == 3104u);
    CHECK(ref[0].bob_mv == 3312u && ref[1].bob_mv == 3600u &&
          ref[2].bob_mv == 3312u);
    CHECK(ref[0].s3_enabled == 0 && ref[0].s3_mv == 1352u);
    CHECK(s3->bt_voltage_uv == 1352000u &&
          s5->bt_voltage_uv == 2040000u &&
          l25->bt_voltage_uv == 3312000u &&
          bob->bt_voltage_uv == 3600000u);
    return 0;
}

static int test_baseline_rejection(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    wcn_bt_power_b3d_init(&model, fake_apply, &fake);
    struct wcn_bt_b3d_setpoint s3 = baseline_for(WCN_BT_B3D_RES_S3);

    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &s3,
              WCN_BT_B3D_BASELINE_OWNER_BOOT) ==
          WCN_BT_B3D_ERR_BASELINE_UNKNOWN);
    CHECK(wcn_bt_power_b3d_bind_owner_session(&model, 0x20261228u) ==
          WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_bind_owner_session(&model, 0x20261229u) ==
          WCN_BT_B3D_ERR_BUSY);
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &s3,
              WCN_BT_B3D_BASELINE_ANDROID_SNAPSHOT) ==
          WCN_BT_B3D_ERR_BASELINE_SOURCE);
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &s3,
              WCN_BT_B3D_BASELINE_UNKNOWN) ==
          WCN_BT_B3D_ERR_BASELINE_SOURCE);

    struct wcn_bt_b3d_setpoint bad = s3;
    bad.valid_mask &= (uint8_t)~WCN_BT_B3D_MASK_MODE;
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &bad,
              WCN_BT_B3D_BASELINE_OWNER_BOOT) == WCN_BT_B3D_ERR_INVALID);
    bad = s3;
    bad.voltage_uv = 1351999u;
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &bad,
              WCN_BT_B3D_BASELINE_OWNER_BOOT) == WCN_BT_B3D_ERR_INVALID);
    bad = s3;
    bad.mode = 3u;
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &bad,
              WCN_BT_B3D_BASELINE_OWNER_BOOT) == WCN_BT_B3D_ERR_INVALID);

    struct wcn_bt_b3d_setpoint bob = baseline_for(WCN_BT_B3D_RES_BOB_PIN1);
    bob.valid_mask |= WCN_BT_B3D_MASK_CURRENT;
    bob.load_ua = 1u;
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE,
              &bob, WCN_BT_B3D_BASELINE_OWNER_BOOT) ==
          WCN_BT_B3D_ERR_INVALID);
    struct wcn_bt_b3d_setpoint clk =
        baseline_for(WCN_BT_B3D_RES_RF_CLK2_PIN);
    clk.valid_mask = WCN_BT_B3D_MASK_ENABLE | WCN_BT_B3D_MASK_VOLTAGE;
    clk.voltage_uv = 1800000u;
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_BT_B3D_SET_ACTIVE,
              &clk, WCN_BT_B3D_BASELINE_OWNER_BOOT) ==
          WCN_BT_B3D_ERR_INVALID);

    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &s3,
              WCN_BT_B3D_BASELINE_OWNER_BOOT) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_baseline(
              &model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE, &s3,
              WCN_BT_B3D_BASELINE_OWNER_BOOT) ==
          WCN_BT_B3D_ERR_DUPLICATE);
    struct wcn_bt_b3d_setpoint other = {0};
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              &other) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 0u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              &other) == WCN_BT_B3D_ERR_ARG);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, WCN_BT_B3D_CONSUMER_COUNT, WCN_BT_B3D_RES_S3,
              WCN_BT_B3D_SET_ACTIVE, &other) == WCN_BT_B3D_ERR_ARG);
    CHECK(fake.attempts == 0 && fake.count == 0);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) ==
          WCN_BT_B3D_ERR_BASELINE_UNKNOWN);
    CHECK(fake.attempts == 0);
    return 0;
}

static int test_happy_path_forward_and_reverse(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 0x20261228u) == WCN_BT_B3D_OK);
    CHECK(fake.attempts == 0);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) == WCN_BT_B3D_OK);
    CHECK(fake.count == 11 && fake.attempts == 11);
    CHECK(no_s4_actions(&fake));

    const struct fake_record *r = fake.records;
    CHECK(action_matches(&r[0], WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 3u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&r[1], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&r[2], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_UV, 2040000u));
    CHECK(action_matches(&r[3], WCN_BT_B3D_RES_L7,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_LDOA, 7u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&r[4], WCN_BT_B3D_RES_L17,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_LDOA, 17u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&r[5], WCN_BT_B3D_RES_L25,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_LDOA, 25u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&r[6], WCN_BT_B3D_RES_L25,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_LDOA, 25u, WCN_BT_B3D_KEY_UV, 3312000u));
    CHECK(action_matches(&r[7], WCN_BT_B3D_RES_BOB_PIN1,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_BOBB, 1u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&r[8], WCN_BT_B3D_RES_BOB_PIN1,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_BOBB, 1u, WCN_BT_B3D_KEY_PCV1, 3600000u));
    CHECK(action_matches(&r[9], WCN_BT_B3D_RES_RF_CLK2_PIN,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_CLKA, 5u, WCN_BT_B3D_KEY_PCCB, 1u));
    CHECK(action_matches(&r[10], WCN_BT_B3D_RES_RF_CLK2_PIN,
          WCN_BT_B3D_SET_SLEEP, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_CLKA, 5u, WCN_BT_B3D_KEY_PCCB, 1u));
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_SLEEP, WCN_BT_B3D_FIELD_ENABLE, 1u) == 0);
    CHECK(model.current[WCN_BT_B3D_RES_BOB_PIN1]
                      [WCN_BT_B3D_SET_ACTIVE]
                      [WCN_BT_B3D_FIELD_MODE].wire == 2u);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_BOB_PIN1,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_MODE, 2u) == 0);

    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) == WCN_BT_B3D_OK);
    CHECK(fake.count == 11 && fake.attempts == 11);
    r = fake.records;
    CHECK(action_matches(&r[0], WCN_BT_B3D_RES_RF_CLK2_PIN,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_CLKA, 5u, WCN_BT_B3D_KEY_PCCB, 0u));
    CHECK(action_matches(&r[1], WCN_BT_B3D_RES_RF_CLK2_PIN,
          WCN_BT_B3D_SET_SLEEP, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_CLKA, 5u, WCN_BT_B3D_KEY_PCCB, 0u));
    CHECK(action_matches(&r[2], WCN_BT_B3D_RES_BOB_PIN1,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_BOBB, 1u, WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(action_matches(&r[3], WCN_BT_B3D_RES_BOB_PIN1,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_BOBB, 1u, WCN_BT_B3D_KEY_PCV1, 3312000u));
    CHECK(action_matches(&r[8], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(action_matches(&r[9], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_UV, 1904000u));
    CHECK(action_matches(&r[10], WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 3u, WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(no_s4_actions(&fake));
    CHECK(check_model_at_baseline(&model) == 0);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 1352000u);
    CHECK(!model.bt_held && !model.bt_demand_installed);

    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_NOT_HELD);
    CHECK(fake.attempts == 0 && fake.count == 0);
    return 0;
}

static int test_other_consumers_are_preserved(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 100u) == WCN_BT_B3D_OK);

    /* S5 is the variable 1904..2040 mV rail.  A second consumer owns a
     * lower request; BT may raise the rail while held, but release must
     * restore the other consumer's value rather than the boot baseline. */
    struct wcn_bt_b3d_setpoint other = {
        WCN_BT_B3D_MASK_REGULATOR, 1u, 2000000u, 250000u, 1u
    };
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              &other) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
              &other) == WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(fake.count == 4);
    CHECK(action_matches(&fake.records[0], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(action_matches(&fake.records[1], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_UV, 2000000u));
    CHECK(action_matches(&fake.records[2], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_CURRENT,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_MA, 250u));
    CHECK(action_matches(&fake.records[3], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_MODE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_SSMD, 1u));

    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) == WCN_BT_B3D_OK);
    CHECK(fake.count == 10);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE, 1u) == 0);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE, 2040000u) == 1);

    CHECK(wcn_bt_power_b3d_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE) ==
          WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP) ==
          WCN_BT_B3D_OK);
    struct wcn_bt_b3d_setpoint second = {
        WCN_BT_B3D_MASK_REGULATOR, 1u, 2020000u, 300000u, 2u
    };
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 2u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
              &second) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 2u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
              &second) == WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(fake.count == 2);
    CHECK(fake.records[0].action.field == WCN_BT_B3D_FIELD_CURRENT &&
          fake.records[0].action.value == 300u);
    CHECK(fake.records[1].action.field == WCN_BT_B3D_FIELD_MODE &&
          fake.records[1].action.value == 2u);

    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) == WCN_BT_B3D_OK);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE, 0u) == 0);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE, 2020000u) == 1);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_CURRENT, 300u) == 0);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_MODE, 2u) == 0);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_VOLTAGE].wire == 2020000u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 300u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_MODE].wire == 2u);

    CHECK(wcn_bt_power_b3d_clear_consumer(
              &model, 2u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE) ==
          WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_clear_consumer(
              &model, 2u, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP) ==
          WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(fake.count == 4);
    CHECK(fake.records[0].action.field == WCN_BT_B3D_FIELD_ENABLE &&
          fake.records[0].action.value == 0u);
    CHECK(fake.records[1].action.field == WCN_BT_B3D_FIELD_VOLTAGE &&
          fake.records[1].action.value == 1904000u);
    CHECK(fake.records[2].action.field == WCN_BT_B3D_FIELD_CURRENT &&
          fake.records[2].action.value == 0u);
    CHECK(fake.records[3].action.field == WCN_BT_B3D_FIELD_MODE &&
          fake.records[3].action.value == 0u);
    return 0;
}
static int test_microamp_rounding_and_saturation(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 200u) == WCN_BT_B3D_OK);

    struct wcn_bt_b3d_setpoint tiny = {0};
    tiny.valid_mask = WCN_BT_B3D_MASK_CURRENT;
    tiny.load_ua = 999u;
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              &tiny) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_SLEEP,
              &tiny) == WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(fake.count == 0);

    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) == WCN_BT_B3D_OK);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_CURRENT, 1u) == 1);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 1u);

    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) == WCN_BT_B3D_OK);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_CURRENT, 0u) == 1);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 0u);

    struct wcn_bt_b3d_setpoint maximum = {0};
    maximum.valid_mask = WCN_BT_B3D_MASK_CURRENT;
    maximum.load_ua = WCN_BT_B3D_CURRENT_MAX_UA;
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 2u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              &maximum) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 3u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              &maximum) == WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 0x1FFFu);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) == WCN_BT_B3D_OK);
    CHECK(count_actions_for(&fake, WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_CURRENT, 0x1FFFu) == 0);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_CURRENT].wire == 0x1FFFu);
    return 0;
}

static int test_sleep_only_after_difference_and_clock_both(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 300u) == WCN_BT_B3D_OK);

    struct wcn_bt_b3d_setpoint active = {0};
    struct wcn_bt_b3d_setpoint sleep = {0};
    active.valid_mask = WCN_BT_B3D_MASK_ENABLE;
    active.enable = 0u;
    sleep.valid_mask = WCN_BT_B3D_MASK_ENABLE;
    sleep.enable = 1u;
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
              &active) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_set_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_SLEEP,
              &sleep) == WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(fake.count == 1);
    CHECK(action_matches(&fake.records[0], WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_SLEEP, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 3u, WCN_BT_B3D_KEY_SWEN, 1u));
    CHECK(model.sleep_sent[WCN_BT_B3D_RES_S3] == 1u);

    CHECK(wcn_bt_power_b3d_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE) ==
          WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_clear_consumer(
              &model, 1u, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_SLEEP) ==
          WCN_BT_B3D_OK);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_reconcile(&model, 0) == WCN_BT_B3D_OK);
    CHECK(fake.count == 1);
    CHECK(action_matches(&fake.records[0], WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_SLEEP, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 3u, WCN_BT_B3D_KEY_SWEN, 0u));
    return 0;
}

static int test_acquire_definite_failure_rolls_back(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 400u) == WCN_BT_B3D_OK);
    fake.fail_kind[5] = WCN_BT_B3D_APPLY_FAILED;
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) ==
          WCN_BT_B3D_ERR_APPLY_FAILED);
    CHECK(!model.bt_held && !model.bt_demand_installed);
    CHECK(fake.attempts == 9);
    CHECK(fake.records[4].result == WCN_BT_B3D_APPLY_FAILED);
    CHECK(check_model_at_baseline(&model) == 0);
    CHECK(fake.records[5].action.resource == WCN_BT_B3D_RES_L7);
    CHECK(fake.records[6].action.resource == WCN_BT_B3D_RES_S5 &&
          fake.records[6].action.field == WCN_BT_B3D_FIELD_ENABLE);
    CHECK(fake.records[7].action.resource == WCN_BT_B3D_RES_S5 &&
          fake.records[7].action.field == WCN_BT_B3D_FIELD_VOLTAGE);
    CHECK(fake.records[8].action.resource == WCN_BT_B3D_RES_S3);
    return 0;
}

static int test_rollback_failure_keeps_ticket_and_retries(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 500u) == WCN_BT_B3D_OK);
    fake.fail_kind[5] = WCN_BT_B3D_APPLY_FAILED;
    fake.fail_kind[7] = WCN_BT_B3D_APPLY_FAILED;
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) ==
          WCN_BT_B3D_ERR_ROLLBACK_FAILED);
    CHECK(model.bt_held && !model.bt_demand_installed);
    CHECK(model.current[WCN_BT_B3D_RES_L7][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 0u);
    CHECK(model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);
    CHECK(model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);

    fake_clear_failures(&fake);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) == WCN_BT_B3D_OK);
    CHECK(fake.count == 3);
    CHECK(action_matches(&fake.records[0], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(action_matches(&fake.records[1], WCN_BT_B3D_RES_S5,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_VOLTAGE,
          WCN_BT_B3D_RTYPE_SMPA, 5u, WCN_BT_B3D_KEY_UV, 1904000u));
    CHECK(action_matches(&fake.records[2], WCN_BT_B3D_RES_S3,
          WCN_BT_B3D_SET_ACTIVE, WCN_BT_B3D_FIELD_ENABLE,
          WCN_BT_B3D_RTYPE_SMPA, 3u, WCN_BT_B3D_KEY_SWEN, 0u));
    CHECK(!model.bt_held);
    CHECK(check_model_at_baseline(&model) == 0);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_NOT_HELD);
    CHECK(fake.attempts == 0);
    return 0;
}

static int test_unknown_acquire_and_release_stick(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;

    /* Timeout/lost-ACK on the third acquire KVP is indistinguishable to the
     * caller and must leave the BT demand and ticket pinned. */
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 600u) == WCN_BT_B3D_OK);
    fake.fail_kind[3] = WCN_BT_B3D_APPLY_UNKNOWN;
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) ==
          WCN_BT_B3D_ERR_APPLY_UNKNOWN);
    CHECK(model.bt_held && model.bt_demand_installed);
    CHECK(model.unknown_mask != 0u);
    fake_clear_failures(&fake);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_UNKNOWN_STATE);
    CHECK(fake.attempts == 0);

    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 700u) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) == WCN_BT_B3D_OK);
    fake_clear_failures(&fake);
    fake_clear(&fake);
    fake.fail_kind[1] = WCN_BT_B3D_APPLY_UNKNOWN;
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_APPLY_UNKNOWN);
    CHECK(model.bt_held && !model.bt_demand_installed);
    CHECK(model.unknown_mask != 0u);
    fake_clear_failures(&fake);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_UNKNOWN_STATE);
    CHECK(fake.attempts == 0);
    return 0;
}

static int test_release_definite_failure_retries(void)
{
    struct fake fake;
    struct wcn_bt_b3d_model model;
    fake_init(&fake);
    CHECK(setup_model(&model, &fake, 800u) == WCN_BT_B3D_OK);
    CHECK(wcn_bt_power_b3d_bt_acquire(&model) == WCN_BT_B3D_OK);

    fake_clear(&fake);
    fake.fail_kind[1] = WCN_BT_B3D_APPLY_FAILED;
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_APPLY_FAILED);
    CHECK(model.bt_held && !model.bt_demand_installed);
    CHECK(model.current[WCN_BT_B3D_RES_RF_CLK2_PIN]
                       [WCN_BT_B3D_SET_ACTIVE]
                       [WCN_BT_B3D_FIELD_ENABLE].wire == 1u);

    fake_clear_failures(&fake);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) == WCN_BT_B3D_OK);
    CHECK(!model.bt_held);
    CHECK(check_model_at_baseline(&model) == 0);
    fake_clear(&fake);
    CHECK(wcn_bt_power_b3d_bt_release(&model) ==
          WCN_BT_B3D_ERR_NOT_HELD);
    CHECK(fake.attempts == 0);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_descriptors_and_reference()) != 0) return ret;
    if ((ret = test_baseline_rejection()) != 0) return ret;
    if ((ret = test_happy_path_forward_and_reverse()) != 0) return ret;
    if ((ret = test_other_consumers_are_preserved()) != 0) return ret;
    if ((ret = test_microamp_rounding_and_saturation()) != 0) return ret;
    if ((ret = test_sleep_only_after_difference_and_clock_both()) != 0)
        return ret;
    if ((ret = test_acquire_definite_failure_rolls_back()) != 0) return ret;
    if ((ret = test_rollback_failure_keeps_ticket_and_retries()) != 0)
        return ret;
    if ((ret = test_unknown_acquire_and_release_stick()) != 0) return ret;
    if ((ret = test_release_definite_failure_retries()) != 0) return ret;
    return 0;
}
