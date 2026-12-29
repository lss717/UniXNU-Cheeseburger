/* Host regression for the shared RPM regulator/clock consumer model.
 * Pure offline logic; no hardware access and no claims of measured state. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../wcn_bt_shared_rails.h"

static struct wcn_shared_aggregate agg(const struct wcn_shared_rail_model *m,
                                       unsigned r)
{
    struct wcn_shared_aggregate a;
    assert(wcn_shared_aggregate(m, r, &a) == 0);
    return a;
}

static void test_potential_relation_table(void)
{
    struct wcn_shared_rail_model m;
    wcn_shared_rails_init(&m);
    assert(m.rails[WCN_BT_B3D_RES_S3].potential_mask ==
           (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) |
            WCN_SHARED_BIT(WCN_SHARED_CONSUMER_CAMERA)));
    assert(m.rails[WCN_BT_B3D_RES_S5].potential_mask ==
           (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) |
            WCN_SHARED_BIT(WCN_SHARED_CONSUMER_WIGIG)));
    for (unsigned r = WCN_BT_B3D_RES_L7; r <= WCN_BT_B3D_RES_L25; ++r) {
        assert(m.rails[r].potential_mask ==
               (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) |
                WCN_SHARED_BIT(WCN_SHARED_CONSUMER_ICNSS)));
    }
    assert(m.rails[WCN_BT_B3D_RES_BOB_PIN1].potential_mask ==
           WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT));
    assert(m.rails[WCN_BT_B3D_RES_RF_CLK2_PIN].potential_mask ==
           (WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT) |
            WCN_SHARED_BIT(WCN_SHARED_CONSUMER_ICNSS)));
}

static void test_unknown_is_conservative_and_not_off(void)
{
    struct wcn_shared_rail_model m;
    wcn_shared_rails_init(&m);
    for (unsigned r = 0; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        struct wcn_shared_aggregate a = agg(&m, r);
        assert(a.enable == WCN_SHARED_RAIL_UNKNOWN);
        assert(a.any_unknown == 1u);
        assert(a.any_on == 0u);
    }
    /* BT alone is not enough to claim a shared rail is off while another
     * potential consumer is unknown. */
    assert(wcn_shared_set_bt(&m, WCN_BT_B3D_RES_L7, WCN_SHARED_RAIL_ON,
                             1800000u, 1000u) == 0);
    assert(wcn_shared_aggregate(&m, WCN_BT_B3D_RES_L7, &(struct wcn_shared_aggregate){0}) == 0);
    assert(wcn_shared_set_bt(&m, WCN_BT_B3D_RES_L7, WCN_SHARED_RAIL_OFF,
                             0u, 0u) == 0);
    assert(agg(&m, WCN_BT_B3D_RES_L7).enable == WCN_SHARED_RAIL_UNKNOWN);
    assert(wcn_shared_bt_release_safe(&m, WCN_BT_B3D_RES_L7) == 0);
}

static void test_bt_release_does_not_withdraw_other_votes(void)
{
    struct wcn_shared_rail_model m;
    wcn_shared_rails_init_known_off(&m);

    /* L7: BT -> ICNSS handoff. */
    assert(wcn_shared_set_bt(&m, WCN_BT_B3D_RES_L7, WCN_SHARED_RAIL_ON,
                             1800000u, 1000u) == 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_L7, WCN_SHARED_CONSUMER_ICNSS,
                          WCN_SHARED_RAIL_ON, 1800000u, 2000u) == 0);
    {
        struct wcn_shared_aggregate a = agg(&m, WCN_BT_B3D_RES_L7);
        assert(a.enable == WCN_SHARED_RAIL_ON);
        assert(a.voltage_uv == 1800000u);
        assert(a.load_ua == 3000u);
    }
    assert(wcn_shared_bt_release(&m, WCN_BT_B3D_RES_L7) == 0);
    assert(m.rails[WCN_BT_B3D_RES_L7].consumers[WCN_SHARED_CONSUMER_ICNSS].state ==
           WCN_SHARED_RAIL_ON);
    {
        struct wcn_shared_aggregate a = agg(&m, WCN_BT_B3D_RES_L7);
        assert(a.enable == WCN_SHARED_RAIL_ON);
        assert(a.voltage_uv == 1800000u);
        assert(a.load_ua == 2000u);
        assert(a.any_unknown == 0u);
    }
    assert(wcn_shared_bt_release_safe(&m, WCN_BT_B3D_RES_L7) == 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_L7, WCN_SHARED_CONSUMER_ICNSS,
                          WCN_SHARED_RAIL_OFF, 0u, 0u) == 0);
    assert(agg(&m, WCN_BT_B3D_RES_L7).enable == WCN_SHARED_RAIL_OFF);
    assert(wcn_shared_bt_release_safe(&m, WCN_BT_B3D_RES_L7) == 1);

    /* S5: BT + WiGig, max voltage and summed current. */
    assert(wcn_shared_set_bt(&m, WCN_BT_B3D_RES_S5, WCN_SHARED_RAIL_ON,
                             2040000u, 1000u) == 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_S5, WCN_SHARED_CONSUMER_WIGIG,
                          WCN_SHARED_RAIL_ON, 1800000u, 3000u) == 0);
    {
        struct wcn_shared_aggregate a = agg(&m, WCN_BT_B3D_RES_S5);
        assert(a.voltage_uv == 2040000u);
        assert(a.load_ua == 4000u);
    }
    assert(wcn_shared_bt_release(&m, WCN_BT_B3D_RES_S5) == 0);
    {
        struct wcn_shared_aggregate a = agg(&m, WCN_BT_B3D_RES_S5);
        assert(a.enable == WCN_SHARED_RAIL_ON);
        assert(a.voltage_uv == 1800000u);
        assert(a.load_ua == 3000u);
    }

    /* S3: BT + camera. */
    assert(wcn_shared_set_bt(&m, WCN_BT_B3D_RES_S3, WCN_SHARED_RAIL_ON,
                             1352000u, 500u) == 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_S3, WCN_SHARED_CONSUMER_CAMERA,
                          WCN_SHARED_RAIL_ON, 1352000u, 700u) == 0);
    assert(wcn_shared_bt_release(&m, WCN_BT_B3D_RES_S3) == 0);
    {
        struct wcn_shared_aggregate a = agg(&m, WCN_BT_B3D_RES_S3);
        assert(a.enable == WCN_SHARED_RAIL_ON);
        assert(a.load_ua == 700u);
    }

    /* Clock rf_clk2_pin: BT + ICNSS share the same clock resource. */
    assert(wcn_shared_set_bt(&m, WCN_BT_B3D_RES_RF_CLK2_PIN,
                             WCN_SHARED_RAIL_ON, 1u, 0u) == 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_RF_CLK2_PIN,
                          WCN_SHARED_CONSUMER_ICNSS, WCN_SHARED_RAIL_ON,
                          1u, 0u) == 0);
    assert(wcn_shared_bt_release(&m, WCN_BT_B3D_RES_RF_CLK2_PIN) == 0);
    assert(agg(&m, WCN_BT_B3D_RES_RF_CLK2_PIN).enable == WCN_SHARED_RAIL_ON);
    assert(m.rails[WCN_BT_B3D_RES_RF_CLK2_PIN]
               .consumers[WCN_SHARED_CONSUMER_ICNSS].state == WCN_SHARED_RAIL_ON);
}

static void test_invalid_relations_and_bt_only_minimal_path(void)
{
    struct wcn_shared_rail_model m;
    wcn_shared_rails_init_known_off(&m);

    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_S5, WCN_SHARED_CONSUMER_CAMERA,
                          WCN_SHARED_RAIL_ON, 1u, 1u) != 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_BOB_PIN1,
                          WCN_SHARED_CONSUMER_ICNSS, WCN_SHARED_RAIL_ON,
                          1u, 1u) != 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RES_L7, WCN_SHARED_CONSUMER_WIGIG,
                          WCN_SHARED_RAIL_ON, 1u, 1u) != 0);
    assert(wcn_shared_set(&m, WCN_BT_B3D_RESOURCE_END,
                          WCN_SHARED_CONSUMER_BT, WCN_SHARED_RAIL_ON,
                          1u, 1u) != 0);

    /* BT can request its six rails with ICNSS/WiGig/camera all OFF: this is
     * a model-property check matching the static inference that minimal BT
     * acquisition does not require the WLAN/WiGig modules.  It is not a
     * hardware proof. */
    for (unsigned r = 0; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        assert(wcn_shared_set_bt(&m, r, WCN_SHARED_RAIL_ON, 1u, 1u) == 0);
        assert(agg(&m, r).enable == WCN_SHARED_RAIL_ON);
        assert(agg(&m, r).any_unknown == 0u);
        assert(wcn_shared_bt_release(&m, r) == 0);
        assert(agg(&m, r).enable == WCN_SHARED_RAIL_OFF);
        assert(wcn_shared_bt_release_safe(&m, r) == 1);
    }
}

int main(void)
{
    test_potential_relation_table();
    test_unknown_is_conservative_and_not_off();
    test_bt_release_does_not_withdraw_other_votes();
    test_invalid_relations_and_bt_only_minimal_path();
    printf("PASS: shared RPM rail consumer model regressions\n");
    return 0;
}
