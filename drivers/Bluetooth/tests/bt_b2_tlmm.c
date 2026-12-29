/* Host-only checks for the B2 TLMM read-only whitelist and decoders. */
#include "../bt_b2_tlmm.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

static int test_geometry_and_whitelist(void)
{
    CHECK(BT_B2_TLMM_WINDOW_BASE == 0x03d2d000ULL);
    CHECK(BT_B2_TLMM_WINDOW_BYTES == 0x3008u);
    CHECK(BT_B2_TLMM_REGISTER_COUNT == 8u);
    static const uint64_t expected[8] = {
        0x03d2d000ULL, 0x03d2d004ULL,
        0x03d2e000ULL, 0x03d2e004ULL,
        0x03d2f000ULL, 0x03d2f004ULL,
        0x03d30000ULL, 0x03d30004ULL,
    };
    for (unsigned i = 0; i < 8u; i++) {
        CHECK(bt_b2_register_address(i) == expected[i]);
        CHECK(bt_b2_address_whitelisted(expected[i]) == 1);
    }
    CHECK(bt_b2_register_address(8u) == 0u);
    /* Neighbouring pins, other words, interrupt/config registers and the
       WEST/touch windows must all be refused. */
    static const uint64_t refused[] = {
        0x03d2c000ULL, 0x03d2c004ULL,   /* GPIO44 */
        0x03d31000ULL, 0x03d31004ULL,   /* GPIO49 */
        0x03d2d008ULL,                  /* GPIO45 intr_cfg */
        0x03d2d00cULL,                  /* GPIO45 intr_status */
        0x03d57000ULL,                  /* GPIO87 touch EAST */
        0x03537000ULL,                  /* GPIO55 gauge WEST */
        0x03400000ULL, 0x03500000ULL, 0x00000000ULL,
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
        CHECK(bt_b2_address_whitelisted(refused[i]) == 0);
    CHECK(bt_b2_window_valid() == 1);
    return 0;
}

static int test_decode_fields(void)
{
    /* mux=2, bias=3, drive raw=2, oe=1 */
    uint32_t ctl = (2u << 2) | 3u | (2u << 6) | (1u << 9);
    CHECK(bt_b2_mux(ctl) == 2u);
    CHECK(bt_b2_bias(ctl) == 3u);
    CHECK(bt_b2_drive_raw(ctl) == 2u);
    CHECK(bt_b2_drive_ma(ctl) == 6u);
    CHECK(bt_b2_oe(ctl) == 1u);

    /* mux=0, bias=0, drive raw=0 -> 2 mA, oe=0 */
    CHECK(bt_b2_mux(0u) == 0u && bt_b2_bias(0u) == 0u &&
          bt_b2_drive_ma(0u) == 2u && bt_b2_oe(0u) == 0u);

    CHECK(bt_b2_in(0x1u) == 1u && bt_b2_out(0x1u) == 0u);
    CHECK(bt_b2_in(0x2u) == 0u && bt_b2_out(0x2u) == 1u);
    CHECK(bt_b2_in(0x3u) == 1u && bt_b2_out(0x3u) == 1u);

    CHECK(bt_b2_sentinel(0xFFFFFFFFu) == 1);
    CHECK(bt_b2_sentinel(0xFFFFFFFEu) == 0);
    CHECK(bt_b2_sentinel(0u) == 0);
    return 0;
}

static int test_function_names(void)
{
    for (uint32_t gpio = 45u; gpio <= 48u; gpio++) {
        CHECK(strcmp(bt_b2_function_name(gpio, 0u), "gpio") == 0);
        CHECK(strcmp(bt_b2_function_name(gpio, 1u), "spi3") == 0);
        CHECK(strcmp(bt_b2_function_name(gpio, 2u), "uart3a") == 0);
    }
    CHECK(strcmp(bt_b2_function_name(45u, 3u), "uim3a") == 0);
    CHECK(strcmp(bt_b2_function_name(46u, 3u), "uim3a") == 0);
    CHECK(strcmp(bt_b2_function_name(47u, 3u), "i2c3") == 0);
    CHECK(strcmp(bt_b2_function_name(48u, 3u), "i2c3") == 0);
    CHECK(strcmp(bt_b2_function_name(45u, 4u), "other") == 0);
    CHECK(strcmp(bt_b2_function_name(48u, 7u), "other") == 0);
    CHECK(strcmp(bt_b2_bias_name(0u), "none") == 0);
    CHECK(strcmp(bt_b2_bias_name(1u), "down") == 0);
    CHECK(strcmp(bt_b2_bias_name(2u), "keeper") == 0);
    CHECK(strcmp(bt_b2_bias_name(3u), "up") == 0);
    return 0;
}

static int test_vendor_dtb_default_and_sleep_words(void)
{
    /* PVT1 blsp1_uart3_on: drive-strength 2 (raw 0), function blsp_uart3_a
       (index 2); TX/RFR bias-disable, RX pull-up, CTS pull-down. */
    CHECK((2u << 2) == 0x08u);
    CHECK(bt_b2_mux(0x08u) == 2u && bt_b2_bias(0x08u) == 0u &&
          bt_b2_drive_ma(0x08u) == 2u);
    CHECK(bt_b2_bias(0x0bu) == 3u);   /* pull-up  */
    CHECK(bt_b2_bias(0x09u) == 1u);   /* pull-down */
    /* Sleep groups switch back to gpio (mux 0), pull-up on TX only. */
    CHECK(bt_b2_mux(0x03u) == 0u && bt_b2_bias(0x03u) == 3u);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_geometry_and_whitelist()) != 0) return ret;
    if ((ret = test_decode_fields()) != 0) return ret;
    if ((ret = test_function_names()) != 0) return ret;
    if ((ret = test_vendor_dtb_default_and_sleep_words()) != 0) return ret;
    return 0;
}
