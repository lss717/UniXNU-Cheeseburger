#pragma once
#include <stdint.h>

/* B2 read-only TLMM snapshot model for the BLSP1 UART3 pins (GPIO45-48).
 *
 * Provenance (all offline, no device access):
 *   - LineageOS 9932c9e3 drivers/pinctrl/qcom/pinctrl-msm8998.c:
 *       #define EAST 0x900000, REG_SIZE 0x1000, PINGROUP uses
 *       ctl_reg = base + REG_SIZE * id, io_reg = ctl_reg + 0x4,
 *       mux_bit = 2 (mask 0x7), pull_bit = 0 (mask 0x3),
 *       drv_bit = 6 (mask 0x7), oe_bit = 9, io in_bit = 0, out_bit = 1;
 *       GPIO45-48 use the EAST tile and blsp_uart3_a is function index 2.
 *   - Vendor PVT1 DTB /soc/pinctrl@3400000: reg = <0x3400000 0xc00000>
 *     (the first 12 MiB of the pinctrl block); the base plus EAST plus
 *     id*0x1000 yields 0x03d2d000 for GPIO45.  The existing working touch
 *     driver uses the same formula for GPIO87 (0x03d57000), so the mapping
 *     is consistent with the runtime path already in use on this board.
 *   - pinctrl-msm.c maps the block with devm_ioremap_resource and carries no
 *     clock gate for this SoC; ctl/io are read with plain readl and have no
 *     read side effects.  Writes are the only mutation (intr_status is
 *     acknowledged by writing, not by reading).  This model therefore only
 *     permits the eight ctl/io words and never exposes an interrupt or
 *     status register. */

#define BT_B2_TLMM_BASE 0x03400000ULL
#define BT_B2_TLMM_EAST_TILE 0x900000ULL
#define BT_B2_TLMM_STRIDE 0x1000ULL
#define BT_B2_TLMM_FIRST_GPIO 45u
#define BT_B2_TLMM_PIN_COUNT 4u
#define BT_B2_TLMM_CTL_OFFSET 0x0ULL
#define BT_B2_TLMM_IO_OFFSET 0x4ULL
#define BT_B2_TLMM_WINDOW_BASE \
    (BT_B2_TLMM_BASE + BT_B2_TLMM_EAST_TILE + \
     (uint64_t)BT_B2_TLMM_FIRST_GPIO * BT_B2_TLMM_STRIDE)
#define BT_B2_TLMM_WINDOW_BYTES \
    ((BT_B2_TLMM_PIN_COUNT - 1u) * BT_B2_TLMM_STRIDE + 8u)
#define BT_B2_TLMM_REGISTER_COUNT (BT_B2_TLMM_PIN_COUNT * 2u)

#if defined(__cplusplus)
static_assert(BT_B2_TLMM_WINDOW_BASE == 0x03d2d000ULL,
              "GPIO45 must resolve to TLMM EAST 0x03d2d000");
static_assert(BT_B2_TLMM_WINDOW_BYTES == 0x3008u,
              "GPIO45-48 window must end at 0x03d30008");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(BT_B2_TLMM_WINDOW_BASE == 0x03d2d000ULL,
               "GPIO45 must resolve to TLMM EAST 0x03d2d000");
_Static_assert(BT_B2_TLMM_WINDOW_BYTES == 0x3008u,
               "GPIO45-48 window must end at 0x03d30008");
#endif

enum bt_b2_mux_function {
    BT_B2_FN_GPIO = 0,
    BT_B2_FN_OTHER = 1
};

struct bt_b2_pin_snapshot {
    uint32_t gpio;
    uint32_t ctl;
    uint32_t io;
};

static inline uint64_t bt_b2_register_address(unsigned index)
{
    unsigned pin = index >> 1;
    unsigned word = index & 1u;
    if (pin >= BT_B2_TLMM_PIN_COUNT || index >= BT_B2_TLMM_REGISTER_COUNT)
        return 0u;
    return BT_B2_TLMM_WINDOW_BASE +
           (uint64_t)pin * BT_B2_TLMM_STRIDE +
           (word ? BT_B2_TLMM_IO_OFFSET : BT_B2_TLMM_CTL_OFFSET);
}

static inline int bt_b2_address_whitelisted(uint64_t address)
{
    for (unsigned index = 0; index < BT_B2_TLMM_REGISTER_COUNT; index++) {
        if (address == bt_b2_register_address(index))
            return 1;
    }
    return 0;
}

static inline int bt_b2_window_valid(void)
{
    if (BT_B2_TLMM_WINDOW_BASE != 0x03d2d000ULL)
        return 0;
    if (BT_B2_TLMM_WINDOW_BYTES != 0x3008u)
        return 0;
    for (unsigned index = 0; index < BT_B2_TLMM_REGISTER_COUNT; index++) {
        uint64_t address = bt_b2_register_address(index);
        if (address < BT_B2_TLMM_WINDOW_BASE ||
            address + 4u > BT_B2_TLMM_WINDOW_BASE + BT_B2_TLMM_WINDOW_BYTES)
            return 0;
    }
    return 1;
}

static inline uint32_t bt_b2_mux(uint32_t ctl)
{
    return (ctl >> 2) & 0x7u;
}

static inline uint32_t bt_b2_bias(uint32_t ctl)
{
    return ctl & 0x3u;
}

static inline uint32_t bt_b2_drive_raw(uint32_t ctl)
{
    return (ctl >> 6) & 0x7u;
}

static inline uint32_t bt_b2_drive_ma(uint32_t ctl)
{
    return (bt_b2_drive_raw(ctl) + 1u) * 2u;
}

static inline uint32_t bt_b2_oe(uint32_t ctl)
{
    return (ctl >> 9) & 1u;
}

static inline uint32_t bt_b2_in(uint32_t io)
{
    return io & 1u;
}

static inline uint32_t bt_b2_out(uint32_t io)
{
    return (io >> 1) & 1u;
}

static inline int bt_b2_sentinel(uint32_t value)
{
    return value == 0xFFFFFFFFu;
}

static inline const char *bt_b2_function_name(uint32_t gpio, uint32_t mux)
{
    if (mux == 0u)
        return "gpio";
    if (mux == 1u)
        return "spi3";
    if (mux == 2u)
        return "uart3a";
    if (mux == 3u) {
        if (gpio == 45u || gpio == 46u)
            return "uim3a";
        if (gpio == 47u || gpio == 48u)
            return "i2c3";
    }
    return "other";
}

static inline const char *bt_b2_bias_name(uint32_t bias)
{
    switch (bias) {
    case 0u: return "none";
    case 1u: return "down";
    case 2u: return "keeper";
    case 3u: return "up";
    default: return "other";
    }
}
