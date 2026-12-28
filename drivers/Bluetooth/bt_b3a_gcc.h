#pragma once
#include <stdint.h>

/* B3a read-only GCC snapshot model for the shared BLSP1 AHB / UART3 clocks.
 *
 * Offline provenance (no device access here):
 *   - LineageOS 9932c9e3 include/dt-bindings/clock/msm-clocks-hwio-8998.h:
 *       GCC_APCS_CLOCK_BRANCH_ENA_VOTE 0x52004
 *       GCC_BLSP1_BCR                  0x17000
 *       GCC_BLSP1_AHB_CBCR             0x17004
 *       GCC_BLSP1_UART3_APPS_CBCR      0x1E004
 *       GCC_BLSP1_UART3_APPS_CMD_RCGR  0x1E00C
 *   - drivers/clk/msm/clock-gcc-8998.c
 *       gcc_blsp1_ahb_clk: local_vote_clk with cbcr=0x17004, bcr=0x17000,
 *         vote_reg=0x52004, en_mask=BIT(17)
 *       gcc_blsp1_uart3_apps_clk: branch_clk with cbcr=0x1E004, parent
 *         blsp1_uart3_apps_clk_src (rcg cmd_rcgr=0x1E00C)
 *   - drivers/clk/msm/clock-local2.c
 *       CFG=cmd+4, M=cmd+8, N=cmd+0xC, D=cmd+0x10;
 *       CMD_RCGR_ROOT_ENABLE_BIT=bit1, CMD_RCGR_ROOT_STATUS_BIT=bit31;
 *       CBCR branch enable=bit0, HW_CTL=bit1, status nibble bits31..28:
 *         0x0 or 0x2 = on, 0x8 = off;
 *       BCR BLK_ARES = bit0;
 *       CFG src_sel = bits10..8, div = bits4..0, MND mode = bits13..12.
 *   - CheeseburgerInput CheeseburgerQup.h / CheeseburgerTouch.h already map
 *     the same GCC block (base 0x100000, 0xB0000) and read 0x52004/0x17004
 *     at runtime for the touch QUP5 on BLSP1; the gauge path reads 0x52004
 *     in the captured B2b COM log (value 0x808a9d80, BLSP1 vote bit17 set).
 *     All these registers live in the always-accessible GCC MMIO block and
 *     are read with plain readl by the clock driver: no read side effects.
 *     Reads do not change votes, branches, reset, or rates. */

#define BT_B3A_GCC_BASE 0x00100000ULL
#define BT_B3A_GCC_MAP_BYTES 0x000B0000u

#define BT_B3A_OFF_VOTE 0x00052004u
#define BT_B3A_OFF_BCR 0x00017000u
#define BT_B3A_OFF_AHB_CBCR 0x00017004u
#define BT_B3A_OFF_UART3_CBCR 0x0001E004u
#define BT_B3A_OFF_UART3_CMD 0x0001E00Cu
#define BT_B3A_OFF_UART3_CFG 0x0001E010u
#define BT_B3A_OFF_UART3_M 0x0001E014u
#define BT_B3A_OFF_UART3_N 0x0001E018u
#define BT_B3A_OFF_UART3_D 0x0001E01Cu
#define BT_B3A_REGISTER_COUNT 9u

#if defined(__cplusplus)
static_assert(BT_B3A_OFF_VOTE < BT_B3A_GCC_MAP_BYTES, "vote inside GCC");
static_assert(BT_B3A_OFF_UART3_D + 4u <= BT_B3A_GCC_MAP_BYTES,
              "UART3 RCG registers inside GCC");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(BT_B3A_OFF_VOTE < BT_B3A_GCC_MAP_BYTES, "vote inside GCC");
_Static_assert(BT_B3A_OFF_UART3_D + 4u <= BT_B3A_GCC_MAP_BYTES,
               "UART3 RCG registers inside GCC");
#endif

enum bt_b3a_branch_state {
    BT_B3A_BRANCH_ON = 0,
    BT_B3A_BRANCH_OFF = 1,
    BT_B3A_BRANCH_UNKNOWN = 2
};

static inline uint32_t bt_b3a_offset(unsigned index)
{
    static const uint32_t offsets[BT_B3A_REGISTER_COUNT] = {
        BT_B3A_OFF_VOTE,
        BT_B3A_OFF_BCR,
        BT_B3A_OFF_AHB_CBCR,
        BT_B3A_OFF_UART3_CBCR,
        BT_B3A_OFF_UART3_CMD,
        BT_B3A_OFF_UART3_CFG,
        BT_B3A_OFF_UART3_M,
        BT_B3A_OFF_UART3_N,
        BT_B3A_OFF_UART3_D,
    };
    if (index >= BT_B3A_REGISTER_COUNT)
        return 0u;
    return offsets[index];
}

static inline uint64_t bt_b3a_register_address(unsigned index)
{
    if (index >= BT_B3A_REGISTER_COUNT)
        return 0u;
    return BT_B3A_GCC_BASE + (uint64_t)bt_b3a_offset(index);
}

static inline int bt_b3a_address_whitelisted(uint64_t address)
{
    for (unsigned i = 0; i < BT_B3A_REGISTER_COUNT; i++) {
        if (address == bt_b3a_register_address(i))
            return 1;
    }
    return 0;
}

static inline int bt_b3a_window_valid(void)
{
    for (unsigned i = 0; i < BT_B3A_REGISTER_COUNT; i++) {
        uint64_t address = bt_b3a_register_address(i);
        if (address < BT_B3A_GCC_BASE ||
            address + 4u > BT_B3A_GCC_BASE + BT_B3A_GCC_MAP_BYTES)
            return 0;
    }
    return 1;
}

static inline int bt_b3a_sentinel(uint32_t value)
{
    return value == 0xFFFFFFFFu;
}

/* APCS vote bit for BLSP1 AHB (clock-gcc-8998.c en_mask = BIT(17)).  A set
 * vote only means some APPS client has enabled the clock; it is not
 * ownership. */
static inline uint32_t bt_b3a_blsp1_ahb_vote(uint32_t vote)
{
    return (vote >> 17) & 1u;
}

static inline enum bt_b3a_branch_state bt_b3a_branch_state(uint32_t cbcr)
{
    uint32_t nibble = (cbcr >> 28) & 0xFu;
    if (nibble == 0x0u || nibble == 0x2u)
        return BT_B3A_BRANCH_ON;
    if (nibble == 0x8u)
        return BT_B3A_BRANCH_OFF;
    return BT_B3A_BRANCH_UNKNOWN;
}

static inline const char *bt_b3a_branch_state_name(enum bt_b3a_branch_state state)
{
    switch (state) {
    case BT_B3A_BRANCH_ON: return "on";
    case BT_B3A_BRANCH_OFF: return "off";
    default: return "unknown";
    }
}

static inline uint32_t bt_b3a_cbcr_enable(uint32_t cbcr) { return cbcr & 1u; }
static inline uint32_t bt_b3a_cbcr_hw_ctl(uint32_t cbcr) { return (cbcr >> 1) & 1u; }
static inline uint32_t bt_b3a_cbcr_cdiv(uint32_t cbcr) { return (cbcr >> 16) & 0xFu; }

static inline uint32_t bt_b3a_bcr_ares(uint32_t bcr) { return bcr & 1u; }

static inline uint32_t bt_b3a_rcg_root_enable(uint32_t cmd) { return (cmd >> 1) & 1u; }
static inline uint32_t bt_b3a_rcg_root_status(uint32_t cmd) { return (cmd >> 31) & 1u; }
static inline uint32_t bt_b3a_cfg_src_sel(uint32_t cfg) { return (cfg >> 8) & 7u; }
static inline uint32_t bt_b3a_cfg_div(uint32_t cfg) { return cfg & 0x1Fu; }
static inline uint32_t bt_b3a_cfg_mnd_mode(uint32_t cfg) { return (cfg >> 12) & 3u; }
