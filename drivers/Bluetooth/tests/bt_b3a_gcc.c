/* Host-only checks for the B3a GCC whitelist and decoders. */
#include "../bt_b3a_gcc.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

static int test_whitelist(void)
{
    static const uint32_t expected_off[9] = {
        0x52004u, 0x17000u, 0x17004u, 0x1E004u, 0x1E00Cu,
        0x1E010u, 0x1E014u, 0x1E018u, 0x1E01Cu,
    };
    for (unsigned i = 0; i < 9u; i++) {
        CHECK(bt_b3a_offset(i) == expected_off[i]);
        CHECK(bt_b3a_register_address(i) == BT_B3A_GCC_BASE + expected_off[i]);
        CHECK(bt_b3a_address_whitelisted(BT_B3A_GCC_BASE + expected_off[i]) == 1);
    }
    CHECK(bt_b3a_register_address(9u) == 0u);
    static const uint64_t refused[] = {
        0x00152000ULL, 0x00152008ULL,
        0x00117008ULL, 0x0011700CULL,
        0x0011E000ULL, 0x0011E008ULL, 0x0011E020ULL,
        0x0015200CULL, 0x00121008ULL, 0x00121020ULL, 0x00121024ULL,
        0x00000000ULL,
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++)
        CHECK(bt_b3a_address_whitelisted(refused[i]) == 0);
    CHECK(bt_b3a_window_valid() == 1);
    CHECK(bt_b3a_sentinel(0xFFFFFFFFu) == 1);
    CHECK(bt_b3a_sentinel(0xFFFFFFFEu) == 0);
    return 0;
}

static int test_decoders(void)
{
    /* B2b COM gauge snapshot: GCC_APCS_CLOCK_BRANCH_ENA_VOTE = 0x808a9d80
       includes BLSP1 AHB bit17 (0x20000) and BLSP2 AHB bit15 (0x8000). */
    CHECK(bt_b3a_blsp1_ahb_vote(0x808a9d80u) == 1u);
    CHECK(bt_b3a_blsp1_ahb_vote(0x808a9d80u & ~(1u << 17)) == 0u);
    CHECK(bt_b3a_blsp1_ahb_vote(0x00000000u) == 0u);

    /* Branch status nibble bits 31..28: 0/2 on (incl. NOC FSM), 8 off. */
    CHECK(bt_b3a_branch_state(0x2000c220u) == BT_B3A_BRANCH_ON);
    CHECK(bt_b3a_branch_state(0x00000000u) == BT_B3A_BRANCH_ON);
    CHECK(bt_b3a_branch_state(0x80000001u) == BT_B3A_BRANCH_OFF);
    CHECK(bt_b3a_branch_state(0x50000000u) == BT_B3A_BRANCH_UNKNOWN);
    CHECK(strcmp(bt_b3a_branch_state_name(BT_B3A_BRANCH_ON), "on") == 0);
    CHECK(strcmp(bt_b3a_branch_state_name(BT_B3A_BRANCH_OFF), "off") == 0);
    CHECK(strcmp(bt_b3a_branch_state_name(BT_B3A_BRANCH_UNKNOWN), "unknown") == 0);

    CHECK(bt_b3a_cbcr_enable(0x2000c221u) == 1u);
    CHECK(bt_b3a_cbcr_hw_ctl(0x2000c222u) == 1u);
    CHECK(bt_b3a_cbcr_cdiv(0x0003c220u) == 3u);

    CHECK(bt_b3a_bcr_ares(0x00000001u) == 1u);
    CHECK(bt_b3a_bcr_ares(0x00000000u) == 0u);

    /* 0x1E00C read flags: root enable bit1, root status bit31. */
    CHECK(bt_b3a_rcg_root_enable(0x00000002u) == 1u);
    CHECK(bt_b3a_rcg_root_enable(0x80000000u) == 0u);
    CHECK(bt_b3a_rcg_root_status(0x80000002u) == 1u);
    CHECK(bt_b3a_rcg_root_status(0x00000002u) == 0u);

    /* CFG_RCGR: src_sel bits 10..8, div bits 4..0, MND mode bits 13..12. */
    uint32_t cfg = (2u << 8) | (1u << 12) | 3u;
    CHECK(bt_b3a_cfg_src_sel(cfg) == 2u);
    CHECK(bt_b3a_cfg_div(cfg) == 3u);
    CHECK(bt_b3a_cfg_mnd_mode(cfg) == 1u);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_whitelist()) != 0) return ret;
    if ((ret = test_decoders()) != 0) return ret;
    return 0;
}
