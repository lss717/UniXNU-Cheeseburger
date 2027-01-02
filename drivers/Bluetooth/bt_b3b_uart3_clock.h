#pragma once
#include <stdint.h>
#include <string.h>
#include "bt_b3a_gcc.h"

/* B3b host-modeled, reversible UART3-only clock test.
 *
 * Register provenance (LineageOS 9932c9e3):
 *   - include/dt-bindings/clock/msm-clocks-hwio-8998.h offsets (relative to
 *     GCC base 0x100000):
 *       vote 0x52004, BLSP1 BCR 0x17000, BLSP1 AHB CBCR 0x17004,
 *       UART3 apps CBCR 0x1E004, UART3 apps CMD_RCGR 0x1E00C;
 *   - drivers/clk/msm/clock-local2.c: CFG_RCGR = cmd+4, M = cmd+8,
 *     N = cmd+0xC, D = cmd+0x10; fields:
 *       CFG: div bits4..0, src_sel bits10..8, MND mode bits13..12;
 *       CMD: bit0 CONFIG_UPDATE (self-clearing), bit1 ROOT_ENABLE,
 *            bit31 ROOT_STATUS (1 = off), bits7..4 CONFIG_DIRTY;
 *       CBCR: bit0 branch enable, bit1 HW_CTL, bits12..14 retention/off,
 *             bits16..19 CDIV; status nibble bits31..28: 0/2 on, 8 off;
 *       BCR: bit0 BLK_ARES;
 *       N/D registers hold signed 16-bit values sign-extended in 32 bits
 *       (readback compares after sign extension); M is an unsigned value.
 *   - drivers/clk/msm/clock-gcc-8998.c:
 *       F(7372800, gpll0_early_div, 1, 384, 15625) -> source value 6
 *       (gpll0_early_div, 300 MHz), FIXDIV(1)=1, M=384, N=~(15625-384),
 *       D=~15625, MND dual-edge mode = 2;
 *       blsp1_uart3_apps_clk_src: VDD_DIG_FMAX_MAP3(LOWER, 19.2 MHz,
 *       LOW, 31.58 MHz, NOMINAL, 63.16 MHz) -> 7.3728 MHz is the LOWER
 *       (lowest) corner and requires no voltage increase.
 *   - drivers/tty/serial/msm_serial_hs.c: for bps <= 460800 it sets
 *     uport->uartclk = 7372800 and CSR 0xcc at 115200.  CSR lives in the
 *     UART core and is NOT touched by this model.
 *
 * Only UART3-exclusive words are written (M, N, D, CFG, CMD, CBCR).  Vote,
 * BLSP1 BCR and AHB CBCR are read-only preconditions and are never written.
 * Status/read-only bits are never written: every write is validated against
 * an explicit writable mask. */

#define BT_B3B_OFF_VOTE BT_B3A_OFF_VOTE
#define BT_B3B_OFF_BCR BT_B3A_OFF_BCR
#define BT_B3B_OFF_AHB_CBCR BT_B3A_OFF_AHB_CBCR
#define BT_B3B_OFF_CBCR BT_B3A_OFF_UART3_CBCR
#define BT_B3B_OFF_CMD BT_B3A_OFF_UART3_CMD
#define BT_B3B_OFF_CFG BT_B3A_OFF_UART3_CFG
#define BT_B3B_OFF_M BT_B3A_OFF_UART3_M
#define BT_B3B_OFF_N BT_B3A_OFF_UART3_N
#define BT_B3B_OFF_D BT_B3A_OFF_UART3_D

#define BT_B3B_CFG_WRITABLE_MASK 0x0000371Fu
#define BT_B3B_CMD_WRITABLE_MASK 0x00000003u
#define BT_B3B_CBCR_WRITABLE_MASK 0x000F7003u

#define BT_B3B_CFG_7P3728M 0x00002601u
#define BT_B3B_M_7P3728M 0x00000180u
#define BT_B3B_N_7P3728M 0xFFFFC476u
#define BT_B3B_D_7P3728M 0xFFFFC2F6u

#define BT_B3B_POLL_LIMIT 500u
#define BT_B3B_ROOT_OFF_DELAY_US 100u
#define BT_B3B_OBSERVE_DELAY_US 50u

/*
 * Optional UARTDM core probe, performed only after the UART3 branch is
 * verified on and before that branch is disabled.  Only the two side-effect
 * free mode registers are named here; the runtime adapter maps the v1.4
 * core window read-only and rejects every other index.  MR1 is at offset
 * 0x0 and MR2 at 0x4 (msm_serial_hs_hwreg.h; neither is in the v1.3
 * read/write alias table).  The callbacks return nonzero on a failed read;
 * an all-ones result is also rejected as a bus sentinel.
 */
enum bt_b3b_uartdm_reg {
    BT_B3B_UARTDM_MR1 = 0,
    BT_B3B_UARTDM_MR2 = 1
};

enum bt_b3b_result {
    BT_B3B_OK = 0,
    BT_B3B_ERR_ARG = -1,
    BT_B3B_ERR_READ = -2,
    BT_B3B_ERR_PRECHECK = -3,
    BT_B3B_ERR_WRITE = -4,
    BT_B3B_ERR_TIMEOUT = -5,
    BT_B3B_ERR_VERIFY = -6,
    BT_B3B_ERR_EXTERNAL = -7,
    BT_B3B_ERR_RESTORE = -8
};

struct bt_b3b_report;

struct bt_b3b_ops {
    int (*read32)(void *ctx, uint32_t offset, uint32_t *value);
    int (*write32)(void *ctx, uint32_t offset, uint32_t value);
    void (*delay_us)(void *ctx, uint32_t microseconds);
    void (*trace)(void *ctx, const char *stage, uint32_t a, uint32_t b);
    int (*uartdm_read)(void *ctx, unsigned reg, uint32_t *value);
    /* Optional B4 status hook, called only inside the verified-on window.
     * It must be NULL unless a separate default-off B4 selection was made. */
    int (*uartdm_status_probe)(void *ctx,
                               const struct bt_b3b_report *report,
                               uint32_t observed_cbcr,
                               uint32_t observed_cmd,
                               uint32_t observed_cfg);
};

struct bt_b3b_report {
    int result;
    int precheck_ok;
    int writes;
    int observed_on;
    int restored;
    int unknown;
    int external_change;
    int uart_probe_attempted;
    int uart_probe_ok;
    uint32_t uart_mr1, uart_mr2;
    const char *uart_probe_reason;
    const char *stage;
    const char *reason;
    uint32_t baseline_vote, baseline_bcr, baseline_ahb;
    uint32_t baseline_cbcr, baseline_cmd, baseline_cfg;
    uint32_t baseline_m, baseline_n, baseline_d;
    uint32_t final_vote, final_bcr, final_ahb;
    uint32_t final_cbcr, final_cmd, final_cfg;
    uint32_t final_m, final_n, final_d;
};

static inline uint32_t bt_b3b_sext16(uint32_t value)
{
    uint32_t low = value & 0xFFFFu;
    return (low & 0x8000u) ? (low | 0xFFFF0000u) : low;
}

static inline int bt_b3b_read(const struct bt_b3b_ops *ops, void *ctx,
                              uint32_t offset, uint32_t *out)
{
    uint32_t value = 0;
    if (!ops || !ops->read32 || !out)
        return 0;
    if (ops->read32(ctx, offset, &value))
        return 0;
    if (bt_b3a_sentinel(value))
        return 0;
    *out = value;
    return 1;
}

static inline int bt_b3b_write(const struct bt_b3b_ops *ops, void *ctx,
                               struct bt_b3b_report *report, uint32_t offset,
                               uint32_t value, uint32_t writable_mask)
{
    if (!ops || !ops->write32 || !report)
        return 0;
    if (value & ~writable_mask)
        return 0;   /* never write status/reserved bits */
    report->writes++;
    return ops->write32(ctx, offset, value) == 0;
}

static inline void bt_b3b_trace(const struct bt_b3b_ops *ops, void *ctx,
                                const char *stage, uint32_t a, uint32_t b)
{
    if (ops && ops->trace)
        ops->trace(ctx, stage, a, b);
}

/* 1 = shared state unchanged, 0 = external change observed, -1 = unreadable */
static inline int bt_b3b_shared_unchanged(const struct bt_b3b_ops *ops, void *ctx,
                                          struct bt_b3b_report *report)
{
    uint32_t vote, bcr, ahb;
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_VOTE, &vote) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_BCR, &bcr) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_AHB_CBCR, &ahb))
        return -1;
    if (vote != report->baseline_vote || bcr != report->baseline_bcr ||
        ahb != report->baseline_ahb) {
        report->external_change = 1;
        return 0;
    }
    return 1;
}

/* Returns 1 = condition met, 0 = timeout, -1 = read failure, -2 = external change. */
static inline int bt_b3b_poll_cmd(const struct bt_b3b_ops *ops, void *ctx,
                                  struct bt_b3b_report *report,
                                  uint32_t mask, uint32_t want, int check_shared,
                                  uint32_t *last_value)
{
    uint32_t last = 0;
    for (unsigned i = 0; i < BT_B3B_POLL_LIMIT; i++) {
        uint32_t cmd = 0;
        if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd)) {
            if (last_value) *last_value = last;
            return -1;
        }
        last = cmd;
        if (check_shared) {
            int shared = bt_b3b_shared_unchanged(ops, ctx, report);
            if (shared == 0) {
                if (last_value) *last_value = last;
                return -2;   /* external change */
            }
            if (shared < 0) {
                if (last_value) *last_value = last;
                return -1;
            }
        }
        if ((cmd & mask) == want) {
            if (last_value) *last_value = last;
            return 1;
        }
        if (ops->delay_us)
            ops->delay_us(ctx, 1u);
    }
    if (last_value) *last_value = last;
    return 0;
}

static inline int bt_b3b_poll_branch(const struct bt_b3b_ops *ops, void *ctx,
                                     struct bt_b3b_report *report, int want_on,
                                     int check_shared, uint32_t *last_value)
{
    uint32_t last = 0;
    for (unsigned i = 0; i < BT_B3B_POLL_LIMIT; i++) {
        uint32_t cbcr = 0;
        if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr)) {
            if (last_value) *last_value = last;
            return -1;
        }
        last = cbcr;
        if (check_shared) {
            int shared = bt_b3b_shared_unchanged(ops, ctx, report);
            if (shared == 0) {
                if (last_value) *last_value = last;
                return -2;   /* external change */
            }
            if (shared < 0) {
                if (last_value) *last_value = last;
                return -1;
            }
        }
        enum bt_b3a_branch_state state = bt_b3a_branch_state(cbcr);
        if ((want_on && state == BT_B3A_BRANCH_ON) ||
            (!want_on && state == BT_B3A_BRANCH_OFF)) {
            if (last_value) *last_value = last;
            return 1;
        }
        if (ops->delay_us)
            ops->delay_us(ctx, 1u);
    }
    if (last_value) *last_value = last;
    return 0;
}

static inline int bt_b3b_restore(const struct bt_b3b_ops *ops, void *ctx,
                                 struct bt_b3b_report *report)
{
    uint32_t cbcr = 0, cmd = 0, cfg = 0, m = 0, n = 0, d = 0;

    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr))
        return 0;
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CBCR,
                      cbcr & (BT_B3B_CBCR_WRITABLE_MASK & ~1u),
                      BT_B3B_CBCR_WRITABLE_MASK))
        return 0;
    if (bt_b3b_poll_branch(ops, ctx, report, 0, 0, 0) != 1)
        return 0;

    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return 0;
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CMD,
                      cmd & BT_B3B_CMD_WRITABLE_MASK & ~0x2u,
                      BT_B3B_CMD_WRITABLE_MASK))
        return 0;
    if (ops->delay_us)
        ops->delay_us(ctx, BT_B3B_ROOT_OFF_DELAY_US);

    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CFG,
                      report->baseline_cfg & BT_B3B_CFG_WRITABLE_MASK,
                      BT_B3B_CFG_WRITABLE_MASK))
        return 0;
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_M, report->baseline_m,
                      0xFFFFFFFFu) ||
        !bt_b3b_write(ops, ctx, report, BT_B3B_OFF_N, report->baseline_n,
                      0xFFFFFFFFu) ||
        !bt_b3b_write(ops, ctx, report, BT_B3B_OFF_D, report->baseline_d,
                      0xFFFFFFFFu))
        return 0;

    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return 0;
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CMD,
                      (cmd & 0x2u) | 0x1u, BT_B3B_CMD_WRITABLE_MASK))
        return 0;
    if (bt_b3b_poll_cmd(ops, ctx, report, 0x1u, 0u, 0, 0) != 1)
        return 0;

    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return 0;
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CMD,
                      report->baseline_cmd & 0x2u, BT_B3B_CMD_WRITABLE_MASK))
        return 0;

    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_CFG, &cfg) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_M, &m) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_N, &n) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_D, &d))
        return 0;

    report->final_cbcr = cbcr;
    report->final_cmd = cmd;
    report->final_cfg = cfg;
    report->final_m = m;
    report->final_n = n;
    report->final_d = d;
    if (bt_b3b_read(ops, ctx, BT_B3B_OFF_VOTE, &report->final_vote) &&
        bt_b3b_read(ops, ctx, BT_B3B_OFF_BCR, &report->final_bcr) &&
        bt_b3b_read(ops, ctx, BT_B3B_OFF_AHB_CBCR, &report->final_ahb)) {
        if (report->final_vote != report->baseline_vote ||
            report->final_bcr != report->baseline_bcr ||
            report->final_ahb != report->baseline_ahb)
            report->external_change = 1;
    }

    if (bt_b3a_branch_state(cbcr) != BT_B3A_BRANCH_OFF)
        return 0;
    if ((cbcr & BT_B3B_CBCR_WRITABLE_MASK) !=
        (report->baseline_cbcr & BT_B3B_CBCR_WRITABLE_MASK))
        return 0;
    if ((cfg & BT_B3B_CFG_WRITABLE_MASK) !=
        (report->baseline_cfg & BT_B3B_CFG_WRITABLE_MASK))
        return 0;
    if (m != report->baseline_m)
        return 0;
    if (bt_b3b_sext16(n) != bt_b3b_sext16(report->baseline_n))
        return 0;
    if (bt_b3b_sext16(d) != bt_b3b_sext16(report->baseline_d))
        return 0;
    if ((cmd & BT_B3B_CMD_WRITABLE_MASK) !=
        (report->baseline_cmd & BT_B3B_CMD_WRITABLE_MASK))
        return 0;
    if (((cmd >> 31) & 1u) != ((report->baseline_cmd >> 31) & 1u))
        return 0;
    return 1;
}

static inline int bt_b3b_probe_uartdm(const struct bt_b3b_ops *ops, void *ctx,
                                      struct bt_b3b_report *report)
{
    uint32_t value = 0;

    if (!ops || !ops->uartdm_read || !report)
        return 0;
    report->uart_probe_attempted = 1;
    report->uart_probe_reason = "mr1-read-failed";
    if (ops->uartdm_read(ctx, BT_B3B_UARTDM_MR1, &value))
        return 0;
    if (bt_b3a_sentinel(value)) {
        report->uart_probe_reason = "mr1-sentinel";
        return 0;
    }
    report->uart_mr1 = value;

    value = 0;
    report->uart_probe_reason = "mr2-read-failed";
    if (ops->uartdm_read(ctx, BT_B3B_UARTDM_MR2, &value))
        return 0;
    if (bt_b3a_sentinel(value)) {
        report->uart_probe_reason = "mr2-sentinel";
        return 0;
    }
    report->uart_mr2 = value;
    report->uart_probe_ok = 1;
    report->uart_probe_reason = "ok";
    return 1;
}

static inline int bt_b3b_fail(const struct bt_b3b_ops *ops, void *ctx,
                              struct bt_b3b_report *report, int result,
                              const char *stage, const char *reason,
                              int allow_restore)
{
    report->result = result;
    report->stage = stage;
    report->reason = reason;
    if (allow_restore) {
        if (bt_b3b_restore(ops, ctx, report)) {
            report->restored = 1;
        } else {
            report->unknown = 1;
            report->restored = 0;
        }
    } else {
        report->unknown = 1;
    }
    return report->result;
}

static inline int bt_b3b_uart3_clock_test(const struct bt_b3b_ops *ops, void *ctx,
                                          struct bt_b3b_report *report)
{
    uint32_t vote = 0, bcr = 0, ahb = 0, cbcr = 0, cmd = 0, cfg = 0;
    uint32_t m = 0, n = 0, d = 0;

    if (!report)
        return BT_B3B_ERR_ARG;
    memset(report, 0, sizeof(*report));
    report->result = BT_B3B_ERR_ARG;
    report->stage = "init";
    report->reason = "arg";
    if (!ops || !ops->read32 || !ops->write32)
        return report->result;

    /* Baseline and precheck: zero writes if any prerequisite is not met. */
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_VOTE, &vote) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_BCR, &bcr) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_AHB_CBCR, &ahb) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_CFG, &cfg) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_M, &m) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_N, &n) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_D, &d)) {
        report->unknown = 1;
        report->stage = "baseline";
        report->reason = "read-failed";
        report->result = BT_B3B_ERR_READ;
        return report->result;
    }
    report->baseline_vote = vote;
    report->baseline_bcr = bcr;
    report->baseline_ahb = ahb;
    report->baseline_cbcr = cbcr;
    report->baseline_cmd = cmd;
    report->baseline_cfg = cfg;
    report->baseline_m = m;
    report->baseline_n = n;
    report->baseline_d = d;
    bt_b3b_trace(ops, ctx, "baseline", cbcr, cmd);

    if (bt_b3a_blsp1_ahb_vote(vote) != 1u) {
        report->stage = "precheck";
        report->reason = "vote-off";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if (bt_b3a_branch_state(ahb) != BT_B3A_BRANCH_ON) {
        report->stage = "precheck";
        report->reason = "ahb-branch-off";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if (bt_b3a_bcr_ares(bcr) != 0u) {
        report->stage = "precheck";
        report->reason = "blsp1-reset";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if (bt_b3a_branch_state(cbcr) != BT_B3A_BRANCH_OFF) {
        report->stage = "precheck";
        report->reason = "uart3-branch-not-off";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if ((cbcr & 0x3u) != 0u) {
        report->stage = "precheck";
        report->reason = "uart3-cbcr-busy";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if ((cmd & 0x3u) != 0u) {
        report->stage = "precheck";
        report->reason = "uart3-cmd-busy";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if (((cmd >> 31) & 1u) != 1u) {
        report->stage = "precheck";
        report->reason = "uart3-root-status-on";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    if ((cmd & 0xF0u) != 0u) {
        report->stage = "precheck";
        report->reason = "uart3-config-dirty";
        report->result = BT_B3B_ERR_PRECHECK;
        return report->result;
    }
    report->precheck_ok = 1;

    /* Program M/N/D, then CFG, then trigger CONFIG_UPDATE. */
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_M, BT_B3B_M_7P3728M, 0xFFFFFFFFu) ||
        !bt_b3b_write(ops, ctx, report, BT_B3B_OFF_N, BT_B3B_N_7P3728M, 0xFFFFFFFFu) ||
        !bt_b3b_write(ops, ctx, report, BT_B3B_OFF_D, BT_B3B_D_7P3728M, 0xFFFFFFFFu))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "write-mnd",
                           "write-failed", 0);
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_M, &m) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_N, &n) ||
        !bt_b3b_read(ops, ctx, BT_B3B_OFF_D, &d))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "verify-mnd",
                           "read-failed", 0);
    if (m != BT_B3B_M_7P3728M ||
        bt_b3b_sext16(n) != bt_b3b_sext16(BT_B3B_N_7P3728M) ||
        bt_b3b_sext16(d) != bt_b3b_sext16(BT_B3B_D_7P3728M))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_VERIFY, "verify-mnd",
                           "mnd-mismatch", 0);

    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CFG, BT_B3B_CFG_7P3728M,
                      BT_B3B_CFG_WRITABLE_MASK))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "write-cfg",
                           "write-failed", 0);
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "cfg-update",
                           "read-failed", 0);
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CMD,
                      (cmd & 0x2u) | 0x1u, BT_B3B_CMD_WRITABLE_MASK))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "cfg-update",
                           "write-failed", 0);
    {
        int p = bt_b3b_poll_cmd(ops, ctx, report, 0x1u, 0u, 1, &cmd);
        if (p == 1) { }
        else if (p == -2)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_EXTERNAL,
                               "cfg-update", "external-change", 1);
        else if (p == -1)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ,
                               "cfg-update", "read-failed", 0);
        else
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_TIMEOUT,
                               "cfg-update", "update-timeout", 1);
    }
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CFG, &cfg))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "verify-cfg",
                           "read-failed", 0);
    if ((cfg & BT_B3B_CFG_WRITABLE_MASK) != BT_B3B_CFG_7P3728M)
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_VERIFY, "verify-cfg",
                           "cfg-mismatch", 0);
    /* cmd now holds poll's final real CMD read (CONFIG_UPDATE clear). */
    bt_b3b_trace(ops, ctx, "cfg-updated", cfg, cmd);

    /* Enable RCG root and wait for status bit to clear. */
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "root-on",
                           "read-failed", 0);
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CMD,
                      (cmd & 0x2u) | 0x2u, BT_B3B_CMD_WRITABLE_MASK))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "root-on",
                           "write-failed", 0);
    {
        int p = bt_b3b_poll_cmd(ops, ctx, report, 0x80000000u, 0u, 1, 0);
        if (p == 1) { }
        else if (p == -2)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_EXTERNAL,
                               "root-on", "external-change", 1);
        else if (p == -1)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ,
                               "root-on", "read-failed", 0);
        else
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_TIMEOUT,
                               "root-on", "root-on-timeout", 1);
    }
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "verify-root",
                           "read-failed", 0);
    if ((cmd & 0x2u) != 0x2u || ((cmd >> 31) & 1u) != 0u)
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_VERIFY, "verify-root",
                           "root-status-mismatch", 0);
    bt_b3b_trace(ops, ctx, "root-on", cmd, 0u);

    /* Enable UART3 apps branch and wait for branch status ON. */
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "branch-on",
                           "read-failed", 0);
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CBCR,
                      (cbcr & (BT_B3B_CBCR_WRITABLE_MASK & ~1u)) | 1u,
                      BT_B3B_CBCR_WRITABLE_MASK))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "branch-on",
                           "write-failed", 0);
    {
        int p = bt_b3b_poll_branch(ops, ctx, report, 1, 1, 0);
        if (p == 1) { }
        else if (p == -2)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_EXTERNAL,
                               "branch-on", "external-change", 1);
        else if (p == -1)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ,
                               "branch-on", "read-failed", 0);
        else
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_TIMEOUT,
                               "branch-on", "branch-on-timeout", 1);
    }
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "verify-branch",
                           "read-failed", 0);
    if (bt_b3a_branch_state(cbcr) != BT_B3A_BRANCH_ON)
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_VERIFY, "verify-branch",
                           "branch-state-mismatch", 0);
    bt_b3b_trace(ops, ctx, "branch-on", cbcr, 0u);

    /* Short observation: state must stay up and shared state must not change. */
    if (ops->delay_us)
        ops->delay_us(ctx, BT_B3B_OBSERVE_DELAY_US);
    uint32_t obs_cbcr = 0, obs_cmd = 0, obs_cfg = 0;
    {
        int shared = bt_b3b_shared_unchanged(ops, ctx, report);
        if (shared == -1)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "observe",
                               "read-failed", 0);
        if (shared == 0)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_EXTERNAL, "observe",
                               "external-change", 1);
        if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &obs_cbcr) ||
            !bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &obs_cmd) ||
            !bt_b3b_read(ops, ctx, BT_B3B_OFF_CFG, &obs_cfg))
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "observe",
                               "read-failed", 0);
        if (bt_b3a_branch_state(obs_cbcr) != BT_B3A_BRANCH_ON ||
            ((obs_cmd >> 31) & 1u) != 0u ||
            (obs_cfg & BT_B3B_CFG_WRITABLE_MASK) != BT_B3B_CFG_7P3728M)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_VERIFY, "observe",
                               "state-changed", 0);
        report->observed_on = 1;
        bt_b3b_trace(ops, ctx, "observe", obs_cbcr, obs_cfg);
    }

    /* Optional UARTDM MR1/MR2 read probe inside the verified-on window. */
    if (ops->uartdm_read) {
        if (!bt_b3b_probe_uartdm(ops, ctx, report)) {
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "uartdm",
                               report->uart_probe_reason
                                   ? report->uart_probe_reason
                                   : "read-failed",
                               1);
        }
        bt_b3b_trace(ops, ctx, "uartdm", report->uart_mr1, report->uart_mr2);
    }
    /* Optional B4 read-only status snapshot, still inside the verified window
     * and before any branch/root teardown write. */
    if (ops->uartdm_status_probe) {
        if (ops->uartdm_status_probe(ctx, report, obs_cbcr, obs_cmd,
                                     obs_cfg) != 0)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ,
                               "uartdm-status", "read-failed", 1);
        bt_b3b_trace(ops, ctx, "uartdm-status", obs_cbcr, obs_cmd);
    }

    /* Disable branch, then root; a timeout here is unknown -> stop writing. */
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CBCR, &cbcr))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "branch-off",
                           "read-failed", 0);
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CBCR,
                      cbcr & (BT_B3B_CBCR_WRITABLE_MASK & ~1u),
                      BT_B3B_CBCR_WRITABLE_MASK))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "branch-off",
                           "write-failed", 0);
    {
        int p = bt_b3b_poll_branch(ops, ctx, report, 0, 1, &cbcr);
        if (p == 1) { }
        else if (p == -2)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_EXTERNAL,
                               "branch-off", "external-change", 1);
        else if (p == -1)
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ,
                               "branch-off", "read-failed", 0);
        else
            return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_TIMEOUT,
                               "branch-off", "branch-off-timeout", 0);
    }
    /* cbcr is poll's final real read, so this trace is a post-off state. */
    bt_b3b_trace(ops, ctx, "branch-off", cbcr, 0u);

    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "root-off",
                           "read-failed", 0);
    if (!bt_b3b_write(ops, ctx, report, BT_B3B_OFF_CMD,
                      cmd & BT_B3B_CMD_WRITABLE_MASK & ~0x2u,
                      BT_B3B_CMD_WRITABLE_MASK))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_WRITE, "root-off",
                           "write-failed", 0);
    if (ops->delay_us)
        ops->delay_us(ctx, BT_B3B_ROOT_OFF_DELAY_US);
    if (!bt_b3b_read(ops, ctx, BT_B3B_OFF_CMD, &cmd))
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_READ, "root-off",
                           "read-failed", 0);
    if (((cmd >> 31) & 1u) != 1u)
        return bt_b3b_fail(ops, ctx, report, BT_B3B_ERR_TIMEOUT, "root-off",
                           "root-off-timeout", 0);
    bt_b3b_trace(ops, ctx, "root-off", cmd, 0u);

    /* Restore baseline RCG and verify. */
    if (!bt_b3b_restore(ops, ctx, report)) {
        report->result = BT_B3B_ERR_RESTORE;
        report->stage = "restore";
        report->reason = "restore-failed";
        report->unknown = 1;
        return report->result;
    }
    report->restored = 1;
    report->result = BT_B3B_OK;
    report->stage = "done";
    report->reason = "ok";
    bt_b3b_trace(ops, ctx, "restored", report->final_cbcr, report->final_cfg);
    return BT_B3B_OK;
}
