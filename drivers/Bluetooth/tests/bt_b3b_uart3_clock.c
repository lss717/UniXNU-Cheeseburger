/* Host-only fake-MMIO tests for the B3b UART3 reversible clock test model.
 * No device or real register is touched. */
#include "../bt_b3b_uart3_clock.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

enum { SLOT_VOTE, SLOT_BCR, SLOT_AHB, SLOT_CBCR, SLOT_CMD, SLOT_CFG, SLOT_M,
       SLOT_N, SLOT_D, SLOT_COUNT };

static int slot_of(uint32_t offset)
{
    switch (offset) {
    case BT_B3B_OFF_VOTE: return SLOT_VOTE;
    case BT_B3B_OFF_BCR: return SLOT_BCR;
    case BT_B3B_OFF_AHB_CBCR: return SLOT_AHB;
    case BT_B3B_OFF_CBCR: return SLOT_CBCR;
    case BT_B3B_OFF_CMD: return SLOT_CMD;
    case BT_B3B_OFF_CFG: return SLOT_CFG;
    case BT_B3B_OFF_M: return SLOT_M;
    case BT_B3B_OFF_N: return SLOT_N;
    case BT_B3B_OFF_D: return SLOT_D;
    default: return -1;
    }
}

struct fake_trace_entry {
    const char *stage;
    uint32_t a, b;
};

struct fake {
    uint32_t reg[SLOT_COUNT];
    struct { uint32_t offset, value; } writes[128];
    struct fake_trace_entry traces[32];
    int trace_stored;
    int write_count;
    int write_attempts;
    int read_count;

    /* simulated latencies (0 = next read resolves, -1 = never) */
    int update_wait;
    int root_wait;
    int branch_wait;
    int branch_target;

    int never_update;
    int stall_first_update;
    int update_triggers;
    int root_on_never;
    int branch_on_never;
    int branch_off_never;

    int sentinel_after_writes;
    int write_error_at;
    int external_after_write;
    uint32_t external_xor;
    int external_done;
    int trace_calls;
    int m_read_mismatch;

    int uartdm_reads;
    int uartdm_fail_at;
    int uartdm_sentinel_at;
    int uartdm_saw_on;
    int uartdm_saw_off_window;
    uint32_t uartdm_mr1;
    uint32_t uartdm_mr2;
    int status_calls;
    int status_fail;
    int status_write_count;
    uint32_t status_cbcr;
    uint32_t status_cmd;
    uint32_t status_cfg;
};

static void fake_init(struct fake *f)
{
    memset(f, 0, sizeof(*f));
    f->reg[SLOT_VOTE] = 0x808a9d80u;   /* BLSP1 vote bit17 + BLSP2 bit15 */
    f->reg[SLOT_BCR] = 0;
    f->reg[SLOT_AHB] = 0x2000c220u;    /* nibble 2 = NOC FSM on */
    f->reg[SLOT_CBCR] = 0x80000000u;   /* nibble 8 = off, enable 0 */
    f->reg[SLOT_CMD] = 0x80000000u;    /* root_en 0, status 1 = off */
    f->update_wait = -2;
    f->root_wait = -2;
    f->branch_wait = -2;
}

static void fake_advance(struct fake *f, int slot)
{
    if (slot == SLOT_CMD) {
        if ((f->reg[SLOT_CMD] & 1u) && f->update_wait >= 0) {
            if (f->update_wait == 0) {
                f->reg[SLOT_CMD] &= ~1u;
                f->update_wait = -2;
            } else {
                f->update_wait--;
            }
        }
        if ((f->reg[SLOT_CMD] & 2u) && (f->reg[SLOT_CMD] & 0x80000000u) &&
            f->root_wait >= 0) {
            if (f->root_wait == 0) {
                f->reg[SLOT_CMD] &= ~0x80000000u;
                f->root_wait = -2;
            } else {
                f->root_wait--;
            }
        }
    }
    if (slot == SLOT_CBCR && f->branch_wait >= 0) {
        if (f->branch_wait == 0) {
            f->reg[SLOT_CBCR] = (f->reg[SLOT_CBCR] & ~0xF0000000u) |
                                ((uint32_t)f->branch_target << 28);
            f->branch_wait = -2;
        } else {
            f->branch_wait--;
        }
    }
}

static int fake_read(void *ctx, uint32_t offset, uint32_t *value)
{
    struct fake *f = ctx;
    f->read_count++;
    if (f->sentinel_after_writes && f->write_count >= f->sentinel_after_writes) {
        *value = 0xFFFFFFFFu;
        return 0;
    }
    int slot = slot_of(offset);
    if (slot < 0)
        return -1;
    fake_advance(f, slot);
    *value = f->reg[slot];
    if (slot == SLOT_M && f->m_read_mismatch)
        *value ^= 1u;
    return 0;
}

static int fake_write(void *ctx, uint32_t offset, uint32_t value)
{
    struct fake *f = ctx;
    f->write_attempts++;
    if (f->write_error_at && f->write_attempts == f->write_error_at)
        return -1;
    int slot = slot_of(offset);
    if (slot < 0)
        return -1;
    if (f->write_count < (int)(sizeof(f->writes) / sizeof(f->writes[0]))) {
        f->writes[f->write_count].offset = offset;
        f->writes[f->write_count].value = value;
    }
    f->write_count++;
    switch (slot) {
    case SLOT_M:
    case SLOT_N:
    case SLOT_D:
    case SLOT_CFG:
        f->reg[slot] = value;
        break;
    case SLOT_CMD:
        f->reg[SLOT_CMD] = (f->reg[SLOT_CMD] & ~0x3u) | (value & 0x3u);
        if (value & 1u) {
            f->update_triggers++;
            if (f->never_update ||
                (f->stall_first_update && f->update_triggers == 1))
                f->update_wait = -1;
            else
                f->update_wait = 0;
        }
        if (value & 2u) {
            f->root_wait = f->root_on_never ? -1 : 0;
        } else {
            f->reg[SLOT_CMD] |= 0x80000000u;   /* root off -> status 1 */
            f->root_wait = -2;
        }
        break;
    case SLOT_CBCR:
        f->reg[SLOT_CBCR] = (f->reg[SLOT_CBCR] & ~BT_B3B_CBCR_WRITABLE_MASK) |
                            (value & BT_B3B_CBCR_WRITABLE_MASK);
        if (value & 1u) {
            f->branch_target = 2;
            f->branch_wait = f->branch_on_never ? -1 : 0;
        } else {
            f->branch_target = 8;
            f->branch_wait = f->branch_off_never ? -1 : 0;
        }
        break;
    default:
        return -1;   /* vote / BCR / AHB are read-only in this model */
    }
    if (f->external_after_write && f->write_count == f->external_after_write &&
        !f->external_done) {
        f->reg[SLOT_VOTE] ^= f->external_xor;
        f->external_done = 1;
    }
    return 0;
}

static void fake_delay(void *ctx, uint32_t us)
{
    (void)ctx;
    (void)us;
}

static void fake_trace(void *ctx, const char *stage, uint32_t a, uint32_t b)
{
    struct fake *f = ctx;
    if (f->trace_stored < (int)(sizeof(f->traces) / sizeof(f->traces[0]))) {
        f->traces[f->trace_stored].stage = stage;
        f->traces[f->trace_stored].a = a;
        f->traces[f->trace_stored].b = b;
        f->trace_stored++;
    }
    f->trace_calls++;
}

static int fake_uartdm_read(void *ctx, unsigned index, uint32_t *value)
{
    struct fake *f = ctx;
    if (!value || index > 1u)
        return -1;
    f->uartdm_reads++;
    if ((f->reg[SLOT_CBCR] & 1u) != 0u &&
        (f->reg[SLOT_CMD] & 2u) != 0u)
        f->uartdm_saw_on = 1;
    else
        f->uartdm_saw_off_window = 1;
    if (f->uartdm_fail_at > 0 && f->uartdm_reads == f->uartdm_fail_at)
        return -1;
    if (f->uartdm_sentinel_at > 0 && f->uartdm_reads == f->uartdm_sentinel_at) {
        *value = 0xFFFFFFFFu;
        return 0;
    }
    *value = index == 0u ? f->uartdm_mr1 : f->uartdm_mr2;
    return 0;
}

static int fake_status_probe(void *ctx, const struct bt_b3b_report *report,
                             uint32_t observed_cbcr, uint32_t observed_cmd,
                             uint32_t observed_cfg)
{
    struct fake *f = ctx;
    f->status_calls++;
    f->status_write_count = f->write_count;
    f->status_cbcr = observed_cbcr;
    f->status_cmd = observed_cmd;
    f->status_cfg = observed_cfg;
    if (!report || !report->precheck_ok || !report->observed_on)
        return -1;
    return f->status_fail ? -1 : 0;
}

static const struct bt_b3b_ops kOps = {
    .read32 = fake_read,
    .write32 = fake_write,
    .delay_us = fake_delay,
    .trace = fake_trace,
    .uartdm_read = 0,
};

static const struct bt_b3b_ops kProbeOps = {
    .read32 = fake_read,
    .write32 = fake_write,
    .delay_us = fake_delay,
    .trace = fake_trace,
    .uartdm_read = fake_uartdm_read,
};

static const struct bt_b3b_ops kStatusOps = {
    .read32 = fake_read,
    .write32 = fake_write,
    .delay_us = fake_delay,
    .trace = fake_trace,
    .uartdm_read = fake_uartdm_read,
    .uartdm_status_probe = fake_status_probe,
};

static int trace_index(const struct fake *f, const char *stage)
{
    for (int i = 0; i < f->trace_stored; i++)
        if (f->traces[i].stage && strcmp(f->traces[i].stage, stage) == 0)
            return i;
    return -1;
}

static int check_write_set(const struct fake *f)
{
    for (int i = 0; i < f->write_count; i++) {
        uint32_t off = f->writes[i].offset;
        uint32_t v = f->writes[i].value;
        if (off == BT_B3B_OFF_VOTE || off == BT_B3B_OFF_BCR ||
            off == BT_B3B_OFF_AHB_CBCR)
            return 1;
        if (off == BT_B3B_OFF_CFG) {
            if (v & ~BT_B3B_CFG_WRITABLE_MASK) return 1;
        } else if (off == BT_B3B_OFF_CMD) {
            if (v & ~BT_B3B_CMD_WRITABLE_MASK) return 1;
        } else if (off == BT_B3B_OFF_CBCR) {
            if (v & ~BT_B3B_CBCR_WRITABLE_MASK) return 1;
        } else if (off == BT_B3B_OFF_M || off == BT_B3B_OFF_N ||
                   off == BT_B3B_OFF_D) {
            /* data registers: full word allowed */
        } else {
            return 1;
        }
    }
    return 0;
}

static int baseline_equal(const struct fake *f)
{
    return f->reg[SLOT_VOTE] == 0x808a9d80u && f->reg[SLOT_BCR] == 0 &&
           f->reg[SLOT_AHB] == 0x2000c220u && f->reg[SLOT_CBCR] == 0x80000000u &&
           f->reg[SLOT_CMD] == 0x80000000u && f->reg[SLOT_CFG] == 0 &&
           f->reg[SLOT_M] == 0 && f->reg[SLOT_N] == 0 && f->reg[SLOT_D] == 0;
}

static int test_happy_path(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_OK);
    CHECK(r.precheck_ok == 1 && r.observed_on == 1 && r.restored == 1);
    CHECK(r.unknown == 0 && r.external_change == 0);
    CHECK(r.uart_probe_attempted == 0 && r.uart_probe_ok == 0);
    CHECK(f.uartdm_reads == 0);
    CHECK(check_write_set(&f) == 0);
    CHECK(baseline_equal(&f));
    CHECK(r.final_cbcr == 0x80000000u && r.final_cmd == 0x80000000u &&
          r.final_cfg == 0);
    CHECK(f.write_count >= 10);

    /* First three writes program M, N, D with the fixed table values. */
    CHECK(f.writes[0].offset == BT_B3B_OFF_M && f.writes[0].value == 0x180u);
    CHECK(f.writes[1].offset == BT_B3B_OFF_N && f.writes[1].value == 0xFFFFC476u);
    CHECK(f.writes[2].offset == BT_B3B_OFF_D && f.writes[2].value == 0xFFFFC2F6u);

    int saw_cfg = 0, saw_update = 0, saw_root_on = 0, saw_branch_on = 0;
    int saw_branch_off = 0, saw_root_off = 0;
    for (int i = 0; i < f.write_count; i++) {
        uint32_t off = f.writes[i].offset, v = f.writes[i].value;
        if (off == BT_B3B_OFF_CFG && v == BT_B3B_CFG_7P3728M) saw_cfg = 1;
        if (off == BT_B3B_OFF_CMD && v == 0x1u) saw_update = 1;
        if (off == BT_B3B_OFF_CMD && v == 0x2u) saw_root_on = 1;
        if (off == BT_B3B_OFF_CBCR && v == 0x1u) saw_branch_on = 1;
        if (off == BT_B3B_OFF_CBCR && (v & 1u) == 0u) saw_branch_off = 1;
        if (off == BT_B3B_OFF_CMD && (v & 2u) == 0u) saw_root_off = 1;
    }
    CHECK(saw_cfg && saw_update && saw_root_on && saw_branch_on &&
          saw_branch_off && saw_root_off);
    int ci = trace_index(&f, "cfg-updated");
    int bi = trace_index(&f, "branch-off");
    CHECK(ci >= 0 && bi >= 0);
    /* These traces are post-state reads, not the pre-update/pre-off values. */
    CHECK((f.traces[ci].b & 0x3u) == 0u);
    CHECK((f.traces[bi].a >> 28) == 8u && (f.traces[bi].a & 1u) == 0u);
    return 0;
}

static int test_precheck_zero_writes(void)
{
    struct {
        int slot;
        uint32_t value;
        const char *reason;
    } cases[] = {
        { SLOT_VOTE, 0x80889d80u, "vote-off" },
        { SLOT_AHB, 0x80000000u, "ahb-branch-off" },
        { SLOT_BCR, 1u, "blsp1-reset" },
        { SLOT_CBCR, 0x80000001u, "uart3-cbcr-busy" },
        { SLOT_CBCR, 0x2000c000u, "uart3-branch-not-off" },
        { SLOT_CBCR, 0x80000002u, "uart3-cbcr-busy" },
        { SLOT_CMD, 0x80000002u, "uart3-cmd-busy" },
        { SLOT_CMD, 0x80000003u, "uart3-cmd-busy" },
        { SLOT_CMD, 0x00000000u, "uart3-root-status-on" },
        { SLOT_CMD, 0x80000010u, "uart3-config-dirty" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct fake f;
        struct bt_b3b_report r;
        fake_init(&f);
        f.reg[cases[i].slot] = cases[i].value;
        uint32_t saved[SLOT_COUNT];
        memcpy(saved, f.reg, sizeof(saved));
        CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_PRECHECK);
        CHECK(r.precheck_ok == 0 && r.writes == 0 && f.write_count == 0);
        CHECK(r.stage != 0 && r.reason != 0);
        CHECK(strcmp(r.reason, cases[i].reason) == 0);
        CHECK(memcmp(saved, f.reg, sizeof(saved)) == 0);
        CHECK(r.unknown == 0);
    }
    return 0;
}

static int test_update_timeout_recoverable(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.stall_first_update = 1;
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_TIMEOUT);
    CHECK(r.stage != 0 && strcmp(r.stage, "cfg-update") == 0);
    CHECK(r.reason != 0 && strcmp(r.reason, "update-timeout") == 0);
    CHECK(r.restored == 1 && r.unknown == 0);
    CHECK(check_write_set(&f) == 0);
    CHECK(baseline_equal(&f));
    return 0;
}

static int test_update_timeout_unknown(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.never_update = 1;
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_TIMEOUT);
    CHECK(r.unknown == 1 && r.restored == 0);
    CHECK(check_write_set(&f) == 0);
    return 0;
}

static int test_branch_on_timeout_recoverable(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.branch_on_never = 1;
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_TIMEOUT);
    CHECK(r.stage != 0 && strcmp(r.stage, "branch-on") == 0);
    CHECK(r.restored == 1 && r.unknown == 0);
    CHECK(check_write_set(&f) == 0);
    CHECK(baseline_equal(&f));
    return 0;
}

static int test_branch_off_timeout_unknown_stops_writes(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.branch_off_never = 1;
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_TIMEOUT);
    CHECK(r.stage != 0 && strcmp(r.stage, "branch-off") == 0);
    CHECK(r.unknown == 1 && r.restored == 0);
    CHECK(check_write_set(&f) == 0);
    /* The last write must be the branch-disable write: no restore attempted. */
    CHECK(f.write_count > 0);
    CHECK(f.writes[f.write_count - 1].offset == BT_B3B_OFF_CBCR);
    return 0;
}

static int test_external_change_aborts_and_restores(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.external_after_write = 3;
    f.external_xor = 1u << 17;      /* vote bit17 flips mid-sequence */
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_EXTERNAL);
    CHECK(r.external_change == 1 && r.restored == 1 && r.unknown == 0);
    CHECK(check_write_set(&f) == 0);
    /* UART3 registers are back at baseline even though the shared vote changed. */
    CHECK(f.reg[SLOT_CBCR] == 0x80000000u && f.reg[SLOT_CMD] == 0x80000000u &&
          f.reg[SLOT_CFG] == 0 && f.reg[SLOT_M] == 0 && f.reg[SLOT_N] == 0 &&
          f.reg[SLOT_D] == 0);
    CHECK(f.reg[SLOT_VOTE] == (0x808a9d80u ^ (1u << 17)));
    return 0;
}

static int test_read_failure_mid_sequence_stops_writes(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.sentinel_after_writes = 3;   /* sentinel on the read after M/N/D */
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_READ);
    CHECK(r.unknown == 1 && r.restored == 0);
    CHECK(f.write_count == 3);     /* no restore writes after the unknown read */
    return 0;
}

static int test_write_error_stops_without_further_writes(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.write_error_at = 2;          /* N write fails */
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_WRITE);
    CHECK(r.unknown == 1 && r.restored == 0);
    CHECK(f.write_count == 1);     /* only M was accepted; nothing after failure */
    return 0;
}

static int test_verify_mismatch_stops_without_restore(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.m_read_mismatch = 1;
    CHECK(bt_b3b_uart3_clock_test(&kOps, &f, &r) == BT_B3B_ERR_VERIFY);
    CHECK(r.unknown == 1 && r.restored == 0);
    CHECK(f.write_count == 3);     /* only M/N/D were written; no restore after mismatch */
    return 0;
}

static int test_uartdm_probe_window_and_trace(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.uartdm_mr1 = 0x00000103u;
    f.uartdm_mr2 = 0x00002005u;
    CHECK(bt_b3b_uart3_clock_test(&kProbeOps, &f, &r) == BT_B3B_OK);
    CHECK(r.uart_probe_attempted == 1 && r.uart_probe_ok == 1);
    CHECK(r.uart_mr1 == f.uartdm_mr1 && r.uart_mr2 == f.uartdm_mr2);
    CHECK(r.uart_probe_reason && strcmp(r.uart_probe_reason, "ok") == 0);
    CHECK(f.uartdm_reads == 2 && f.uartdm_saw_on == 1 &&
          f.uartdm_saw_off_window == 0);
    CHECK(r.restored == 1 && r.unknown == 0 && baseline_equal(&f));
    CHECK(check_write_set(&f) == 0);

    int oi = trace_index(&f, "observe");
    int ui = trace_index(&f, "uartdm");
    int bi = trace_index(&f, "branch-off");
    int ci = trace_index(&f, "cfg-updated");
    CHECK(oi >= 0 && ui > oi && bi > ui && ci >= 0);
    CHECK(f.traces[ui].a == f.uartdm_mr1 && f.traces[ui].b == f.uartdm_mr2);
    CHECK((f.traces[ci].b & 0x3u) == 0u);
    CHECK((f.traces[bi].a >> 28) == 8u && (f.traces[bi].a & 1u) == 0u);
    return 0;
}

static int test_uartdm_not_called_before_window(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.reg[SLOT_VOTE] = 0x80889d80u;
    CHECK(bt_b3b_uart3_clock_test(&kProbeOps, &f, &r) == BT_B3B_ERR_PRECHECK);
    CHECK(r.uart_probe_attempted == 0 && f.uartdm_reads == 0);

    fake_init(&f);
    f.branch_on_never = 1;
    CHECK(bt_b3b_uart3_clock_test(&kProbeOps, &f, &r) == BT_B3B_ERR_TIMEOUT);
    CHECK(r.uart_probe_attempted == 0 && f.uartdm_reads == 0);
    CHECK(r.restored == 1 && baseline_equal(&f));
    return 0;
}

static int test_uartdm_read_failures_are_recoverable(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.uartdm_fail_at = 1;
    CHECK(bt_b3b_uart3_clock_test(&kProbeOps, &f, &r) == BT_B3B_ERR_READ);
    CHECK(r.uart_probe_attempted == 1 && r.uart_probe_ok == 0);
    CHECK(r.uart_probe_reason &&
          strcmp(r.uart_probe_reason, "mr1-read-failed") == 0);
    CHECK(r.stage && strcmp(r.stage, "uartdm") == 0);
    CHECK(r.restored == 1 && r.unknown == 0 && baseline_equal(&f));

    fake_init(&f);
    f.uartdm_sentinel_at = 2;
    CHECK(bt_b3b_uart3_clock_test(&kProbeOps, &f, &r) == BT_B3B_ERR_READ);
    CHECK(r.uart_probe_attempted == 1 && r.uart_probe_ok == 0);
    CHECK(r.uart_probe_reason &&
          strcmp(r.uart_probe_reason, "mr2-sentinel") == 0);
    CHECK(r.restored == 1 && r.unknown == 0 && baseline_equal(&f));
    return 0;
}

static int test_uartdm_not_called_after_external_change(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    f.external_after_write = 3;
    f.external_xor = 1u << 17;
    CHECK(bt_b3b_uart3_clock_test(&kProbeOps, &f, &r) == BT_B3B_ERR_EXTERNAL);
    CHECK(r.external_change == 1 && r.uart_probe_attempted == 0);
    CHECK(f.uartdm_reads == 0);
    CHECK(r.restored == 1);
    return 0;
}

static int test_b4_status_hook_window_only(void)
{
    struct fake f;
    struct bt_b3b_report r;
    fake_init(&f);
    CHECK(bt_b3b_uart3_clock_test(&kStatusOps, &f, &r) == BT_B3B_OK);
    CHECK(f.status_calls == 1 && f.uartdm_reads == 2);
    CHECK(bt_b3a_branch_state(f.status_cbcr) == BT_B3A_BRANCH_ON);
    CHECK((f.status_cmd & 0x2u) == 0x2u &&
          ((f.status_cmd >> 31) & 1u) == 0u);
    CHECK((f.status_cfg & BT_B3B_CFG_WRITABLE_MASK) == BT_B3B_CFG_7P3728M);
    CHECK(f.status_write_count > 0 && f.status_write_count < f.write_count);
    CHECK(r.restored == 1 && baseline_equal(&f));

    fake_init(&f);
    f.reg[SLOT_VOTE] = 0x80889d80u;
    CHECK(bt_b3b_uart3_clock_test(&kStatusOps, &f, &r) ==
          BT_B3B_ERR_PRECHECK);
    CHECK(f.status_calls == 0 && f.uartdm_reads == 0);

    fake_init(&f);
    f.branch_on_never = 1;
    CHECK(bt_b3b_uart3_clock_test(&kStatusOps, &f, &r) ==
          BT_B3B_ERR_TIMEOUT);
    CHECK(f.status_calls == 0 && f.uartdm_reads == 0);
    CHECK(r.restored == 1 && baseline_equal(&f));

    fake_init(&f);
    f.external_after_write = 3;
    f.external_xor = 1u << 17;
    CHECK(bt_b3b_uart3_clock_test(&kStatusOps, &f, &r) ==
          BT_B3B_ERR_EXTERNAL);
    CHECK(f.status_calls == 0 && f.uartdm_reads == 0);
    CHECK(r.restored == 1);

    fake_init(&f);
    f.status_fail = 1;
    CHECK(bt_b3b_uart3_clock_test(&kStatusOps, &f, &r) ==
          BT_B3B_ERR_READ);
    CHECK(f.status_calls == 1 && f.uartdm_reads == 2);
    CHECK(r.stage && strcmp(r.stage, "uartdm-status") == 0);
    CHECK(r.restored == 1 && baseline_equal(&f));
    return 0;
}

static int test_constants(void)
{
    CHECK(bt_b3b_sext16(0xC476u) == 0xFFFFC476u);
    CHECK(bt_b3b_sext16(0x0100u) == 0x00000100u);
    CHECK(bt_b3b_sext16(0x8000u) == 0xFFFF8000u);
    CHECK(BT_B3B_CFG_7P3728M == ((6u << 8) | (2u << 12) | 1u));
    CHECK(BT_B3B_M_7P3728M == 384u);
    CHECK(BT_B3B_N_7P3728M == (~(15625u - 384u)));
    CHECK(BT_B3B_D_7P3728M == (~15625u));
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_constants()) != 0) return ret;
    if ((ret = test_happy_path()) != 0) return ret;
    if ((ret = test_precheck_zero_writes()) != 0) return ret;
    if ((ret = test_update_timeout_recoverable()) != 0) return ret;
    if ((ret = test_update_timeout_unknown()) != 0) return ret;
    if ((ret = test_branch_on_timeout_recoverable()) != 0) return ret;
    if ((ret = test_branch_off_timeout_unknown_stops_writes()) != 0) return ret;
    if ((ret = test_external_change_aborts_and_restores()) != 0) return ret;
    if ((ret = test_read_failure_mid_sequence_stops_writes()) != 0) return ret;
    if ((ret = test_write_error_stops_without_further_writes()) != 0) return ret;
    if ((ret = test_verify_mismatch_stops_without_restore()) != 0) return ret;
    if ((ret = test_uartdm_probe_window_and_trace()) != 0) return ret;
    if ((ret = test_uartdm_not_called_before_window()) != 0) return ret;
    if ((ret = test_uartdm_read_failures_are_recoverable()) != 0) return ret;
    if ((ret = test_uartdm_not_called_after_external_change()) != 0) return ret;
    if ((ret = test_b4_status_hook_window_only()) != 0) return ret;
    return 0;
}
