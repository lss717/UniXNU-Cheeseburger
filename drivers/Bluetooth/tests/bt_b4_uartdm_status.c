/* Host-only tests for the bounded B4 UARTDM v1.4 read-only status provider.
 * The fake I/O table implements only the seven whitelisted core offsets. */
#include "../bt_b4_uartdm_status.h"
#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

struct fake_b4_io {
    uint32_t reg[BT_B4_UARTDM_REG_COUNT];
    uint32_t calls;
    uint32_t bad_offset_calls;
    uint32_t fail_at;
    uint32_t sentinel_at;
    uint32_t order[32];
};

static int reg_for_offset(uint32_t offset)
{
    for (unsigned i = 0; i < BT_B4_UARTDM_REG_COUNT; i++) {
        if (bt_b4_uartdm_offset(i) == offset)
            return (int)i;
    }
    return -1;
}

static int fake_read(void *ctx, uint32_t offset, uint32_t *value)
{
    struct fake_b4_io *io = (struct fake_b4_io *)ctx;
    io->calls++;
    if (io->calls <= sizeof(io->order) / sizeof(io->order[0]))
        io->order[io->calls - 1u] = offset;
    int reg = reg_for_offset(offset);
    if (reg < 0) {
        io->bad_offset_calls++;
        return -1;
    }
    if (io->fail_at != 0u && io->calls == io->fail_at)
        return -1;
    if (io->sentinel_at != 0u && io->calls == io->sentinel_at) {
        *value = 0xffffffffu;
        return 0;
    }
    *value = io->reg[reg];
    return 0;
}

static struct bt_b4_uartdm_gate open_gate(void)
{
    struct bt_b4_uartdm_gate gate;
    memset(&gate, 0, sizeof(gate));
    gate.clock_window_verified = 1u;
    gate.shared_blsp1_ahb_ready = 1u;
    gate.uart3_branch_on = 1u;
    gate.uart3_root_on = 1u;
    return gate;
}

static void set_vector(struct fake_b4_io *io, uint32_t dmen, uint32_t sr,
                       uint32_t isr)
{
    memset(io, 0, sizeof(*io));
    io->reg[BT_B4_UARTDM_REG_MR1] = 0xc0u;       /* CTS_CTL|RX_RDY_CTL */
    io->reg[BT_B4_UARTDM_REG_MR2] = 0x334u;      /* 8bit/1stop/no parity */
    io->reg[BT_B4_UARTDM_REG_DMEN] = dmen;
    io->reg[BT_B4_UARTDM_REG_SR] = sr;
    io->reg[BT_B4_UARTDM_REG_ISR] = isr;
    io->reg[BT_B4_UARTDM_REG_TXFS] = 0x00001234u;
    io->reg[BT_B4_UARTDM_REG_RXFS] = 0x00000180u; /* pack count 3 */
}

static int test_offsets_and_forbidden_registers(void)
{
    CHECK(BT_B4_UARTDM_BASE == 0x0c171000ULL);
    CHECK(BT_B4_UARTDM_WINDOW_BYTES == 0x200u);
    CHECK(BT_B4_UARTDM_OFF_MR1 == 0x00u);
    CHECK(BT_B4_UARTDM_OFF_MR2 == 0x04u);
    CHECK(BT_B4_UARTDM_OFF_DMEN == 0x3cu);
    CHECK(BT_B4_UARTDM_OFF_TXFS == 0x4cu);
    CHECK(BT_B4_UARTDM_OFF_RXFS == 0x50u);
    CHECK(BT_B4_UARTDM_OFF_SR == 0xa4u);
    CHECK(BT_B4_UARTDM_OFF_ISR == 0xb4u);
    CHECK(bt_b4_uartdm_offset_whitelisted(BT_B4_UARTDM_OFF_SR) == 1);
    CHECK(bt_b4_uartdm_offset_whitelisted(BT_B4_UARTDM_OFF_ISR) == 1);
    CHECK(bt_b4_uartdm_offset_whitelisted(0x140u) == 0); /* RF: read pops FIFO */
    CHECK(bt_b4_uartdm_offset_whitelisted(0x100u) == 0); /* TF: write only */
    CHECK(bt_b4_uartdm_offset_whitelisted(0x08u) == 0);  /* v1.3 SR/CSR alias */
    CHECK(bt_b4_uartdm_offset_whitelisted(0x10u) == 0);
    CHECK(bt_b4_uartdm_offset_whitelisted(0x14u) == 0);
    CHECK(bt_b4_uartdm_offset_whitelisted(0x38u) == 0);
    CHECK(bt_b4_uartdm_offset_whitelisted(0xa8u) == 0);  /* CR */
    CHECK(bt_b4_uartdm_offset_whitelisted(0x3cu + 1u) == 0);
    CHECK(bt_b4_uartdm_address_whitelisted(BT_B4_UARTDM_BASE + 0xa4u) == 1);
    CHECK(bt_b4_uartdm_address_whitelisted(BT_B4_UARTDM_BASE + 0x140u) == 0);
    CHECK(bt_b4_uartdm_address_whitelisted(BT_B4_UARTDM_BASE +
                                           BT_B4_UARTDM_WINDOW_BYTES) == 0);
    return 0;
}

static int test_gate_rejects_with_zero_reads(void)
{
    struct bt_b4_uartdm_gate gate = open_gate();
    struct bt_b4_uartdm_ops ops = {fake_read};
    struct bt_b4_uartdm_snapshot s;
    struct fake_b4_io io;
    set_vector(&io, 0x0cu, 0x0du, 0u);
    gate.uart3_pinmux_verified = 1u;
    gate.wcn_power_verified = 1u;
    gate.uart3_pio_configuration_verified = 1u;

    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(io.calls == BT_B4_UARTDM_REG_COUNT);
    CHECK(io.bad_offset_calls == 0u);
    CHECK(s.valid_mask == ((1u << BT_B4_UARTDM_REG_COUNT) - 1u));

    for (unsigned bit = 0; bit < 4u; bit++) {
        memset(&io, 0, sizeof(io));
        set_vector(&io, 0x0cu, 0x0du, 0u);
        gate = open_gate();
        if (bit == 0u) gate.clock_window_verified = 0u;
        else if (bit == 1u) gate.shared_blsp1_ahb_ready = 0u;
        else if (bit == 2u) gate.uart3_branch_on = 0u;
        else gate.uart3_root_on = 0u;
        CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) ==
              BT_B4_UARTDM_ERR_GATE);
        CHECK(io.calls == 0u);
        CHECK(s.valid_mask == 0u && s.attempted_mask == 0u);
        CHECK(s.read_calls == 0u);
        CHECK(strcmp(bt_b4_uartdm_result_name(s.result), "gate-not-verified") == 0);
    }

    CHECK(bt_b4_uartdm_status_probe(NULL, &io, &gate, &s) ==
          BT_B4_UARTDM_ERR_ARG);
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, NULL, &s) ==
          BT_B4_UARTDM_ERR_ARG);
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, NULL) ==
          BT_B4_UARTDM_ERR_ARG);
    return 0;
}

static int test_decode_with_unconfigured_pins_and_power(void)
{
    struct fake_b4_io io;
    struct bt_b4_uartdm_ops ops = {fake_read};
    struct bt_b4_uartdm_gate gate = open_gate();
    struct bt_b4_uartdm_snapshot s;
    uint8_t second;
    int ret;

    /* BAM enabled, TX/RX controller bits set, no error bits, ISR bit6=0. */
    set_vector(&io, 0x0cu, 0x0du, 0u);
    gate.uart3_pinmux_verified = 0u;
    gate.wcn_power_verified = 0u;
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.read_calls == 7u && s.attempted_mask == 0x7fu);
    CHECK(s.mr1_cts_flow_enabled == 1u && s.mr1_auto_rfr_enabled == 1u);
    CHECK(s.mr2_loopback == 0u && s.mr2_rfr_cts_loopback == 0u);
    CHECK(s.mr2_eight_bits == 1u && s.mr2_two_stop_bits == 0u);
    CHECK(s.tx_bam_enabled == 1u && s.rx_bam_enabled == 1u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.controller_tx_ready == 1u && s.controller_tx_empty == 1u &&
          s.controller_rx_ready == 1u);
    CHECK(s.sr_overrun == 0u && s.sr_parity_frame == 0u &&
          s.sr_rx_break == 0u && s.sr_error_any == 0u);
    CHECK(s.isr_current_cts_raw == 0u);
    CHECK(s.rxfs_pio_pack_count == 3u);
    /* Missing pinmux/power must not turn raw ISR/SR bits into a link claim. */
    CHECK(s.cts_clear_to_send == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    /* Error bits are decoded independently from link attribution. */
    set_vector(&io, 0x0cu, 0x71u, 0x40u); /* break+parity+overrun+rxrdy; CTS bit6 set */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.sr_rx_break == 1u && s.sr_parity_frame == 1u &&
          s.sr_overrun == 1u && s.sr_error_any == 1u);
    CHECK(s.controller_rx_ready == 1u && s.controller_tx_ready == 0u &&
          s.controller_tx_empty == 0u);
    CHECK(s.isr_current_cts_raw == 1u);
    CHECK(s.cts_clear_to_send == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);

    /* With explicit pin/power evidence and PIO mode, decode both CTS polarities. */
    gate.uart3_pinmux_verified = 1u;
    gate.wcn_power_verified = 1u;
    gate.uart3_pio_configuration_verified = 1u;
    set_vector(&io, 0x00u, 0x01u, 0x00u);
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.pio_path_indicated == 1u && s.pio_fields_reliable == 1u);
    CHECK(s.cts_clear_to_send == BT_B4_CLAIM_YES);
    CHECK(s.rx_link_data == BT_B4_CLAIM_YES);
    CHECK(s.pio_usable == BT_B4_CLAIM_YES);

    set_vector(&io, 0x00u, 0x00u, 0x40u);
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.cts_clear_to_send == BT_B4_CLAIM_NO);
    CHECK(s.rx_link_data == BT_B4_CLAIM_NO);
    CHECK(s.pio_usable == BT_B4_CLAIM_YES);

    /* A looped CTS/RFR path is not external CTS evidence. */
    set_vector(&io, 0x00u, 0x01u, 0x00u);
    io.reg[BT_B4_UARTDM_REG_MR2] |= BT_B4_UARTDM_MR2_RFR_CTS_LOOP;
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.mr2_rfr_cts_loopback == 1u);
    CHECK(s.cts_clear_to_send == BT_B4_CLAIM_UNKNOWN);

    /* BAM does not make the PIO packing count or RXRDY a PIO link claim. */
    set_vector(&io, 0x0cu, 0x01u, 0u);
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    ret = 0;
    (void)second;
    return ret;
}

static int test_single_char_and_mode_conflicts(void)
{
    struct fake_b4_io io;
    struct bt_b4_uartdm_ops ops = {fake_read};
    struct bt_b4_uartdm_gate gate = open_gate();
    struct bt_b4_uartdm_snapshot s;

    /* All-zero DMEN is only a packed-PIO candidate, not usable evidence
     * without the explicit PIO/configuration gate. */
    set_vector(&io, 0x00u, 0x01u, 0x00u);
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.tx_sc_enabled == 0u && s.rx_sc_enabled == 0u);
    CHECK(s.sc_path_indicated == 0u && s.dmen_mode_conflict == 0u);
    CHECK(s.pio_path_indicated == 1u);
    CHECK(s.pio_fields_reliable == 0u);
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    /* Full interpretive proof is deliberately supplied below to prove that
     * single-character modes still never authorize packed RXFS/NCF/DMRX use. */
    gate.uart3_pinmux_verified = 1u;
    gate.wcn_power_verified = 1u;
    gate.uart3_pio_configuration_verified = 1u;

    set_vector(&io, 0x10u, 0x01u, 0x00u); /* TX single-character only */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.tx_sc_enabled == 1u && s.rx_sc_enabled == 0u);
    CHECK(s.sc_path_indicated == 1u && s.dmen_mode_conflict == 0u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    set_vector(&io, 0x20u, 0x01u, 0x00u); /* RX single-character only */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.tx_sc_enabled == 0u && s.rx_sc_enabled == 1u);
    CHECK(s.sc_path_indicated == 1u && s.dmen_mode_conflict == 0u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    set_vector(&io, 0x30u, 0x01u, 0x00u); /* bidirectional single-character */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.tx_sc_enabled == 1u && s.rx_sc_enabled == 1u);
    CHECK(s.sc_path_indicated == 1u && s.dmen_mode_conflict == 0u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.rxfs_pio_pack_count == 3u); /* raw field only, never reliable here */
    CHECK(s.rx_link_data == BT_B4_CLAIM_UNKNOWN);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    set_vector(&io, 0x0cu, 0x01u, 0x00u); /* BAM both directions */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.tx_bam_enabled == 1u && s.rx_bam_enabled == 1u);
    CHECK(s.sc_path_indicated == 0u && s.dmen_mode_conflict == 0u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    set_vector(&io, 0x3cu, 0x01u, 0x00u); /* BAM plus SC: contradictory */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.tx_bam_enabled == 1u && s.rx_bam_enabled == 1u);
    CHECK(s.tx_sc_enabled == 1u && s.rx_sc_enabled == 1u);
    CHECK(s.dmen_mode_conflict == 1u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    set_vector(&io, 0x11u, 0x01u, 0x00u); /* legacy DM plus SC: contradictory */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.dmen_mode_conflict == 1u);
    CHECK(s.pio_fields_reliable == 0u);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);

    set_vector(&io, 0x40u, 0x01u, 0x00u); /* unknown DMEN bit: do not infer packed */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) == BT_B4_UARTDM_OK);
    CHECK(s.dmen_unknown_bits == 1u);
    CHECK(s.pio_path_indicated == 0u && s.pio_fields_reliable == 0u);
    CHECK(s.pio_usable == BT_B4_CLAIM_UNKNOWN);
    return 0;
}

static int test_read_failure_and_sentinel_stop(void)
{
    struct fake_b4_io io;
    struct bt_b4_uartdm_ops ops = {fake_read};
    struct bt_b4_uartdm_gate gate = open_gate();
    struct bt_b4_uartdm_snapshot s;

    set_vector(&io, 0x0cu, 0x0du, 0u);
    io.fail_at = 4u; /* SR */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) ==
          BT_B4_UARTDM_ERR_READ);
    CHECK(io.calls == 4u);
    CHECK(s.read_calls == 4u && s.failed_reg == BT_B4_UARTDM_REG_SR);
    CHECK(s.attempted_mask == 0x0fu);
    CHECK(s.valid_mask == 0x07u); /* MR1/MR2/DMEN only */
    CHECK(strcmp(bt_b4_uartdm_result_name(s.result), "read-failed") == 0);

    set_vector(&io, 0x0cu, 0x0du, 0u);
    io.sentinel_at = 5u; /* ISR */
    CHECK(bt_b4_uartdm_status_probe(&ops, &io, &gate, &s) ==
          BT_B4_UARTDM_ERR_SENTINEL);
    CHECK(io.calls == 5u);
    CHECK(s.read_calls == 5u && s.failed_reg == BT_B4_UARTDM_REG_ISR);
    CHECK(s.attempted_mask == 0x1fu);
    CHECK(s.valid_mask == 0x0fu);
    CHECK(s.raw[BT_B4_UARTDM_REG_ISR] == 0xffffffffu);
    CHECK(strcmp(bt_b4_uartdm_result_name(s.result), "sentinel") == 0);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_offsets_and_forbidden_registers()) != 0) return ret;
    if ((ret = test_gate_rejects_with_zero_reads()) != 0) return ret;
    if ((ret = test_decode_with_unconfigured_pins_and_power()) != 0) return ret;
    if ((ret = test_single_char_and_mode_conflicts()) != 0) return ret;
    if ((ret = test_read_failure_and_sentinel_stop()) != 0) return ret;
    return 0;
}
