#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* B4 UARTDM v1.4 read-only status provider for the OnePlus 5 PVT1 BLSP1 UART3.
 *
 * Provenance:
 *   - PVT1 vendor-kernel.dtb /soc/uart@c171000: compatible
 *     "qcom,msm-hsuart-v14", core_mem reg = <0x0c171000 0x200>, plus a
 *     separate bam_mem region; only core_mem is ever mapped here.
 *   - LineageOS 9932c9e3 drivers/tty/serial/msm_serial_hs_hwreg.h
 *     enum msm_hs_regs (UARTDM v1.4):
 *       MR1 0x00, MR2 0x04, DMEN 0x3c, TXFS 0x4c, RXFS 0x50,
 *       SR 0xa4, ISR 0xb4.
 *     TXFS/RXFS are explicitly marked read-only.  The other five are plain
 *     configuration/status words read by msm_serial_hs without clearing state.
 *   - LineageOS msm_serial_hs.c reads MR1/MR2/DMEN/SR/ISR/TXFS/RXFS in normal
 *     status/diagnostic paths; it never reads RF (0x140, FIFO pop) here.
 *   - SR bit definitions are from msm_serial_hs_hwreg.h:
 *       RXRDY bit0, TXRDY bit2, TXEMT bit3, OVERRUN bit4,
 *       PAR_FRAME bit5, RX_BREAK bit6.
 *   - ISR bit6 is UARTDM_ISR_CURRENT_CTS_BMSK.  msm_serial_hs.c logs this bit
 *     as "CTS Disabled" / "CTS 1: Peer is Busy"; with active-low CTS_N this
 *     means raw bit6=1 is blocked/deasserted and bit6=0 is clear-to-send.
 *     It is only an external CTS claim when pinmux/power/loopback are known.
 *   - Upstream Linux v6.12 (06090c9b622a) has the same BLSP1 UART3 at
 *     0x0c171000 under "qcom,msm-uartdm-v1.4", and OnePlus common binds it to
 *     WCN3990; cheeseburger includes that common DTS.  The compatible label
 *     therefore does not prove a different IP.  PVT1 still uses
 *     "qcom,msm-hsuart-v14" and this provider keeps the fixed 0x200 window.
 *   - U-Boot ece349ade297 serial_msm.c matches that same compatible and uses
 *     the v1.4 map here (SR 0xa4, CR 0xa8, TF 0x100, RF 0x140), setting DMEN
 *     bits4/5 for single-character TX/RX and reading/writing one byte.  That
 *     is reference for SC semantics on this IP only; it is not a PVT1
 *     Bluetooth transfer or pin/power/owner proof.
 *   - Linux v6.12 msm_serial.c defines the DMEN TX/RX SC bits but does not use
 *     them in its console/poll paths; those paths use packed NCF_TX/DMRX/RXFS.
 *     SC and packed PIO are separate and their rules must not be mixed.
 *   - DMEN bits2/3 are BAM, bits0/1 are legacy DM, and bits4/5 are SC on
 *     v1.4.  Only bits0..5 are classified.  Other bits set dmen_unknown_bits;
 *     pio_path_indicated means only "packed-PIO candidate" (all known DMEN mode
 *     bits zero), never SC or usability.  RXFS packing count is bits7..9 for
 *     packed PIO only.  No undocumented TXFS fields are decoded.
 *
 * Safety boundary: the only callback is a 32-bit read at one of the seven
 * whitelisted offsets inside [0x0c171000, 0x0c171200).  There is no write
 * callback.  The provider performs zero reads unless the B3b verified clock
 * window gate is fully satisfied.  Current pinmux/WCN power are deliberately
 * separate interpretation inputs and default to unknown. */

#define BT_B4_UARTDM_BASE 0x0c171000ULL
#define BT_B4_UARTDM_WINDOW_BYTES 0x200u

enum bt_b4_uartdm_reg {
    BT_B4_UARTDM_REG_MR1 = 0,
    BT_B4_UARTDM_REG_MR2,
    BT_B4_UARTDM_REG_DMEN,
    BT_B4_UARTDM_REG_SR,
    BT_B4_UARTDM_REG_ISR,
    BT_B4_UARTDM_REG_TXFS,
    BT_B4_UARTDM_REG_RXFS,
    BT_B4_UARTDM_REG_COUNT
};

#define BT_B4_UARTDM_OFF_MR1  0x00u
#define BT_B4_UARTDM_OFF_MR2  0x04u
#define BT_B4_UARTDM_OFF_DMEN 0x3cu
#define BT_B4_UARTDM_OFF_TXFS 0x4cu
#define BT_B4_UARTDM_OFF_RXFS 0x50u
#define BT_B4_UARTDM_OFF_SR   0xa4u
#define BT_B4_UARTDM_OFF_ISR  0xb4u

#define BT_B4_UARTDM_MR1_CTS_CTL 0x00000040u
#define BT_B4_UARTDM_MR1_RX_RDY_CTL 0x00000080u
#define BT_B4_UARTDM_MR2_LOOPBACK 0x00000080u
#define BT_B4_UARTDM_MR2_RFR_CTS_LOOP 0x00000400u
#define BT_B4_UARTDM_MR2_BITS_MASK 0x00000030u
#define BT_B4_UARTDM_MR2_EIGHT_BITS 0x00000030u
#define BT_B4_UARTDM_MR2_STOP_MASK 0x0000000cu
#define BT_B4_UARTDM_MR2_TWO_STOP 0x0000000cu
#define BT_B4_UARTDM_MR2_PARITY_MASK 0x00000003u

#define BT_B4_UARTDM_DMEN_TX_DM_EN 0x00000001u /* legacy <v1.4 */
#define BT_B4_UARTDM_DMEN_RX_DM_EN 0x00000002u /* legacy <v1.4 */
#define BT_B4_UARTDM_DMEN_TX_BAM_EN 0x00000004u
#define BT_B4_UARTDM_DMEN_RX_BAM_EN 0x00000008u
#define BT_B4_UARTDM_DMEN_TX_SC_EN 0x00000010u
#define BT_B4_UARTDM_DMEN_RX_SC_EN 0x00000020u
#define BT_B4_UARTDM_DMEN_KNOWN_MASK 0x0000003fu

#define BT_B4_UARTDM_SR_RX_RDY 0x00000001u
#define BT_B4_UARTDM_SR_TX_RDY 0x00000004u
#define BT_B4_UARTDM_SR_TX_EMPTY 0x00000008u
#define BT_B4_UARTDM_SR_OVERRUN 0x00000010u
#define BT_B4_UARTDM_SR_PAR_FRAME 0x00000020u
#define BT_B4_UARTDM_SR_RX_BREAK 0x00000040u

#define BT_B4_UARTDM_ISR_CURRENT_CTS 0x00000040u
#define BT_B4_UARTDM_RXFS_BUF_SHIFT 7u
#define BT_B4_UARTDM_RXFS_BUF_MASK 0x7u

#if defined(__cplusplus)
static_assert(BT_B4_UARTDM_BASE == 0x0c171000ULL,
              "PVT1 BLSP1 UART3 core base");
static_assert(BT_B4_UARTDM_WINDOW_BYTES == 0x200u,
              "PVT1 UART3 core window is 0x200 bytes");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(BT_B4_UARTDM_BASE == 0x0c171000ULL,
               "PVT1 BLSP1 UART3 core base");
_Static_assert(BT_B4_UARTDM_WINDOW_BYTES == 0x200u,
               "PVT1 UART3 core window is 0x200 bytes");
#endif

enum bt_b4_uartdm_result {
    BT_B4_UARTDM_OK = 0,
    BT_B4_UARTDM_ERR_ARG = -1,
    BT_B4_UARTDM_ERR_GATE = -2,
    BT_B4_UARTDM_ERR_READ = -3,
    BT_B4_UARTDM_ERR_SENTINEL = -4
};

enum bt_b4_claim {
    BT_B4_CLAIM_UNKNOWN = 0,
    BT_B4_CLAIM_NO = 1,
    BT_B4_CLAIM_YES = 2
};

struct bt_b4_uartdm_ops {
    int (*read32)(void *ctx, uint32_t offset, uint32_t *value);
};

struct bt_b4_uartdm_gate {
    uint8_t clock_window_verified;   /* required for any access */
    uint8_t shared_blsp1_ahb_ready;  /* required for any access */
    uint8_t uart3_branch_on;         /* required for any access */
    uint8_t uart3_root_on;           /* required for any access */
    uint8_t uart3_pinmux_verified;   /* interpretation only, defaults 0 */
    uint8_t wcn_power_verified;      /* interpretation only, defaults 0 */
    uint8_t uart3_pio_configuration_verified; /* interpretation only */
};

struct bt_b4_uartdm_snapshot {
    uint32_t raw[BT_B4_UARTDM_REG_COUNT];
    uint32_t valid_mask;
    uint32_t attempted_mask;
    uint32_t read_calls;
    int result;
    uint8_t failed_reg;
    const char *reason;

    uint8_t mr1_cts_flow_enabled;
    uint8_t mr1_auto_rfr_enabled;
    uint8_t mr2_loopback;
    uint8_t mr2_rfr_cts_loopback;
    uint8_t mr2_eight_bits;
    uint8_t mr2_two_stop_bits;
    uint8_t mr2_parity_mode;
    uint8_t tx_bam_enabled;
    uint8_t rx_bam_enabled;
    uint8_t tx_legacy_dm_enabled;
    uint8_t rx_legacy_dm_enabled;
    uint8_t tx_sc_enabled;
    uint8_t rx_sc_enabled;
    uint8_t sc_path_indicated;
    uint8_t dmen_mode_conflict;
    uint8_t dmen_unknown_bits;
    uint8_t pio_path_indicated; /* packed-PIO candidate, not SC */

    uint8_t controller_tx_ready;
    uint8_t controller_tx_empty;
    uint8_t controller_rx_ready;
    uint8_t sr_rx_break;
    uint8_t sr_parity_frame;
    uint8_t sr_overrun;
    uint8_t sr_error_any;

    uint8_t isr_current_cts_raw;
    uint8_t rxfs_pio_pack_count;
    uint8_t pio_fields_reliable;
    enum bt_b4_claim cts_clear_to_send; /* external claim, UNKNOWN without pins/power */
    enum bt_b4_claim rx_link_data;      /* external claim, UNKNOWN without pins/power */
    enum bt_b4_claim pio_usable;        /* packed PIO only; SC stays UNKNOWN */
};

static inline uint32_t bt_b4_uartdm_offset(unsigned reg)
{
    switch (reg) {
    case BT_B4_UARTDM_REG_MR1:  return BT_B4_UARTDM_OFF_MR1;
    case BT_B4_UARTDM_REG_MR2:  return BT_B4_UARTDM_OFF_MR2;
    case BT_B4_UARTDM_REG_DMEN: return BT_B4_UARTDM_OFF_DMEN;
    case BT_B4_UARTDM_REG_SR:   return BT_B4_UARTDM_OFF_SR;
    case BT_B4_UARTDM_REG_ISR:  return BT_B4_UARTDM_OFF_ISR;
    case BT_B4_UARTDM_REG_TXFS: return BT_B4_UARTDM_OFF_TXFS;
    case BT_B4_UARTDM_REG_RXFS: return BT_B4_UARTDM_OFF_RXFS;
    default:                     return 0xffffffffu;
    }
}

static inline const char *bt_b4_uartdm_reg_name(unsigned reg)
{
    switch (reg) {
    case BT_B4_UARTDM_REG_MR1:  return "mr1";
    case BT_B4_UARTDM_REG_MR2:  return "mr2";
    case BT_B4_UARTDM_REG_DMEN: return "dmen";
    case BT_B4_UARTDM_REG_SR:   return "sr";
    case BT_B4_UARTDM_REG_ISR:  return "isr";
    case BT_B4_UARTDM_REG_TXFS: return "txfs";
    case BT_B4_UARTDM_REG_RXFS: return "rxfs";
    default:                     return "invalid";
    }
}

static inline int bt_b4_uartdm_offset_whitelisted(uint32_t offset)
{
    for (unsigned reg = 0; reg < BT_B4_UARTDM_REG_COUNT; reg++) {
        uint32_t candidate = bt_b4_uartdm_offset(reg);
        if (candidate == offset && candidate + 4u <= BT_B4_UARTDM_WINDOW_BYTES)
            return 1;
    }
    return 0;
}

static inline int bt_b4_uartdm_address_whitelisted(uint64_t address)
{
    if (address < BT_B4_UARTDM_BASE)
        return 0;
    uint64_t delta = address - BT_B4_UARTDM_BASE;
    return delta <= 0xffffffffULL &&
           bt_b4_uartdm_offset_whitelisted((uint32_t)delta);
}

static inline const char *bt_b4_uartdm_result_name(int result)
{
    switch (result) {
    case BT_B4_UARTDM_OK: return "ok";
    case BT_B4_UARTDM_ERR_ARG: return "arg";
    case BT_B4_UARTDM_ERR_GATE: return "gate-not-verified";
    case BT_B4_UARTDM_ERR_READ: return "read-failed";
    case BT_B4_UARTDM_ERR_SENTINEL: return "sentinel";
    default: return "unknown";
    }
}

static inline const char *bt_b4_claim_name(enum bt_b4_claim claim)
{
    switch (claim) {
    case BT_B4_CLAIM_NO: return "no";
    case BT_B4_CLAIM_YES: return "yes";
    default: return "unknown";
    }
}

static inline int bt_b4_uartdm_gate_ok(const struct bt_b4_uartdm_gate *gate)
{
    return gate && gate->clock_window_verified &&
           gate->shared_blsp1_ahb_ready && gate->uart3_branch_on &&
           gate->uart3_root_on;
}

static inline void bt_b4_uartdm_decode(struct bt_b4_uartdm_snapshot *s,
                                       const struct bt_b4_uartdm_gate *gate)
{
    const uint32_t mr1 = s->raw[BT_B4_UARTDM_REG_MR1];
    const uint32_t mr2 = s->raw[BT_B4_UARTDM_REG_MR2];
    const uint32_t dmen = s->raw[BT_B4_UARTDM_REG_DMEN];
    const uint32_t sr = s->raw[BT_B4_UARTDM_REG_SR];
    const uint32_t isr = s->raw[BT_B4_UARTDM_REG_ISR];
    const uint32_t rxfs = s->raw[BT_B4_UARTDM_REG_RXFS];

    s->mr1_cts_flow_enabled = (mr1 & BT_B4_UARTDM_MR1_CTS_CTL) != 0u;
    s->mr1_auto_rfr_enabled = (mr1 & BT_B4_UARTDM_MR1_RX_RDY_CTL) != 0u;
    s->mr2_loopback = (mr2 & BT_B4_UARTDM_MR2_LOOPBACK) != 0u;
    s->mr2_rfr_cts_loopback =
        (mr2 & BT_B4_UARTDM_MR2_RFR_CTS_LOOP) != 0u;
    s->mr2_eight_bits =
        (mr2 & BT_B4_UARTDM_MR2_BITS_MASK) == BT_B4_UARTDM_MR2_EIGHT_BITS;
    s->mr2_two_stop_bits =
        (mr2 & BT_B4_UARTDM_MR2_STOP_MASK) == BT_B4_UARTDM_MR2_TWO_STOP;
    s->mr2_parity_mode = (uint8_t)(mr2 & BT_B4_UARTDM_MR2_PARITY_MASK);

    s->tx_bam_enabled = (dmen & BT_B4_UARTDM_DMEN_TX_BAM_EN) != 0u;
    s->rx_bam_enabled = (dmen & BT_B4_UARTDM_DMEN_RX_BAM_EN) != 0u;
    s->tx_legacy_dm_enabled = (dmen & BT_B4_UARTDM_DMEN_TX_DM_EN) != 0u;
    s->rx_legacy_dm_enabled = (dmen & BT_B4_UARTDM_DMEN_RX_DM_EN) != 0u;
    s->tx_sc_enabled = (dmen & BT_B4_UARTDM_DMEN_TX_SC_EN) != 0u;
    s->rx_sc_enabled = (dmen & BT_B4_UARTDM_DMEN_RX_SC_EN) != 0u;
    s->sc_path_indicated = s->tx_sc_enabled || s->rx_sc_enabled;
    s->dmen_unknown_bits = (dmen & ~BT_B4_UARTDM_DMEN_KNOWN_MASK) != 0u;
    s->dmen_mode_conflict =
        ((dmen & 0x00000003u) != 0u &&
         ((dmen & 0x0000000cu) != 0u || (dmen & 0x00000030u) != 0u)) ||
        ((dmen & 0x0000000cu) != 0u && (dmen & 0x00000030u) != 0u);
    /* A packed-PIO candidate requires all known mode bits clear.  SC bits
     * are a distinct single-character mode and never authorize the packed
     * RXFS/NCF/DMRX interpretation below. */
    s->pio_path_indicated =
        (dmen & BT_B4_UARTDM_DMEN_KNOWN_MASK) == 0u &&
        !s->dmen_unknown_bits;

    s->controller_rx_ready = (sr & BT_B4_UARTDM_SR_RX_RDY) != 0u;
    s->controller_tx_ready = (sr & BT_B4_UARTDM_SR_TX_RDY) != 0u;
    s->controller_tx_empty = (sr & BT_B4_UARTDM_SR_TX_EMPTY) != 0u;
    s->sr_overrun = (sr & BT_B4_UARTDM_SR_OVERRUN) != 0u;
    s->sr_parity_frame = (sr & BT_B4_UARTDM_SR_PAR_FRAME) != 0u;
    s->sr_rx_break = (sr & BT_B4_UARTDM_SR_RX_BREAK) != 0u;
    s->sr_error_any = s->sr_overrun || s->sr_parity_frame || s->sr_rx_break;
    s->isr_current_cts_raw =
        (isr & BT_B4_UARTDM_ISR_CURRENT_CTS) != 0u;
    s->rxfs_pio_pack_count = (uint8_t)(
        (rxfs >> BT_B4_UARTDM_RXFS_BUF_SHIFT) &
        BT_B4_UARTDM_RXFS_BUF_MASK);

    /* RXFS pack count is meaningful only for the packed FIFO/PIO candidate,
     * not for SC, BAM/legacy DM, or contradictory DMEN modes. */
    s->pio_fields_reliable = s->pio_path_indicated &&
                              gate->uart3_pinmux_verified &&
                              gate->wcn_power_verified &&
                              gate->uart3_pio_configuration_verified;

    if (!gate->uart3_pinmux_verified || !gate->wcn_power_verified ||
        s->mr2_loopback || s->mr2_rfr_cts_loopback) {
        s->cts_clear_to_send = BT_B4_CLAIM_UNKNOWN;
    } else {
        /* ISR bit6=1 is the driver's "CTS Disabled / Peer is Busy" case.
         * CTS_N is active low, so bit6=0 is clear-to-send. */
        s->cts_clear_to_send = s->isr_current_cts_raw ?
            BT_B4_CLAIM_NO : BT_B4_CLAIM_YES;
    }

    if (!gate->uart3_pinmux_verified || !gate->wcn_power_verified ||
        !s->pio_path_indicated ||
        !gate->uart3_pio_configuration_verified) {
        s->rx_link_data = BT_B4_CLAIM_UNKNOWN;
    } else {
        s->rx_link_data = s->controller_rx_ready ?
            BT_B4_CLAIM_YES : BT_B4_CLAIM_NO;
    }

    if (!s->pio_path_indicated || !gate->uart3_pinmux_verified ||
        !gate->wcn_power_verified ||
        !gate->uart3_pio_configuration_verified) {
        s->pio_usable = BT_B4_CLAIM_UNKNOWN;
    } else {
        s->pio_usable = BT_B4_CLAIM_YES;
    }
}

static inline int bt_b4_uartdm_status_probe(
    const struct bt_b4_uartdm_ops *ops, void *ctx,
    const struct bt_b4_uartdm_gate *gate,
    struct bt_b4_uartdm_snapshot *out)
{
    static const uint8_t order[BT_B4_UARTDM_REG_COUNT] = {
        BT_B4_UARTDM_REG_MR1, BT_B4_UARTDM_REG_MR2,
        BT_B4_UARTDM_REG_DMEN, BT_B4_UARTDM_REG_SR,
        BT_B4_UARTDM_REG_ISR, BT_B4_UARTDM_REG_TXFS,
        BT_B4_UARTDM_REG_RXFS
    };
    if (!out)
        return BT_B4_UARTDM_ERR_ARG;
    memset(out, 0, sizeof(*out));
    out->result = BT_B4_UARTDM_ERR_ARG;
    out->reason = "arg";
    if (!ops || !ops->read32 || !gate) {
        out->failed_reg = 0xffu;
        return out->result;
    }
    if (!bt_b4_uartdm_gate_ok(gate)) {
        out->result = BT_B4_UARTDM_ERR_GATE;
        out->reason = "gate-not-verified";
        out->failed_reg = 0xffu;
        return out->result;
    }

    for (unsigned i = 0; i < BT_B4_UARTDM_REG_COUNT; i++) {
        const unsigned reg = order[i];
        const uint32_t offset = bt_b4_uartdm_offset(reg);
        uint32_t value = 0;
        if (!bt_b4_uartdm_offset_whitelisted(offset)) {
            out->result = BT_B4_UARTDM_ERR_ARG;
            out->reason = "offset-not-whitelisted";
            out->failed_reg = (uint8_t)reg;
            return out->result;
        }
        out->attempted_mask |= 1u << reg;
        out->read_calls++;
        if (ops->read32(ctx, offset, &value) != 0) {
            out->result = BT_B4_UARTDM_ERR_READ;
            out->reason = "read-failed";
            out->failed_reg = (uint8_t)reg;
            return out->result;
        }
        out->raw[reg] = value;
        if (value == 0xffffffffu) {
            out->result = BT_B4_UARTDM_ERR_SENTINEL;
            out->reason = "sentinel";
            out->failed_reg = (uint8_t)reg;
            return out->result;
        }
        out->valid_mask |= 1u << reg;
    }

    bt_b4_uartdm_decode(out, gate);
    out->result = BT_B4_UARTDM_OK;
    out->reason = "ok";
    out->failed_reg = 0xffu;
    return out->result;
}