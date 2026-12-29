#pragma once
#include <stddef.h>
#include <stdint.h>

#include "uartdm_backend.h"

/* Host-side QCA in-band sleep (IBS) subset from mainline hci_qca.c:
 * one-byte SLEEP_IND(0xFE), WAKE_IND(0xFD) and WAKE_ACK(0xFC) are transported
 * as raw bytes, not H4 packets. Mainline retransmits WAKE_IND on a 100 ms
 * timer without a fixed count; this bounded host wrapper takes max_retries so
 * B1/B4 cannot spin forever. */
#define HCI_IBS_WAKE_ACK 0xFCu
#define HCI_IBS_WAKE_IND 0xFDu
#define HCI_IBS_SLEEP_IND 0xFEu
#define HCI_IBS_DEFAULT_RETRANS_MS 100u

enum hci_ibs_tx_state {
    HCI_IBS_TX_ASLEEP = 0,
    HCI_IBS_TX_WAKING,
    HCI_IBS_TX_AWAKE,
    HCI_IBS_TX_FAILED
};

enum hci_ibs_result {
    HCI_IBS_ERR_INVALID = -4,
    HCI_IBS_ERR_IO = -3,
    HCI_IBS_ERR_ACK_TIMEOUT = -2,
    HCI_IBS_ERR_STATE = -1,
    HCI_IBS_OK = 0,
    HCI_IBS_SENT = 1,
    HCI_IBS_PENDING = 2,
    HCI_IBS_RETRANSMIT = 3,
    HCI_IBS_RX_WAKE_ACK = 4,
    HCI_IBS_RX_SLEEP_IND = 5,
    HCI_IBS_RX_WAKE_IND = 6,
    HCI_IBS_STALE_ACK = 7,
    HCI_IBS_NOT_IBS = 8
};

struct hci_ibs_host {
    enum hci_ibs_tx_state tx_state;
    uint32_t retrans_ms;
    uint32_t max_retries;
    uint32_t retries;
    uint32_t deadline_ms;
    uint32_t sent_wakes;
    uint32_t sent_wake_acks;
    uint32_t sent_sleeps;
    uint32_t recv_wake_acks;
    uint32_t recv_wake_inds;
    uint32_t recv_sleep_inds;
    int rx_awake;
};

static inline void hci_ibs_init(struct hci_ibs_host *ibs,
                                uint32_t retrans_ms, uint32_t max_retries)
{
    if (!ibs)
        return;
    *ibs = (struct hci_ibs_host){0};
    ibs->tx_state = HCI_IBS_TX_ASLEEP;
    ibs->retrans_ms = retrans_ms ? retrans_ms : HCI_IBS_DEFAULT_RETRANS_MS;
    ibs->max_retries = max_retries;
    ibs->rx_awake = 1;
}

static inline int hci_ibs_write_byte(const struct uartdm_transport *uart,
                                     uint8_t byte)
{
    size_t written = 0;
    enum uartdm_result rc = uartdm_write(uart, &byte, 1u, &written);
    if (rc == UARTDM_WOULD_BLOCK && written == 0u)
        return HCI_IBS_PENDING;
    if ((rc == UARTDM_OK || rc == UARTDM_WOULD_BLOCK) && written == 1u)
        return HCI_IBS_OK;
    return HCI_IBS_ERR_IO;
}

static inline enum hci_ibs_result
hci_ibs_wake(struct hci_ibs_host *ibs, const struct uartdm_transport *uart,
             uint32_t now_ms)
{
    if (!ibs || !uartdm_valid(uart))
        return HCI_IBS_ERR_INVALID;
    if (ibs->tx_state == HCI_IBS_TX_AWAKE)
        return HCI_IBS_OK;
    if (ibs->tx_state == HCI_IBS_TX_WAKING)
        return HCI_IBS_PENDING;
    if (ibs->tx_state == HCI_IBS_TX_FAILED)
        return HCI_IBS_ERR_ACK_TIMEOUT;

    int rc = hci_ibs_write_byte(uart, HCI_IBS_WAKE_IND);
    if (rc == HCI_IBS_PENDING)
        return HCI_IBS_PENDING;
    if (rc != HCI_IBS_OK)
        return HCI_IBS_ERR_IO;
    ibs->tx_state = HCI_IBS_TX_WAKING;
    ibs->retries = 0u;
    ibs->deadline_ms = now_ms + ibs->retrans_ms;
    ibs->sent_wakes++;
    return HCI_IBS_SENT;
}

static inline enum hci_ibs_result
hci_ibs_tick(struct hci_ibs_host *ibs, const struct uartdm_transport *uart,
             uint32_t now_ms)
{
    if (!ibs || !uartdm_valid(uart))
        return HCI_IBS_ERR_INVALID;
    if (ibs->tx_state != HCI_IBS_TX_WAKING)
        return ibs->tx_state == HCI_IBS_TX_AWAKE ? HCI_IBS_OK :
               (ibs->tx_state == HCI_IBS_TX_FAILED ?
                HCI_IBS_ERR_ACK_TIMEOUT : HCI_IBS_PENDING);
    if (now_ms < ibs->deadline_ms)
        return HCI_IBS_PENDING;
    if (ibs->retries >= ibs->max_retries) {
        ibs->tx_state = HCI_IBS_TX_FAILED;
        return HCI_IBS_ERR_ACK_TIMEOUT;
    }
    int rc = hci_ibs_write_byte(uart, HCI_IBS_WAKE_IND);
    if (rc == HCI_IBS_PENDING)
        return HCI_IBS_PENDING;
    if (rc != HCI_IBS_OK) {
        ibs->tx_state = HCI_IBS_TX_FAILED;
        return HCI_IBS_ERR_IO;
    }
    ibs->retries++;
    ibs->sent_wakes++;
    ibs->deadline_ms = now_ms + ibs->retrans_ms;
    return HCI_IBS_RETRANSMIT;
}

static inline enum hci_ibs_result
hci_ibs_rx_byte(struct hci_ibs_host *ibs,
                const struct uartdm_transport *uart,
                uint8_t byte, uint32_t now_ms)
{
    (void)now_ms;
    if (!ibs || !uartdm_valid(uart))
        return HCI_IBS_ERR_INVALID;
    if (byte == HCI_IBS_WAKE_ACK) {
        if (ibs->tx_state == HCI_IBS_TX_WAKING) {
            ibs->tx_state = HCI_IBS_TX_AWAKE;
            ibs->retries = 0u;
            ibs->deadline_ms = 0u;
            ibs->recv_wake_acks++;
            return HCI_IBS_RX_WAKE_ACK;
        }
        if (ibs->tx_state == HCI_IBS_TX_AWAKE) {
            ibs->recv_wake_acks++;
            return HCI_IBS_RX_WAKE_ACK;
        }
        return HCI_IBS_STALE_ACK;
    }
    if (byte == HCI_IBS_WAKE_IND) {
        int rc = hci_ibs_write_byte(uart, HCI_IBS_WAKE_ACK);
        if (rc != HCI_IBS_OK)
            return HCI_IBS_ERR_IO;
        ibs->rx_awake = 1;
        ibs->recv_wake_inds++;
        ibs->sent_wake_acks++;
        return HCI_IBS_RX_WAKE_IND;
    }
    if (byte == HCI_IBS_SLEEP_IND) {
        ibs->rx_awake = 0;
        ibs->recv_sleep_inds++;
        return HCI_IBS_RX_SLEEP_IND;
    }
    return HCI_IBS_NOT_IBS;
}

static inline enum hci_ibs_result
hci_ibs_sleep(struct hci_ibs_host *ibs, const struct uartdm_transport *uart,
              uint32_t now_ms)
{
    (void)now_ms;
    if (!ibs || !uartdm_valid(uart))
        return HCI_IBS_ERR_INVALID;
    if (ibs->tx_state != HCI_IBS_TX_AWAKE)
        return HCI_IBS_ERR_STATE;
    int rc = hci_ibs_write_byte(uart, HCI_IBS_SLEEP_IND);
    if (rc == HCI_IBS_PENDING)
        return HCI_IBS_PENDING;
    if (rc != HCI_IBS_OK)
        return HCI_IBS_ERR_IO;
    ibs->tx_state = HCI_IBS_TX_ASLEEP;
    ibs->sent_sleeps++;
    return HCI_IBS_SENT;
}