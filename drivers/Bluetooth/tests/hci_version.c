/* B1 host-only tests. No UARTDM MMIO, PM8998, BAM, firmware, or device is
 * touched. The UART backend is a bounded fake and all events are reference
 * byte arrays. */
#include "../hci_h4.h"
#include "../hci_ibs.h"
#include "../hci_version.h"
#include "../uartdm_backend.h"
#include "../wcn_bt_power.h"

#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

struct fake_uart {
    uint8_t tx[512];
    size_t tx_len;
    int cts;
    size_t max_write;
    unsigned flow_calls;
    unsigned flush_calls;
    int flow_enabled;
};

static int fake_cts(void *ctx)
{
    struct fake_uart *uart = (struct fake_uart *)ctx;
    return uart->cts;
}

static enum uartdm_result fake_write(void *ctx, const uint8_t *data,
                                     size_t size, size_t *written)
{
    struct fake_uart *uart = (struct fake_uart *)ctx;
    *written = 0;
    if (!uart->cts)
        return UARTDM_WOULD_BLOCK;
    size_t take = size;
    if (uart->max_write && take > uart->max_write)
        take = uart->max_write;
    if (take > sizeof(uart->tx) - uart->tx_len)
        take = sizeof(uart->tx) - uart->tx_len;
    memcpy(uart->tx + uart->tx_len, data, take);
    uart->tx_len += take;
    *written = take;
    return UARTDM_OK;
}

static enum uartdm_result fake_flow(void *ctx, int enabled)
{
    struct fake_uart *uart = (struct fake_uart *)ctx;
    uart->flow_calls++;
    uart->flow_enabled = enabled;
    return UARTDM_OK;
}

static enum uartdm_result fake_flush(void *ctx)
{
    struct fake_uart *uart = (struct fake_uart *)ctx;
    uart->flush_calls++;
    return UARTDM_OK;
}

static const struct uartdm_ops fake_ops = {
    .cts_asserted = fake_cts,
    .write = fake_write,
    .set_flow_control = fake_flow,
    .flush_tx = fake_flush
};

static void fake_init(struct fake_uart *uart, int cts)
{
    memset(uart, 0, sizeof(*uart));
    uart->cts = cts;
}

static struct uartdm_transport fake_transport(struct fake_uart *uart)
{
    struct uartdm_transport transport = {&fake_ops, uart};
    return transport;
}

/* Independent HCI reference bytes:
 * Read Local Version command: opcode 0x1001, no parameters.
 * Command Complete: num_cmd=1, opcode 0x1001, status=0,
 * hci_ver=0x09, hci_rev=0x1234, lmp_ver=0x09,
 * manufacturer=0x001d (Qualcomm), lmp_subver=0x5678. */
static const uint8_t reference_command[] = {0x01, 0x01, 0x10, 0x00};
static const uint8_t reference_event[] = {
    0x04, 0x0e, 0x0c, 0x01, 0x01, 0x10, 0x00,
    0x09, 0x34, 0x12, 0x09, 0x1d, 0x00, 0x78, 0x56
};
static const uint8_t reference_async_event[] = {0x04, 0x10, 0x01, 0x00};
static const uint8_t reference_wrong_opcode_event[] = {
    0x04, 0x0e, 0x0c, 0x01, 0x02, 0x10, 0x00,
    0x09, 0x34, 0x12, 0x09, 0x1d, 0x00, 0x78, 0x56
};

static int test_h4_framing(void)
{
    struct hci_h4_parser parser;
    uint8_t stream[64];
    const uint8_t *packet = NULL;
    size_t packet_len = 0, used = 0, packets = 0;
    enum hci_h4_result rc;

    hci_h4_reset(&parser);
    memcpy(stream + used, reference_async_event, sizeof(reference_async_event));
    used += sizeof(reference_async_event);
    memcpy(stream + used, reference_event, sizeof(reference_event));
    used += sizeof(reference_event);
    for (size_t i = 0; i < used; i++) {
        rc = hci_h4_feed_byte(&parser, stream[i], &packet, &packet_len);
        if (rc == HCI_H4_PACKET) {
            if (packets == 0u)
                CHECK(packet_len == sizeof(reference_async_event) &&
                      memcmp(packet, reference_async_event, packet_len) == 0);
            else
                CHECK(packet_len == sizeof(reference_event) &&
                      memcmp(packet, reference_event, packet_len) == 0);
            packets++;
        } else {
            CHECK(rc == HCI_H4_NEED_MORE);
        }
    }
    CHECK(packets == 2u);

    hci_h4_reset(&parser);
    for (size_t i = 0; i < sizeof(reference_command); i++) {
        rc = hci_h4_feed_byte(&parser, reference_command[i], &packet, &packet_len);
        CHECK(rc == (i + 1u == sizeof(reference_command) ?
                     HCI_H4_PACKET : HCI_H4_NEED_MORE));
    }
    CHECK(packet_len == sizeof(reference_command) &&
          memcmp(packet, reference_command, packet_len) == 0);

    /* Zero-length event completes immediately after its 3-byte header. */
    hci_h4_reset(&parser);
    rc = hci_h4_feed_byte(&parser, 0x04, &packet, &packet_len);
    CHECK(rc == HCI_H4_NEED_MORE);
    rc = hci_h4_feed_byte(&parser, 0x0e, &packet, &packet_len);
    CHECK(rc == HCI_H4_NEED_MORE);
    rc = hci_h4_feed_byte(&parser, 0x00, &packet, &packet_len);
    CHECK(rc == HCI_H4_PACKET && packet_len == 3u);

    /* ACL length 0xffff exceeds the bounded parser and stays failed until reset. */
    hci_h4_reset(&parser);
    for (size_t i = 0; i < 5; i++) {
        const uint8_t header[5] = {0x02, 0x01, 0x00, 0xff, 0xff};
        rc = hci_h4_feed_byte(&parser, header[i], &packet, &packet_len);
        if (i + 1u == 5u)
            CHECK(rc == HCI_H4_ERR_TOO_LARGE);
        else
            CHECK(rc == HCI_H4_NEED_MORE);
    }
    rc = hci_h4_feed_byte(&parser, 0x04, &packet, &packet_len);
    CHECK(rc == HCI_H4_ERR_TOO_LARGE);
    hci_h4_reset(&parser);
    rc = hci_h4_feed_byte(&parser, 0x06, &packet, &packet_len);
    CHECK(rc == HCI_H4_ERR_INVALID_TYPE);
    return 0;
}

static int test_read_local_version(void)
{
    struct fake_uart uart;
    struct uartdm_transport transport;
    struct hci_version_request request;
    int rc;

    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    rc = hci_version_request_start(&request, &transport, 7u, 0u, 100u, 500u);
    CHECK(rc == HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(uart.tx_len == sizeof(reference_command) &&
          memcmp(uart.tx, reference_command, uart.tx_len) == 0);

    /* A different opcode must not complete 0x1001. */
    rc = hci_version_request_rx(&request, 7u,
                                reference_wrong_opcode_event,
                                sizeof(reference_wrong_opcode_event), 10u);
    CHECK(rc == HCI_VERSION_WRONG_OPCODE);
    CHECK(request.wrong_opcode_events == 1u &&
          request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);

    /* An asynchronous event can share a read buffer with the first part of the
       event that later completes the request. */
    uint8_t mixed[sizeof(reference_async_event) + 3u];
    memcpy(mixed, reference_async_event, sizeof(reference_async_event));
    memcpy(mixed + sizeof(reference_async_event), reference_event, 3u);
    rc = hci_version_request_rx(&request, 7u, mixed, sizeof(mixed), 20u);
    CHECK(rc == HCI_VERSION_ASYNC_EVENT);
    CHECK(request.async_events == 1u &&
          request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);

    /* Remaining bytes arrive one at a time across the event payload. */
    for (size_t i = 3; i < sizeof(reference_event); i++) {
        rc = hci_version_request_rx(&request, 7u, reference_event + i, 1u, 30u);
        if (i + 1u == sizeof(reference_event))
            CHECK(rc == HCI_VERSION_COMPLETE);
        else
            CHECK(rc == HCI_VERSION_NEED_MORE);
    }
    CHECK(request.phase == HCI_VERSION_PHASE_COMPLETE);
    CHECK(request.info.status == 0u && request.info.hci_version == 0x09u);
    CHECK(request.info.hci_revision == 0x1234u &&
          request.info.lmp_version == 0x09u);
    CHECK(request.info.manufacturer == 0x001du &&
          request.info.lmp_subversion == 0x5678u);

    struct hci_version_policy policy = {0x001du, 0x08u, 0x08u};
    CHECK(hci_version_is_supported(&request.info, &policy) == 1);
    struct hci_version_info unknown = request.info;
    unknown.manufacturer = 0xffffu;
    unknown.hci_version = 0u;
    unknown.lmp_version = 0u;
    CHECK(hci_version_is_supported(&unknown, &policy) == 0);
    return 0;
}

static int test_cts_and_response_timeout(void)
{
    struct fake_uart uart;
    struct uartdm_transport transport;
    struct hci_version_request request;
    int rc;

    fake_init(&uart, 0);
    transport = fake_transport(&uart);
    rc = hci_version_request_start(&request, &transport, 1u, 0u, 100u, 50u);
    CHECK(rc == HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 99u) == HCI_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_CTS && uart.tx_len == 0u);
    CHECK(hci_version_request_poll(&request, 100u) ==
          HCI_VERSION_ERR_CTS_TIMEOUT);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED);

    fake_init(&uart, 1);
    uart.max_write = 2u;
    transport = fake_transport(&uart);
    rc = hci_version_request_start(&request, &transport, 2u, 0u, 100u, 50u);
    CHECK(rc == HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_CTS && uart.tx_len == 2u);
    CHECK(hci_version_request_poll(&request, 1u) == HCI_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
          uart.tx_len == sizeof(reference_command));
    CHECK(hci_version_request_poll(&request, 51u) ==
          HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED);

    CHECK(uartdm_set_flow_control(&transport, 1) == UARTDM_OK);
    CHECK(uartdm_flush_tx(&transport) == UARTDM_OK);
    CHECK(uart.flow_calls == 1u && uart.flush_calls == 1u);
    return 0;
}

static int test_disconnect_stale_callback(void)
{
    struct fake_uart uart;
    struct uartdm_transport transport;
    struct hci_version_request request;
    uint32_t new_generation;

    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 10u, 0u, 100u, 500u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_disconnect(&request) ==
          HCI_VERSION_ERR_DISCONNECTED);
    new_generation = request.generation;
    CHECK(new_generation == 11u);

    uart.tx_len = 0u;
    CHECK(hci_version_request_start(&request, &transport, new_generation,
                                    100u, 100u, 500u) == HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 100u) == HCI_VERSION_NEED_MORE);
    CHECK(uart.tx_len == sizeof(reference_command));

    /* A callback carrying the previous link generation is discarded. */
    CHECK(hci_version_request_rx(&request, 10u, reference_event,
                                 sizeof(reference_event), 110u) ==
          HCI_VERSION_ERR_STALE_CALLBACK);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(hci_version_request_rx(&request, new_generation, reference_event,
                                 sizeof(reference_event), 120u) ==
          HCI_VERSION_COMPLETE);
    CHECK(request.phase == HCI_VERSION_PHASE_COMPLETE);
    return 0;
}

static int test_ibs_lost_ack(void)
{
    struct fake_uart uart;
    struct uartdm_transport transport;
    struct hci_ibs_host ibs;

    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    hci_ibs_init(&ibs, 100u, 2u);
    CHECK(hci_ibs_wake(&ibs, &transport, 0u) == HCI_IBS_SENT);
    CHECK(uart.tx_len == 1u && uart.tx[0] == HCI_IBS_WAKE_IND);
    CHECK(hci_ibs_tick(&ibs, &transport, 99u) == HCI_IBS_PENDING);
    CHECK(hci_ibs_tick(&ibs, &transport, 100u) == HCI_IBS_RETRANSMIT);
    CHECK(uart.tx_len == 2u && uart.tx[1] == HCI_IBS_WAKE_IND);
    CHECK(hci_ibs_rx_byte(&ibs, &transport, HCI_IBS_WAKE_ACK, 150u) ==
          HCI_IBS_RX_WAKE_ACK);
    CHECK(ibs.tx_state == HCI_IBS_TX_AWAKE && ibs.retries == 0u);
    CHECK(hci_ibs_sleep(&ibs, &transport, 160u) == HCI_IBS_SENT);
    CHECK(uart.tx[2] == HCI_IBS_SLEEP_IND && ibs.tx_state == HCI_IBS_TX_ASLEEP);

    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    hci_ibs_init(&ibs, 100u, 2u);
    CHECK(hci_ibs_wake(&ibs, &transport, 0u) == HCI_IBS_SENT);
    CHECK(hci_ibs_tick(&ibs, &transport, 100u) == HCI_IBS_RETRANSMIT);
    CHECK(hci_ibs_tick(&ibs, &transport, 200u) == HCI_IBS_RETRANSMIT);
    CHECK(hci_ibs_tick(&ibs, &transport, 300u) == HCI_IBS_ERR_ACK_TIMEOUT);
    CHECK(ibs.tx_state == HCI_IBS_TX_FAILED && uart.tx_len == 3u);
    CHECK(hci_ibs_tick(&ibs, &transport, 400u) == HCI_IBS_ERR_ACK_TIMEOUT);
    CHECK(uart.tx_len == 3u);

    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    hci_ibs_init(&ibs, 100u, 2u);
    CHECK(hci_ibs_rx_byte(&ibs, &transport, HCI_IBS_WAKE_IND, 0u) ==
          HCI_IBS_RX_WAKE_IND);
    CHECK(uart.tx_len == 1u && uart.tx[0] == HCI_IBS_WAKE_ACK &&
          ibs.rx_awake == 1);
    CHECK(hci_ibs_rx_byte(&ibs, &transport, HCI_IBS_SLEEP_IND, 1u) ==
          HCI_IBS_RX_SLEEP_IND);
    CHECK(ibs.rx_awake == 0);
    return 0;
}

struct fake_power {
    int on;
    unsigned on_calls;
    unsigned off_calls;
};

static int fake_set_power(void *ctx, int on)
{
    struct fake_power *power = (struct fake_power *)ctx;
    power->on = on;
    if (on)
        power->on_calls++;
    else
        power->off_calls++;
    return 0;
}

static int test_shared_power_votes(void)
{
    struct fake_power power = {0};
    struct wcn_power_gate gate;
    wcn_power_gate_init(&gate, fake_set_power, &power);

    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == 0);
    CHECK(gate.powered == 1 && power.on_calls == 1u);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == 0);
    CHECK(power.on_calls == 1u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) == 0);
    CHECK(gate.powered == 1 && power.off_calls == 0u);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == 0);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == 0);
    CHECK(gate.powered == 1 && power.off_calls == 0u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) == 0);
    CHECK(gate.powered == 0 && power.off_calls == 1u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) != 0);
    CHECK(power.off_calls == 1u);
    return 0;
}

struct fake_resources {
    int active[WCN_BT_RESOURCE_COUNT];
    unsigned release_order[WCN_BT_RESOURCE_COUNT];
    size_t release_count;
    int fail_step;
    int fail_release;
};

static int ledger_acquire(void *ctx, unsigned step)
{
    struct fake_resources *ledger = (struct fake_resources *)ctx;
    if ((int)step == ledger->fail_step)
        return -7;
    if (ledger->active[step])
        return -8;
    ledger->active[step] = 1;
    return 0;
}

static int ledger_release(void *ctx, unsigned step)
{
    struct fake_resources *ledger = (struct fake_resources *)ctx;
    if (!ledger->active[step])
        return -8;
    ledger->active[step] = 0;
    ledger->release_order[ledger->release_count++] = step;
    return (int)step == ledger->fail_release ? -9 : 0;
}

struct combined_release {
    struct wcn_power_gate *gate;
    struct fake_resources *ledger;
};

static int combined_bt_release(void *ctx, unsigned resource)
{
    struct combined_release *release = (struct combined_release *)ctx;
    if (resource == 0u)
        return wcn_power_release(release->gate, WCN_BT_OWNER_BT);
    return ledger_release(release->ledger, resource);
}
static int test_resource_reverse_rollback(void)
{
    for (int fail_step = 0; fail_step <= (int)WCN_BT_RESOURCE_COUNT; fail_step++) {
        struct fake_resources ledger = {0};
        struct wcn_bt_resources resources;
        ledger.fail_step = fail_step;
        ledger.fail_release = -1;
        wcn_bt_resources_init(&resources);

        int failed = 0;
        for (unsigned step = 0; step < WCN_BT_RESOURCE_COUNT; step++) {
            if (ledger_acquire(&ledger, step) != 0) {
                failed = 1;
                break;
            }
            CHECK(wcn_bt_resource_acquire(&resources, step) == 0);
        }
        int rollback = wcn_bt_resources_release_all(
            &resources, ledger_release, &ledger);
        CHECK(resources.count == 0u);
        (void)failed;
        CHECK(rollback == 0);
        size_t expected = (fail_step == (int)WCN_BT_RESOURCE_COUNT) ?
                          WCN_BT_RESOURCE_COUNT : (size_t)fail_step;
        CHECK(ledger.release_count == expected);
        for (size_t i = 0; i < expected; i++) {
            CHECK(ledger.release_order[i] == (unsigned)(expected - i - 1u));
            CHECK(ledger.active[ledger.release_order[i]] == 0);
        }
    }

    /* Release errors are reported but do not leave newer resources behind. */
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    ledger.fail_step = -1;
    ledger.fail_release = 3;
    wcn_bt_resources_init(&resources);
    for (unsigned step = 0; step < WCN_BT_RESOURCE_COUNT; step++) {
        CHECK(ledger_acquire(&ledger, step) == 0);
        CHECK(wcn_bt_resource_acquire(&resources, step) == 0);
    }
    CHECK(wcn_bt_resources_release_all(&resources, ledger_release, &ledger) == -9);
    CHECK(ledger.release_count == WCN_BT_RESOURCE_COUNT);
    CHECK(ledger.release_order[0] == 5u && ledger.release_order[5] == 0u);
    for (unsigned step = 0; step < WCN_BT_RESOURCE_COUNT; step++)
        CHECK(ledger.active[step] == 0);

    /* A failed BT bring-up releases its power vote last; Wi-Fi's vote keeps
       the shared WCN power rail on. */
    struct fake_power power = {0};
    struct wcn_power_gate gate;
    wcn_power_gate_init(&gate, fake_set_power, &power);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == 0);
    ledger = (struct fake_resources){0};
    ledger.fail_step = -1;
    ledger.fail_release = -1;
    wcn_bt_resources_init(&resources);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == 0);
    CHECK(wcn_bt_resource_acquire(&resources, 0u) == 0);
    CHECK(ledger_acquire(&ledger, 1u) == 0);
    CHECK(wcn_bt_resource_acquire(&resources, 1u) == 0);
    struct combined_release combined = {&gate, &ledger};
    CHECK(wcn_bt_resources_release_all(&resources, combined_bt_release,
                                       &combined) == 0);
    CHECK(ledger.release_order[0] == 1u);
    CHECK(gate.powered == 1 && power.off_calls == 0u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == 0);
    CHECK(gate.powered == 0 && power.off_calls == 1u);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_h4_framing()) != 0) return ret;
    if ((ret = test_read_local_version()) != 0) return ret;
    if ((ret = test_cts_and_response_timeout()) != 0) return ret;
    if ((ret = test_disconnect_stale_callback()) != 0) return ret;
    if ((ret = test_ibs_lost_ack()) != 0) return ret;
    if ((ret = test_shared_power_votes()) != 0) return ret;
    if ((ret = test_resource_reverse_rollback()) != 0) return ret;
    return 0;
}