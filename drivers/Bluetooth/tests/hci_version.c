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
    unsigned write_calls;
    int flow_enabled;
    int write_zero;
    int write_overreport;
    int block_after_write;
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
    uart->write_calls++;
    *written = 0;
    if (!uart->cts)
        return UARTDM_WOULD_BLOCK;
    if (uart->write_zero)
        return UARTDM_OK;
    if (uart->write_overreport) {
        *written = size + 1u;
        return UARTDM_OK;
    }
    size_t take = size;
    if (uart->max_write && take > uart->max_write)
        take = uart->max_write;
    if (take > sizeof(uart->tx) - uart->tx_len)
        take = sizeof(uart->tx) - uart->tx_len;
    memcpy(uart->tx + uart->tx_len, data, take);
    uart->tx_len += take;
    *written = take;
    if (uart->block_after_write)
        return UARTDM_WOULD_BLOCK;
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

static int prepare_response_request(struct hci_version_request *request,
                                    struct fake_uart *uart,
                                    struct uartdm_transport *transport,
                                    uint32_t generation, uint32_t start_ms,
                                    uint32_t response_timeout_ms)
{
    fake_init(uart, 1);
    *transport = fake_transport(uart);
    CHECK(hci_version_request_start(request, transport, generation, start_ms,
                                    100u, response_timeout_ms) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(request, start_ms) ==
          HCI_VERSION_NEED_MORE);
    CHECK(request->phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    return 0;
}

static int test_rx_consumed_deadline_suffix_and_generation(void)
{
    struct fake_uart uart;
    struct uartdm_transport transport;
    struct hci_version_request request;
    struct hci_h4_parser parser;
    const uint8_t tail_partial[2] = {0x04, 0x0e};
    uint8_t stream[4u + sizeof(reference_wrong_opcode_event) +
                  sizeof(reference_event) + sizeof(reference_async_event) +
                  sizeof(tail_partial)];
    size_t used = 0;
    size_t consumed = 0;
    size_t packets = 0;

    /* Direct RX before, at and after the response deadline. */
    CHECK(prepare_response_request(&request, &uart, &transport, 41u, 0u, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 41u, reference_event, sizeof(reference_event), 49u,
              &consumed) == HCI_VERSION_COMPLETE);
    CHECK(consumed == sizeof(reference_event) &&
          request.phase == HCI_VERSION_PHASE_COMPLETE);

    CHECK(prepare_response_request(&request, &uart, &transport, 42u, 0u, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 42u, reference_event, sizeof(reference_event), 50u,
              &consumed) == HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_FAILED &&
          request.info.hci_version == 0u);

    CHECK(prepare_response_request(&request, &uart, &transport, 43u, 0u, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 43u, reference_event, sizeof(reference_event), 51u,
              &consumed) == HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_FAILED &&
          request.info.hci_version == 0u);

    /* uint32 wrap: before, exact and after the deadline. */
    const uint32_t wrap_start = 0xfffffff0u;
    CHECK(prepare_response_request(&request, &uart, &transport, 44u,
                                   wrap_start, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 44u, reference_event, sizeof(reference_event),
              wrap_start + 49u, &consumed) == HCI_VERSION_COMPLETE);
    CHECK(consumed == sizeof(reference_event));

    CHECK(prepare_response_request(&request, &uart, &transport, 45u,
                                   wrap_start, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 45u, reference_event, sizeof(reference_event),
              wrap_start + 50u, &consumed) ==
          HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_FAILED);

    CHECK(prepare_response_request(&request, &uart, &transport, 46u,
                                   wrap_start, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 46u, reference_event, sizeof(reference_event),
              wrap_start + 51u, &consumed) ==
          HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_FAILED);

    /* A fragmented frame whose last byte arrives at the deadline must time
     * out with consumed=0 and cannot publish version fields. */
    CHECK(prepare_response_request(&request, &uart, &transport, 47u, 0u, 50u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 47u, reference_event, sizeof(reference_event) - 1u,
              10u, &consumed) == HCI_VERSION_NEED_MORE);
    CHECK(consumed == sizeof(reference_event) - 1u &&
          request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 47u, reference_event + sizeof(reference_event) - 1u,
              1u, 50u, &consumed) == HCI_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_FAILED &&
          request.info.hci_version == 0u);

    /* Stale callback and disconnect cannot alter or complete a new request. */
    CHECK(prepare_response_request(&request, &uart, &transport, 48u, 0u, 100u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 47u, reference_event, sizeof(reference_event), 1u,
              &consumed) == HCI_VERSION_ERR_STALE_CALLBACK);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
          request.info.hci_version == 0u);
    CHECK(hci_version_request_disconnect(&request) ==
          HCI_VERSION_ERR_DISCONNECTED);
    CHECK(request.generation == 49u);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 48u, reference_event, sizeof(reference_event), 2u,
              &consumed) == HCI_VERSION_ERR_STALE_CALLBACK);
    CHECK(consumed == 0u);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 49u, reference_event, sizeof(reference_event), 2u,
              &consumed) == HCI_VERSION_ERR_DISCONNECTED);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_FAILED);

    CHECK(prepare_response_request(&request, &uart, &transport, 49u, 5u, 100u) == 0);
    consumed = 99u;
    CHECK(hci_version_request_rx_consumed(
              &request, 48u, reference_event, sizeof(reference_event), 6u,
              &consumed) == HCI_VERSION_ERR_STALE_CALLBACK);
    CHECK(consumed == 0u && request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(hci_version_request_rx_consumed(
              &request, 49u, reference_event, sizeof(reference_event), 7u,
              &consumed) == HCI_VERSION_COMPLETE);
    CHECK(consumed == sizeof(reference_event) &&
          request.phase == HCI_VERSION_PHASE_COMPLETE);

    /* Async event and wrong-opcode response before the valid response are
     * consumed, but completion stops exactly at the valid event's last byte. */
    memcpy(stream + used, reference_async_event, sizeof(reference_async_event));
    used += sizeof(reference_async_event);
    memcpy(stream + used, reference_wrong_opcode_event,
           sizeof(reference_wrong_opcode_event));
    used += sizeof(reference_wrong_opcode_event);
    memcpy(stream + used, reference_event, sizeof(reference_event));
    used += sizeof(reference_event);
    const size_t expected_consumed = used;
    memcpy(stream + used, reference_async_event, sizeof(reference_async_event));
    used += sizeof(reference_async_event);
    memcpy(stream + used, tail_partial, sizeof(tail_partial));
    used += sizeof(tail_partial);

    CHECK(prepare_response_request(&request, &uart, &transport, 50u, 0u, 1000u) == 0);
    consumed = 0u;
    CHECK(hci_version_request_rx_consumed(
              &request, 50u, stream, used, 10u, &consumed) ==
          HCI_VERSION_COMPLETE);
    CHECK(consumed == expected_consumed &&
          request.async_events == 1u && request.wrong_opcode_events == 1u &&
          request.phase == HCI_VERSION_PHASE_COMPLETE);
    CHECK(request.info.hci_version == 0x09u &&
          request.info.manufacturer == 0x001du);

    /* The untouched tail is valid for a normal H4 receiver: one complete
     * async event followed by a partial next frame. */
    hci_h4_reset(&parser);
    for (size_t i = consumed; i < used; i++) {
        const uint8_t *packet = NULL;
        size_t packet_len = 0;
        enum hci_h4_result h4 = hci_h4_feed_byte(
            &parser, stream[i], &packet, &packet_len);
        if (h4 == HCI_H4_PACKET) {
            CHECK(packet_len == sizeof(reference_async_event) &&
                  memcmp(packet, reference_async_event, packet_len) == 0);
            packets++;
        } else {
            CHECK(h4 == HCI_H4_NEED_MORE);
        }
    }
    CHECK(packets == 1u);

    /* The legacy no-count API must fail closed rather than silently discard a
     * complete trailing frame. */
    uint8_t trailing[sizeof(reference_event) + sizeof(reference_async_event)];
    memcpy(trailing, reference_event, sizeof(reference_event));
    memcpy(trailing + sizeof(reference_event), reference_async_event,
           sizeof(reference_async_event));
    CHECK(prepare_response_request(&request, &uart, &transport, 51u, 0u, 100u) == 0);
    CHECK(hci_version_request_rx(&request, 51u, trailing, sizeof(trailing), 10u) ==
          HCI_VERSION_ERR_STATE);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED);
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

static int test_uartdm_contract_and_standard_version_boundaries(void)
{
    struct fake_uart uart;
    struct uartdm_transport transport;
    struct hci_version_request request;
    struct hci_ibs_host ibs;

    /* Only exact CTS values may permit a write. */
    fake_init(&uart, -1);
    transport = fake_transport(&uart);
    CHECK(uartdm_cts_asserted(&transport) == 0);
    fake_init(&uart, 2);
    transport = fake_transport(&uart);
    CHECK(uartdm_cts_asserted(&transport) == 0);
    fake_init(&uart, 7);
    transport = fake_transport(&uart);
    CHECK(uartdm_cts_asserted(&transport) == 0);
    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    CHECK(uartdm_cts_asserted(&transport) == 1);

    /* Deadline is checked before CTS or write: asserted CTS at the deadline
     * must not emit the command. */
    fake_init(&uart, 1);
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 20u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 50u) ==
          HCI_VERSION_ERR_CTS_TIMEOUT);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED &&
          uart.write_calls == 0u && uart.tx_len == 0u);

    /* CTS callback error, disconnected and invalid over-report are distinct. */
    fake_init(&uart, -1);
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 21u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_ERR_UART);
    CHECK(uart.write_calls == 0u);

    fake_init(&uart, 2);
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 22u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) ==
          HCI_VERSION_ERR_DISCONNECTED);
    CHECK(request.generation == 23u && request.phase == HCI_VERSION_PHASE_FAILED);
    CHECK(uart.write_calls == 0u);

    fake_init(&uart, 7);
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 24u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_ERR_UART);
    CHECK(uart.write_calls == 0u);

    /* Over-reported or zero-progress OK results fail instead of corrupting
     * tx_off or spinning forever. */
    fake_init(&uart, 1);
    uart.write_overreport = 1;
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 25u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_ERR_UART);
    CHECK(request.tx_off == 0u && request.phase == HCI_VERSION_PHASE_FAILED);

    fake_init(&uart, 1);
    uart.write_zero = 1;
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 26u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_ERR_UART);
    CHECK(request.tx_off == 0u && request.phase == HCI_VERSION_PHASE_FAILED);

    /* Standard HCI also consumes accepted bytes reported with WOULD_BLOCK. */
    fake_init(&uart, 1);
    uart.max_write = 2u;
    uart.block_after_write = 1;
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 28u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    CHECK(hci_version_request_poll(&request, 0u) == HCI_VERSION_NEED_MORE);
    CHECK(request.tx_off == 2u && uart.tx_len == 2u);
    CHECK(hci_version_request_poll(&request, 1u) == HCI_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
          request.tx_off == sizeof(reference_command) &&
          uart.tx_len == sizeof(reference_command));
    CHECK(memcmp(uart.tx, reference_command, sizeof(reference_command)) == 0);

    /* A one-byte IBS write that reports WOULD_BLOCK after accepting the byte
     * must not remain pending and duplicate it on a later call. */
    fake_init(&uart, 1);
    uart.block_after_write = 1;
    transport = fake_transport(&uart);
    hci_ibs_init(&ibs, 100u, 2u);
    CHECK(hci_ibs_wake(&ibs, &transport, 0u) == HCI_IBS_SENT);
    CHECK(uart.tx_len == 1u && uart.tx[0] == HCI_IBS_WAKE_IND);
    CHECK(ibs.tx_state == HCI_IBS_TX_WAKING && ibs.sent_wakes == 1u);
    CHECK(hci_ibs_wake(&ibs, &transport, 1u) == HCI_IBS_PENDING);
    CHECK(uart.tx_len == 1u && uart.write_calls == 1u);

    /* Standard HCI short writes remain legal and continue byte-exact. */
    fake_init(&uart, 1);
    uart.max_write = 1u;
    transport = fake_transport(&uart);
    CHECK(hci_version_request_start(&request, &transport, 27u, 0u, 50u, 100u) ==
          HCI_VERSION_NEED_MORE);
    for (uint32_t i = 0; i < sizeof(reference_command); i++) {
        CHECK(hci_version_request_poll(&request, i) == HCI_VERSION_NEED_MORE);
        CHECK(request.tx_off == (size_t)i + 1u);
    }
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(uart.tx_len == sizeof(reference_command) &&
          memcmp(uart.tx, reference_command, sizeof(reference_command)) == 0);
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
    int on_rc;
    int off_rc;
};

static int fake_set_power(void *ctx, int on)
{
    struct fake_power *power = (struct fake_power *)ctx;
    if (on) {
        power->on_calls++;
        if (power->on_rc == WCN_POWER_CALL_OK)
            power->on = 1;
        return power->on_rc;
    }
    power->off_calls++;
    if (power->off_rc == WCN_POWER_CALL_OK)
        power->on = 0;
    return power->off_rc;
}

static void fake_power_init(struct fake_power *power)
{
    memset(power, 0, sizeof(*power));
    power->on_rc = WCN_POWER_CALL_OK;
    power->off_rc = WCN_POWER_CALL_OK;
}

static int test_shared_power_votes(void)
{
    struct fake_power power;
    struct wcn_power_gate gate;
    fake_power_init(&power);
    wcn_power_gate_init(&gate, fake_set_power, &power);

    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(gate.state == WCN_POWER_STATE_ON && gate.powered == 1);
    CHECK(power.on_calls == 1u);
    /* Duplicate acquisition of the same owner is refused. */
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_DUPLICATE);
    CHECK(power.on_calls == 1u && gate.holders == 1u);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    CHECK(power.on_calls == 1u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    CHECK(gate.powered == 1 && power.off_calls == 0u);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(gate.powered == 1 && power.off_calls == 0u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    CHECK(gate.state == WCN_POWER_STATE_OFF && gate.powered == 0);
    CHECK(power.off_calls == 1u);
    /* Releasing an already released owner changes nothing. */
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) == WCN_POWER_ERR_NOT_HELD);
    CHECK(power.off_calls == 1u && gate.holders == 0u);
    return 0;
}

static int test_last_vote_release_failure_keeps_ticket(void)
{
    struct fake_power power;
    struct wcn_power_gate gate;
    fake_power_init(&power);
    wcn_power_gate_init(&gate, fake_set_power, &power);

    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(power.on == 1 && gate.holders == 1u);

    /* Definite failure of the last set_power(0): the ticket must stay held so
       the caller can retry instead of leaking an unowned enabled rail. */
    power.off_rc = WCN_POWER_CALL_FAILED;
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_OFF_FAILED);
    CHECK(gate.holders == 1u);
    CHECK(gate.state == WCN_POWER_STATE_ON && gate.powered == 1);
    CHECK(power.off_calls == 1u && power.on == 1);
    /* Still held, so a duplicate acquire is refused and nothing new is
       switched on. */
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_DUPLICATE);
    CHECK(power.on_calls == 1u);

    power.off_rc = WCN_POWER_CALL_OK;
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(gate.holders == 0u && gate.state == WCN_POWER_STATE_OFF &&
          gate.powered == 0 && power.off_calls == 2u && power.on == 0);

    /* A new lifecycle can acquire again after the ticket is cleared. */
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    CHECK(power.on_calls == 2u && gate.state == WCN_POWER_STATE_ON);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    CHECK(power.off_calls == 3u && gate.state == WCN_POWER_STATE_OFF);
    return 0;
}

static int test_lost_ack_release_and_recovery(void)
{
    struct fake_power power;
    struct wcn_power_gate gate;
    fake_power_init(&power);
    wcn_power_gate_init(&gate, fake_set_power, &power);

    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    power.off_rc = WCN_POWER_CALL_UNKNOWN;
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_OFF_UNKNOWN);
    /* The ticket and the unknown state are both kept: no silent drop, no new
       holder on an unresolved rail, and no claim that the rail is off. */
    CHECK(gate.holders == 1u && gate.state == WCN_POWER_STATE_UNKNOWN &&
          gate.powered == 0);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == WCN_POWER_ERR_STATE_UNKNOWN);
    CHECK(gate.holders == 1u && power.on_calls == 1u && power.off_calls == 1u);

    /* Shared rail (default): UNKNOWN is not permission to send another off
       request.  The ticket stays held and no hardware call is made. */
    CHECK(gate.allow_off_recovery == 0u);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) ==
          WCN_POWER_ERR_UNKNOWN_RECOVERY);
    CHECK(power.off_calls == 1u && gate.holders == 1u &&
          gate.state == WCN_POWER_STATE_UNKNOWN);

    /* Only after board review proves exclusive ownership may a retry drive
       the rail off again to resolve the unknown state. */
    wcn_power_gate_allow_off_recovery(&gate, 1);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_OFF_UNKNOWN);
    CHECK(power.off_calls == 2u && gate.state == WCN_POWER_STATE_UNKNOWN &&
          gate.holders == 1u);

    /* An acknowledged off clears the ticket and restores a known state. */
    power.off_rc = WCN_POWER_CALL_OK;
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(gate.holders == 0u && gate.state == WCN_POWER_STATE_OFF &&
          gate.powered == 0 && power.off_calls == 3u);
    return 0;
}

static int test_unknown_on_and_recover_off(void)
{
    struct fake_power power;
    struct wcn_power_gate gate;
    fake_power_init(&power);
    wcn_power_gate_init(&gate, fake_set_power, &power);

    power.on_rc = WCN_POWER_CALL_UNKNOWN;
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_ON_UNKNOWN);
    CHECK(gate.holders == 0u && gate.state == WCN_POWER_STATE_UNKNOWN &&
          gate.powered == 0);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_ERR_STATE_UNKNOWN);
    CHECK(power.on_calls == 1u && power.off_calls == 0u);

    /* A shared rail must not turn UNKNOWN into a blind off retry. */
    CHECK(wcn_power_recover_off(&gate) == WCN_POWER_ERR_UNKNOWN_RECOVERY);
    CHECK(power.off_calls == 0u && gate.state == WCN_POWER_STATE_UNKNOWN);

    /* Exclusive-owned path (board reviewed): an acknowledged off restores a
       known OFF baseline. */
    wcn_power_gate_allow_off_recovery(&gate, 1);
    CHECK(wcn_power_recover_off(&gate) == WCN_POWER_OK);
    CHECK(gate.state == WCN_POWER_STATE_OFF && gate.holders == 0u &&
          power.off_calls == 1u);
    power.on_rc = WCN_POWER_CALL_OK;
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(gate.state == WCN_POWER_STATE_ON && gate.holders == 1u);
    /* Recovery refuses while a holder is still recorded. */
    CHECK(wcn_power_recover_off(&gate) == WCN_POWER_ERR_BUSY);
    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    return 0;
}

struct fake_resources {
    int active[WCN_BT_RESOURCE_COUNT];
    unsigned release_order[32];
    size_t release_count;
    int fail_acquire;
    int fail_release;
    int unknown_release;
    int fail_once;
};

static int ledger_acquire(void *ctx, unsigned step)
{
    struct fake_resources *ledger = (struct fake_resources *)ctx;
    if ((int)step == ledger->fail_acquire)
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
    ledger->release_order[ledger->release_count++] = step;
    if ((int)step == ledger->unknown_release) {
        if (ledger->fail_once)
            ledger->unknown_release = -1;
        return WCN_BT_RELEASE_UNKNOWN;
    }
    if ((int)step == ledger->fail_release) {
        if (ledger->fail_once)
            ledger->fail_release = -1;
        return -9;
    }
    ledger->active[step] = 0;
    return 0;
}

static int acquire_chain(struct wcn_bt_resources *resources,
                         struct fake_resources *ledger, unsigned count)
{
    for (unsigned step = 0; step < count; step++) {
        CHECK(ledger_acquire(ledger, step) == 0);
        unsigned deps = step ? (1u << (step - 1u)) : 0u;
        CHECK(wcn_bt_resource_acquire_dep(resources, step, deps) == 0);
    }
    return 0;
}

static int test_release_success_reverse_order(void)
{
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    struct wcn_bt_release_report report;
    ledger.fail_acquire = -1;
    ledger.fail_release = -1;
    ledger.unknown_release = -1;
    wcn_bt_resources_init(&resources);
    CHECK(acquire_chain(&resources, &ledger, WCN_BT_RESOURCE_COUNT) == 0);
    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == 0);
    CHECK(report.first_error == 0);
    CHECK(report.released_mask == ((1u << WCN_BT_RESOURCE_COUNT) - 1u));
    CHECK(report.failed_mask == 0u && report.unknown_mask == 0u &&
          report.held_mask == 0u && report.skipped_mask == 0u);
    CHECK(resources.count == 0u && resources.needs_recovery == 0u);
    CHECK(ledger.release_count == WCN_BT_RESOURCE_COUNT);
    for (unsigned i = 0; i < WCN_BT_RESOURCE_COUNT; i++) {
        CHECK(ledger.release_order[i] == WCN_BT_RESOURCE_COUNT - 1u - i);
        CHECK(ledger.active[i] == 0);
    }
    return 0;
}

static int test_release_failure_keeps_item_and_dependencies(void)
{
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    struct wcn_bt_release_report report;
    ledger.fail_acquire = -1;
    ledger.fail_release = 2;   /* definite failure on resource 2 */
    ledger.unknown_release = -1;
    ledger.fail_once = 1;
    wcn_bt_resources_init(&resources);
    CHECK(acquire_chain(&resources, &ledger, WCN_BT_RESOURCE_COUNT) == 0);

    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == -9);
    /* 5,4,3 released; 2 failed; prerequisites 1,0 must stay held. */
    CHECK(report.first_error == -9);
    CHECK(report.released_mask == ((1u << 3) | (1u << 4) | (1u << 5)));
    CHECK(report.failed_mask == (1u << 2));
    CHECK(report.unknown_mask == 0u);
    CHECK(report.skipped_mask == ((1u << 0) | (1u << 1)));
    CHECK(report.held_mask == 0x7u);
    CHECK(resources.count == 3u);
    CHECK(resources.order[0] == 0u && resources.order[1] == 1u &&
          resources.order[2] == 2u);
    CHECK(resources.acquired[0] == 1u && resources.acquired[1] == 1u &&
          resources.acquired[2] == 1u);
    CHECK(resources.acquired[3] == 0u && resources.acquired[4] == 0u &&
          resources.acquired[5] == 0u);
    CHECK(ledger.active[0] == 1 && ledger.active[1] == 1 &&
          ledger.active[2] == 1);
    CHECK(ledger.active[3] == 0 && ledger.active[4] == 0 &&
          ledger.active[5] == 0);
    CHECK(resources.needs_recovery == 1u);

    /* A failed release is never hidden by a fresh acquisition. */
    CHECK(wcn_bt_resource_acquire_dep(&resources, 3u, 1u << 2) == -2);
    CHECK(wcn_bt_resource_acquire(&resources, 0u) == -1);

    /* Retry drains exactly the retained entries. */
    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == 0);
    CHECK(report.released_mask == 0x7u && report.held_mask == 0u);
    CHECK(resources.count == 0u && resources.needs_recovery == 0u);
    CHECK(ledger.active[0] == 0 && ledger.active[1] == 0 &&
          ledger.active[2] == 0);
    /* After a clean drain the stack can acquire again. */
    CHECK(ledger_acquire(&ledger, 0u) == 0);
    CHECK(wcn_bt_resource_acquire(&resources, 0u) == 0);
    CHECK(wcn_bt_resources_release_all(&resources, ledger_release, &ledger) == 0);
    return 0;
}

static int test_release_failure_keeps_independent_cleanup(void)
{
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    struct wcn_bt_release_report report;
    ledger.fail_acquire = -1;
    ledger.fail_release = 1;
    ledger.unknown_release = -1;
    wcn_bt_resources_init(&resources);

    /* Two independent chains: 0 <- 1 and 2 <- 3. */
    CHECK(ledger_acquire(&ledger, 0u) == 0);
    CHECK(wcn_bt_resource_acquire(&resources, 0u) == 0);
    CHECK(ledger_acquire(&ledger, 1u) == 0);
    CHECK(wcn_bt_resource_acquire_dep(&resources, 1u, 1u << 0) == 0);
    CHECK(ledger_acquire(&ledger, 2u) == 0);
    CHECK(wcn_bt_resource_acquire(&resources, 2u) == 0);
    CHECK(ledger_acquire(&ledger, 3u) == 0);
    CHECK(wcn_bt_resource_acquire_dep(&resources, 3u, 1u << 2) == 0);

    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == -9);
    /* Independent chain 2<-3 still drains; chain 0<-1 is retained. */
    CHECK(ledger.active[0] == 1 && ledger.active[1] == 1);
    CHECK(ledger.active[2] == 0 && ledger.active[3] == 0);
    CHECK(report.released_mask == ((1u << 2) | (1u << 3)));
    CHECK(report.failed_mask == (1u << 1));
    CHECK(report.skipped_mask == (1u << 0));
    CHECK(report.held_mask == ((1u << 0) | (1u << 1)));
    CHECK(resources.count == 2u && resources.order[0] == 0u &&
          resources.order[1] == 1u);

    ledger.fail_release = -1;
    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == 0);
    CHECK(report.released_mask == ((1u << 0) | (1u << 1)));
    CHECK(resources.count == 0u && ledger.active[0] == 0 &&
          ledger.active[1] == 0);
    return 0;
}

static int test_release_unknown_outcome_keeps_item(void)
{
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    struct wcn_bt_release_report report;
    ledger.fail_acquire = -1;
    ledger.fail_release = -1;
    ledger.unknown_release = 1;
    ledger.fail_once = 1;
    wcn_bt_resources_init(&resources);
    CHECK(acquire_chain(&resources, &ledger, 2u) == 0);

    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == WCN_BT_RELEASE_UNKNOWN);
    CHECK(report.unknown_mask == (1u << 1));
    CHECK(report.failed_mask == 0u);
    CHECK(report.skipped_mask == (1u << 0));
    CHECK(report.held_mask == 0x3u);
    CHECK(resources.count == 2u && ledger.active[0] == 1 &&
          ledger.active[1] == 1);
    /* Retry after the unknown outcome succeeds and clears the stack. */
    CHECK(wcn_bt_resources_release_all_ex(&resources, ledger_release, &ledger,
                                          &report) == 0);
    CHECK(resources.count == 0u && ledger.active[0] == 0 &&
          ledger.active[1] == 0);
    return 0;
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

static int test_wifi_holding_ticket_and_partial_failure(void)
{
    struct fake_power power;
    struct wcn_power_gate gate;
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    struct wcn_bt_release_report report;
    fake_power_init(&power);
    wcn_power_gate_init(&gate, fake_set_power, &power);
    ledger.fail_acquire = -1;
    ledger.fail_release = 1;   /* clock release fails first */
    ledger.unknown_release = -1;
    ledger.fail_once = 1;

    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    wcn_bt_resources_init(&resources);
    /* 0 = BT power vote, 1 = clock depending on it, 2 = independent buffer. */
    CHECK(wcn_bt_resource_acquire(&resources, 0u) == 0);
    CHECK(ledger_acquire(&ledger, 1u) == 0);
    CHECK(wcn_bt_resource_acquire_dep(&resources, 1u, 1u << 0) == 0);
    CHECK(ledger_acquire(&ledger, 2u) == 0);
    CHECK(wcn_bt_resource_acquire(&resources, 2u) == 0);

    struct combined_release combined = {&gate, &ledger};
    CHECK(wcn_bt_resources_release_all_ex(&resources, combined_bt_release,
                                          &combined, &report) == -9);
    /* Independent buffer released; clock failed; the power vote it depends
       on must stay held and must not be released. */
    CHECK(ledger.active[2] == 0 && ledger.active[1] == 1);
    CHECK(report.held_mask == ((1u << 0) | (1u << 1)));
    CHECK((gate.holders & (1u << WCN_BT_OWNER_BT)) != 0u);
    CHECK(gate.state == WCN_POWER_STATE_ON && gate.powered == 1);
    CHECK(power.off_calls == 0u);

    /* Retry succeeds; BT then drops its vote but Wi-Fi keeps the rail on. */
    CHECK(wcn_bt_resources_release_all_ex(&resources, combined_bt_release,
                                          &combined, &report) == 0);
    CHECK(ledger.active[1] == 0);
    CHECK(resources.count == 0u && resources.needs_recovery == 0u);
    CHECK(gate.holders == (1u << WCN_BT_OWNER_WIFI));
    CHECK(gate.powered == 1 && power.off_calls == 0u);

    CHECK(wcn_power_release(&gate, WCN_BT_OWNER_WIFI) == WCN_POWER_OK);
    CHECK(gate.powered == 0 && power.off_calls == 1u);
    return 0;
}

static int test_last_ticket_failure_through_resource_stack(void)
{
    struct fake_power power;
    struct wcn_power_gate gate;
    struct fake_resources ledger = {0};
    struct wcn_bt_resources resources;
    struct wcn_bt_release_report report;
    fake_power_init(&power);
    wcn_power_gate_init(&gate, fake_set_power, &power);
    ledger.fail_acquire = -1;
    ledger.fail_release = -1;
    ledger.unknown_release = -1;

    CHECK(wcn_power_acquire(&gate, WCN_BT_OWNER_BT) == WCN_POWER_OK);
    wcn_bt_resources_init(&resources);
    CHECK(wcn_bt_resource_acquire(&resources, 0u) == 0);
    CHECK(ledger_acquire(&ledger, 1u) == 0);
    CHECK(wcn_bt_resource_acquire_dep(&resources, 1u, 1u << 0) == 0);

    /* Clock releases; the final power vote fails definitely. */
    power.off_rc = WCN_POWER_CALL_FAILED;
    struct combined_release combined = {&gate, &ledger};
    CHECK(wcn_bt_resources_release_all_ex(&resources, combined_bt_release,
                                          &combined, &report) ==
          WCN_POWER_ERR_OFF_FAILED);
    CHECK(ledger.active[1] == 0);
    CHECK(report.failed_mask == 1u);
    CHECK(report.held_mask == 1u);
    CHECK(resources.count == 1u && resources.order[0] == 0u);
    CHECK(resources.acquired[0] == 1u);
    CHECK((gate.holders & (1u << WCN_BT_OWNER_BT)) != 0u);
    CHECK(gate.state == WCN_POWER_STATE_ON && gate.powered == 1);

    /* Retry needs the acknowledged off before the ticket is cleared. */
    power.off_rc = WCN_POWER_CALL_OK;
    CHECK(wcn_bt_resources_release_all_ex(&resources, combined_bt_release,
                                          &combined, &report) == 0);
    CHECK(resources.count == 0u && gate.holders == 0u &&
          gate.state == WCN_POWER_STATE_OFF);
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_h4_framing()) != 0) return ret;
    if ((ret = test_read_local_version()) != 0) return ret;
    if ((ret = test_rx_consumed_deadline_suffix_and_generation()) != 0) return ret;
    if ((ret = test_cts_and_response_timeout()) != 0) return ret;
    if ((ret = test_uartdm_contract_and_standard_version_boundaries()) != 0) return ret;
    if ((ret = test_disconnect_stale_callback()) != 0) return ret;
    if ((ret = test_ibs_lost_ack()) != 0) return ret;
    if ((ret = test_shared_power_votes()) != 0) return ret;
    if ((ret = test_last_vote_release_failure_keeps_ticket()) != 0) return ret;
    if ((ret = test_lost_ack_release_and_recovery()) != 0) return ret;
    if ((ret = test_unknown_on_and_recover_off()) != 0) return ret;
    if ((ret = test_release_success_reverse_order()) != 0) return ret;
    if ((ret = test_release_failure_keeps_item_and_dependencies()) != 0) return ret;
    if ((ret = test_release_failure_keeps_independent_cleanup()) != 0) return ret;
    if ((ret = test_release_unknown_outcome_keeps_item()) != 0) return ret;
    if ((ret = test_wifi_holding_ticket_and_partial_failure()) != 0) return ret;
    if ((ret = test_last_ticket_failure_through_resource_stack()) != 0) return ret;
    return 0;
}
