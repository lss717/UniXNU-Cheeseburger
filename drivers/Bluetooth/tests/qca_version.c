/* B1/B4 host-only tests for Qualcomm WCN3990 vendor version identification.
 * No UARTDM MMIO, controller, PM8998, BAM or firmware file is touched.  The
 * UART backend is a bounded fake and all event bytes are fixed fixtures. */
#include "../hci_qca_version.h"
#include "../hci_version.h"
#include "../uartdm_backend.h"

#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

struct fake_write_step {
    enum uartdm_result result;
    size_t copy;
    size_t reported;
};

struct fake_uart {
    uint8_t tx[128];
    size_t tx_len;
    int cts;
    unsigned writes;
    unsigned write_calls;
    int disconnect_write;
    struct fake_write_step write_steps[16];
    size_t write_step_count;
    size_t write_step;
};

static int fake_cts(void *ctx)
{
    return ((struct fake_uart *)ctx)->cts;
}

static enum uartdm_result fake_write(void *ctx, const uint8_t *data,
                                     size_t size, size_t *written)
{
    struct fake_uart *uart = (struct fake_uart *)ctx;
    *written = 0;
    uart->write_calls++;
    if (uart->write_step_count != 0u) {
        size_t index = uart->write_step;
        if (index >= uart->write_step_count)
            index = uart->write_step_count - 1u;
        else
            uart->write_step++;
        const struct fake_write_step *step = &uart->write_steps[index];
        size_t copy = step->copy;
        if (copy > size)
            copy = size;
        if (copy > sizeof(uart->tx) - uart->tx_len)
            copy = sizeof(uart->tx) - uart->tx_len;
        if (copy != 0u) {
            memcpy(uart->tx + uart->tx_len, data, copy);
            uart->tx_len += copy;
            uart->writes++;
        }
        *written = step->reported;
        return step->result;
    }
    if (uart->disconnect_write)
        return UARTDM_DISCONNECTED;
    if (!uart->cts)
        return UARTDM_WOULD_BLOCK;
    if (size > sizeof(uart->tx) - uart->tx_len)
        size = sizeof(uart->tx) - uart->tx_len;
    memcpy(uart->tx + uart->tx_len, data, size);
    uart->tx_len += size;
    uart->writes++;
    *written = size;
    return UARTDM_OK;
}

static enum uartdm_result fake_flow(void *ctx, int enabled)
{
    (void)ctx;
    (void)enabled;
    return UARTDM_OK;
}

static enum uartdm_result fake_flush(void *ctx)
{
    (void)ctx;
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

static int feed_bytes(struct qca_version_request *request, uint32_t generation,
                      const uint8_t *bytes, size_t size, uint32_t now_ms)
{
    int last = QCA_VERSION_NEED_MORE;
    for (size_t i = 0; i < size; i++)
        last = qca_version_request_rx(request, generation, &bytes[i], 1u,
                                      now_ms);
    return last;
}

/* Independent fixed bytes.  The command is H4 type 0x01, opcode 0xFC00
 * (EDL patch command), parameter length 1, parameter 0x19 (version request):
 *   01 00 fc 01 19
 * The WCN3990 reply is a vendor event 0xFF with parameter length 0x0E:
 *   cresp 0x00, rtype 0x02, then le32 product_id, le16 patch_ver,
 *   le16 rom_ver, le32 soc_id.
 * product_id 0x0000000a and rom_ver 0x0201 match the offline BTFM TLV header
 * of CRBTFW21.TLV (product 0x000a, rom_build 0x0201).  patch_ver 0 and soc_id
 * 0x0002c000 are protocol-fixture values, not a measured controller result. */
static const uint8_t reference_command[] = {0x01, 0x00, 0xfc, 0x01, 0x19};
static const uint8_t reference_event[] = {
    0x04, 0xff, 0x0e,
    0x00, 0x02,
    0x0a, 0x00, 0x00, 0x00,
    0x00, 0x00,
    0x01, 0x02,
    0x00, 0xc0, 0x02, 0x00
};

/* Independent PVT1 policy vector reconstructed from the sanitized B3g
 * evidence (not a raw H4 capture): product 0xA, current patch 1, ROM 0x0201,
 * SoC 0x40010214.  The companion TLV fragment is the observed CRBTFW21.TLV
 * header plus zero filler of the recorded 123572-byte file length; no
 * proprietary firmware payload is embedded. */
static const uint8_t pvt1_version_event[] = {
    0x04, 0xff, 0x0e,
    0x00, 0x02,
    0x0a, 0x00, 0x00, 0x00,
    0x01, 0x00,
    0x01, 0x02,
    0x14, 0x02, 0x01, 0x40
};

static const uint8_t pvt1_patch_probe[QCA_PVT1_PATCH_SIZE] = {
    0x01, 0xb0, 0xe2, 0x01,
    0xb0, 0xe1, 0x01, 0x00,
    0x98, 0xe1, 0x01, 0x00,
    0x01, 0x02, 0x03, 0x00,
    0x0a, 0x00,
    0x01, 0x02,
    0x02, 0x00,
    0x00, 0x80,
    0xe4, 0x09, 0x02, 0x00
};

static const struct qca_bt_firmware_binding kBindings[] = {
    {0x0000000au, 0x0002c000u, 0x0101u, 0x0001u, 0x0002u,
     "crbtfw11.tlv", "crnv11.bin", 0u, 0u, NULL, NULL, NULL},
    {0x0000000au, 0x0002c000u, 0x0200u, 0x0001u, 0x0002u,
     "crbtfw20.tlv", "crnv20.bin", 0u, 0u, NULL, NULL, NULL},
    {0x0000000au, 0x0002c000u, 0x0201u, 0x0001u, 0x0002u,
     "crbtfw21.tlv", "crnv21.bin", 0u, 0u, NULL, NULL, NULL},
};

static int test_command_and_reference_event(void)
{
    struct fake_uart uart;
    struct qca_version_request request;
    fake_init(&uart, 1);
    struct uartdm_transport transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 7u, 100u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(request.tx_len == sizeof(reference_command));
    CHECK(memcmp(request.tx, reference_command, sizeof(reference_command)) == 0);

    CHECK(qca_version_request_poll(&request, 100u) == QCA_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(uart.tx_len == sizeof(reference_command));
    CHECK(memcmp(uart.tx, reference_command, sizeof(reference_command)) == 0);

    int last = QCA_VERSION_NEED_MORE;
    for (size_t i = 0; i < sizeof(reference_event); i++)
        last = qca_version_request_rx(&request, 7u, &reference_event[i], 1u, 110u);
    CHECK(last == QCA_VERSION_COMPLETE);
    CHECK(request.version.product_id == 0x0000000au);
    CHECK(request.version.patch_ver == 0x0000u);
    CHECK(request.version.rom_ver == 0x0201u);
    CHECK(request.version.soc_id == 0x0002c000u);

    /* Derived WCN3990 suffix for rom_ver 0x0201 is 0x21. */
    CHECK(qca_wcn3990_rom_index(0x0201u) == 0x21u);
    CHECK(qca_wcn3990_rom_index(0x0200u) == 0x20u);
    CHECK(qca_wcn3990_rom_index(0x0101u) == 0x11u);
    char patch[16], nvm[16];
    CHECK(qca_wcn3990_firmware_names(0x0201u, patch, sizeof(patch), nvm, sizeof(nvm)));
    CHECK(strcmp(patch, "crbtfw21.tlv") == 0);
    CHECK(strcmp(nvm, "crnv21.bin") == 0);
    return 0;
}

static int test_async_events_and_wrong_response_are_filtered(void)
{
    struct fake_uart uart;
    struct qca_version_request request;
    fake_init(&uart, 1);
    struct uartdm_transport transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 9u, 0u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);

    /* Unrelated Command Complete (0x0e) and a vendor event with a different
       response type (0x19 = patch version, not app version) must not finish
       the request. */
    static const uint8_t async_cc[] = {0x04, 0x0e, 0x04, 0x01, 0x00, 0x10, 0x00};
    static const uint8_t other_vendor[] = {0x04, 0xff, 0x03, 0x00, 0x19, 0x00};
    CHECK(qca_version_request_rx(&request, 9u, async_cc, sizeof(async_cc), 1u) ==
          QCA_VERSION_ASYNC_EVENT);
    CHECK(qca_version_request_rx(&request, 9u, other_vendor,
                                 sizeof(other_vendor), 2u) ==
          QCA_VERSION_WRONG_RESPONSE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(request.version.rom_ver == 0u);

    /* A vendor event with the right rtype but a wrong length fails closed. */
    static const uint8_t short_event[] = {0x04, 0xff, 0x02, 0x00, 0x02};
    CHECK(qca_version_request_rx(&request, 9u, short_event,
                                 sizeof(short_event), 3u) ==
          QCA_VERSION_ERR_BAD_LENGTH);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED);

    /* A fresh request accepts the reference event after an unrelated event. */
    struct qca_version_request second;
    CHECK(qca_version_request_start(&second, &transport, 10u, 0u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&second, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_rx(&second, 10u, async_cc, sizeof(async_cc), 1u) ==
          QCA_VERSION_ASYNC_EVENT);
    CHECK(qca_version_request_rx(&second, 10u, reference_event,
                                 sizeof(reference_event), 2u) ==
          QCA_VERSION_COMPLETE);
    return 0;
}

static int test_status_and_unknown_fields_rejected(void)
{
    struct qca_soc_version ver;
    /* cresp != 0x00: not a successful command result. */
    uint8_t bad_cresp[14] = {0x01, 0x02, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
                             0x01, 0x02, 0x00, 0xc0, 0x02, 0x00};
    CHECK(qca_parse_version_event(bad_cresp, sizeof(bad_cresp), &ver) ==
          QCA_VERSION_ERR_COMMAND_STATUS);
    /* rtype != 0x02: not an app version result. */
    uint8_t bad_rtype[14] = {0x00, 0x19, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
                             0x01, 0x02, 0x00, 0xc0, 0x02, 0x00};
    CHECK(qca_parse_version_event(bad_rtype, sizeof(bad_rtype), &ver) ==
          QCA_VERSION_ERR_COMMAND_STATUS);
    /* Wrong sizes are rejected. */
    uint8_t good[14] = {0x00, 0x02, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x01, 0x02, 0x00, 0xc0, 0x02, 0x00};
    CHECK(qca_parse_version_event(good, sizeof(good) - 1u, &ver) ==
          QCA_VERSION_ERR_BAD_LENGTH);
    CHECK(qca_parse_version_event(good, sizeof(good), &ver) ==
          QCA_VERSION_COMPLETE);
    /* Zero soc_id or zero rom_ver is an unknown controller, not a version. */
    uint8_t zero_soc[14];
    memcpy(zero_soc, good, sizeof(good));
    memset(zero_soc + 10, 0, 4);
    CHECK(qca_parse_version_event(zero_soc, sizeof(zero_soc), &ver) ==
          QCA_VERSION_ERR_UNKNOWN_VERSION);
    uint8_t zero_rom[14];
    memcpy(zero_rom, good, sizeof(good));
    zero_rom[8] = 0;
    zero_rom[9] = 0;
    CHECK(qca_parse_version_event(zero_rom, sizeof(zero_rom), &ver) ==
          QCA_VERSION_ERR_UNKNOWN_VERSION);
    return 0;
}

static int test_cts_response_timeout_and_stale_generation(void)
{
    struct fake_uart uart;
    struct qca_version_request request;
    fake_init(&uart, 0);   /* CTS never asserted */
    struct uartdm_transport transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 3u, 1000u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 1019u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 1020u) ==
          QCA_VERSION_ERR_CTS_TIMEOUT);
    CHECK(uart.tx_len == 0u && request.phase == HCI_VERSION_PHASE_FAILED);

    fake_init(&uart, 1);
    CHECK(qca_version_request_start(&request, &transport, 4u, 0u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 100u) ==
          QCA_VERSION_ERR_RESPONSE_TIMEOUT);

    CHECK(qca_version_request_start(&request, &transport, 5u, 0u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_disconnect(&request) == QCA_VERSION_ERR_DISCONNECTED);
    CHECK(qca_version_request_rx(&request, 5u, reference_event,
                                 sizeof(reference_event), 10u) ==
          QCA_VERSION_ERR_STALE_CALLBACK);
    /* Callback generation must match the new request generation. */
    CHECK(qca_version_request_start(&request, &transport, 6u, 0u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_rx(&request, 5u, reference_event,
                                 sizeof(reference_event), 10u) ==
          QCA_VERSION_ERR_STALE_CALLBACK);
    CHECK(qca_version_request_rx(&request, 6u, reference_event,
                                 sizeof(reference_event), 10u) ==
          QCA_VERSION_COMPLETE);
    return 0;
}

static void add_fake_step(struct fake_uart *uart, enum uartdm_result result,
                          size_t copy, size_t reported)
{
    if (uart->write_step_count < sizeof(uart->write_steps) /
                                        sizeof(uart->write_steps[0])) {
        uart->write_steps[uart->write_step_count].result = result;
        uart->write_steps[uart->write_step_count].copy = copy;
        uart->write_steps[uart->write_step_count].reported = reported;
        uart->write_step_count++;
    }
}

static int test_uartdm_short_write_backpressure_and_fault_contract(void)
{
    struct fake_uart uart;
    struct qca_version_request request;
    struct uartdm_transport transport;
    struct qca_version_session session;
    struct qca_version_evidence evidence;

    /* A 5-byte command written one byte at a time with no-progress
     * backpressure between bytes must remain byte-exact and be sent once. */
    fake_init(&uart, 1);
    add_fake_step(&uart, UARTDM_OK, 1u, 1u);
    add_fake_step(&uart, UARTDM_WOULD_BLOCK, 0u, 0u);
    add_fake_step(&uart, UARTDM_OK, 1u, 1u);
    add_fake_step(&uart, UARTDM_WOULD_BLOCK, 0u, 0u);
    add_fake_step(&uart, UARTDM_OK, 1u, 1u);
    add_fake_step(&uart, UARTDM_WOULD_BLOCK, 0u, 0u);
    add_fake_step(&uart, UARTDM_OK, 1u, 1u);
    add_fake_step(&uart, UARTDM_WOULD_BLOCK, 0u, 0u);
    add_fake_step(&uart, UARTDM_OK, 1u, 1u);
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 20u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    for (uint32_t i = 0; i < 9u; i++)
        CHECK(qca_version_request_poll(&request, i) == QCA_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
    CHECK(request.tx_off == sizeof(reference_command) && uart.tx_len == 5u);
    CHECK(memcmp(uart.tx, reference_command, sizeof(reference_command)) == 0);
    CHECK(uart.writes == 5u && uart.write_calls == 9u);
    CHECK(qca_version_request_rx(&request, 20u, reference_event,
                                 sizeof(reference_event), 20u) ==
          QCA_VERSION_COMPLETE);

    /* WOULD_BLOCK may report bytes already accepted.  They must be consumed
     * exactly once rather than replayed on the next poll. */
    fake_init(&uart, 1);
    add_fake_step(&uart, UARTDM_WOULD_BLOCK, 2u, 2u);
    add_fake_step(&uart, UARTDM_OK, 3u, 3u);
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 21u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(request.tx_off == 2u && uart.tx_len == 2u);
    CHECK(qca_version_request_poll(&request, 1u) == QCA_VERSION_NEED_MORE);
    CHECK(request.phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
          request.tx_off == 5u && uart.tx_len == 5u);
    CHECK(memcmp(uart.tx, reference_command, sizeof(reference_command)) == 0);
    CHECK(uart.writes == 2u && uart.write_calls == 2u);

    /* CTS callback errors, disconnects and over-reported booleans must not
     * look like permission to write. */
    fake_init(&uart, -1);
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 22u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_ERR_UART);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED && uart.write_calls == 0u);

    fake_init(&uart, 2); /* callback-level disconnected */
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 23u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) ==
          QCA_VERSION_ERR_DISCONNECTED);
    CHECK(request.generation == 24u && request.phase == HCI_VERSION_PHASE_FAILED);
    CHECK(uart.write_calls == 0u);

    fake_init(&uart, 7); /* invalid over-report is not true */
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 25u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_ERR_UART);
    CHECK(uart.write_calls == 0u);

    /* Over-reported and zero-progress write results fail closed. */
    fake_init(&uart, 1);
    add_fake_step(&uart, UARTDM_OK, 0u, 6u); /* > requested 5 bytes */
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 26u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_ERR_UART);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED && request.tx_off == 0u);

    fake_init(&uart, 1);
    add_fake_step(&uart, UARTDM_OK, 0u, 0u); /* OK without progress */
    transport = fake_transport(&uart);
    CHECK(qca_version_request_start(&request, &transport, 27u, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_ERR_UART);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED && request.tx_off == 0u);

    /* Every non-OK return class is bounded: partial ERR_IO advances then
     * fails; ERR_INVALID requires zero count; unknown results and over-reports
     * become closed failures rather than a 4th/5th-byte pointer corruption. */
    {
        struct {
            enum uartdm_result result;
            size_t copy;
            size_t reported;
            size_t expected_tx_off;
        } cases[] = {
            {UARTDM_ERR_IO, 1u, 1u, 1u},
            {UARTDM_ERR_INVALID, 0u, 0u, 0u},
            {(enum uartdm_result)77, 0u, 0u, 0u},
            {UARTDM_WOULD_BLOCK, 0u, 6u, 0u},
            {UARTDM_DISCONNECTED, 0u, 6u, 0u},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            fake_init(&uart, 1);
            add_fake_step(&uart, cases[i].result, cases[i].copy,
                          cases[i].reported);
            transport = fake_transport(&uart);
            CHECK(qca_version_request_start(&request, &transport,
                                            29u + (uint32_t)i, 0u,
                                            50u, 100u) ==
                  QCA_VERSION_NEED_MORE);
            CHECK(qca_version_request_poll(&request, 0u) ==
                  QCA_VERSION_ERR_UART);
            CHECK(request.phase == HCI_VERSION_PHASE_FAILED);
            CHECK(request.tx_off == cases[i].expected_tx_off);
            CHECK(qca_version_request_poll(&request, 1u) ==
                  QCA_VERSION_ERR_UART && uart.write_calls == 1u);
        }
    }

    /* A partial write followed by disconnect fails, invalidates callbacks and
     * cannot issue version evidence. */
    fake_init(&uart, 1);
    add_fake_step(&uart, UARTDM_OK, 2u, 2u);
    add_fake_step(&uart, UARTDM_DISCONNECTED, 0u, 0u);
    transport = fake_transport(&uart);
    CHECK(qca_version_session_init(&session, &transport, 0x71u, 30u) == 1);
    CHECK(qca_version_request_start_session(&request, &session, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 1u) ==
          QCA_VERSION_ERR_DISCONNECTED);
    CHECK(request.tx_off == 2u && request.generation == 31u);
    CHECK(qca_version_request_rx(&request, 30u, pvt1_version_event,
                                 sizeof(pvt1_version_event), 2u) ==
          QCA_VERSION_ERR_STALE_CALLBACK);
    CHECK(qca_version_request_rx(&request, 31u, pvt1_version_event,
                                 sizeof(pvt1_version_event), 2u) ==
          QCA_VERSION_ERR_DISCONNECTED);
    CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 0);
    CHECK(qca_version_request_poll(&request, 3u) ==
          QCA_VERSION_ERR_DISCONNECTED && uart.write_calls == 2u);

    /* Partial progress does not permit a later write at the CTS deadline. */
    fake_init(&uart, 1);
    add_fake_step(&uart, UARTDM_OK, 2u, 2u);
    transport = fake_transport(&uart);
    CHECK(qca_version_session_init(&session, &transport, 0x81u, 40u) == 1);
    CHECK(qca_version_request_start_session(&request, &session, 0u, 50u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(request.tx_off == 2u && uart.write_calls == 1u);
    CHECK(qca_version_request_poll(&request, 50u) ==
          QCA_VERSION_ERR_CTS_TIMEOUT);
    CHECK(request.phase == HCI_VERSION_PHASE_FAILED &&
          uart.write_calls == 1u && uart.tx_len == 2u);
    size_t consumed = 99u;
    CHECK(qca_version_request_rx_consumed(
              &request, request.generation, pvt1_version_event,
              sizeof(pvt1_version_event), 51u, &consumed) ==
          QCA_VERSION_ERR_CTS_TIMEOUT);
    CHECK(consumed == 0u &&
          qca_version_evidence_capture(&evidence, &request, &session) == 0);
    return 0;
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)(v >> 8);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static size_t build_patch_tlv(uint8_t *buffer, size_t capacity,
                              uint32_t data_length, uint16_t product_id,
                              uint16_t rom_build, uint16_t patch_version)
{
    uint32_t total_size = data_length + QCA_TLV_PATCH_HEADER_BYTES;
    uint32_t payload_bytes = total_size + 256u;   /* 256-byte signature block */
    size_t size = QCA_TLV_HEADER_BYTES + payload_bytes;
    if (size > capacity)
        return 0;
    memset(buffer, 0, size);
    put_le32(buffer, (payload_bytes << 8) | 1u);
    uint8_t *p = buffer + QCA_TLV_HEADER_BYTES;
    put_le32(p, total_size);
    put_le32(p + 4, data_length);
    p[8] = 1;    /* format version */
    p[9] = 2;    /* signature */
    p[10] = 3;   /* download mode */
    put_le16(p + 12, product_id);
    put_le16(p + 14, rom_build);
    put_le16(p + 16, patch_version);
    put_le32(p + 20, 0x000209e4u);
    return size;
}

static int test_tlv_patch_header_and_binding_cross_check(void)
{
    uint8_t buffer[600];
    struct qca_tlv_patch_info tlv;
    size_t size = build_patch_tlv(buffer, sizeof(buffer), 64u, 0x000au,
                                  0x0201u, 0x0002u);
    CHECK(size == 4u + 88u + 256u);
    CHECK(qca_parse_tlv_patch(buffer, size, &tlv) == QCA_VERSION_COMPLETE);
    CHECK(tlv.product_id == 0x000au && tlv.rom_build == 0x0201u &&
          tlv.patch_version == 0x0002u);
    CHECK(tlv.format_version == 1u && tlv.signature == 2u &&
          tlv.download_mode == 3u && tlv.entry == 0x000209e4u);

    struct qca_soc_version ver = {0x0000000au, 0x0001u, 0x0201u, 0x0002c000u};
    CHECK(qca_binding_matches_tlv(&ver, &kBindings[2], &tlv) == 1);
    CHECK(qca_binding_matches_tlv(&ver, &kBindings[1], &tlv) == 0);

    struct qca_tlv_patch_info wrong_product = tlv;
    wrong_product.product_id = 0x000bu;
    CHECK(qca_binding_matches_tlv(&ver, &kBindings[2], &wrong_product) == 0);
    struct qca_tlv_patch_info wrong_rom = tlv;
    wrong_rom.rom_build = 0x0200u;
    CHECK(qca_binding_matches_tlv(&ver, &kBindings[2], &wrong_rom) == 0);
    struct qca_tlv_patch_info wrong_patch = tlv;
    wrong_patch.patch_version = 0x0003u;
    CHECK(qca_binding_matches_tlv(&ver, &kBindings[2], &wrong_patch) == 0);

    /* Truncation, wrong TLV type and impossible sizes fail closed. */
    CHECK(qca_parse_tlv_patch(buffer, size - 1u, &tlv) ==
          QCA_VERSION_ERR_BAD_LENGTH);
    uint8_t bad_type[4 + QCA_TLV_PATCH_HEADER_BYTES];
    memcpy(bad_type, buffer, sizeof(bad_type));
    bad_type[0] = 2u;
    CHECK(qca_parse_tlv_patch(bad_type, sizeof(bad_type), &tlv) ==
          QCA_VERSION_ERR_INVALID);
    uint8_t bad_total[QCA_TLV_PATCH_BYTES];
    memset(bad_total, 0, sizeof(bad_total));
    put_le32(bad_total, (24u << 8) | 1u);
    put_le32(bad_total + 4, 8u);       /* total_size < header */
    put_le32(bad_total + 8, 8u);       /* data_length == total_size */
    CHECK(qca_parse_tlv_patch(bad_total, sizeof(bad_total), &tlv) ==
          QCA_VERSION_ERR_BAD_LENGTH);
    return 0;
}

static int test_binding_selection_is_exact_not_largest(void)
{
    size_t index = 99u;
    struct qca_soc_version ver = {0x0000000au, 0x0001u, 0x0201u, 0x0002c000u};
    CHECK(qca_select_binding(&ver, kBindings, 3u, &index) == 1);
    CHECK(index == 2u);   /* 21 */

    /* rom_ver 0x0200 must select CRBTFW20 even though 21 exists. */
    ver.rom_ver = 0x0200u;
    CHECK(qca_select_binding(&ver, kBindings, 3u, &index) == 1);
    CHECK(index == 1u);
    ver.rom_ver = 0x0101u;
    CHECK(qca_select_binding(&ver, kBindings, 3u, &index) == 1);
    CHECK(index == 0u);

    /* Unknown ROM or product is rejected; no suffix guessing. */
    ver.rom_ver = 0x0300u;
    CHECK(qca_select_binding(&ver, kBindings, 3u, &index) == 0);
    ver.rom_ver = 0x0201u;
    ver.product_id = 0x0000000bu;
    CHECK(qca_select_binding(&ver, kBindings, 3u, &index) == 0);

    /* A zeroed soc_id or rom_ver is rejected outright. */
    struct qca_soc_version zero = {0x0000000au, 0x0001u, 0x0201u, 0u};
    CHECK(qca_select_binding(&zero, kBindings, 3u, &index) == 0);
    zero.soc_id = 0x0002c000u;
    zero.rom_ver = 0u;
    CHECK(qca_select_binding(&zero, kBindings, 3u, &index) == 0);

    /* Two identical entries are ambiguous and rejected. */
    struct qca_bt_firmware_binding duplicate[4];
    memcpy(duplicate, kBindings, sizeof(kBindings));
    duplicate[3] = kBindings[2];
    ver.product_id = 0x0000000au;
    ver.rom_ver = 0x0201u;
    CHECK(qca_select_binding(&ver, duplicate, 4u, &index) == 0);

    /* A table whose name does not match the derived suffix is rejected. */
    struct qca_bt_firmware_binding misnamed[1] = {
        {0x0000000au, 0x0002c000u, 0x0201u, 0x0001u, 0x0002u,
         "crbtfw20.tlv", "crnv20.bin", 0u, 0u, NULL, NULL, NULL}
    };
    CHECK(qca_select_binding(&ver, misnamed, 1u, &index) == 0);

    /* AP-series names share rom_build 0x0200 but are not WCN3990 bindings. */
    struct qca_bt_firmware_binding ap_family[1] = {
        {0x0000000au, 0x0002c000u, 0x0200u, 0x0001u, 0x0002u,
         "apbtfw10.tlv", "apnv10.bin", 0u, 0u, NULL, NULL, NULL}
    };
    ver.rom_ver = 0x0200u;
    CHECK(qca_select_binding(&ver, ap_family, 1u, &index) == 0);
    return 0;
}

static int test_pvt1_measured_identity_and_download_gate(void)
{
    struct fake_uart uart;
    struct qca_version_request request;
    fake_init(&uart, 1);
    struct uartdm_transport transport = fake_transport(&uart);
    struct qca_version_session session;
    CHECK(qca_version_session_init(&session, &transport, 0x31u, 21u) == 1);
    CHECK(qca_version_request_start_session(&request, &session, 100u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 100u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request, 21u, pvt1_version_event,
                     sizeof(pvt1_version_event), 110u) == QCA_VERSION_COMPLETE);
    struct qca_soc_version ver = request.version;
    CHECK(ver.product_id == QCA_PVT1_PRODUCT_ID);
    CHECK(ver.soc_id == QCA_PVT1_SOC_ID);
    CHECK(ver.rom_ver == QCA_PVT1_ROM_BUILD);
    CHECK(ver.patch_ver == QCA_PVT1_CURRENT_PATCH);

    size_t index = 99u;
    CHECK(qca_select_binding(&ver, &qca_pvt1_wcn3990_binding, 1u, &index) == 1);
    CHECK(index == 0u);
    struct qca_tlv_patch_info tlv;
    CHECK(qca_parse_tlv_patch(pvt1_patch_probe, sizeof(pvt1_patch_probe), &tlv) ==
          QCA_VERSION_COMPLETE);
    CHECK(tlv.type_len == ((123568u << 8) | 1u));
    CHECK(tlv.total_size == 123312u && tlv.data_length == 123288u);
    CHECK(tlv.product_id == 0x000au && tlv.rom_build == 0x0201u &&
          tlv.patch_version == 0x0002u && tlv.entry == 0x000209e4u);
    CHECK(qca_binding_matches_tlv(&ver, &qca_pvt1_wcn3990_binding, &tlv) == 1);
    CHECK(qca_pvt1_wcn3990_binding.patch_size == 123572u);
    CHECK(qca_pvt1_wcn3990_binding.nvm_size == 4497u);
    CHECK(strcmp(qca_pvt1_wcn3990_binding.patch_name, "crbtfw21.tlv") == 0);
    CHECK(strcmp(qca_pvt1_wcn3990_binding.nvm_name, "crnv21.bin") == 0);
    CHECK(strcmp(qca_pvt1_wcn3990_binding.nvm_fallback_name, "crnv21.b00") == 0);
    CHECK(qca_binding_matches_file_manifest(
              &qca_pvt1_wcn3990_binding, QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256) == 1);

    /* The token can be created only from a completed H4 response. */
    struct qca_version_evidence pre;
    CHECK(qca_version_evidence_capture(&pre, &request, &session) == 1);
    CHECK(qca_version_evidence_valid(&pre, &session) == 1);
    struct qca_version_evidence duplicate;
    CHECK(qca_version_evidence_capture(&duplicate, &request, &session) == 0);

    /* Rejected requirements do not consume the token. */
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_PRESENT) == 0);
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ERROR) == 0);
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE - 1u, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    static const char wrong_digest[] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              wrong_digest, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, wrong_digest,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_version_evidence_valid(&pre, &session) == 1);

    /* A successful authorization consumes the token and its request. */
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 1);
    CHECK(qca_version_evidence_valid(&pre, &session) == 0);
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    struct qca_version_evidence copy = pre;
    CHECK(qca_authorize_patch_download(
              &copy, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_version_evidence_capture(&duplicate, &request, &session) == 0);

    /* The vendor response carries no request id.  A second request in the
     * same generation is refused before TX because its callback cannot be
     * attributed away from the first request. */
    CHECK(qca_classify_post_download(&pre, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNREAD);
    const size_t tx_before_refusal = uart.tx_len;
    struct qca_version_request post_request;
    CHECK(qca_version_request_start_session(&post_request, &session,
                                            200u, 50u, 500u) ==
          QCA_VERSION_ERR_UNATTRIBUTED_RX);
    CHECK(uart.tx_len == tx_before_refusal);

    /* A controller generation change supplies the missing RX boundary. */
    CHECK(qca_version_session_rebind(&session, 0x31u, 22u) == 1);
    CHECK(qca_version_request_start_session(&post_request, &session,
                                            200u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&post_request, 200u) == QCA_VERSION_NEED_MORE);
    uint8_t updated_event[sizeof(pvt1_version_event)];
    memcpy(updated_event, pvt1_version_event, sizeof(updated_event));
    updated_event[9] = QCA_PVT1_TARGET_PATCH;
    updated_event[10] = 0u;
    CHECK(feed_bytes(&post_request, session.generation, updated_event,
                     sizeof(updated_event), 210u) == QCA_VERSION_COMPLETE);
    struct qca_version_evidence post;
    CHECK(qca_version_evidence_capture(&post, &post_request, &session) == 1);
    CHECK(qca_classify_post_download(&post, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UPDATED);
    CHECK(qca_binding_matches_updated_version(&post.version,
                                              &qca_pvt1_wcn3990_binding) == 1);
    CHECK(qca_authorize_patch_download(
              &post, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);

    struct {
        uint8_t patch_lo;
        uint8_t patch_hi;
        uint8_t soc_tail;
        enum qca_post_download_state expected;
    } cases[] = {
        {0x01, 0x00, 0x14, QCA_POST_DOWNLOAD_NOT_UPDATED},
        {0x03, 0x00, 0x14, QCA_POST_DOWNLOAD_UNKNOWN_PATCH},
        {0x00, 0x00, 0x14, QCA_POST_DOWNLOAD_UNKNOWN_PATCH},
        {0x01, 0x00, 0x15, QCA_POST_DOWNLOAD_IDENTITY_MISMATCH},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t event[sizeof(pvt1_version_event)];
        memcpy(event, pvt1_version_event, sizeof(event));
        event[9] = cases[i].patch_lo;
        event[10] = cases[i].patch_hi;
        event[13] = cases[i].soc_tail;
        CHECK(qca_version_session_rebind(&session, 0x31u,
                                         23u + (uint32_t)i) == 1);
        struct qca_version_request r;
        CHECK(qca_version_request_start_session(&r, &session,
                                                300u + (uint32_t)i, 50u, 500u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&r, 300u + (uint32_t)i) ==
              QCA_VERSION_NEED_MORE);
        CHECK(feed_bytes(&r, session.generation, event, sizeof(event),
                         310u + (uint32_t)i) == QCA_VERSION_COMPLETE);
        struct qca_version_evidence e;
        CHECK(qca_version_evidence_capture(&e, &r, &session) == 1);
        CHECK(qca_classify_post_download(&e, &session,
                                         &qca_pvt1_wcn3990_binding) ==
              cases[i].expected);
    }
    CHECK(qca_classify_post_download(NULL, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNREAD);

    struct qca_bt_firmware_binding duplicate_binding[2] = {
        qca_pvt1_wcn3990_binding, qca_pvt1_wcn3990_binding
    };
    CHECK(qca_select_binding(&ver, duplicate_binding, 2u, &index) == 0);
    return 0;
}

static int test_version_evidence_binding_and_invalidation(void)
{
    struct fake_uart uart_a, uart_b;
    fake_init(&uart_a, 1);
    fake_init(&uart_b, 1);
    struct uartdm_transport transport_a = fake_transport(&uart_a);
    struct uartdm_transport transport_b = fake_transport(&uart_b);
    struct qca_version_session session_a, session_b;
    CHECK(qca_version_session_init(&session_a, &transport_a, 0x11u, 3u) == 1);
    CHECK(qca_version_session_init(&session_b, &transport_b, 0x12u, 3u) == 1);

    struct qca_tlv_patch_info tlv;
    CHECK(qca_parse_tlv_patch(pvt1_patch_probe, sizeof(pvt1_patch_probe), &tlv) ==
          QCA_VERSION_COMPLETE);

    struct qca_version_request request;
    CHECK(qca_version_request_start_session(&request, &session_a, 100u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 100u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request, session_a.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 110u) == QCA_VERSION_COMPLETE);
    struct qca_version_evidence evidence;
    CHECK(qca_version_evidence_capture(&evidence, &request, &session_a) == 1);
    CHECK(qca_version_evidence_valid(&evidence, &session_a) == 1);

    /* Cross-session: same UART, different owner session id. */
    struct qca_version_session same_uart_other;
    CHECK(qca_version_session_init(&same_uart_other, &transport_a, 0x21u, 3u) == 1);
    CHECK(qca_version_evidence_valid(&evidence, &same_uart_other) == 0);
    CHECK(qca_authorize_patch_download(
              &evidence, &same_uart_other, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_version_evidence_valid(&evidence, &session_a) == 1);

    /* Cross-controller: different UART and session. */
    CHECK(qca_version_evidence_valid(&evidence, &session_b) == 0);
    CHECK(qca_authorize_patch_download(
              &evidence, &session_b, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_version_evidence_valid(&evidence, &session_a) == 1);

    /* A cached field copy is invalidated through the shared request when the
     * first copy is consumed. */
    struct qca_version_evidence copy = evidence;
    CHECK(qca_authorize_patch_download(
              &copy, &session_a, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 1);
    CHECK(qca_version_evidence_valid(&evidence, &session_a) == 0);
    CHECK(qca_authorize_patch_download(
              &evidence, &session_a, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_version_evidence_capture(&evidence, &request, &session_a) == 0);

    /* Session reset invalidates an existing token and an in-flight request. */
    struct qca_version_request request2;
    struct qca_version_evidence e2;
    CHECK(qca_version_session_rebind(&session_a, 0x11u, 7u) == 1);
    CHECK(qca_version_request_start_session(&request2, &session_a, 200u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request2, 200u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request2, session_a.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 210u) == QCA_VERSION_COMPLETE);
    CHECK(qca_version_evidence_capture(&e2, &request2, &session_a) == 1);
    qca_version_session_reset(&session_a);
    CHECK(qca_version_evidence_valid(&e2, &session_a) == 0);
    CHECK(qca_authorize_patch_download(
              &e2, &session_a, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);

    struct qca_version_request stale_request;
    CHECK(qca_version_session_rebind(&session_a, 0x11u, 5u) == 1);
    CHECK(qca_version_request_start_session(&stale_request, &session_a,
                                            250u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&stale_request, 250u) == QCA_VERSION_NEED_MORE);
    qca_version_session_reset(&session_a);
    CHECK(feed_bytes(&stale_request, session_a.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 260u) ==
          QCA_VERSION_ERR_UNATTRIBUTED_RX);
    struct qca_version_evidence stale_evidence;
    CHECK(qca_version_evidence_capture(&stale_evidence, &stale_request,
                                       &session_a) == 0);

    /* Generation change (rebind) invalidates evidence from the old session. */
    struct qca_version_request request3;
    struct qca_version_evidence e3;
    CHECK(qca_version_session_rebind(&session_a, 0x11u, 6u) == 1);
    CHECK(qca_version_request_start_session(&request3, &session_a, 300u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request3, 300u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request3, session_a.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 310u) == QCA_VERSION_COMPLETE);
    CHECK(qca_version_evidence_capture(&e3, &request3, &session_a) == 1);
    CHECK(qca_version_session_rebind(&session_a, 0x11u, 7u) == 1);
    CHECK(qca_version_evidence_valid(&e3, &session_a) == 0);

    /* Release kills both existing evidence and further session starts. */
    struct qca_version_request request4;
    struct qca_version_evidence e4;
    CHECK(qca_version_request_start_session(&request4, &session_a, 400u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request4, 400u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request4, session_a.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 410u) == QCA_VERSION_COMPLETE);
    CHECK(qca_version_evidence_capture(&e4, &request4, &session_a) == 1);
    qca_version_session_release(&session_a);
    CHECK(qca_version_evidence_valid(&e4, &session_a) == 0);
    CHECK(qca_authorize_patch_download(
              &e4, &session_a, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_version_request_start_session(&request4, &session_a,
                                            500u, 50u, 500u) ==
          QCA_VERSION_ERR_INVALID);

    /* Request timeout / failure / disconnect invalidates captured evidence. */
    struct qca_version_session session_c;
    CHECK(qca_version_session_init(&session_c, &transport_a, 0x31u, 5u) == 1);
    struct qca_version_request timeout_request;
    CHECK(qca_version_request_start_session(&timeout_request, &session_c,
                                            0u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&timeout_request, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&timeout_request, 100u) ==
          QCA_VERSION_ERR_RESPONSE_TIMEOUT);
    struct qca_version_evidence timeout_evidence;
    CHECK(qca_version_evidence_capture(&timeout_evidence, &timeout_request,
                                       &session_c) == 0);

    CHECK(qca_version_request_start_session(&timeout_request, &session_c,
                                            200u, 20u, 100u) ==
          QCA_VERSION_ERR_UNATTRIBUTED_RX);
    CHECK(qca_version_session_rebind(&session_c, 0x31u, 6u) == 1);
    CHECK(qca_version_request_start_session(&timeout_request, &session_c,
                                            200u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&timeout_request, 200u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&timeout_request, session_c.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 210u) == QCA_VERSION_COMPLETE);
    struct qca_version_evidence e5;
    CHECK(qca_version_evidence_capture(&e5, &timeout_request, &session_c) == 1);
    CHECK(qca_version_request_fail(&timeout_request, QCA_VERSION_ERR_RESPONSE_TIMEOUT) ==
          QCA_VERSION_ERR_RESPONSE_TIMEOUT);
    CHECK(qca_version_evidence_valid(&e5, &session_c) == 0);

    CHECK(qca_version_request_start_session(&timeout_request, &session_c,
                                            300u, 20u, 100u) ==
          QCA_VERSION_ERR_UNATTRIBUTED_RX);
    CHECK(qca_version_session_rebind(&session_c, 0x31u, 7u) == 1);
    CHECK(qca_version_request_start_session(&timeout_request, &session_c,
                                            300u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&timeout_request, 300u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&timeout_request, session_c.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 310u) == QCA_VERSION_COMPLETE);
    struct qca_version_evidence e6;
    CHECK(qca_version_evidence_capture(&e6, &timeout_request, &session_c) == 1);
    CHECK(qca_version_request_disconnect(&timeout_request) ==
          QCA_VERSION_ERR_DISCONNECTED);
    CHECK(qca_version_evidence_valid(&e6, &session_c) == 0);

    /* Early and truncated responses cannot produce evidence. */
    struct qca_version_session session_d;
    CHECK(qca_version_session_init(&session_d, &transport_a, 0x41u, 6u) == 1);
    struct qca_version_request early;
    CHECK(qca_version_request_start_session(&early, &session_d, 0u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&early, session_d.generation, pvt1_version_event,
                     sizeof(pvt1_version_event), 10u) == QCA_VERSION_ERR_STATE);
    struct qca_version_evidence early_evidence;
    CHECK(qca_version_evidence_capture(&early_evidence, &early, &session_d) == 0);
    CHECK(qca_version_request_poll(&early, 0u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&early, session_d.generation, pvt1_version_event,
                     sizeof(pvt1_version_event) - 1u, 20u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_evidence_capture(&early_evidence, &early, &session_d) == 0);
    CHECK(feed_bytes(&early, session_d.generation,
                     pvt1_version_event + sizeof(pvt1_version_event) - 1u, 1u,
                     21u) == QCA_VERSION_COMPLETE);
    CHECK(qca_version_evidence_capture(&early_evidence, &early, &session_d) == 1);
    return 0;
}

static int test_post_download_readback_boundary_and_request_serial(void)
{
    struct fake_uart uart;
    fake_init(&uart, 1);
    struct uartdm_transport transport = fake_transport(&uart);
    struct qca_version_session session;
    CHECK(qca_version_session_init(&session, &transport, 0x51u, 21u) == 1);

    struct qca_tlv_patch_info tlv;
    CHECK(qca_parse_tlv_patch(pvt1_patch_probe, sizeof(pvt1_patch_probe), &tlv) ==
          QCA_VERSION_COMPLETE);

    /* First completed pre-download read. */
    struct qca_version_request request;
    CHECK(qca_version_request_start_session(&request, &session, 100u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 100u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request, 21u, pvt1_version_event,
                     sizeof(pvt1_version_event), 110u) == QCA_VERSION_COMPLETE);
    struct qca_version_evidence pre;
    CHECK(qca_version_evidence_capture(&pre, &request, &session) == 1);
    CHECK(qca_classify_post_download(&pre, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNREAD);

    struct qca_version_evidence saved = pre;
    CHECK(qca_authorize_patch_download(
              &pre, &session, &qca_pvt1_wcn3990_binding, &tlv,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 1);

    /* No request id exists in the vendor response.  After one request in a
     * generation, a second same-generation read is refused before TX: an old
     * callback could otherwise be attributed to the new request. */
    const size_t tx_before_refusal = uart.tx_len;
    CHECK(qca_version_request_start_session(&request, &session,
                                            200u, 50u, 500u) ==
          QCA_VERSION_ERR_UNATTRIBUTED_RX);
    CHECK(uart.tx_len == tx_before_refusal);
    CHECK(qca_version_evidence_valid(&saved, &session) == 0);

    /* A new controller generation is the explicit RX attribution boundary. */
    CHECK(qca_version_session_rebind(&session, 0x51u, 22u) == 1);
    CHECK(qca_version_request_start_session(&request, &session,
                                            200u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 200u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&request, 22u, pvt1_version_event,
                     sizeof(pvt1_version_event), 210u) == QCA_VERSION_COMPLETE);
    CHECK(qca_version_evidence_valid(&saved, &session) == 0);
    CHECK(qca_classify_post_download(&saved, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNREAD);

    struct qca_version_evidence post_same;
    CHECK(qca_version_evidence_capture(&post_same, &request, &session) == 1);
    CHECK(qca_classify_post_download(&post_same, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_NOT_UPDATED);

    /* Failure in the next generation invalidates the previous token and
     * cannot create evidence. */
    CHECK(qca_version_session_rebind(&session, 0x51u, 23u) == 1);
    struct qca_version_request failed_request;
    CHECK(qca_version_request_start_session(&failed_request, &session,
                                            300u, 20u, 100u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&failed_request, 300u) == QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&failed_request, 400u) ==
          QCA_VERSION_ERR_RESPONSE_TIMEOUT);
    struct qca_version_evidence failed_evidence;
    CHECK(qca_version_evidence_capture(&failed_evidence, &failed_request,
                                       &session) == 0);
    CHECK(qca_version_evidence_valid(&post_same, &session) == 0);
    CHECK(qca_classify_post_download(&post_same, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNREAD);

    /* A stale callback generation cannot complete a fresh generation read. */
    CHECK(qca_version_session_rebind(&session, 0x51u, 24u) == 1);
    struct qca_version_request callback_request;
    CHECK(qca_version_request_start_session(&callback_request, &session,
                                            500u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&callback_request, 500u) == QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&callback_request, session.generation - 1u,
                     pvt1_version_event, sizeof(pvt1_version_event), 510u) ==
          QCA_VERSION_ERR_STALE_CALLBACK);
    struct qca_version_evidence stale_callback_evidence;
    CHECK(qca_version_evidence_capture(&stale_callback_evidence,
                                       &callback_request, &session) == 0);

    /* Normal post-download classification needs a fresh generation/request
     * and differentiates updated from not-updated/unknown/identity mismatch. */
    uint8_t updated_event[sizeof(pvt1_version_event)];
    memcpy(updated_event, pvt1_version_event, sizeof(updated_event));
    updated_event[9] = QCA_PVT1_TARGET_PATCH;
    updated_event[10] = 0u;
    struct qca_version_request updated_request;
    CHECK(qca_version_session_rebind(&session, 0x51u, 25u) == 1);
    CHECK(qca_version_request_start_session(&updated_request, &session,
                                            600u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&updated_request, 600u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(feed_bytes(&updated_request, 25u, updated_event,
                     sizeof(updated_event), 610u) == QCA_VERSION_COMPLETE);
    struct qca_version_evidence post;
    CHECK(qca_version_evidence_capture(&post, &updated_request, &session) == 1);
    CHECK(qca_classify_post_download(&post, &session,
                                     &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UPDATED);
    return 0;
}
static int test_rx_deadline_consumption_and_attribution_boundary(void)
{
    /* CTS expiry wins over an asserted CTS at the deadline, including wrap. */
    const struct {
        uint32_t start;
        uint32_t before;
        uint32_t exact;
        uint32_t after;
    } wraps[] = {
        {0u, 19u, 20u, 21u},
        {0xfffffff0u, 0x00000003u, 0x00000004u, 0x00000005u}
    };
    for (size_t i = 0; i < sizeof(wraps) / sizeof(wraps[0]); i++) {
        struct fake_uart uart;
        struct qca_version_request request;
        struct uartdm_transport transport;
        fake_init(&uart, 1);
        transport = fake_transport(&uart);
        CHECK(qca_version_request_start(&request, &transport, 31u + (uint32_t)i,
                                        wraps[i].start, 20u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, wraps[i].before) ==
              QCA_VERSION_NEED_MORE);
        CHECK(uart.writes == 1u && uart.tx_len == sizeof(reference_command));

        fake_init(&uart, 1);
        transport = fake_transport(&uart);
        CHECK(qca_version_request_start(&request, &transport, 41u + (uint32_t)i,
                                        wraps[i].start, 20u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, wraps[i].exact) ==
              QCA_VERSION_ERR_CTS_TIMEOUT);
        CHECK(uart.writes == 0u && uart.tx_len == 0u);

        fake_init(&uart, 1);
        transport = fake_transport(&uart);
        CHECK(qca_version_request_start(&request, &transport, 51u + (uint32_t)i,
                                        wraps[i].start, 20u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, wraps[i].after) ==
              QCA_VERSION_ERR_CTS_TIMEOUT);
        CHECK(uart.writes == 0u && uart.tx_len == 0u);
    }

    /* A valid final byte at/after the response deadline cannot complete or
     * issue evidence; 1 ms before the deadline (also across uint32 wrap) can. */
    for (size_t i = 0; i < sizeof(wraps) / sizeof(wraps[0]); i++) {
        struct fake_uart uart;
        struct uartdm_transport transport;
        struct qca_version_session session;
        struct qca_version_request request;
        struct qca_version_evidence evidence;
        size_t consumed = 99u;

        fake_init(&uart, 1);
        transport = fake_transport(&uart);
        CHECK(qca_version_session_init(&session, &transport,
                                       0x60u + (uint32_t)i, 61u) == 1);
        CHECK(qca_version_request_start_session(&request, &session,
                                                wraps[i].start, 20u, 20u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, wraps[i].start) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_rx_consumed(
                  &request, session.generation, reference_event,
                  sizeof(reference_event), wraps[i].before, &consumed) ==
              QCA_VERSION_COMPLETE);
        CHECK(consumed == sizeof(reference_event));
        CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 1);

        fake_init(&uart, 1);
        transport = fake_transport(&uart);
        CHECK(qca_version_session_init(&session, &transport,
                                       0x70u + (uint32_t)i, 62u) == 1);
        CHECK(qca_version_request_start_session(&request, &session,
                                                wraps[i].start, 20u, 20u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, wraps[i].start) ==
              QCA_VERSION_NEED_MORE);
        consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &request, session.generation, reference_event,
                  sizeof(reference_event), wraps[i].exact, &consumed) ==
              QCA_VERSION_ERR_RESPONSE_TIMEOUT);
        CHECK(consumed == 0u);
        CHECK(request.version.rom_ver == 0u);
        CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 0);

        fake_init(&uart, 1);
        transport = fake_transport(&uart);
        CHECK(qca_version_session_init(&session, &transport,
                                       0x80u + (uint32_t)i, 63u) == 1);
        CHECK(qca_version_request_start_session(&request, &session,
                                                wraps[i].start, 20u, 20u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, wraps[i].start) ==
              QCA_VERSION_NEED_MORE);
        consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &request, session.generation, reference_event,
                  sizeof(reference_event), wraps[i].after, &consumed) ==
              QCA_VERSION_ERR_RESPONSE_TIMEOUT);
        CHECK(consumed == 0u);
        CHECK(request.version.rom_ver == 0u);
        CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 0);
    }

    /* Fragmented/coalesced callback: consumed covers only the prefix belonging
     * to this version response.  A trailing complete HCI event plus half of
     * the next frame remains intact for the real receiver. */
    {
        struct fake_uart uart;
        fake_init(&uart, 1);
        struct uartdm_transport transport = fake_transport(&uart);
        struct qca_version_session session;
        struct qca_version_request request;
        struct qca_version_evidence evidence;
        CHECK(qca_version_session_init(&session, &transport, 0x91u, 91u) == 1);
        CHECK(qca_version_request_start_session(&request, &session,
                                                0u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);

        static const uint8_t trailing[] = {
            0x04, 0x0e, 0x04, 0x01, 0x00, 0x10, 0x00,
            0x04, 0xff
        };
        size_t consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &request, session.generation, reference_event, 9u, 1u,
                  &consumed) == QCA_VERSION_NEED_MORE);
        CHECK(consumed == 9u);

        const size_t remaining = sizeof(reference_event) - 9u;
        uint8_t second_batch[(sizeof(reference_event) - 9u) + sizeof(trailing)];
        memcpy(second_batch, reference_event + 9u, remaining);
        memcpy(second_batch + remaining, trailing, sizeof(trailing));
        consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &request, session.generation, second_batch,
                  sizeof(second_batch), 2u, &consumed) ==
              QCA_VERSION_COMPLETE);
        CHECK(consumed == remaining);
        CHECK(memcmp(second_batch + consumed, trailing, sizeof(trailing)) == 0);
        CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 1);

        /* The suffix is still a valid H4 stream for the normal receiver. */
        struct hci_h4_parser normal;
        hci_h4_reset(&normal);
        size_t packets = 0u;
        size_t packet_bytes = 0u;
        for (size_t i = 0; i < sizeof(trailing); i++) {
            const uint8_t *packet = NULL;
            size_t packet_len = 0u;
            enum hci_h4_result h4 = hci_h4_feed_byte(
                &normal, trailing[i], &packet, &packet_len);
            if (h4 == HCI_H4_PACKET) {
                packets++;
                packet_bytes += packet_len;
            }
        }
        CHECK(packets == 1u && packet_bytes == 7u);
        CHECK(normal.received == 2u && normal.expected > 2u);

        /* Feeding that non-response suffix to a fresh request cannot complete
         * it; it is parsed as an unrelated HCI event and leaves a partial H4
         * frame, never as a version response. */
        CHECK(qca_version_session_rebind(&session, 0x91u, 92u) == 1);
        struct qca_version_request next;
        CHECK(qca_version_request_start_session(&next, &session,
                                                10u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&next, 10u) == QCA_VERSION_NEED_MORE);
        consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &next, session.generation, trailing, sizeof(trailing), 11u,
                  &consumed) == QCA_VERSION_ASYNC_EVENT);
        CHECK(consumed == sizeof(trailing));
        CHECK(next.phase == HCI_VERSION_PHASE_WAIT_RESPONSE);
        CHECK(qca_version_evidence_capture(&evidence, &next, &session) == 0);
    }

    /* Coalescing an async HCI event before the response returns only through
     * the end of the version event; the legacy no-count wrapper fails closed
     * when it would have to discard a suffix. */
    {
        static const uint8_t async_cc[] = {
            0x04, 0x0e, 0x04, 0x01, 0x00, 0x10, 0x00
        };
        static const uint8_t trailing[] = {0x04, 0x0e, 0x04};
        uint8_t batch[sizeof(async_cc) + sizeof(reference_event) +
                      sizeof(trailing)];
        memcpy(batch, async_cc, sizeof(async_cc));
        memcpy(batch + sizeof(async_cc), reference_event,
               sizeof(reference_event));
        memcpy(batch + sizeof(async_cc) + sizeof(reference_event), trailing,
               sizeof(trailing));

        struct fake_uart uart;
        fake_init(&uart, 1);
        struct uartdm_transport transport = fake_transport(&uart);
        struct qca_version_request request;
        CHECK(qca_version_request_start(&request, &transport, 101u, 0u,
                                        50u, 100u) == QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, 0u) == QCA_VERSION_NEED_MORE);
        size_t consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &request, 101u, batch, sizeof(batch), 1u, &consumed) ==
              QCA_VERSION_COMPLETE);
        CHECK(consumed == sizeof(async_cc) + sizeof(reference_event));
        CHECK(request.async_events == 1u);
        CHECK(memcmp(batch + consumed, trailing, sizeof(trailing)) == 0);

        struct qca_version_session session;
        CHECK(qca_version_session_init(&session, &transport, 0xa1u, 102u) == 1);
        struct qca_version_request legacy;
        struct qca_version_evidence evidence;
        CHECK(qca_version_request_start_session(&legacy, &session,
                                                0u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&legacy, 0u) == QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_rx(&legacy, session.generation,
                                     batch, sizeof(batch), 1u) ==
              QCA_VERSION_ERR_STATE);
        CHECK(qca_version_evidence_capture(&evidence, &legacy, &session) == 0);
    }

    /* The vendor response carries no request id: after one session-bound
     * request, another in the same generation is refused before TX.  Only a
     * changed generation is a reliable boundary, and a callback carrying the
     * old generation is rejected for the new request. */
    {
        struct fake_uart uart;
        fake_init(&uart, 1);
        struct uartdm_transport transport = fake_transport(&uart);
        struct qca_version_session session;
        CHECK(qca_version_session_init(&session, &transport, 0xb1u, 111u) == 1);
        struct qca_version_request first;
        struct qca_version_evidence evidence;
        CHECK(qca_version_request_start_session(&first, &session,
                                                0u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&first, 0u) == QCA_VERSION_NEED_MORE);
        size_t consumed = 0u;
        CHECK(qca_version_request_rx_consumed(
                  &first, 111u, reference_event, sizeof(reference_event), 1u,
                  &consumed) == QCA_VERSION_COMPLETE);
        CHECK(qca_version_evidence_capture(&evidence, &first, &session) == 1);

        const size_t tx_after_first = uart.tx_len;
        struct qca_version_request second;
        CHECK(qca_version_request_start_session(&second, &session,
                                                2u, 50u, 100u) ==
              QCA_VERSION_ERR_UNATTRIBUTED_RX);
        CHECK(uart.tx_len == tx_after_first);
        CHECK(qca_version_session_rebind(&session, 0xb1u, 111u) == 1);
        CHECK(qca_version_request_start_session(&second, &session,
                                                2u, 50u, 100u) ==
              QCA_VERSION_ERR_UNATTRIBUTED_RX);
        CHECK(uart.tx_len == tx_after_first);

        CHECK(qca_version_session_rebind(&session, 0xb1u, 112u) == 1);
        CHECK(qca_version_request_start_session(&second, &session,
                                                2u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&second, 2u) == QCA_VERSION_NEED_MORE);
        consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &second, 111u, reference_event, sizeof(reference_event), 3u,
                  &consumed) == QCA_VERSION_ERR_STALE_CALLBACK);
        CHECK(consumed == 0u);
        CHECK(qca_version_evidence_capture(&evidence, &second, &session) == 0);
        consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &second, 112u, reference_event, sizeof(reference_event), 3u,
                  &consumed) == QCA_VERSION_COMPLETE);
        CHECK(consumed == sizeof(reference_event));
        CHECK(qca_version_evidence_capture(&evidence, &second, &session) == 1);
    }

    /* A transport-level disconnect invalidates the request generation before
     * any callback arrives; old callbacks are stale and a same-generation
     * retry is refused. */
    {
        struct fake_uart uart;
        fake_init(&uart, 1);
        uart.disconnect_write = 1;
        struct uartdm_transport transport = fake_transport(&uart);
        struct qca_version_session session;
        CHECK(qca_version_session_init(&session, &transport, 0xc1u, 121u) == 1);
        struct qca_version_request request;
        struct qca_version_evidence evidence;
        CHECK(qca_version_request_start_session(&request, &session,
                                                0u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        CHECK(qca_version_request_poll(&request, 0u) ==
              QCA_VERSION_ERR_DISCONNECTED);
        CHECK(request.generation == 122u);
        CHECK(qca_version_request_rx(&request, 121u, reference_event,
                                     sizeof(reference_event), 1u) ==
              QCA_VERSION_ERR_STALE_CALLBACK);
        CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 0);
        CHECK(qca_version_request_start_session(&request, &session,
                                                2u, 50u, 100u) ==
              QCA_VERSION_ERR_UNATTRIBUTED_RX);
    }

    /* Session reset/rebind invalidates an in-flight request before poll can
     * write, and late bytes cannot revive it. */
    {
        struct fake_uart uart;
        fake_init(&uart, 1);
        struct uartdm_transport transport = fake_transport(&uart);
        struct qca_version_session session;
        CHECK(qca_version_session_init(&session, &transport, 0xd1u, 131u) == 1);
        struct qca_version_request request;
        struct qca_version_evidence evidence;
        CHECK(qca_version_request_start_session(&request, &session,
                                                0u, 50u, 100u) ==
              QCA_VERSION_NEED_MORE);
        qca_version_session_reset(&session);
        CHECK(qca_version_request_poll(&request, 0u) ==
              QCA_VERSION_ERR_UNATTRIBUTED_RX);
        CHECK(uart.writes == 0u && uart.tx_len == 0u);
        size_t consumed = 99u;
        CHECK(qca_version_request_rx_consumed(
                  &request, session.generation, reference_event,
                  sizeof(reference_event), 1u, &consumed) ==
              QCA_VERSION_ERR_UNATTRIBUTED_RX);
        CHECK(consumed == 0u);
        CHECK(qca_version_evidence_capture(&evidence, &request, &session) == 0);
    }
    return 0;
}

int main(void)
{
    int ret;
    if ((ret = test_command_and_reference_event()) != 0) return ret;
    if ((ret = test_async_events_and_wrong_response_are_filtered()) != 0) return ret;
    if ((ret = test_status_and_unknown_fields_rejected()) != 0) return ret;
    if ((ret = test_cts_response_timeout_and_stale_generation()) != 0) return ret;
    if ((ret = test_tlv_patch_header_and_binding_cross_check()) != 0) return ret;
    if ((ret = test_binding_selection_is_exact_not_largest()) != 0) return ret;
    if ((ret = test_pvt1_measured_identity_and_download_gate()) != 0) return ret;
    if ((ret = test_version_evidence_binding_and_invalidation()) != 0) return ret;
    if ((ret = test_post_download_readback_boundary_and_request_serial()) != 0) return ret;
    if ((ret = test_rx_deadline_consumption_and_attribution_boundary()) != 0) return ret;
    if ((ret = test_uartdm_short_write_backpressure_and_fault_contract()) != 0) return ret;
    return 0;
}
