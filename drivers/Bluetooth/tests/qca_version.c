/* B1/B4 host-only tests for Qualcomm WCN3990 vendor version identification.
 * No UARTDM MMIO, controller, PM8998, BAM or firmware file is touched.  The
 * UART backend is a bounded fake and all event bytes are fixed fixtures. */
#include "../hci_qca_version.h"
#include "../hci_version.h"
#include "../uartdm_backend.h"

#include <string.h>

#define CHECK(x) do { if (!(x)) return __LINE__; } while (0)

struct fake_uart {
    uint8_t tx[128];
    size_t tx_len;
    int cts;
    unsigned writes;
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
    CHECK(qca_version_request_start(&request, &transport, 21u, 100u, 50u, 500u) ==
          QCA_VERSION_NEED_MORE);
    CHECK(qca_version_request_poll(&request, 100u) == QCA_VERSION_NEED_MORE);
    int last = QCA_VERSION_NEED_MORE;
    for (size_t i = 0; i < sizeof(pvt1_version_event); i++)
        last = qca_version_request_rx(&request, 21u, &pvt1_version_event[i],
                                      1u, 110u);
    CHECK(last == QCA_VERSION_COMPLETE);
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

    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 1);
    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 0,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_PRESENT) == 0);
    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ERROR) == 0);
    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE - 1u, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    static const char wrong_digest[] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              wrong_digest, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);
    CHECK(qca_authorize_patch_download(
              &ver, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, wrong_digest,
              QCA_NVM_FALLBACK_ENOENT) == 0);

    struct qca_soc_version wrong_soc = ver;
    wrong_soc.soc_id = 0x40010215u;
    CHECK(qca_select_binding(&wrong_soc, &qca_pvt1_wcn3990_binding, 1u, &index) == 0);
    CHECK(qca_binding_matches_tlv(&wrong_soc, &qca_pvt1_wcn3990_binding, &tlv) == 0);
    CHECK(qca_authorize_patch_download(
              &wrong_soc, &qca_pvt1_wcn3990_binding, &tlv, 1,
              QCA_PVT1_PATCH_SIZE, QCA_PVT1_NVM_SIZE,
              QCA_PVT1_PATCH_SHA256, QCA_PVT1_NVM_SHA256,
              QCA_NVM_FALLBACK_ENOENT) == 0);

    struct qca_soc_version updated = ver;
    updated.patch_ver = QCA_PVT1_TARGET_PATCH;
    CHECK(qca_select_binding(&updated, &qca_pvt1_wcn3990_binding, 1u, &index) == 0);
    CHECK(qca_binding_matches_updated_version(
              &updated, &qca_pvt1_wcn3990_binding) == 1);
    CHECK(qca_classify_post_download(
              &updated, &qca_pvt1_wcn3990_binding) == QCA_POST_DOWNLOAD_UPDATED);

    struct qca_soc_version unknown_patch = ver;
    unknown_patch.patch_ver = 0x0000u;
    CHECK(qca_select_binding(&unknown_patch, &qca_pvt1_wcn3990_binding, 1u, &index) == 0);
    CHECK(qca_classify_post_download(
              &unknown_patch, &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNKNOWN_PATCH);
    unknown_patch.patch_ver = 0x0003u;
    CHECK(qca_select_binding(&unknown_patch, &qca_pvt1_wcn3990_binding, 1u, &index) == 0);
    CHECK(qca_classify_post_download(
              &unknown_patch, &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNKNOWN_PATCH);

    CHECK(qca_classify_post_download(NULL, &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_UNREAD);
    CHECK(qca_classify_post_download(&ver, &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_NOT_UPDATED);
    CHECK(qca_classify_post_download(&wrong_soc, &qca_pvt1_wcn3990_binding) ==
          QCA_POST_DOWNLOAD_IDENTITY_MISMATCH);

    struct qca_bt_firmware_binding duplicate[2] = {
        qca_pvt1_wcn3990_binding, qca_pvt1_wcn3990_binding
    };
    CHECK(qca_select_binding(&ver, duplicate, 2u, &index) == 0);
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
    return 0;
}
