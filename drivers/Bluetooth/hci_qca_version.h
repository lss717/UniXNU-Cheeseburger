#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "hci_h4.h"
#include "hci_version.h"

/* Host-side B1/B4 identification of a Qualcomm WCN3990 Bluetooth controller.
 *
 * The standard HCI Read Local Version (0x1001, see hci_version.h) only gives
 * the HCI/LMP version and manufacturer; it cannot choose a QCA patch.  The
 * WCN3990 answers the vendor EDL command 0xFC00/0x19 with a vendor event
 * 0xFF whose payload is EDL_CMD_REQ_RES_EVT(0x00), EDL_APP_VER_RES_EVT(0x02)
 * and a 12-byte qca_btsoc_version:
 *   le32 product_id, le16 patch_ver, le16 rom_ver, le32 soc_id
 * This mirrors mainline btqca.c qca_read_soc_version()/struct qca_btsoc_version
 * (local reference copy img/b0-bt-analysis/btqca.c).  No hardware is touched
 * here. */

#define HCI_OP_QCA_EDL_PATCH 0xFC00u
#define HCI_EV_VENDOR 0xFFu
#define QCA_EDL_PATCH_VER_REQ 0x19u
#define QCA_EDL_CMD_REQ_RES_EVT 0x00u
#define QCA_EDL_APP_VER_RES_EVT 0x02u
#define QCA_WCN3990_VERSION_EVENT_PARAM_BYTES 14u
#define QCA_WCN3990_VERSION_PAYLOAD_BYTES 12u
#define QCA_TLV_HEADER_BYTES 4u
#define QCA_TLV_PATCH_HEADER_BYTES 24u
#define QCA_TLV_PATCH_BYTES (QCA_TLV_HEADER_BYTES + QCA_TLV_PATCH_HEADER_BYTES)

/* PVT1 / WCN3990 policy values observed in the same-boot Android evidence.
 * These are metadata and expected digests only; no firmware image is embedded. */
#define QCA_PVT1_PRODUCT_ID 0x0000000Au
#define QCA_PVT1_SOC_ID 0x40010214u
#define QCA_PVT1_ROM_BUILD 0x0201u
#define QCA_PVT1_CURRENT_PATCH 0x0001u
#define QCA_PVT1_TARGET_PATCH 0x0002u
#define QCA_PVT1_PATCH_SIZE 123572u
#define QCA_PVT1_NVM_SIZE 4497u
#define QCA_PVT1_PATCH_SHA256 \
    "85c7ca857dfd3d06c67a85899475065941d73512f6bd117369c588aa6b42d1f3"
#define QCA_PVT1_NVM_SHA256 \
    "ac67ef214ef4e7b85296be760341b8a865609acfc2126efe1e8d641cdd8f970d"

struct qca_soc_version {
    uint32_t product_id;
    uint16_t patch_ver;
    uint16_t rom_ver;
    uint32_t soc_id;
};

struct qca_tlv_patch_info {
    uint32_t type_len;
    uint32_t total_size;
    uint32_t data_length;
    uint8_t format_version;
    uint8_t signature;
    uint8_t download_mode;
    uint8_t reserved1;
    uint16_t product_id;
    uint16_t rom_build;
    uint16_t patch_version;
    uint16_t reserved2;
    uint32_t entry;
};

enum qca_version_result {
    QCA_VERSION_ERR_UNATTRIBUTED_RX = -12,
    QCA_VERSION_ERR_INVALID = -11,
    QCA_VERSION_ERR_STATE = -10,
    QCA_VERSION_ERR_UART = -9,
    QCA_VERSION_ERR_CTS_TIMEOUT = -8,
    QCA_VERSION_ERR_RESPONSE_TIMEOUT = -7,
    QCA_VERSION_ERR_H4 = -6,
    QCA_VERSION_ERR_BAD_LENGTH = -5,
    QCA_VERSION_ERR_COMMAND_STATUS = -4,
    QCA_VERSION_ERR_STALE_CALLBACK = -3,
    QCA_VERSION_ERR_DISCONNECTED = -2,
    QCA_VERSION_ERR_UNKNOWN_VERSION = -1,
    QCA_VERSION_NEED_MORE = 0,
    QCA_VERSION_COMPLETE = 1,
    QCA_VERSION_ASYNC_EVENT = 2,
    QCA_VERSION_WRONG_RESPONSE = 3
};

enum qca_nvm_fallback_result {
    QCA_NVM_FALLBACK_NONE = 0,
    QCA_NVM_FALLBACK_ENOENT = 1,
    QCA_NVM_FALLBACK_PRESENT = 2,
    QCA_NVM_FALLBACK_ERROR = 3
};

enum qca_post_download_state {
    QCA_POST_DOWNLOAD_UNREAD = 0,
    QCA_POST_DOWNLOAD_UPDATED = 1,
    QCA_POST_DOWNLOAD_NOT_UPDATED = 2,
    QCA_POST_DOWNLOAD_UNKNOWN_PATCH = 3,
    QCA_POST_DOWNLOAD_IDENTITY_MISMATCH = 4
};

/* Controller/UART owner identity for one version-read lifetime.  A parsed H4
 * response and the evidence token it produces are bound to this live session.
 * Reset, rebind (new owner generation) or release advances the epoch and
 * permanently invalidates evidence captured under the previous identity.
 * The session also issues a unique request serial for every started request
 * and owns the evidence issue/consume and download-boundary state so that
 * reusing (memset/start) an old request object cannot revive an old token. */
struct qca_version_session {
    const struct uartdm_transport *uart;
    uint32_t session;
    uint32_t generation;
    uint32_t epoch;
    int active;

    uint32_t request_serial_counter;   /* unique nonzero serial generator */
    uint32_t generation_request_count; /* session-bound requests in generation */
    uint32_t active_request_serial;    /* serial of the current request */
    uint32_t issued_request_serial;    /* serial holding the issued token */
    uint32_t consumed_request_serial;  /* serial consumed by authorization */
    uint32_t download_epoch;           /* increments on successful download */
};

static inline int qca_version_session_live(
    const struct qca_version_session *session)
{
    return session && session->active && session->uart &&
           uartdm_valid(session->uart) && session->session != 0u &&
           session->generation != 0u && session->epoch != 0u;
}

static inline void qca_version_session_clear_tracking(
    struct qca_version_session *session)
{
    session->active_request_serial = 0u;
    session->issued_request_serial = 0u;
    session->consumed_request_serial = 0u;
    session->download_epoch = 0u;
}

static inline int qca_version_session_init(
    struct qca_version_session *session,
    const struct uartdm_transport *uart, uint32_t id, uint32_t generation)
{
    if (!session || !uartdm_valid(uart) || !id || !generation)
        return 0;
    session->uart = uart;
    session->session = id;
    session->generation = generation;
    session->epoch = 1u;
    session->active = 1;
    session->request_serial_counter = 0u;
    session->generation_request_count = 0u;
    qca_version_session_clear_tracking(session);
    return 1;
}

static inline void qca_version_session_reset(
    struct qca_version_session *session)
{
    if (!session)
        return;
    session->epoch++;
    if (session->epoch == 0u)
        session->epoch = 1u;
    qca_version_session_clear_tracking(session);
}

static inline int qca_version_session_rebind(
    struct qca_version_session *session, uint32_t id, uint32_t generation)
{
    if (!session || !id || !generation)
        return 0;
    const uint32_t prior_session = session->session;
    const uint32_t prior_download_epoch = session->download_epoch;
    if (generation != session->generation)
        session->generation_request_count = 0u;
    session->session = id;
    session->generation = generation;
    session->epoch++;
    if (session->epoch == 0u)
        session->epoch = 1u;
    qca_version_session_clear_tracking(session);
    /* A new controller generation for the same logical owner retains the
     * already-authorized download boundary; a different session identity does
     * not inherit it.  Request/evidence tracking is still fully invalidated. */
    if (id == prior_session)
        session->download_epoch = prior_download_epoch;
    return 1;
}

static inline void qca_version_session_release(
    struct qca_version_session *session)
{
    if (!session)
        return;
    session->active = 0;
    session->epoch++;
    if (session->epoch == 0u)
        session->epoch = 1u;
    qca_version_session_clear_tracking(session);
}

struct qca_version_request {
    const struct uartdm_transport *uart;
    struct qca_version_session *session;        /* NULL for raw parser use */
    uint32_t session_epoch;                     /* session epoch at start */
    uint32_t request_serial;                    /* unique per session */
    uint32_t rx_attribution_serial;             /* nonzero for sole gen request */
    uint32_t download_epoch_at_start;           /* download boundary at start */
    enum hci_version_phase phase;   /* same IDLE/WAIT_CTS/.../FAILED shape */
    uint32_t generation;
    uint32_t phase_started_ms;
    uint32_t cts_timeout_ms;
    uint32_t response_timeout_ms;
    uint8_t tx[HCI_H4_MAX_PACKET];
    size_t tx_len;
    size_t tx_off;
    struct hci_h4_parser h4;
    struct qca_soc_version version;
    unsigned async_events;
    unsigned wrong_response_events;
    int error;
};

enum qca_version_evidence_state {
    QCA_VERSION_EVIDENCE_EMPTY = 0,
    QCA_VERSION_EVIDENCE_VALID = 1,
    QCA_VERSION_EVIDENCE_CONSUMED = 2
};

/* One-shot evidence token for a version response that actually completed
 * through the H4 parser in the same controller/UART/owner session.  It does
 * not keep a request pointer (no dangling reference); it is tied to the
 * session-issued request serial, session epoch, H4 generation and download
 * boundary.  Reset, generation change, release, request failure/timeout or
 * consumption makes it invalid.  There is deliberately no caller-supplied
 * "fresh" boolean. */
struct qca_version_evidence {
    enum qca_version_evidence_state state;
    struct qca_version_session *session;
    uint32_t session_epoch;
    uint32_t session_id;
    uint32_t generation;
    uint32_t request_serial;
    uint32_t request_generation;
    uint32_t download_epoch;
    struct qca_soc_version version;
};

static inline uint16_t qca_version_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t qca_version_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* WCN3990 rom_ver -> firmware suffix, from btqca.c qca_uart_setup():
 *   soc_ver = (soc_id << 16) | rom_ver
 *   rom_ver_index = ((soc_ver & 0x0f00) >> 4) | (soc_ver & 0x000f)
 * Only the low 16 bits (rom_ver) take part, so the doc name is derived from
 * that field alone. */
static inline uint8_t qca_wcn3990_rom_index(uint16_t rom_ver)
{
    return (uint8_t)(((rom_ver & 0x0F00u) >> 4) | (rom_ver & 0x000Fu));
}

static inline int qca_wcn3990_firmware_names(
    uint16_t rom_ver, char *patch, size_t patch_size,
    char *nvm, size_t nvm_size)
{
    if (!patch || !nvm || patch_size < 13u || nvm_size < 11u)
        return 0;
    uint8_t index = qca_wcn3990_rom_index(rom_ver);
    static const char hex[] = "0123456789abcdef";
    memcpy(patch, "crbtfw", 6u);
    patch[6] = hex[index >> 4];
    patch[7] = hex[index & 0x0Fu];
    memcpy(patch + 8, ".tlv", 4u);
    patch[12] = '\0';
    memcpy(nvm, "crnv", 4u);
    nvm[4] = hex[index >> 4];
    nvm[5] = hex[index & 0x0Fu];
    memcpy(nvm + 6, ".bin", 4u);
    nvm[10] = '\0';
    return 1;
}

/* Parse the 12-byte version payload (after product/soc fields? no: exactly as
 * the controller returns it) from a vendor event parameter block of 14
 * bytes: cresp, rtype, qca_btsoc_version.  Anything else is rejected. */
static inline int qca_parse_version_event(const uint8_t *payload, size_t size,
                                          struct qca_soc_version *out)
{
    if (!payload || !out || size != QCA_WCN3990_VERSION_EVENT_PARAM_BYTES)
        return QCA_VERSION_ERR_BAD_LENGTH;
    if (payload[0] != QCA_EDL_CMD_REQ_RES_EVT ||
        payload[1] != QCA_EDL_APP_VER_RES_EVT)
        return QCA_VERSION_ERR_COMMAND_STATUS;
    out->product_id = qca_version_le32(payload + 2);
    out->patch_ver = qca_version_le16(payload + 6);
    out->rom_ver = qca_version_le16(payload + 8);
    out->soc_id = qca_version_le32(payload + 10);
    if (out->soc_id == 0u || out->rom_ver == 0u)
        return QCA_VERSION_ERR_UNKNOWN_VERSION;
    return QCA_VERSION_COMPLETE;
}

/* Parse the QCA patch TLV header (type 1).  The first word is type_len with
 * the TLV type in the low byte and its byte length in the upper 24 bits; the
 * patch header is the 24 bytes that follow.  Validates that the declared
 * sizes are self-consistent and contained in the supplied buffer. */
static inline int qca_parse_tlv_patch(const uint8_t *data, size_t size,
                                      struct qca_tlv_patch_info *out)
{
    if (!data || !out || size < QCA_TLV_PATCH_BYTES)
        return QCA_VERSION_ERR_BAD_LENGTH;
    uint32_t type_len = qca_version_le32(data);
    if ((type_len & 0xFFu) != 1u)
        return QCA_VERSION_ERR_INVALID;
    uint32_t payload_bytes = type_len >> 8;
    if (payload_bytes < QCA_TLV_PATCH_HEADER_BYTES ||
        (size_t)payload_bytes + QCA_TLV_HEADER_BYTES > size)
        return QCA_VERSION_ERR_BAD_LENGTH;
    const uint8_t *p = data + QCA_TLV_HEADER_BYTES;
    uint32_t total_size = qca_version_le32(p);
    uint32_t data_length = qca_version_le32(p + 4);
    if (data_length > total_size ||
        total_size - data_length < QCA_TLV_PATCH_HEADER_BYTES ||
        total_size > payload_bytes)
        return QCA_VERSION_ERR_BAD_LENGTH;
    memset(out, 0, sizeof(*out));
    out->type_len = type_len;
    out->total_size = total_size;
    out->data_length = data_length;
    out->format_version = p[8];
    out->signature = p[9];
    out->download_mode = p[10];
    out->reserved1 = p[11];
    out->product_id = qca_version_le16(p + 12);
    out->rom_build = qca_version_le16(p + 14);
    out->patch_version = qca_version_le16(p + 16);
    out->reserved2 = qca_version_le16(p + 18);
    out->entry = qca_version_le32(p + 20);
    return QCA_VERSION_COMPLETE;
}

/* Board-reviewed mapping of a measured controller version to exactly one
 * offline-verified firmware pair.  Identity includes product, SoC and ROM;
 * download selection also requires the pre-download patch version.  The TLV
 * target patch is separate and must be checked against the parsed TLV header.
 * Unknown/ambiguous/updated versions are rejected; there is no suffix guess. */
struct qca_bt_firmware_binding {
    uint32_t product_id;
    uint32_t soc_id;
    uint16_t rom_build;
    uint16_t current_patch_ver;
    uint16_t patch_version;
    const char *patch_name;
    const char *nvm_name;
    uint32_t patch_size;
    uint32_t nvm_size;
    const char *patch_sha256;
    const char *nvm_sha256;
    const char *nvm_fallback_name;
};

static const struct qca_bt_firmware_binding qca_pvt1_wcn3990_binding = {
    QCA_PVT1_PRODUCT_ID,
    QCA_PVT1_SOC_ID,
    QCA_PVT1_ROM_BUILD,
    QCA_PVT1_CURRENT_PATCH,
    QCA_PVT1_TARGET_PATCH,
    "crbtfw21.tlv",
    "crnv21.bin",
    QCA_PVT1_PATCH_SIZE,
    QCA_PVT1_NVM_SIZE,
    QCA_PVT1_PATCH_SHA256,
    QCA_PVT1_NVM_SHA256,
    "crnv21.b00"
};

static inline int qca_binding_identity_matches(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *binding)
{
    if (!ver || !binding || !binding->patch_name || !binding->nvm_name)
        return 0;
    if (ver->product_id == 0u || ver->soc_id == 0u || ver->rom_ver == 0u ||
        binding->product_id == 0u || binding->soc_id == 0u ||
        binding->rom_build == 0u)
        return 0;
    if (binding->product_id != ver->product_id)
        return 0;
    if (binding->soc_id != ver->soc_id)
        return 0;
    if (binding->rom_build != ver->rom_ver)
        return 0;
    char patch[16], nvm[16];
    if (!qca_wcn3990_firmware_names(ver->rom_ver, patch, sizeof(patch),
                                    nvm, sizeof(nvm)))
        return 0;
    if (strcmp(binding->patch_name, patch) != 0)
        return 0;
    if (strcmp(binding->nvm_name, nvm) != 0)
        return 0;
    return 1;
}

static inline int qca_binding_matches_version(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *binding)
{
    if (!qca_binding_identity_matches(ver, binding))
        return 0;
    if (binding->current_patch_ver == 0u ||
        ver->patch_ver != binding->current_patch_ver)
        return 0;
    return 1;
}

static inline int qca_binding_matches_updated_version(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *binding)
{
    if (!qca_binding_identity_matches(ver, binding))
        return 0;
    if (binding->patch_version == 0u ||
        ver->patch_ver != binding->patch_version)
        return 0;
    return 1;
}

static inline int qca_sha256_hex_text(const char *text)
{
    if (!text || strlen(text) != 64u)
        return 0;
    for (size_t i = 0; i < 64u; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static inline int qca_sha256_hex_equal(const char *a, const char *b)
{
    if (!qca_sha256_hex_text(a) || !qca_sha256_hex_text(b))
        return 0;
    for (size_t i = 0; i < 64u; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'F') ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'F') cb = (char)(cb + ('a' - 'A'));
        if (ca != cb)
            return 0;
    }
    return 1;
}

static inline int qca_select_binding(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *bindings, size_t count,
    size_t *selected)
{
    if (!ver || !bindings || !count || !selected)
        return 0;
    size_t match = 0;
    unsigned matches = 0;
    for (size_t i = 0; i < count; i++) {
        if (qca_binding_matches_version(ver, &bindings[i])) {
            match = i;
            matches++;
        }
    }
    if (matches != 1u)
        return 0;
    *selected = match;
    return 1;
}

/* Cross-check a parsed patch TLV against the selected binding and measured
 * version.  The TLV product_id is 16-bit while the version event carries 32. */
static inline int qca_binding_matches_tlv(
    const struct qca_soc_version *ver,
    const struct qca_bt_firmware_binding *binding,
    const struct qca_tlv_patch_info *tlv)
{
    if (!ver || !binding || !tlv)
        return 0;
    if (!qca_binding_matches_version(ver, binding))
        return 0;
    if (ver->product_id > 0xFFFFu)
        return 0;
    if ((uint32_t)tlv->product_id != ver->product_id)
        return 0;
    if (tlv->rom_build != binding->rom_build)
        return 0;
    if (tlv->patch_version != binding->patch_version)
        return 0;
    return 1;
}

static inline int qca_binding_matches_file_manifest(
    const struct qca_bt_firmware_binding *binding,
    size_t patch_size, size_t nvm_size,
    const char *patch_sha256, const char *nvm_sha256)
{
    if (!binding || !patch_sha256 || !nvm_sha256 ||
        !binding->patch_sha256 || !binding->nvm_sha256 ||
        binding->patch_size == 0u || binding->nvm_size == 0u)
        return 0;
    if (patch_size != (size_t)binding->patch_size ||
        nvm_size != (size_t)binding->nvm_size)
        return 0;
    if (!qca_sha256_hex_equal(patch_sha256, binding->patch_sha256))
        return 0;
    if (!qca_sha256_hex_equal(nvm_sha256, binding->nvm_sha256))
        return 0;
    return 1;
}

static inline int qca_version_request_start(
    struct qca_version_request *request,
    const struct uartdm_transport *uart, uint32_t generation,
    uint32_t now_ms, uint32_t cts_timeout_ms, uint32_t response_timeout_ms)
{
    if (!request || !uartdm_valid(uart) || !generation || !cts_timeout_ms ||
        !response_timeout_ms)
        return QCA_VERSION_ERR_INVALID;
    memset(request, 0, sizeof(*request));
    request->uart = uart;
    request->generation = generation;
    request->cts_timeout_ms = cts_timeout_ms;
    request->response_timeout_ms = response_timeout_ms;
    const uint8_t param = QCA_EDL_PATCH_VER_REQ;
    request->tx_len = hci_h4_encode_command(
        HCI_OP_QCA_EDL_PATCH, &param, 1u, request->tx, sizeof(request->tx));
    if (request->tx_len != 5u)
        return QCA_VERSION_ERR_INVALID;
    hci_h4_reset(&request->h4);
    request->phase = HCI_VERSION_PHASE_WAIT_CTS;
    request->phase_started_ms = now_ms;
    return QCA_VERSION_NEED_MORE;
}

static inline int qca_version_request_start_session(
    struct qca_version_request *request,
    struct qca_version_session *session,
    uint32_t now_ms, uint32_t cts_timeout_ms, uint32_t response_timeout_ms)
{
    if (!request || !qca_version_session_live(session))
        return QCA_VERSION_ERR_INVALID;
    /* The QCA vendor response has no request id.  Generation alone cannot
     * attribute a callback after another request was started in that same
     * generation, so one generation may issue only one attributable read.
     * A new controller/owner generation (rebind with a changed generation)
     * is required before another read can produce evidence. */
    if (session->generation_request_count != 0u)
        return QCA_VERSION_ERR_UNATTRIBUTED_RX;
    const int result = qca_version_request_start(
        request, session->uart, session->generation,
        now_ms, cts_timeout_ms, response_timeout_ms);
    if (result != QCA_VERSION_NEED_MORE)
        return result;
    uint32_t serial = session->request_serial_counter + 1u;
    if (serial == 0u)
        serial = 1u;
    session->request_serial_counter = serial;
    session->generation_request_count = 1u;
    session->active_request_serial = serial;
    session->issued_request_serial = 0u;
    request->session = session;
    request->session_epoch = session->epoch;
    request->request_serial = serial;
    request->rx_attribution_serial = serial;
    request->download_epoch_at_start = session->download_epoch;
    return result;
}

static inline int qca_version_request_fail(struct qca_version_request *request,
                                           int error)
{
    if (!request)
        return QCA_VERSION_ERR_INVALID;
    request->phase = HCI_VERSION_PHASE_FAILED;
    request->error = error;
    if (request->session != NULL && request->request_serial != 0u &&
        request->session->active_request_serial == request->request_serial) {
        request->session->issued_request_serial = 0u;
        request->session->active_request_serial = 0u;
    }
    return error;
}

static inline int qca_version_request_disconnect(
    struct qca_version_request *request);

static inline int qca_version_deadline_reached(uint32_t now_ms,
                                                uint32_t started_ms,
                                                uint32_t timeout_ms)
{
    /* Single-wrap-safe for the bounded positive timeouts validated at start. */
    return (uint32_t)(now_ms - started_ms) >= timeout_ms;
}

static inline int qca_version_request_rx_attributable(
    const struct qca_version_request *request)
{
    if (request == NULL)
        return 0;
    if (request->session == NULL)
        return 1;
    const struct qca_version_session *session = request->session;
    return qca_version_session_live(session) &&
           request->session_epoch == session->epoch &&
           request->request_serial != 0u &&
           request->request_serial == session->active_request_serial &&
           request->rx_attribution_serial != 0u &&
           request->rx_attribution_serial == request->request_serial;
}

static inline int qca_version_request_poll(struct qca_version_request *request,
                                           uint32_t now_ms)
{
    if (!request)
        return QCA_VERSION_ERR_INVALID;
    if (request->phase == HCI_VERSION_PHASE_COMPLETE)
        return QCA_VERSION_COMPLETE;
    if (request->phase == HCI_VERSION_PHASE_FAILED)
        return request->error;
    if (!qca_version_request_rx_attributable(request))
        return qca_version_request_fail(request,
                                        QCA_VERSION_ERR_UNATTRIBUTED_RX);

    if (request->phase == HCI_VERSION_PHASE_WAIT_CTS) {
        /* Expiry is checked before CTS/write: a command must not be emitted at
         * or after the deadline, even if CTS became asserted by then. */
        if (qca_version_deadline_reached(now_ms, request->phase_started_ms,
                                         request->cts_timeout_ms))
            return qca_version_request_fail(request,
                                            QCA_VERSION_ERR_CTS_TIMEOUT);
        enum uartdm_cts_state cts = uartdm_cts_state(request->uart);
        if (cts == UARTDM_CTS_ERROR)
            return qca_version_request_fail(request, QCA_VERSION_ERR_UART);
        if (cts == UARTDM_CTS_DISCONNECTED)
            return qca_version_request_disconnect(request);

        if (cts == UARTDM_CTS_ASSERTED) {
            if (request->tx_off > request->tx_len)
                return qca_version_request_fail(request,
                                                QCA_VERSION_ERR_UART);
            if (request->tx_off == request->tx_len) {
                request->phase = HCI_VERSION_PHASE_WAIT_RESPONSE;
                request->phase_started_ms = now_ms;
                return QCA_VERSION_NEED_MORE;
            }
            const size_t pending = request->tx_len - request->tx_off;
            size_t written = 0;
            enum uartdm_result rc = uartdm_write(
                request->uart, request->tx + request->tx_off,
                pending, &written);
            if (written > pending)
                return qca_version_request_fail(request,
                                                QCA_VERSION_ERR_UART);
            request->tx_off += written;
            if (rc == UARTDM_OK || rc == UARTDM_WOULD_BLOCK) {
                if (request->tx_off == request->tx_len) {
                    request->phase = HCI_VERSION_PHASE_WAIT_RESPONSE;
                    request->phase_started_ms = now_ms;
                }
                return QCA_VERSION_NEED_MORE;
            }
            if (rc == UARTDM_DISCONNECTED)
                return qca_version_request_disconnect(request);
            return qca_version_request_fail(request, QCA_VERSION_ERR_UART);
        }
        return QCA_VERSION_NEED_MORE;
    }

    if (request->phase == HCI_VERSION_PHASE_WAIT_RESPONSE &&
        qca_version_deadline_reached(now_ms, request->phase_started_ms,
                                     request->response_timeout_ms))
        return qca_version_request_fail(request,
                                        QCA_VERSION_ERR_RESPONSE_TIMEOUT);
    return QCA_VERSION_NEED_MORE;
}

/* Receive path for a real byte-stream owner.  *consumed reports exactly how
 * many prefix bytes belong to this parser so the caller can pass the remaining
 * suffix to the normal HCI stack/next consumer.  A successful version event
 * stops at its own last byte; a trailing full frame or partial frame is not
 * consumed.  Timeout is checked before any byte is fed, so bytes arriving at
 * or after the deadline cannot complete/issue evidence and are left
 * unconsumed (consumed=0). */
static inline int qca_version_request_rx_consumed(
    struct qca_version_request *request, uint32_t callback_generation,
    const uint8_t *data, size_t size, uint32_t now_ms, size_t *consumed)
{
    if (consumed)
        *consumed = 0u;
    if (!request || !data)
        return QCA_VERSION_ERR_INVALID;
    /* A stale callback is rejected before it can alter a newer request or
     * obscure its current attribution state. */
    if (callback_generation != request->generation)
        return QCA_VERSION_ERR_STALE_CALLBACK;
    if (request->phase == HCI_VERSION_PHASE_COMPLETE)
        return QCA_VERSION_COMPLETE;
    if (request->phase == HCI_VERSION_PHASE_FAILED)
        return request->error;
    if (request->phase != HCI_VERSION_PHASE_WAIT_RESPONSE)
        return QCA_VERSION_ERR_STATE;
    if (!qca_version_request_rx_attributable(request))
        return qca_version_request_fail(request,
                                        QCA_VERSION_ERR_UNATTRIBUTED_RX);
    if (qca_version_deadline_reached(now_ms, request->phase_started_ms,
                                     request->response_timeout_ms))
        return qca_version_request_fail(request,
                                        QCA_VERSION_ERR_RESPONSE_TIMEOUT);

    int observation = QCA_VERSION_NEED_MORE;
    for (size_t i = 0; i < size; i++) {
        const uint8_t *packet = NULL;
        size_t packet_len = 0;
        if (consumed)
            *consumed = i + 1u;
        enum hci_h4_result h4 = hci_h4_feed_byte(
            &request->h4, data[i], &packet, &packet_len);
        if (h4 == HCI_H4_NEED_MORE)
            continue;
        if (h4 != HCI_H4_PACKET)
            return qca_version_request_fail(request, QCA_VERSION_ERR_H4);
        if (packet_len < 3u || packet[0] != HCI_H4_PKT_EVENT) {
            request->async_events++;
            observation = QCA_VERSION_ASYNC_EVENT;
            continue;
        }
        uint8_t event = packet[1];
        uint8_t param_len = packet[2];
        if (packet_len != (size_t)param_len + 3u)
            return qca_version_request_fail(request,
                                            QCA_VERSION_ERR_BAD_LENGTH);
        if (event != HCI_EV_VENDOR) {
            request->async_events++;
            observation = QCA_VERSION_ASYNC_EVENT;
            continue;
        }
        if (param_len < 2u || packet[4] != QCA_EDL_APP_VER_RES_EVT) {
            request->wrong_response_events++;
            observation = QCA_VERSION_WRONG_RESPONSE;
            continue;
        }
        if (param_len != QCA_WCN3990_VERSION_EVENT_PARAM_BYTES)
            return qca_version_request_fail(request,
                                            QCA_VERSION_ERR_BAD_LENGTH);
        if (packet[3] != QCA_EDL_CMD_REQ_RES_EVT)
            return qca_version_request_fail(
                request, QCA_VERSION_ERR_COMMAND_STATUS);
        int parsed = qca_parse_version_event(
            packet + 3, param_len, &request->version);
        if (parsed != QCA_VERSION_COMPLETE)
            return qca_version_request_fail(request, parsed);
        request->phase = HCI_VERSION_PHASE_COMPLETE;
        request->error = 0;
        return QCA_VERSION_COMPLETE;
    }
    return observation;
}

/* Legacy single-packet convenience wrapper.  It fails closed if this call had
 * to discard a suffix after a completed event; real batch receivers must use
 * qca_version_request_rx_consumed() and forward the unconsumed suffix. */
static inline int qca_version_request_rx(
    struct qca_version_request *request, uint32_t callback_generation,
    const uint8_t *data, size_t size, uint32_t now_ms)
{
    if (!request)
        return QCA_VERSION_ERR_INVALID;
    const int already_complete =
        request->phase == HCI_VERSION_PHASE_COMPLETE;
    size_t consumed = 0u;
    const int result = qca_version_request_rx_consumed(
        request, callback_generation, data, size, now_ms, &consumed);
    if (result == QCA_VERSION_COMPLETE && !already_complete &&
        consumed != size)
        return qca_version_request_fail(request, QCA_VERSION_ERR_STATE);
    return result;
}
static inline int qca_version_request_disconnect(
    struct qca_version_request *request)
{
    if (!request)
        return QCA_VERSION_ERR_INVALID;
    request->generation++;
    if (!request->generation)
        request->generation = 1u;
    hci_h4_reset(&request->h4);
    return qca_version_request_fail(request, QCA_VERSION_ERR_DISCONNECTED);
}

static inline int qca_version_evidence_capture(
    struct qca_version_evidence *evidence,
    const struct qca_version_request *request,
    struct qca_version_session *session)
{
    if (!evidence)
        return 0;
    memset(evidence, 0, sizeof(*evidence));
    evidence->state = QCA_VERSION_EVIDENCE_EMPTY;
    if (!request || !qca_version_session_live(session))
        return 0;
    if (request->session != session || request->session_epoch != session->epoch)
        return 0;
    if (request->phase != HCI_VERSION_PHASE_COMPLETE || request->error != 0)
        return 0;
    if (request->uart != session->uart ||
        request->generation != session->generation)
        return 0;
    if (request->request_serial == 0u ||
        request->request_serial != session->active_request_serial ||
        request->rx_attribution_serial == 0u ||
        request->rx_attribution_serial != request->request_serial)
        return 0;
    if (session->issued_request_serial != 0u)
        return 0;
    if (session->consumed_request_serial == request->request_serial)
        return 0;
    if (request->download_epoch_at_start != session->download_epoch)
        return 0;
    if (request->version.product_id == 0u || request->version.soc_id == 0u ||
        request->version.rom_ver == 0u)
        return 0;

    session->issued_request_serial = request->request_serial;
    evidence->state = QCA_VERSION_EVIDENCE_VALID;
    evidence->session = session;
    evidence->session_epoch = session->epoch;
    evidence->session_id = session->session;
    evidence->generation = session->generation;
    evidence->request_serial = request->request_serial;
    evidence->request_generation = request->generation;
    evidence->download_epoch = session->download_epoch;
    evidence->version = request->version;
    return 1;
}

static inline int qca_version_evidence_valid(
    const struct qca_version_evidence *evidence,
    const struct qca_version_session *session)
{
    if (!evidence || !session)
        return 0;
    if (evidence->state != QCA_VERSION_EVIDENCE_VALID)
        return 0;
    if (!qca_version_session_live(session))
        return 0;
    if (evidence->session != session)
        return 0;
    if (evidence->session_epoch != session->epoch ||
        evidence->session_id != session->session ||
        evidence->generation != session->generation)
        return 0;
    if (evidence->request_serial == 0u ||
        evidence->request_serial != session->active_request_serial ||
        evidence->request_serial != session->issued_request_serial)
        return 0;
    if (evidence->request_serial == session->consumed_request_serial)
        return 0;
    if (evidence->download_epoch != session->download_epoch)
        return 0;
    return 1;
}

/* B4 preflight: a download is authorized only from a live, unconsumed
 * evidence token captured from a COMPLETE H4 version response in the same
 * controller/UART/owner session.  Identity/pre-patch, TLV target, file
 * sizes/digests and the fallback result must still match.  A successful
 * authorization consumes the token and advances the download boundary;
 * post-download classification therefore needs a new request started after
 * that boundary and a new token. */
static inline int qca_authorize_patch_download(
    struct qca_version_evidence *evidence,
    struct qca_version_session *session,
    const struct qca_bt_firmware_binding *binding,
    const struct qca_tlv_patch_info *tlv,
    size_t patch_size, size_t nvm_size,
    const char *patch_sha256, const char *nvm_sha256,
    enum qca_nvm_fallback_result fallback)
{
    if (!qca_version_evidence_valid(evidence, session))
        return 0;
    const struct qca_soc_version *ver = &evidence->version;
    if (!qca_binding_matches_tlv(ver, binding, tlv))
        return 0;
    if (!qca_binding_matches_file_manifest(binding, patch_size, nvm_size,
                                            patch_sha256, nvm_sha256))
        return 0;
    if (binding->nvm_fallback_name) {
        if (fallback != QCA_NVM_FALLBACK_ENOENT)
            return 0;
    } else if (fallback != QCA_NVM_FALLBACK_NONE) {
        return 0;
    }
    evidence->state = QCA_VERSION_EVIDENCE_CONSUMED;
    session->issued_request_serial = 0u;
    session->consumed_request_serial = evidence->request_serial;
    session->download_epoch++;
    if (session->download_epoch == 0u)
        session->download_epoch = 1u;
    return 1;
}

/* Download completion itself does not prove the target patch became active.
 * Only a fresh, valid evidence token from a request started after a successful
 * download authorization may classify updated/not-updated/unknown/mismatch;
 * anything else is UNREAD. */
static inline enum qca_post_download_state qca_classify_post_download(
    const struct qca_version_evidence *fresh,
    const struct qca_version_session *session,
    const struct qca_bt_firmware_binding *binding)
{
    if (!fresh || !binding)
        return QCA_POST_DOWNLOAD_UNREAD;
    if (!qca_version_evidence_valid(fresh, session))
        return QCA_POST_DOWNLOAD_UNREAD;
    if (session->download_epoch == 0u ||
        fresh->download_epoch != session->download_epoch)
        return QCA_POST_DOWNLOAD_UNREAD;
    const struct qca_soc_version *fresh_ver = &fresh->version;
    if (!qca_binding_identity_matches(fresh_ver, binding))
        return QCA_POST_DOWNLOAD_IDENTITY_MISMATCH;
    if (fresh_ver->patch_ver == binding->patch_version)
        return QCA_POST_DOWNLOAD_UPDATED;
    if (fresh_ver->patch_ver == binding->current_patch_ver)
        return QCA_POST_DOWNLOAD_NOT_UPDATED;
    return QCA_POST_DOWNLOAD_UNKNOWN_PATCH;
}
