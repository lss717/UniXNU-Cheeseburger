// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Host compatibility probe: Bluetooth B3e transactions versus the shared RPM
// entry's MX-only submit allowlist.  No hardware, RPM, PMIC or UART access.
//
// RPM version selection (Lineage 9932c9e3 rpm-smd.c):
//   * rpm_msg_fmt_ver statically defaults to RPM_MSG_V0_FMT;
//   * msm_rpm_dev_probe() reads 8 bytes only if the qcom,rpm-glink DT node has
//     a reg[0], and switches to v1 only for 0x31726576 ("rev1");
//   * PVT1 /soc/qcom,rpm-smd has no reg property, so the kernel stays on v0.
// The accepted W1/X 14-word request is exactly:
//   4-word GLINK TX_DATA header (lcid=1, cmd=9, riid=0, size, size_left)
// + 7-word rpm_message_header_v0 (service_type 0x716572, request_len,
//   msg_id, set, resource_type, resource_id, data_len)
// + KVPs (key, nbytes, 4-byte-aligned value).
// Its 20-byte success reply is exactly msm_rpm_ack_msg_v0:
//   {0x716572, 12, 0x2367736d "msg#", 4, id_ack}.
// BT regulator/clock transactions (smpa/ldoa/bobb/clka) have vendor-defined
// v0 encodings with the same shape; this test builds them host-only and marks
// what is captured-compatible versus synthetic.  The current owner policy
// isValidOwnerMxRequest() still allows only rwmx/id0/single-KVP vlvl|swen, so
// these frames are refused by policy (not by a wire-format contradiction).
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmOwnerDispatchCore.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"
#include "CheeseburgerRpmSharedEntryCore.h"
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif
extern "C" {
#include "../../drivers/Bluetooth/bt_rpm_submit_gate.h"
#include "../../drivers/Bluetooth/wcn_bt_power.h"
}
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmslot = cheeseburger_rpm_session;
namespace rpmsession = cheeseburger_rpm_owner_session;
namespace rpmv0 = cheeseburger_rpm_v0;
using namespace cheeseburger_rpm_ring;
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_test;

// ---------------------------------------------------------------- BT trace
#define BT_TRACE_MAX 16

struct BtTrace {
    struct wcn_bt_b3e_txn txns[BT_TRACE_MAX];
    int count;
};

static int bt_trace_submit(void *context, const struct wcn_bt_b3e_txn *txn,
                           struct wcn_bt_b3e_delivery *delivery)
{
    BtTrace *trace = static_cast<BtTrace *>(context);
    std::memset(delivery, 0, sizeof(*delivery));
    if (trace->count < BT_TRACE_MAX)
        trace->txns[trace->count] = *txn;
    ++trace->count;
    if (txn->buffered_sleep) {
        delivery->status = WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP;
    } else if (txn->ack_required) {
        delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
        delivery->owner_session = txn->owner_session;
        delivery->owner_generation = txn->owner_generation;
        delivery->request_id = txn->request_id;
    } else {
        delivery->status = WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK;
    }
    return 0;
}

static struct wcn_bt_b3d_setpoint bt_off_point(unsigned resource)
{
    struct wcn_bt_b3d_setpoint point;
    std::memset(&point, 0, sizeof(point));
    switch (resource) {
    case WCN_BT_B3D_RES_S3:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1352000u;
        break;
    case WCN_BT_B3D_RES_S5:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1904000u;
        break;
    case WCN_BT_B3D_RES_L7:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1800000u;
        break;
    case WCN_BT_B3D_RES_L17:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 1304000u;
        break;
    case WCN_BT_B3D_RES_L25:
        point.valid_mask = WCN_BT_B3D_MASK_REGULATOR;
        point.voltage_uv = 3104000u;
        break;
    case WCN_BT_B3D_RES_BOB_PIN1:
        point.valid_mask = WCN_BT_B3D_MASK_ENABLE |
                           WCN_BT_B3D_MASK_VOLTAGE |
                           WCN_BT_B3D_MASK_MODE;
        point.voltage_uv = 3312000u;
        point.mode = 2u;
        break;
    case WCN_BT_B3D_RES_RF_CLK2_PIN:
        point.valid_mask = WCN_BT_B3D_MASK_ENABLE;
        break;
    default:
        break;
    }
    return point;
}

static struct wcn_bt_b3e_baseline bt_make_baseline(unsigned resource, bool warm = false)
{
    struct wcn_bt_b3e_baseline base;
    std::memset(&base, 0, sizeof(base));
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    base.active = bt_off_point(resource);
    base.sleep = base.active;
    if (desc->is_clock) {
        base.active_valid_mask = WCN_BT_B3D_MASK_ENABLE;
        base.sleep_valid_mask = WCN_BT_B3D_MASK_ENABLE;
        base.sleep_state = WCN_BT_B3E_SLEEP_EXPLICIT;
        return base;
    }
    base.active_valid_mask = warm ? desc->supported_mask : 0u;
    base.sleep_valid_mask = 0u;
    base.sleep_state = WCN_BT_B3E_SLEEP_INHERITS_ACTIVE;
    return base;
}

static int bt_setup_model(struct wcn_bt_b3e_model *model, BtTrace *trace,
                          uint32_t session, uint32_t generation,
                          bool warm = false)
{
    std::memset(trace, 0, sizeof(*trace));
    wcn_bt_power_b3e_init(model, bt_trace_submit, trace);
    int rc = wcn_bt_power_b3e_bind_owner(model, session, generation);
    if (rc != WCN_BT_B3E_OK) return rc;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         ++resource) {
        struct wcn_bt_b3e_baseline base = bt_make_baseline(resource, warm);
        unsigned source = wcn_bt_b3d_resource_desc(resource)->is_clock
                              ? WCN_BT_B3E_BASELINE_OWNER_RECONCILED
                              : WCN_BT_B3E_BASELINE_OWNER_BOOT;
        rc = wcn_bt_power_b3e_set_baseline(model, resource, &base, source,
                                           session, generation);
        if (rc != WCN_BT_B3E_OK) return rc;
    }
    return WCN_BT_B3E_OK;
}

// --------------------------------------------------------- shared entry
static rpmslot::RpmOwnerEvidence completeEvidence()
{
    rpmslot::RpmOwnerEvidence evidence = {};
    evidence.production_owner_ready = true;
    evidence.owner_identity_verified = true;
    evidence.global_single_reader_proven = true;
    evidence.global_single_writer_proven = true;
    evidence.transport_bound_to_owner = true;
    evidence.rx_dispatch_owner_ready = true;
    evidence.queues_quiescent = true;
    evidence.owner_baseline_verified = true;
    evidence.other_reader_or_writer_present = false;
    return evidence;
}

static rpmslot::RpmSessionPolicy openPolicy()
{
    rpmslot::RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence = completeEvidence();
    return policy;
}

static std::vector<uint32_t> openFrame(uint32_t rcid, const char *name,
                                       uint32_t name_length)
{
    const uint32_t bytes = 8u + ((name_length + 7u) & ~7u);
    std::vector<uint32_t> words(bytes / 4u, 0u);
    words[0] = (rcid << 16u) | 2u;
    words[1] = name_length;
    for (uint32_t i = 0u; i < name_length; ++i) {
        words[2u + i / 4u] |= static_cast<uint32_t>(
            static_cast<uint8_t>(name[i])) << ((i & 3u) * 8u);
    }
    return words;
}

static void openOwner(rpmslot::RpmSessionArbiter &arbiter,
                      rpmslot::RpmSessionSlot &slot,
                      rpmsession::RpmOwnerSessionCore &session,
                      rpmshared::RpmSharedEntry &entry, FakeRpmRing &fake)
{
    (void)arbiter;
    assert(entry.acquireProduction(fake.ops(), fake.layout));
    assert(entry.sendVersionRequest());
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));

    uint32_t version_request[2] = {};
    buildRpmVersionRequest(version_request);
    uint32_t version_ack[2] = {};
    buildRpmVersionAck(version_ack);
    fake.pushRx(version_request, 2u);
    fake.pushRx(version_ack, 2u);
    rpmshared::RpmSharedPollResult r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
    r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));

    const std::vector<uint32_t> open =
        openFrame(3u, "rpm_requests", 13u);
    fake.pushRx(open.data(), static_cast<uint32_t>(open.size()));
    r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));

    uint32_t own_ack[2] = {};
    buildRpmOpenAck(1u, own_ack);
    fake.pushRx(own_ack, 2u);
    r = entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::LinkOpen);
    assert(entry.stage() == rpmshared::RpmSharedStage::Open);
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
    (void)session;
    (void)slot;
}

// --------------------------------------------------------- RPM v0 encode

// BT-specific adapter: map one real B3e transaction to the shared v0 encoder.
// The wire id is a caller-supplied uint32_t allocated independently; the B3e
// uint64_t local request_id is not cast or truncated into this field.
static uint32_t build_v0_bt_request(const struct wcn_bt_b3e_txn &txn,
                                    uint32_t wire_message_id,
                                    std::vector<uint32_t> &out)
{
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(txn.resource);
    if (desc == nullptr || txn.kvp_count == 0u ||
        txn.kvp_count > WCN_BT_B3E_MAX_KVP)
        return 0u;
    struct cheeseburger_rpm_v0::RpmV0Kvp kvps[WCN_BT_B3E_MAX_KVP] = {};
    for (uint32_t i = 0u; i < txn.kvp_count; ++i) {
        kvps[i].key = txn.kvp[i].key;
        kvps[i].value = txn.kvp[i].value;
        kvps[i].nbytes = 4u;
    }
    const struct cheeseburger_rpm_v0::RpmV0Request request = {
        desc->resource_type, desc->resource_id, txn.set, wire_message_id,
        kvps, txn.kvp_count
    };
    uint32_t words = 0u;
    if (!cheeseburger_rpm_v0::rpmV0RequestWordCount(request, &words))
        return 0u;
    out.assign(words, 0u);
    return cheeseburger_rpm_v0::buildRpmV0GlinkRequest(request, out.data(),
                                                       words);
}

// --------------------------------------------------------- format probe
static void test_v0_encode_and_mx_policy_boundary()
{
    struct wcn_bt_b3e_model model;
    BtTrace trace;
    assert(bt_setup_model(&model, &trace, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(trace.count >= 8);

    // 1) Independent W1/X reference shape: the shared MX encoder must
    // reproduce the exact 14-word frame with a valid wire id (2, not sentinel 1).
    uint32_t mx_words[kRpmRequestWordCount] = {};
    assert(buildMxRequest(2u, MxSet::Active, MxKey::Level, 384u, mx_words));
    std::vector<uint32_t> mx_frame(mx_words, mx_words + kRpmRequestWordCount);
    const uint32_t expected_mx[14] = {
        0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 2u,
        0u, 0x786d7772u, 0u, 12u, 0x6c766c76u, 4u, 384u,
    };
    assert(mx_frame.size() == 14u);
    for (uint32_t i = 0u; i < 14u; ++i)
        assert(mx_frame[i] == expected_mx[i]);

    // 2) Reconstructed host frame from the real cold B3e S3 transaction
    // (smpa id 3, three KVPs): NOT a captured raw wire byte stream.
    const struct wcn_bt_b3e_txn *s3 = &trace.txns[0];
    const struct wcn_bt_b3d_resource_desc *s3_desc =
        wcn_bt_b3d_resource_desc(s3->resource);
    assert(s3->kind == WCN_BT_B3E_TXN_REGULATOR);
    assert(s3->set == WCN_BT_B3D_SET_ACTIVE);
    assert(s3->resource == WCN_BT_B3D_RES_S3);
    assert(s3_desc != nullptr &&
           s3_desc->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
           s3_desc->resource_id == 3u);
    assert(s3->kvp_count == 3u);
    assert(s3->kvp[0].key == WCN_BT_B3D_KEY_SWEN &&
           s3->kvp[1].key == WCN_BT_B3D_KEY_UV &&
           s3->kvp[2].key == WCN_BT_B3D_KEY_MA);
    std::vector<uint32_t> s3_frame;
    assert(build_v0_bt_request(*s3, 7u, s3_frame) == 80u);
    assert(s3_frame.size() == 20u);
    assert(s3_frame[0] == 0x00010009u && s3_frame[1] == 0u &&
           s3_frame[2] == 64u && s3_frame[3] == 0u);
    assert(s3_frame[4] == 0x00716572u && s3_frame[5] == 56u &&
           s3_frame[6] == 7u && s3_frame[7] == 0u);
    assert(s3_frame[8] == WCN_BT_B3D_RTYPE_SMPA && s3_frame[9] == 3u &&
           s3_frame[10] == 36u);
    assert(s3_frame[11] == WCN_BT_B3D_KEY_SWEN && s3_frame[12] == 4u &&
           s3_frame[13] == 1u);
    assert(s3_frame[14] == WCN_BT_B3D_KEY_UV && s3_frame[15] == 4u &&
           s3_frame[16] == 1352000u);
    assert(s3_frame[17] == WCN_BT_B3D_KEY_MA && s3_frame[18] == 4u &&
           s3_frame[19] == 0u);

    // 3) Reconstructed host frames from the real RF_CLK2_PIN active/sleep
    // transactions: clka/id5 pccb.  These are synthetic encodings, not real
    // wire captures and not proof of an on-device clka ACK.
    const struct wcn_bt_b3e_txn *clk_active = nullptr;
    const struct wcn_bt_b3e_txn *clk_sleep = nullptr;
    for (int i = 0; i < trace.count && i < BT_TRACE_MAX; ++i) {
        const struct wcn_bt_b3e_txn *t = &trace.txns[i];
        if (t->kind != WCN_BT_B3E_TXN_CLOCK) continue;
        if (t->set == WCN_BT_B3D_SET_ACTIVE) clk_active = t;
        if (t->set == WCN_BT_B3D_SET_SLEEP) clk_sleep = t;
    }
    assert(clk_active != nullptr && clk_sleep != nullptr);
    const struct wcn_bt_b3d_resource_desc *clk_desc =
        wcn_bt_b3d_resource_desc(clk_active->resource);
    assert(clk_desc != nullptr &&
           clk_desc->resource_type == WCN_BT_B3D_RTYPE_CLKA &&
           clk_desc->resource_id == 5u);
    assert(clk_active->kvp_count == 1u &&
           clk_active->kvp[0].key == WCN_BT_B3D_KEY_PCCB);
    assert(clk_sleep->buffered_sleep == 1u &&
           clk_sleep->ack_required == 0u && clk_sleep->kvp_count == 1u);
    std::vector<uint32_t> clk_frame;
    assert(build_v0_bt_request(*clk_active, 8u, clk_frame) == 56u);
    assert(clk_frame.size() == 14u);
    assert(clk_frame[0] == 0x00010009u && clk_frame[2] == 40u &&
           clk_frame[3] == 0u && clk_frame[4] == 0x00716572u &&
           clk_frame[5] == 32u && clk_frame[6] == 8u && clk_frame[7] == 0u);
    assert(clk_frame[8] == WCN_BT_B3D_RTYPE_CLKA && clk_frame[9] == 5u &&
           clk_frame[10] == 12u);
    assert(clk_frame[11] == WCN_BT_B3D_KEY_PCCB && clk_frame[12] == 4u &&
           clk_frame[13] == 1u);

    // 4) Length/alignment matrix: 1..4 KVPs, 4-byte values.  Synthetic frames.
    //    data_len 12/24/36/48; msg_size 40/52/64/76 bytes; GLINK FIFO frame
    //    56/72/80/96 bytes after 8-byte alignment (padding words are zero).
    for (uint32_t count = 1u; count <= 4u; ++count) {
        cheeseburger_rpm_v0::RpmV0Kvp kvps[4] = {};
        const uint32_t keys[4] = {0x6e657773u, 0x00007675u, 0x0000616du,
                                  0x646d7373u};
        const uint32_t values[4] = {1u, 2040000u, 0u, 2u};
        for (uint32_t i = 0u; i < count; ++i) {
            kvps[i].key = keys[i];
            kvps[i].value = values[i];
            kvps[i].nbytes = 4u;
        }
        const cheeseburger_rpm_v0::RpmV0Request request = {
            WCN_BT_B3D_RTYPE_SMPA, 5u, 0u, 9u, kvps, count};
        uint32_t words = 0u;
        assert(cheeseburger_rpm_v0::rpmV0RequestWordCount(request, &words));
        std::vector<uint32_t> frame(words, 0u);
        const uint32_t got = cheeseburger_rpm_v0::buildRpmV0GlinkRequest(
            request, frame.data(), words);
        const uint32_t data_len = 12u * count;
        const uint32_t msg_size = 28u + data_len;
        const uint32_t payload = 16u + msg_size;
        const uint32_t aligned = (payload + 7u) & ~7u;
        assert(got == aligned);
        assert(frame.size() == aligned / 4u);
        assert(frame[2] == msg_size && frame[3] == 0u);
        assert(frame[5] == data_len + 20u && frame[10] == data_len);
        assert(frame[11] == keys[0] && frame[13] == values[0]);
        if (payload != aligned) {
            assert(frame.back() == 0u);  // zero FIFO alignment padding
        }
    }

    // 5) v0 reply parser: the first vector preserves the accepted W1/X
    // success shape (independent reference, not a new capture); the second is
    // synthetic NACK shape.  Both are parsed through the shared core.
    const uint32_t success_ack[5] = {
        0x00716572u, 12u, 0x2367736du, 4u, 21u};
    const cheeseburger_rpm_v0::RpmReply ack =
        cheeseburger_rpm_v0::parseRpmV0Reply(success_ack, 5u);
    assert(ack.status == cheeseburger_rpm_v0::RpmReplyParseStatus::Ok &&
           !ack.remote_error && ack.message_id == 21u);
    const char error_text[] = "resource does not exist";
    std::vector<uint32_t> error_ack = {
        0x00716572u, 44u, 0x2367736du, 4u, 22u, 0x00727265u, 24u};
    for (uint32_t i = 0u; i < 6u; ++i) {
        uint32_t word = 0u;
        for (uint32_t b = 0u; b < 4u; ++b) {
            const uint32_t at = i * 4u + b;
            const uint8_t ch = at < sizeof(error_text)
                                   ? static_cast<uint8_t>(error_text[at]) : 0u;
            word |= static_cast<uint32_t>(ch) << (8u * b);
        }
        error_ack.push_back(word);
    }
    const cheeseburger_rpm_v0::RpmReply nack =
        cheeseburger_rpm_v0::parseRpmV0Reply(
            error_ack.data(), static_cast<uint32_t>(error_ack.size()));
    assert(nack.status == cheeseburger_rpm_v0::RpmReplyParseStatus::Ok &&
           nack.remote_error && nack.message_id == 22u &&
           std::strcmp(nack.error_text, error_text) == 0);

    // 6) Owner policy boundary: the v0 frames are structurally valid for the
    // RPM wire protocol, but isValidOwnerMxRequest() intentionally allows
    // only rwmx/id0/single-KVP vlvl/swen.  Both BT frames must be refused by
    // policy before any ring write; a real MX frame still passes.
    assert(!isValidOwnerMxRequest(clk_frame.data(),
                                  static_cast<uint32_t>(clk_frame.size())));
    assert(!isValidOwnerMxRequest(s3_frame.data(),
                                  static_cast<uint32_t>(s3_frame.size())));
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmsession::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry(&slot, &session);
    FakeRpmRing fake;
    openOwner(arbiter, slot, session, entry, fake);

    const uint32_t writes_before = fake.write_calls;
    assert(!entry.submit(rpmshared::RpmConsumer::Bluetooth,
                         clk_frame.data(),
                         static_cast<uint32_t>(clk_frame.size())));
    assert(entry.lastBlocker() == rpmshared::RpmSharedBlocker::RequestInvalid);
    assert(fake.write_calls == writes_before && !entry.hasPending());
    assert(!entry.submit(rpmshared::RpmConsumer::Bluetooth,
                         s3_frame.data(),
                         static_cast<uint32_t>(s3_frame.size())));
    assert(entry.lastBlocker() == rpmshared::RpmSharedBlocker::RequestInvalid);
    assert(fake.write_calls == writes_before && !entry.hasPending());

    uint32_t mx[kRpmRequestWordCount] = {};
    assert(buildMxRequest(9u, MxSet::Active, MxKey::Level, 128u, mx));
    assert(entry.submit(rpmshared::RpmConsumer::Gpu, mx,
                        kRpmRequestWordCount));
    assert(entry.hasPending());
    assert(fake.write_calls > writes_before);
    assert(entry.abandon());
}

// --------------------------------------------------------- submit gate
struct GateBackendState {
    enum bt_rpm_submit_backend_result result;
    int publish_calls;
    int cancel_calls;
};

static enum bt_rpm_submit_backend_result gate_publish(
    void *context, const struct bt_rpm_submit_request *request)
{
    (void)request;
    GateBackendState *state = static_cast<GateBackendState *>(context);
    ++state->publish_calls;
    return state->result;
}

static int gate_cancel(void *context,
                       const struct bt_rpm_submit_request *request)
{
    (void)request;
    GateBackendState *state = static_cast<GateBackendState *>(context);
    ++state->cancel_calls;
    return 0;
}

static void test_bt_submit_gate_no_false_success()
{
    GateBackendState state = {};
    state.result = BT_RPM_BACKEND_FAILED;
    const struct bt_rpm_submit_backend backend = {
        &state, &gate_publish, &gate_cancel};
    struct bt_rpm_submit_gate gate;
    assert(bt_rpm_submit_gate_init(&gate, &backend, 0x11112222u, 7u,
                                   0x33u) == BT_RPM_SUBMIT_OK);

    // Cancel is only allowed while privately staged; no publish happened.
    assert(bt_rpm_submit_gate_stage(&gate, 1u, 0x11112222u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_OK);
    assert(bt_rpm_submit_gate_cancel(&gate, 1u, 0x11112222u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_OK);
    assert(state.publish_calls == 0 && state.cancel_calls == 1);
    assert(gate.state == BT_RPM_GATE_CANCELED);

    // A commit with the wrong request id must not publish.
    state.result = BT_RPM_BACKEND_FAILED;
    assert(bt_rpm_submit_gate_stage(&gate, 2u, 0x11112222u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_OK);
    enum bt_rpm_submit_gate_state out = BT_RPM_GATE_IDLE;
    assert(bt_rpm_submit_gate_commit(&gate, 3u, 0x11112222u, 7u, 0x33u,
                                     &out) == BT_RPM_SUBMIT_ERR_IDENTITY);
    assert(state.publish_calls == 0 && gate.state == BT_RPM_GATE_STAGED);

    // Owner has no validated BT frame encoder: the publish attempt fails and
    // the gate must report FAILED, never PUBLISHED/BUFFERED_SLEEP.
    assert(bt_rpm_submit_gate_commit(&gate, 2u, 0x11112222u, 7u, 0x33u,
                                     &out) == BT_RPM_SUBMIT_OK);
    assert(state.publish_calls == 1 && out == BT_RPM_GATE_FAILED);
    assert(bt_rpm_submit_gate_cancel(&gate, 2u, 0x11112222u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_ERR_NOT_STAGED);

    // Sleep buffering is not counted as sent/acked.
    state.result = BT_RPM_BACKEND_BUFFERED_SLEEP;
    assert(bt_rpm_submit_gate_stage(&gate, 4u, 0x11112222u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_OK);
    assert(bt_rpm_submit_gate_commit(&gate, 4u, 0x11112222u, 7u, 0x33u,
                                     &out) == BT_RPM_SUBMIT_OK);
    assert(out == BT_RPM_GATE_BUFFERED_SLEEP && out != BT_RPM_GATE_PUBLISHED);
    assert(bt_rpm_submit_gate_cancel(&gate, 4u, 0x11112222u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_ERR_NOT_STAGED);

    // Stale identity cannot stage.
    assert(bt_rpm_submit_gate_stage(&gate, 5u, 0x11112223u, 7u, 0x33u) ==
           BT_RPM_SUBMIT_ERR_IDENTITY);
}

// --------------------------------------------------------- B3e semantics
struct DeliveryFake {
    int mode;
};

enum {
    DELIVERY_OK = 0,
    DELIVERY_BAD_REQUEST_ID = 1,
    DELIVERY_BAD_SESSION = 2,
    DELIVERY_BAD_GENERATION = 3,
    DELIVERY_FAILED = 4,
    DELIVERY_UNKNOWN = 5,
    DELIVERY_ACK_ON_BUFFERED_SLEEP = 6,
};

static int b3e_delivery_submit(void *context,
                               const struct wcn_bt_b3e_txn *txn,
                               struct wcn_bt_b3e_delivery *delivery)
{
    DeliveryFake *fake = static_cast<DeliveryFake *>(context);
    std::memset(delivery, 0, sizeof(*delivery));
    if (txn->buffered_sleep) {
        if (fake->mode == DELIVERY_ACK_ON_BUFFERED_SLEEP) {
            delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
            delivery->owner_session = txn->owner_session;
            delivery->owner_generation = txn->owner_generation;
            delivery->request_id = txn->request_id;
        } else {
            delivery->status = WCN_BT_B3E_DELIVERY_BUFFERED_SLEEP;
        }
        return 0;
    }
    if (fake->mode == DELIVERY_FAILED) {
        delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
        return 0;
    }
    if (fake->mode == DELIVERY_UNKNOWN) {
        delivery->status = WCN_BT_B3E_DELIVERY_UNKNOWN;
        return 0;
    }
    if (txn->ack_required) {
        delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
        delivery->owner_session = txn->owner_session;
        delivery->owner_generation = txn->owner_generation;
        delivery->request_id = txn->request_id;
        if (fake->mode == DELIVERY_BAD_REQUEST_ID)
            delivery->request_id += 1u;
        if (fake->mode == DELIVERY_BAD_SESSION)
            delivery->owner_session ^= 1u;
        if (fake->mode == DELIVERY_BAD_GENERATION)
            delivery->owner_generation += 1u;
    } else {
        delivery->status = WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK;
    }
    return 0;
}

static struct wcn_bt_b3e_txn make_bt_txn(unsigned resource, unsigned set)
{
    struct wcn_bt_b3e_txn txn;
    std::memset(&txn, 0, sizeof(txn));
    txn.owner_session = 0x11112222u;
    txn.owner_generation = 7u;
    txn.client = WCN_BT_B3E_CLIENT_BT;
    txn.resource = static_cast<uint8_t>(resource);
    txn.set = static_cast<uint8_t>(set);
    txn.kind = (resource == WCN_BT_B3D_RES_RF_CLK2_PIN)
                   ? WCN_BT_B3E_TXN_CLOCK
                   : WCN_BT_B3E_TXN_REGULATOR;
    txn.buffered_sleep = (set == WCN_BT_B3D_SET_SLEEP) ? 1u : 0u;
    txn.ack_requested = 1u;
    txn.ack_required = txn.buffered_sleep ? 0u : 1u;
    txn.kvp_count = 1u;
    txn.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
    txn.kvp[0].key = (resource == WCN_BT_B3D_RES_RF_CLK2_PIN)
                         ? WCN_BT_B3D_KEY_PCCB
                         : WCN_BT_B3D_KEY_SWEN;
    txn.kvp[0].value = 1u;
    return txn;
}

static void test_b3e_negative_delivery_semantics()
{
    struct wcn_bt_b3e_model model;
    DeliveryFake fake = {DELIVERY_BAD_REQUEST_ID};
    wcn_bt_power_b3e_init(&model, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&model, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);

    struct wcn_bt_b3e_txn active = make_bt_txn(WCN_BT_B3D_RES_S3,
                                               WCN_BT_B3D_SET_ACTIVE);
    assert(wcn_bt_b3e_submit_txn(&model, &active) ==
           WCN_BT_B3E_ERR_ACK_CORRELATION);
    assert(model.unknown_mask != 0u);
    assert((model.confirmed_mask[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE] &
            WCN_BT_B3D_MASK_ENABLE) == 0u);

    struct wcn_bt_b3e_model session_bad;
    fake.mode = DELIVERY_BAD_SESSION;
    wcn_bt_power_b3e_init(&session_bad, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&session_bad, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn bad_session = active;
    assert(wcn_bt_b3e_submit_txn(&session_bad, &bad_session) ==
           WCN_BT_B3E_ERR_ACK_CORRELATION);

    struct wcn_bt_b3e_model gen_bad;
    fake.mode = DELIVERY_BAD_GENERATION;
    wcn_bt_power_b3e_init(&gen_bad, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&gen_bad, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn bad_gen = active;
    assert(wcn_bt_b3e_submit_txn(&gen_bad, &bad_gen) ==
           WCN_BT_B3E_ERR_ACK_CORRELATION);

    struct wcn_bt_b3e_model failed;
    fake.mode = DELIVERY_FAILED;
    wcn_bt_power_b3e_init(&failed, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&failed, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn nack = active;
    assert(wcn_bt_b3e_submit_txn(&failed, &nack) ==
           WCN_BT_B3E_ERR_DELIVERY_FAILED);
    assert(failed.counters.definite_failed == 1u);
    assert((failed.confirmed_mask[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE] &
            WCN_BT_B3D_MASK_ENABLE) == 0u);

    struct wcn_bt_b3e_model unknown;
    fake.mode = DELIVERY_UNKNOWN;
    wcn_bt_power_b3e_init(&unknown, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&unknown, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn timeout = active;
    assert(wcn_bt_b3e_submit_txn(&unknown, &timeout) ==
           WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    assert(unknown.unknown_mask != 0u);
    assert((unknown.confirmed_mask[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE] &
            WCN_BT_B3D_MASK_ENABLE) == 0u);

    // Sleep is buffered, not sent/confirmed; an ACK on that path is rejected.
    struct wcn_bt_b3e_model sleep_model;
    fake.mode = DELIVERY_OK;
    wcn_bt_power_b3e_init(&sleep_model, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&sleep_model, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn sleep = make_bt_txn(WCN_BT_B3D_RES_S3,
                                              WCN_BT_B3D_SET_SLEEP);
    assert(wcn_bt_b3e_submit_txn(&sleep_model, &sleep) == WCN_BT_B3E_OK);
    assert(sleep_model.counters.buffered_sleep == 1u);
    assert(wcn_bt_b3e_cell_state(&sleep_model, WCN_BT_B3D_RES_S3,
                                 WCN_BT_B3D_SET_SLEEP,
                                 WCN_BT_B3D_FIELD_ENABLE) ==
           WCN_BT_B3E_CELL_BUFFERED_SLEEP);
    assert((sleep_model.confirmed_mask[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_SLEEP] &
            WCN_BT_B3D_MASK_ENABLE) == 0u);
    assert(!wcn_bt_power_b3e_recovery_confirmed(&sleep_model));

    struct wcn_bt_b3e_model sleep_ack;
    fake.mode = DELIVERY_ACK_ON_BUFFERED_SLEEP;
    wcn_bt_power_b3e_init(&sleep_ack, b3e_delivery_submit, &fake);
    assert(wcn_bt_power_b3e_bind_owner(&sleep_ack, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn sleep2 = make_bt_txn(WCN_BT_B3D_RES_S3,
                                               WCN_BT_B3D_SET_SLEEP);
    assert(wcn_bt_b3e_submit_txn(&sleep_ack, &sleep2) ==
           WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    assert((sleep_ack.confirmed_mask[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_SLEEP] &
            WCN_BT_B3D_MASK_ENABLE) == 0u);
}


// Real B3e warm-transaction stream, independent of the sanitized order test:
// run the actual model for OFF1 (initialized ON -> OFF), ON and OFF2, then
// encode every active transaction through the shared v0 core.  The synthetic
// replies below exercise local correlation only; they are not captured ACKs.
static void test_b3e_warm_30_v0_frames_and_correlation()
{
    struct BtTrace segment[3] = {};
    const uint32_t sessions[3] = {0x51000001u, 0x51000002u, 0x51000003u};
    const uint32_t generations[3] = {11u, 12u, 13u};

    struct wcn_bt_b3e_model off1;
    assert(bt_setup_model(&off1, &segment[0], sessions[0], generations[0],
                          true) == WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&off1) == WCN_BT_B3E_OK);
    segment[0].count = 0;
    assert(wcn_bt_power_b3e_bt_release(&off1) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);

    struct wcn_bt_b3e_model on;
    assert(bt_setup_model(&on, &segment[1], sessions[1], generations[1],
                          true) == WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&on) == WCN_BT_B3E_OK);

    struct wcn_bt_b3e_model off2;
    assert(bt_setup_model(&off2, &segment[2], sessions[2], generations[2],
                          true) == WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&off2) == WCN_BT_B3E_OK);
    segment[2].count = 0;
    assert(wcn_bt_power_b3e_bt_release(&off2) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);

    rpmv0::RpmV0WireIdAllocator wire_ids;
    unsigned total_visible = 0u;
    unsigned total_ack_required = 0u;
    for (unsigned phase = 0u; phase < 3u; ++phase) {
        const struct BtTrace &tr = segment[phase];
        assert(tr.count == 11);
        unsigned visible = 0u;
        unsigned ack_required = 0u;
        for (int i = 0; i < tr.count; ++i) {
            const struct wcn_bt_b3e_txn &txn = tr.txns[i];
            if (txn.buffered_sleep) {
                assert(txn.resource == WCN_BT_B3D_RES_RF_CLK2_PIN);
                assert(txn.set == WCN_BT_B3D_SET_SLEEP);
                assert(txn.ack_required == 0u && txn.kvp_count == 1u);
                continue;
            }
            ++visible;
            if (txn.ack_required) ++ack_required;
            const struct wcn_bt_b3d_resource_desc *desc =
                wcn_bt_b3d_resource_desc(txn.resource);
            assert(desc != nullptr && txn.kvp_count == 1u);

            uint32_t wire_id = 0u;
            assert(wire_ids.take(&wire_id));
            assert(wire_id >= rpmv0::kFirstWireMessageId);

            std::vector<uint32_t> frame;
            const uint32_t bytes = build_v0_bt_request(txn, wire_id, frame);
            assert(bytes == 56u && frame.size() == 14u);
            assert((bytes % rpmv0::kFifoAlignmentBytes) == 0u);
            assert(frame[0] == rpmv0::kTxDataHeader0 && frame[1] == 0u &&
                   frame[2] == 40u && frame[3] == 0u &&
                   frame[4] == rpmv0::kRequestMagic && frame[5] == 32u &&
                   frame[6] == wire_id && frame[7] == txn.set &&
                   frame[8] == desc->resource_type &&
                   frame[9] == desc->resource_id && frame[10] == 12u &&
                   frame[11] == txn.kvp[0].key && frame[12] == 4u &&
                   frame[13] == txn.kvp[0].value);

            rpmv0::RpmV0WireTransaction record = {};
            record.local_request_id = txn.request_id;
            record.owner_session = sessions[phase];
            record.owner_generation = generations[phase];
            record.wire_message_id = wire_id;
            record.wait_mode = txn.ack_required ? rpmv0::RpmV0WaitMode::WaitAck
                                                : rpmv0::RpmV0WaitMode::NoWait;
            record.send_accepted = true;
            record.retired = false;

            // Synthetic success reply; explicitly host-only, never captured ACK.
            uint32_t reply_words[5] = {
                rpmv0::kReplyMagic, 12u, rpmv0::kReplyMsgIdType, 4u, wire_id};
            const rpmv0::RpmReply reply = rpmv0::parseRpmV0Reply(reply_words, 5u);
            assert(reply.status == rpmv0::RpmReplyParseStatus::Ok && !reply.remote_error);
            const rpmv0::RpmV0CorrelationResult got =
                rpmv0::correlateRpmV0Reply(record, reply, sessions[phase],
                                            generations[phase]);
            assert(got.local_request_id == txn.request_id);
            assert(got.wire_message_id == wire_id);
            assert(got.status == (txn.ack_required
                                      ? rpmv0::RpmV0CorrelationStatus::MatchedAck
                                      : rpmv0::RpmV0CorrelationStatus::NoWaitReplyObserved));
        }
        assert(visible == 10u);
        if (phase == 1u)
            assert(ack_required == 10u);
        else
            assert(ack_required == 2u);  // clock active + BOB pcv1 down
        total_visible += visible;
        total_ack_required += ack_required;
    }
    assert(total_visible == 30u && total_ack_required == 14u);
    assert(wire_ids.next() == 32u);

    // Local request ids are kept as uint64_t in each record and are never
    // cast into the uint32_t wire id; the fresh ON-phase model starts local
    // request_id at 1 while the wire allocator is already past 12.
    assert(segment[1].txns[0].request_id == 1u);
}

int main()
{
    test_v0_encode_and_mx_policy_boundary();
    test_b3e_warm_30_v0_frames_and_correlation();
    test_bt_submit_gate_no_false_success();
    test_b3e_negative_delivery_semantics();
    std::printf("PASS: BT B3e vs MX-only shared RPM boundary regressions\n");
    return 0;
}
