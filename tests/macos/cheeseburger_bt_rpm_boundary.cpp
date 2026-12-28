// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Host compatibility probe: Bluetooth B3e transactions versus the shared RPM
// entry's MX-only submit allowlist.  No hardware, RPM, PMIC or UART access.
//
// Observed GPU/W1 wire fact: the only on-device accepted request layout is the
// 14-word wrapper (0x00010009, 0, 40, 0, "req\0", 32, msg_id, set, type, id,
// 12, key, 4, value) with type rwcx/rwmx and key vlvl=384.  The vendor kernel
// rpm-smd.c builds a different rpm_message_header_v1 + KVP-list layout for
// regulators/clocks, and no on-device capture exists for smpa/ldoa/bobb/clka
// or multi-KVP frames.  This test therefore stops at the format boundary: it
// proves the current MX allowlist rejects BT resource frames without touching
// the ring, and checks the semantic B3e/gate negative cases.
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

static struct wcn_bt_b3e_baseline bt_make_baseline(unsigned resource)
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
    base.active_valid_mask = 0u;
    base.sleep_valid_mask = 0u;
    base.sleep_state = WCN_BT_B3E_SLEEP_INHERITS_ACTIVE;
    return base;
}

static int bt_setup_model(struct wcn_bt_b3e_model *model, BtTrace *trace,
                          uint32_t session, uint32_t generation)
{
    std::memset(trace, 0, sizeof(*trace));
    wcn_bt_power_b3e_init(model, bt_trace_submit, trace);
    int rc = wcn_bt_power_b3e_bind_owner(model, session, generation);
    if (rc != WCN_BT_B3E_OK) return rc;
    for (unsigned resource = 0; resource < WCN_BT_B3D_RESOURCE_COUNT;
         ++resource) {
        struct wcn_bt_b3e_baseline base = bt_make_baseline(resource);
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

// --------------------------------------------------------- format probe
static void test_bt_transaction_shape_vs_mx_allowlist()
{
    struct wcn_bt_b3e_model model;
    BtTrace trace;
    assert(bt_setup_model(&model, &trace, 0x11112222u, 7u) ==
           WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(trace.count >= 8);

    // First active regulator transaction is S3: smpa id 3, three KVPs
    // (swen, uv, ma).  Three 4-byte KVPs cannot be represented by the fixed
    // 14-word single-KVP MX frame.
    const struct wcn_bt_b3e_txn *s3 = &trace.txns[0];
    const struct wcn_bt_b3d_resource_desc *s3_desc =
        wcn_bt_b3d_resource_desc(s3->resource);
    assert(s3->kind == WCN_BT_B3E_TXN_REGULATOR);
    assert(s3->set == WCN_BT_B3D_SET_ACTIVE);
    assert(s3->resource == WCN_BT_B3D_RES_S3);
    assert(s3_desc != nullptr && s3_desc->resource_type == WCN_BT_B3D_RTYPE_SMPA &&
           s3_desc->resource_id == 3u);
    assert(s3->kvp_count == 3u);
    assert(s3->kvp[0].key == WCN_BT_B3D_KEY_SWEN &&
           s3->kvp[1].key == WCN_BT_B3D_KEY_UV &&
           s3->kvp[2].key == WCN_BT_B3D_KEY_MA);
    assert(kRpmRequestWordCount == 14u);

    // Active and buffered-sleep RF_CLK2_PIN transactions are clka id 5,
    // key pccb (single 4-byte KVP).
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
    assert(clk_desc != nullptr && clk_desc->resource_type == WCN_BT_B3D_RTYPE_CLKA &&
           clk_desc->resource_id == 5u);
    assert(clk_active->kvp_count == 1u &&
           clk_active->kvp[0].key == WCN_BT_B3D_KEY_PCCB);
    assert(clk_sleep->buffered_sleep == 1u &&
           clk_sleep->ack_required == 0u && clk_sleep->kvp_count == 1u);

    // Probe vector: copy the exact on-device 14-word wrapper shape (single
    // 4-byte KVP) but use the vendor clka/id5/pccb resource identifiers.  It
    // is not claimed to be a validated BT wire frame; the MX allowlist must
    // reject it because rwmx/id0/vlvl|swen is not satisfied.
    uint32_t clock_candidate[14] = {
        0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 1u, 0u,
        clk_desc->resource_type, clk_desc->resource_id, 12u,
        WCN_BT_B3D_KEY_PCCB, 4u, 1u,
    };
    assert(!isValidOwnerMxRequest(clock_candidate, 14u));

    // The S3 multi-KVP transaction has no 14-word single-KVP representation.
    // Any frame using its smpa/id3 resource type must also be rejected by the
    // MX-only allowlist; do not fabricate a multi-KVP outer header.
    uint32_t smpa_candidate[14] = {
        0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 1u, 0u,
        s3_desc->resource_type, s3_desc->resource_id, 12u,
        s3->kvp[0].key, 4u, s3->kvp[0].value,
    };
    assert(!isValidOwnerMxRequest(smpa_candidate, 14u));

    // End-to-end owner boundary: an open SharedEntry must refuse the BT clock
    // probe before any ring write or pending-consumer state; a real MX frame
    // on the same open owner is still accepted.
    rpmslot::RpmSessionArbiter arbiter(openPolicy());
    rpmslot::RpmSessionSlot slot(&arbiter);
    rpmsession::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry(&slot, &session);
    FakeRpmRing fake;
    openOwner(arbiter, slot, session, entry, fake);

    const uint32_t writes_before = fake.write_calls;
    assert(!entry.submit(rpmshared::RpmConsumer::Bluetooth,
                         clock_candidate, 14u));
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

int main()
{
    test_bt_transaction_shape_vs_mx_allowlist();
    test_bt_submit_gate_no_false_success();
    test_b3e_negative_delivery_semantics();
    std::printf("PASS: BT B3e vs MX-only shared RPM boundary regressions\n");
    return 0;
}
