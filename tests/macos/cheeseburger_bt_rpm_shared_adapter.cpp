// Host-only integration test: real shared RPM owner/session/ring and B3e
// transactions through the explicit v0 policy boundary.  No hardware/Kext/RPM
// access occurs here.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"
#include "CheeseburgerRpmSharedEntryCore.h"
#include "WcnBtRpmSharedAdapter.h"

namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmslot = cheeseburger_rpm_session;
namespace rpmsession = cheeseburger_rpm_owner_session;
namespace rpmv0 = cheeseburger_rpm_v0;
namespace rpmadapter = wcn_bt_rpm_shared_adapter;
using namespace cheeseburger_rpm_ring;
using namespace cheeseburger_rpm_owner_transport;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_rpm_test;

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

static std::vector<uint8_t> bytesOf(const std::vector<uint32_t> &words)
{
    std::vector<uint8_t> out;
    out.reserve(words.size() * 4u);
    for (uint32_t word : words) {
        for (uint32_t i = 0u; i < 4u; ++i)
            out.push_back(static_cast<uint8_t>((word >> (8u * i)) & 0xffu));
    }
    return out;
}

static std::vector<uint8_t> innerReply(uint32_t message_id)
{
    return bytesOf({rpmv0::kReplyMagic, 12u, rpmv0::kReplyMsgIdType, 4u,
                    message_id});
}

static std::vector<uint8_t> innerErrorReply(uint32_t message_id)
{
    const char text[] = "resource does not exist";
    const uint32_t text_len = static_cast<uint32_t>(sizeof(text) - 1u);
    const uint32_t padded = (text_len + 3u) & ~3u;
    std::vector<uint32_t> words(7u + padded / 4u, 0u);
    words[0] = rpmv0::kReplyMagic;
    words[1] = 20u + padded;
    words[2] = rpmv0::kReplyMsgIdType;
    words[3] = 4u;
    words[4] = message_id;
    words[5] = rpmv0::kReplyErrorType;
    words[6] = text_len;
    for (uint32_t i = 0u; i < text_len; ++i) {
        words[7u + i / 4u] |= static_cast<uint32_t>(
            static_cast<uint8_t>(text[i])) << ((i & 3u) * 8u);
    }
    return bytesOf(words);
}

static std::vector<uint32_t> dataFrame(uint32_t rcid, uint32_t cmd,
                                       const std::vector<uint8_t> &payload)
{
    const uint32_t chunk = static_cast<uint32_t>(payload.size());
    const uint32_t padded = (chunk + 7u) & ~7u;
    std::vector<uint32_t> words(4u + padded / 4u, 0u);
    words[0] = (rcid << 16u) | cmd;
    words[1] = 0u;
    words[2] = chunk;
    words[3] = 0u;
    for (uint32_t i = 0u; i < chunk; ++i) {
        words[4u + i / 4u] |= static_cast<uint32_t>(payload[i])
                              << ((i & 3u) * 8u);
    }
    return words;
}

static void push(FakeRpmRing &fake, const std::vector<uint32_t> &words)
{
    fake.pushRx(words.data(), static_cast<uint32_t>(words.size()));
}

static void consumeTx(FakeRpmRing &fake)
{
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
}

static void openOwner(rpmslot::RpmSessionArbiter &arbiter,
                      rpmslot::RpmSessionSlot &slot,
                      rpmsession::RpmOwnerSessionCore &session,
                      rpmshared::RpmSharedEntry &entry, FakeRpmRing &fake)
{
    (void)arbiter;
    (void)slot;
    (void)session;
    assert(entry.acquireProduction(fake.ops(), fake.layout));
    assert(entry.sendVersionRequest());
    consumeTx(fake);

    uint32_t version_request[2] = {};
    buildRpmVersionRequest(version_request);
    uint32_t version_ack[2] = {};
    buildRpmVersionAck(version_ack);
    fake.pushRx(version_request, 2u);
    fake.pushRx(version_ack, 2u);
    rpmshared::RpmSharedPollResult r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    consumeTx(fake);
    r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    consumeTx(fake);

    const std::vector<uint32_t> open = openFrame(3u, "rpm_requests", 13u);
    push(fake, open);
    r = entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    consumeTx(fake);
    uint32_t own_ack[2] = {};
    buildRpmOpenAck(1u, own_ack);
    fake.pushRx(own_ack, 2u);
    r = entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::LinkOpen);
    assert(entry.stage() == rpmshared::RpmSharedStage::Open);
    consumeTx(fake);
}

struct Harness {
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot;
    rpmsession::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry;
    FakeRpmRing fake;
    std::unique_ptr<rpmadapter::HostAdapter> adapter;
    std::vector<uint32_t> no_wait_ids;
    std::vector<uint32_t> published_ids;
    std::vector<std::vector<uint32_t>> published_frames;
    std::vector<wcn_bt_b3e_txn> published_txns;
    wcn_shared_rail_model *shared = nullptr;
    int inject_camera_on_s3_after = -1;
    int inject_wigig_on_s5_after = -1;
    uint32_t bob_no_wait_id = 0u;
    bool bob_pair_seen = false;
    bool flush_no_wait_on_wait = true;
    bool nack_no_wait_late = false;
    bool nack_next_wait = false;
    uint32_t wait_acks = 0u;
    uint32_t wait_nacks = 0u;
    uint32_t wait_ack_calls = 0u;
    int nack_wait_index = -1;
    bool fake_ack_without_consume = false;
    bool invalidate_owner_before_ack = false;
    uint32_t ack_owner_session_bias = 0u;
    uint32_t ack_owner_generation_bias = 0u;
    uint32_t ack_request_id_bias = 0u;
    uint32_t late_ignored = 0u;
    uint32_t late_nacks = 0u;

    explicit Harness(wcn_shared_rail_model *shared_rails = nullptr)
        : arbiter(openPolicy()), slot(&arbiter), entry(&slot, &session),
          shared(shared_rails)
    {
        openOwner(arbiter, slot, session, entry, fake);
        adapter = std::make_unique<rpmadapter::HostAdapter>(
            entry, rpmshared::RpmConsumer::Bluetooth,
            rpmadapter::AdapterHooks{this, &Harness::published,
                                     &Harness::wait_ack},
            shared,
            shared != nullptr
                ? rpmadapter::SharedRailPolicy::Required
                : rpmadapter::SharedRailPolicy::TestControlUnprotected);
    }

    static bool published(void *context, rpmshared::RpmSharedEntry &entry,
                          const struct wcn_bt_b3e_txn &txn, uint32_t wire_id)
    {
        (void)entry;
        Harness *self = static_cast<Harness *>(context);
        uint32_t frame[rpmadapter::kMaxB3eRequestWords] = {};
        uint32_t count = 0u;
        if (!self->fake.readTxTailFrame(frame,
                                        rpmadapter::kMaxB3eRequestWords,
                                        &count) ||
            !rpmadapter::validateB3eRequest(frame, count) ||
            frame[6] != wire_id)
            return false;
        self->published_ids.push_back(wire_id);
        self->published_frames.emplace_back(frame, frame + count);
        self->published_txns.push_back(txn);
        if (self->shared != nullptr &&
            self->inject_camera_on_s3_after >= 0 &&
            self->published_ids.size() ==
                static_cast<size_t>(self->inject_camera_on_s3_after)) {
            (void)wcn_shared_set(self->shared, WCN_BT_B3D_RES_S3,
                                 WCN_SHARED_CONSUMER_CAMERA,
                                 WCN_SHARED_RAIL_ON, 1352000u, 700u);
            self->inject_camera_on_s3_after = -1;
        }
        if (self->shared != nullptr &&
            self->inject_wigig_on_s5_after >= 0 &&
            self->published_ids.size() ==
                static_cast<size_t>(self->inject_wigig_on_s5_after)) {
            (void)wcn_shared_set(self->shared, WCN_BT_B3D_RES_S5,
                                 WCN_SHARED_CONSUMER_WIGIG,
                                 WCN_SHARED_RAIL_ON, 1800000u, 3000u);
            self->inject_wigig_on_s5_after = -1;
        }
        if (!txn.ack_required) {
            self->no_wait_ids.push_back(wire_id);
            if (txn.resource == WCN_BT_B3D_RES_BOB_PIN1 &&
                txn.kvp_count == 1u &&
                txn.kvp[0].key == WCN_BT_B3D_KEY_SWEN &&
                txn.kvp[0].value == 0u)
                self->bob_no_wait_id = wire_id;
        }
        consumeTx(self->fake);
        return true;
    }

    static bool wait_ack(void *context, rpmshared::RpmSharedEntry &entry,
                         const struct wcn_bt_b3e_txn &txn, uint32_t wire_id,
                         struct wcn_bt_b3e_delivery *delivery)
    {
        Harness *self = static_cast<Harness *>(context);
        if (self->fake_ack_without_consume) {
            self->fake_ack_without_consume = false;
            delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
            return true;
        }
        if (self->invalidate_owner_before_ack) {
            self->invalidate_owner_before_ack = false;
            const uint32_t owner = self->session.ownerGeneration();
            const uint32_t binding = self->session.bindingEpoch();
            const uint32_t claim = self->session.accessClaimSerial();
            (void)self->session.invalidateBindingWithoutIo(owner, binding,
                                                           claim);
            delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
            return true;
        }
        if (self->flush_no_wait_on_wait) {
            if (self->bob_no_wait_id != 0u &&
                txn.resource == WCN_BT_B3D_RES_BOB_PIN1 &&
                txn.kvp_count == 1u &&
                txn.kvp[0].key == WCN_BT_B3D_KEY_PCV1)
                self->bob_pair_seen = true;
            for (uint32_t late_id : self->no_wait_ids) {
                const std::vector<uint8_t> late =
                    self->nack_no_wait_late ? innerErrorReply(late_id)
                                            : innerReply(late_id);
                push(self->fake, dataFrame(3u, 9u, late));
                rpmshared::RpmSharedPollResult r = entry.poll();
                const rpmshared::RpmSharedEvent expected =
                    self->nack_no_wait_late
                        ? rpmshared::RpmSharedEvent::NoWaitNackObserved
                        : rpmshared::RpmSharedEvent::NoWaitReplyIgnored;
                if (r.event != expected || entry.stopped() ||
                    !entry.hasPending() ||
                    entry.pendingMessageId() != wire_id)
                    return false;
                if (self->nack_no_wait_late)
                    ++self->late_nacks;
                else
                    ++self->late_ignored;
            }
            self->no_wait_ids.clear();
        }
        const bool nack_this =
            self->nack_next_wait ||
            (self->nack_wait_index >= 0 &&
             self->wait_ack_calls ==
                 static_cast<uint32_t>(self->nack_wait_index));
        ++self->wait_ack_calls;
        const std::vector<uint8_t> reply =
            nack_this ? innerErrorReply(wire_id) : innerReply(wire_id);
        push(self->fake, dataFrame(3u, 9u, reply));
        rpmshared::RpmSharedPollResult r = entry.poll();
        if (r.event != rpmshared::RpmSharedEvent::ReplyReady ||
            r.reply_consumer != rpmshared::RpmConsumer::Bluetooth)
            return false;
        uint32_t words[64] = {};
        uint32_t count = 0u;
        if (!entry.receive(rpmshared::RpmConsumer::Bluetooth, words, 64u,
                           &count))
            return false;
        const RpmReply parsed = parseRpmReply(words, count);
        if (parsed.status != RpmReplyParseStatus::Ok ||
            parsed.message_id != wire_id)
            return false;
        if (parsed.remote_error) {
            delivery->status = WCN_BT_B3E_DELIVERY_FAILED;
            ++self->wait_nacks;
        } else {
            delivery->status = WCN_BT_B3E_DELIVERY_ACKED;
            delivery->owner_session = txn.owner_session +
                                      self->ack_owner_session_bias;
            delivery->owner_generation = txn.owner_generation +
                                         self->ack_owner_generation_bias;
            delivery->request_id = txn.request_id +
                                   self->ack_request_id_bias;
            ++self->wait_acks;
        }
        return true;
    }

    int submit_adapter(const struct wcn_bt_b3e_txn *txn,
                       struct wcn_bt_b3e_delivery *delivery)
    {
        return rpmadapter::HostAdapter::submitCallback(adapter.get(), txn,
                                                       delivery);
    }

    bool submit_mx_no_wait(rpmshared::RpmConsumer consumer, uint32_t id)
    {
        uint32_t request[kRpmRequestWordCount] = {};
        if (!buildMxRequest(id, MxSet::Active, MxKey::Level, 128u, request))
            return false;
        if (!entry.submitV0WithPolicy(
                consumer, request, kRpmRequestWordCount,
                rpmv0::RpmV0WaitMode::NoWait,
                &cheeseburger_rpm_owner_transport::isValidOwnerMxRequest))
            return false;
        consumeTx(fake);
        return true;
    }
};

static struct wcn_bt_b3d_setpoint off_point(unsigned resource)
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

static struct wcn_bt_b3e_baseline make_baseline(unsigned resource)
{
    struct wcn_bt_b3e_baseline base;
    std::memset(&base, 0, sizeof(base));
    const struct wcn_bt_b3d_resource_desc *desc =
        wcn_bt_b3d_resource_desc(resource);
    base.active = off_point(resource);
    base.sleep = base.active;
    if (desc->is_clock) {
        base.active_valid_mask = WCN_BT_B3D_MASK_ENABLE;
        base.sleep_valid_mask = WCN_BT_B3D_MASK_ENABLE;
        base.sleep_state = WCN_BT_B3E_SLEEP_EXPLICIT;
    } else {
        base.active_valid_mask = desc->supported_mask;
        base.sleep_valid_mask = 0u;
        base.sleep_state = WCN_BT_B3E_SLEEP_INHERITS_ACTIVE;
    }
    return base;
}

static int warmup_submit(void *context, const struct wcn_bt_b3e_txn *txn,
                         struct wcn_bt_b3e_delivery *delivery)
{
    (void)context;
    std::memset(delivery, 0, sizeof(*delivery));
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

static int setup_b3e_model(struct wcn_bt_b3e_model *model, Harness &h,
                           bool use_adapter, bool warm)
{
    std::memset(model, 0, sizeof(*model));
    wcn_bt_power_b3e_init(
        model,
        use_adapter ? &rpmadapter::HostAdapter::submitCallback
                    : &warmup_submit,
        use_adapter ? static_cast<void *>(h.adapter.get()) : nullptr);
    const uint32_t session = h.entry.sessionGeneration();
    const uint32_t generation = h.entry.sessionBindingEpoch();
    int rc = wcn_bt_power_b3e_bind_owner(model, session, generation);
    if (rc != WCN_BT_B3E_OK)
        return rc;
    for (unsigned resource = 0u; resource < WCN_BT_B3D_RESOURCE_COUNT;
         ++resource) {
        struct wcn_bt_b3e_baseline base = make_baseline(resource);
        if (!warm) {
            base.active_valid_mask = 0u;
            base.sleep_valid_mask = 0u;
        }
        const unsigned source = wcn_bt_b3d_resource_desc(resource)->is_clock
                                    ? WCN_BT_B3E_BASELINE_OWNER_RECONCILED
                                    : WCN_BT_B3E_BASELINE_OWNER_BOOT;
        rc = wcn_bt_power_b3e_set_baseline(model, resource, &base, source,
                                           session, generation);
        if (rc != WCN_BT_B3E_OK)
            return rc;
    }
    return WCN_BT_B3E_OK;
}

static struct wcn_bt_b3e_txn make_bob_swen0(uint32_t session,
                                              uint32_t generation)
{
    struct wcn_bt_b3e_txn txn;
    std::memset(&txn, 0, sizeof(txn));
    txn.owner_session = session;
    txn.owner_generation = generation;
    txn.client = WCN_BT_B3E_CLIENT_BT;
    txn.resource = WCN_BT_B3D_RES_BOB_PIN1;
    txn.set = WCN_BT_B3D_SET_ACTIVE;
    txn.kind = WCN_BT_B3E_TXN_REGULATOR;
    txn.ack_requested = 0u;
    txn.ack_required = 0u;
    txn.kvp_count = 1u;
    txn.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
    txn.kvp[0].key = WCN_BT_B3D_KEY_SWEN;
    txn.kvp[0].value = 0u;
    return txn;
}

static struct wcn_bt_b3e_txn make_bob_pcv1_wait(uint32_t session,
                                                 uint32_t generation)
{
    struct wcn_bt_b3e_txn txn;
    std::memset(&txn, 0, sizeof(txn));
    txn.owner_session = session;
    txn.owner_generation = generation;
    txn.client = WCN_BT_B3E_CLIENT_BT;
    txn.resource = WCN_BT_B3D_RES_BOB_PIN1;
    txn.set = WCN_BT_B3D_SET_ACTIVE;
    txn.kind = WCN_BT_B3E_TXN_REGULATOR;
    txn.ack_requested = 1u;
    txn.ack_required = 1u;
    txn.kvp_count = 1u;
    txn.kvp[0].field = WCN_BT_B3D_FIELD_VOLTAGE;
    txn.kvp[0].key = WCN_BT_B3D_KEY_PCV1;
    txn.kvp[0].value = 3312000u;
    return txn;
}

static void test_bob_nowait_then_wait_and_late_ack()
{
    Harness h;
    struct wcn_bt_b3e_model model;
    std::memset(&model, 0, sizeof(model));
    wcn_bt_power_b3e_init(&model, &rpmadapter::HostAdapter::submitCallback,
                          h.adapter.get());
    assert(wcn_bt_power_b3e_bind_owner(&model, h.entry.sessionGeneration(),
                                       h.entry.sessionBindingEpoch()) ==
           WCN_BT_B3E_OK);
    uint32_t session = h.entry.sessionGeneration();
    uint32_t generation = h.entry.sessionBindingEpoch();

    // OFF path: BOB swen=0 is the first NoWait, followed immediately by the
    // same rail's pcv1 downward request which is WaitAck.
    struct wcn_bt_b3e_txn no_wait = make_bob_swen0(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &no_wait) == WCN_BT_B3E_OK);
    assert(model.counters.queued_no_ack == 1u);
    assert(!h.entry.hasPending());
    assert(h.entry.nextWireMessageId() == 3u);

    struct wcn_bt_b3e_txn wait = make_bob_pcv1_wait(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &wait) == WCN_BT_B3E_OK);
    assert(model.counters.ack_required == 1u);
    assert(h.wait_acks == 1u && h.late_ignored == 1u);
    assert(h.bob_pair_seen);
    assert(!h.entry.hasPending() && !h.entry.replyReady());
    assert(h.entry.nextWireMessageId() == 4u);
}

static void test_no_wait_normal_reply_before_next_operation()
{
    Harness h;
    struct wcn_bt_b3e_model model;
    std::memset(&model, 0, sizeof(model));
    wcn_bt_power_b3e_init(&model, &rpmadapter::HostAdapter::submitCallback,
                          h.adapter.get());
    const uint32_t session = h.entry.sessionGeneration();
    const uint32_t generation = h.entry.sessionBindingEpoch();
    assert(wcn_bt_power_b3e_bind_owner(&model, session, generation) ==
           WCN_BT_B3E_OK);

    struct wcn_bt_b3e_txn no_wait = make_bob_swen0(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &no_wait) == WCN_BT_B3E_OK);
    assert(h.published_ids.size() == 1u && h.no_wait_ids.size() == 1u);
    const uint32_t no_wait_id = h.published_ids[0];
    // This reply is consumed as a normal NoWait reply before the next
    // transaction; the harness must not also replay it as a late reply.
    h.no_wait_ids.clear();
    push(h.fake, dataFrame(3u, 9u, innerReply(no_wait_id)));
    rpmshared::RpmSharedPollResult r = h.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::NoWaitReplyIgnored);
    assert(!h.entry.stopped() && !h.entry.hasPending());
    assert(h.entry.activeWireTransactions() == 0u);
    assert(h.entry.noWaitSubmits() == 1u);

    struct wcn_bt_b3e_txn wait =
        make_bob_pcv1_wait(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &wait) == WCN_BT_B3E_OK);
    assert(h.wait_acks == 1u && h.late_ignored == 0u);
    assert(!h.entry.hasPending() && !h.entry.replyReady());
}

static void test_wait_nack_is_failed_not_delivered_to_other_consumer()
{
    Harness h;
    h.nack_next_wait = true;
    struct wcn_bt_b3e_model model;
    std::memset(&model, 0, sizeof(model));
    wcn_bt_power_b3e_init(&model, &rpmadapter::HostAdapter::submitCallback,
                          h.adapter.get());
    assert(wcn_bt_power_b3e_bind_owner(&model, h.entry.sessionGeneration(),
                                       h.entry.sessionBindingEpoch()) ==
           WCN_BT_B3E_OK);
    uint32_t session = h.entry.sessionGeneration();
    uint32_t generation = h.entry.sessionBindingEpoch();
    struct wcn_bt_b3e_txn wait = make_bob_pcv1_wait(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &wait) ==
           WCN_BT_B3E_ERR_DELIVERY_FAILED);
    assert(model.counters.definite_failed == 1u);
    assert(model.counters.queued_no_ack == 0u);
    assert(h.wait_nacks == 1u && h.wait_acks == 0u);
    assert(!h.entry.hasPending() && !h.entry.stopped());
}

static void test_no_wait_nack_while_wait_pending()
{
    Harness h;
    h.nack_no_wait_late = true;
    struct wcn_bt_b3e_model model;
    std::memset(&model, 0, sizeof(model));
    wcn_bt_power_b3e_init(&model, &rpmadapter::HostAdapter::submitCallback,
                          h.adapter.get());
    assert(wcn_bt_power_b3e_bind_owner(&model, h.entry.sessionGeneration(),
                                       h.entry.sessionBindingEpoch()) ==
           WCN_BT_B3E_OK);
    uint32_t session = h.entry.sessionGeneration();
    uint32_t generation = h.entry.sessionBindingEpoch();
    struct wcn_bt_b3e_txn no_wait = make_bob_swen0(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &no_wait) == WCN_BT_B3E_OK);
    struct wcn_bt_b3e_txn wait = make_bob_pcv1_wait(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &wait) == WCN_BT_B3E_OK);
    assert(h.late_nacks == 1u && h.wait_acks == 1u);
    assert(h.entry.noWaitNacks() == 1u && h.entry.lateNoWaitReplies() == 0u);
    assert(!h.entry.hasPending() && !h.entry.stopped());
}

static void test_irq_failure_is_unknown_and_no_wait_not_queued()
{
    Harness h;
    h.fake.irq_ok = false;
    struct wcn_bt_b3e_model model;
    std::memset(&model, 0, sizeof(model));
    wcn_bt_power_b3e_init(&model, &rpmadapter::HostAdapter::submitCallback,
                          h.adapter.get());
    assert(wcn_bt_power_b3e_bind_owner(&model, h.entry.sessionGeneration(),
                                       h.entry.sessionBindingEpoch()) ==
           WCN_BT_B3E_OK);
    uint32_t session = h.entry.sessionGeneration();
    uint32_t generation = h.entry.sessionBindingEpoch();
    struct wcn_bt_b3e_txn no_wait = make_bob_swen0(session, generation);
    assert(wcn_bt_b3e_submit_txn(&model, &no_wait) ==
           WCN_BT_B3E_ERR_DELIVERY_UNKNOWN);
    assert(model.counters.unknown == 1u);
    assert(model.counters.queued_no_ack == 0u);
    assert(model.counters.definite_failed == 0u);
    assert(!h.entry.hasPending() && h.entry.stopped());
    assert(h.entry.nextWireMessageId() == 3u);
}

static void test_full_30_active_plus_3_buffered_sleep_replay()
{
    // Warm-phase replay: each phase uses a fresh warm B3e model bound to the
    // same shared session.  It is a full transaction stream, not a single
    // B3e model state machine continued across unconfirmed NoWait releases.
    Harness h;
    struct wcn_bt_b3e_model off1;
    struct wcn_bt_b3e_model on;
    struct wcn_bt_b3e_model off2;
    assert(setup_b3e_model(&off1, h, false, true) == WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&off1) == WCN_BT_B3E_OK);
    off1.counters = {};
    off1.submit = &rpmadapter::HostAdapter::submitCallback;
    off1.ctx = h.adapter.get();
    assert(wcn_bt_power_b3e_bt_release(&off1) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);

    assert(setup_b3e_model(&on, h, true, true) == WCN_BT_B3E_OK);
    on.counters = {};
    assert(wcn_bt_power_b3e_bt_acquire(&on) == WCN_BT_B3E_OK);

    assert(setup_b3e_model(&off2, h, false, true) == WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&off2) == WCN_BT_B3E_OK);
    off2.counters = {};
    off2.submit = &rpmadapter::HostAdapter::submitCallback;
    off2.ctx = h.adapter.get();
    assert(wcn_bt_power_b3e_bt_release(&off2) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);

    const uint64_t transactions = off1.counters.transactions +
                                  on.counters.transactions +
                                  off2.counters.transactions;
    const uint64_t ack_required = off1.counters.ack_required +
                                  on.counters.ack_required +
                                  off2.counters.ack_required;
    const uint64_t queued_no_ack = off1.counters.queued_no_ack +
                                   on.counters.queued_no_ack +
                                   off2.counters.queued_no_ack;
    const uint64_t buffered_sleep = off1.counters.buffered_sleep +
                                    on.counters.buffered_sleep +
                                    off2.counters.buffered_sleep;
    assert(transactions == 33u && ack_required == 14u &&
           queued_no_ack == 16u && buffered_sleep == 3u);
    assert(off1.counters.unknown == 0u && on.counters.unknown == 0u &&
           off2.counters.unknown == 0u);
    assert(h.published_ids.size() == 30u);
    for (uint32_t i = 0u; i < h.published_ids.size(); ++i)
        assert(h.published_ids[i] == i + 2u);
    assert(h.entry.nextWireMessageId() == 32u);
    assert(h.entry.submits(rpmshared::RpmConsumer::Bluetooth) == 30u);
    assert(h.entry.noWaitSubmits() == 16u);
    assert(h.wait_acks == 14u && h.wait_nacks == 0u);
    assert(h.late_ignored > 0u && h.bob_pair_seen);
    assert(h.entry.activeWireTransactions() == 7u);
    assert(h.entry.availableWireSlots() == 57u);
    assert(!h.entry.hasPending() && !h.entry.replyReady());
}

static void test_capacity_admission_boundary_interleaving_and_retry()
{
    // Continuous shared-entry state transition: a real warm ON B3e model is
    // released after other-consumer ledger state exists, so capacity and the
    // reservation are carried across the actual OFF sequence.
    Harness h;
    h.flush_no_wait_on_wait = false;

    // Seed the real session ledger with 55 NoWait entries from another
    // consumer, with no replies.  Nine slots remain; one release group needs
    // 8 persistent slots plus 2 consumer-margin slots = 10.
    for (uint32_t i = 0u; i < 55u; ++i)
        assert(h.submit_mx_no_wait(rpmshared::RpmConsumer::Wifi, i + 2u));
    assert(h.entry.activeWireTransactions() == 55u);
    assert(h.entry.availableWireSlots() == 9u);
    assert(h.entry.nextWireMessageId() == 57u);
    assert(!h.entry.hasPending());

    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(rpmadapter::plannedPeakExtraSlots(release_ops, 1u) == 8u);
    const rpmadapter::B3ePowerOp pair[2] = {
        rpmadapter::B3ePowerOp::Release, rpmadapter::B3ePowerOp::Acquire};
    assert(rpmadapter::plannedPeakExtraSlots(pair, 2u) == 16u);
    const rpmadapter::B3ePowerOp triple[3] = {
        rpmadapter::B3ePowerOp::Release, rpmadapter::B3ePowerOp::Acquire,
        rpmadapter::B3ePowerOp::Release};
    assert(rpmadapter::plannedPeakExtraSlots(triple, 3u) == 16u);

    // Prepare an ON-state B3e model without using the shared ledger, then
    // switch its callback to the real adapter.  Admission must fail at
    // position zero: no TX/IRQ, no wire-id claim, no partial release, and no
    // false power success.
    struct wcn_bt_b3e_model model;
    assert(setup_b3e_model(&model, h, false, true) == WCN_BT_B3E_OK);
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    model.counters = {};
    model.submit = &rpmadapter::HostAdapter::submitCallback;
    model.ctx = h.adapter.get();
    const uint32_t writes = h.fake.write_calls;
    const uint32_t irqs = h.fake.irq_calls;
    const uint32_t next_id = h.entry.nextWireMessageId();
    assert(!h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(h.fake.write_calls == writes && h.fake.irq_calls == irqs);
    assert(h.entry.nextWireMessageId() == next_id);
    assert(model.counters.transactions == 0u && model.bt_held == 1u &&
           model.local_release_complete == 0u);
    assert(h.published_ids.empty());

    // A late reply for seeded id 2 retires one Wifi NoWait entry.  The group
    // now fits exactly (54 active + 8 reserved + 2 margin = 64) and retries.
    const std::vector<uint8_t> late2 = innerReply(2u);
    push(h.fake, dataFrame(3u, 9u, late2));
    rpmshared::RpmSharedPollResult r = h.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::NoWaitReplyIgnored);
    assert(h.entry.activeWireTransactions() == 54u);
    assert(h.entry.availableWireSlots() == 10u);
    assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(h.adapter->reservationSlots() == 8u);
    assert(h.entry.reservedWireSlots() == 8u);
    assert(h.entry.availableWireSlots() == 2u);

    // Interleaved Wifi/GPU NoWait requests may consume only the two margin
    // slots; they cannot steal the eight reserved slots.  A third one is
    // refused with zero write while the B3e reservation remains intact.
    assert(h.submit_mx_no_wait(rpmshared::RpmConsumer::Wifi, 57u));
    assert(h.entry.availableWireSlots() == 1u);
    assert(h.submit_mx_no_wait(rpmshared::RpmConsumer::Gpu, 58u));
    assert(h.entry.availableWireSlots() == 0u);
    const uint32_t interleaved_writes = h.fake.write_calls;
    assert(!h.submit_mx_no_wait(rpmshared::RpmConsumer::Wifi, 59u));
    assert(h.fake.write_calls == interleaved_writes);
    assert(h.entry.nextWireMessageId() == 59u);
    assert(h.entry.reservedWireSlots() == 8u);

    // The reserved release executes completely: 2 WaitAck (temporary) and
    // 8 NoWait (persistent) plus one buffered sleep that consumes no id.
    assert(wcn_bt_power_b3e_bt_release(&model) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);
    assert(model.counters.transactions == 11u &&
           model.counters.ack_required == 2u &&
           model.counters.queued_no_ack == 8u &&
           model.counters.buffered_sleep == 1u &&
           model.counters.unknown == 0u);
    assert(h.wait_acks == 2u && h.wait_nacks == 0u);
    assert(h.entry.activeWireTransactions() == 64u);
    assert(h.entry.reservedWireSlots() == 0u);
    assert(h.entry.nextWireMessageId() == 69u);
    assert(h.adapter->releaseSequence());
    assert(!h.adapter->releaseSequence());

    // Full ledger: another group is rejected before any publish/id claim.
    const uint32_t final_writes = h.fake.write_calls;
    const uint32_t final_irqs = h.fake.irq_calls;
    assert(!h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(h.fake.write_calls == final_writes &&
           h.fake.irq_calls == final_irqs);
    assert(h.entry.nextWireMessageId() == 69u);
}

static void test_capacity_admission_survives_rebuild()
{
    Harness h;
    for (uint32_t i = 0u; i < 55u; ++i)
        assert(h.submit_mx_no_wait(rpmshared::RpmConsumer::Wifi, i + 2u));
    assert(h.entry.activeWireTransactions() == 55u);
    assert(h.entry.release());

    rpmslot::RpmSessionSlot slot2(&h.arbiter);
    rpmshared::RpmSharedEntry rebuilt(&slot2, &h.session);
    openOwner(h.arbiter, slot2, h.session, rebuilt, h.fake);
    assert(rebuilt.activeWireTransactions() == 55u);

    rpmadapter::HostAdapter rebuilt_adapter(
        rebuilt, rpmshared::RpmConsumer::Bluetooth,
        rpmadapter::AdapterHooks{&h, &Harness::published,
                                 &Harness::wait_ack},
        nullptr, rpmadapter::SharedRailPolicy::TestControlUnprotected);
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(!rebuilt_adapter.reserveSequence(release_ops, 1u, 2u));
    assert(rebuilt.nextWireMessageId() == 57u);

    const std::vector<uint8_t> late2 = innerReply(2u);
    push(h.fake, dataFrame(3u, 9u, late2));
    rpmshared::RpmSharedPollResult r = rebuilt.poll();
    assert(r.event == rpmshared::RpmSharedEvent::StaleNoWaitReplyIgnored);
    assert(rebuilt.staleNoWaitReplies() == 1u);
    assert(rebuilt.activeWireTransactions() == 54u);
    assert(rebuilt_adapter.reserveSequence(release_ops, 1u, 2u));
    assert(rebuilt.reservedWireSlots() == 8u);
    assert(rebuilt_adapter.releaseSequence());
    assert(rebuilt.reservedWireSlots() == 0u);
}

static void test_b3e_production_submit_still_rejects_bt()
{
    Harness h;
    struct wcn_bt_b3e_txn txn;
    std::memset(&txn, 0, sizeof(txn));
    txn.owner_session = h.entry.sessionGeneration();
    txn.owner_generation = h.entry.sessionBindingEpoch();
    txn.client = WCN_BT_B3E_CLIENT_BT;
    txn.resource = WCN_BT_B3D_RES_BOB_PIN1;
    txn.set = WCN_BT_B3D_SET_ACTIVE;
    txn.kind = WCN_BT_B3E_TXN_REGULATOR;
    txn.ack_required = 1u;
    txn.kvp_count = 1u;
    txn.kvp[0].key = WCN_BT_B3D_KEY_PCV1;
    txn.kvp[0].value = 3312000u;
    uint32_t wire_id = h.entry.nextWireMessageId();
    uint32_t frame[rpmadapter::kMaxB3eRequestWords] = {};
    const uint32_t bytes = rpmadapter::encodeB3eRequest(
        txn, wire_id, frame, rpmadapter::kMaxB3eRequestWords);
    assert(bytes != 0u);
    const uint32_t writes = h.fake.write_calls;
    assert(!h.entry.submit(rpmshared::RpmConsumer::Bluetooth, frame,
                           bytes / 4u));
    assert(h.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::RequestInvalid);
    assert(h.fake.write_calls == writes && !h.entry.hasPending());
}



static void set_shared_other(wcn_shared_rail_model &shared,
                             unsigned resource, unsigned consumer,
                             uint8_t state, uint32_t voltage_uv,
                             uint32_t load_ua)
{
    assert(wcn_shared_set(&shared, resource, consumer, state, voltage_uv,
                          load_ua) == 0);
}

static void test_shared_off_preserves_historical_b3e_frames()
{
    // Control: no shared model, historical path.
    Harness control;
    wcn_bt_b3e_model ctrl_model;
    assert(setup_b3e_model(&ctrl_model, control, true, true) ==
           WCN_BT_B3E_OK);
    const rpmadapter::B3ePowerOp acquire_ops[1] = {
        rpmadapter::B3ePowerOp::Acquire};
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(control.adapter->reserveSequence(acquire_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_acquire(&ctrl_model) == WCN_BT_B3E_OK);
    assert(control.adapter->releaseSequence());
    assert(control.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_release(&ctrl_model) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);
    assert(control.adapter->releaseSequence());

    // Shared model with every other consumer explicitly OFF: admission and
    // stream must be identical to the historical path.
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);
    Harness h(&shared);
    wcn_bt_b3e_model model;
    assert(setup_b3e_model(&model, h, true, true) == WCN_BT_B3E_OK);
    assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(h.adapter->releaseSequence());

    for (unsigned r = 0u; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        struct wcn_shared_aggregate agg;
        assert(wcn_shared_aggregate(&shared, r, &agg) == 0);
        assert(agg.enable == WCN_SHARED_RAIL_ON);
        assert(agg.any_unknown == 0u);
    }

    assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_release(&model) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);
    assert(h.adapter->releaseSequence());

    assert(h.published_ids == control.published_ids);
    assert(h.published_frames == control.published_frames);
    assert(h.published_txns.size() == control.published_txns.size());
    assert(h.wait_acks == control.wait_acks);
    assert(h.wait_nacks == 0u);

    // NoWait OFF frames are only queued, never a confirmed OFF.  The clock
    // disable is a WaitAck path (confirmed -> BT OFF); NoWait resources remain
    // UNKNOWN in the shared model even though every other consumer is OFF.
    for (unsigned r = 0u; r < WCN_BT_B3D_RESOURCE_COUNT; ++r) {
        struct wcn_shared_aggregate agg;
        assert(wcn_shared_aggregate(&shared, r, &agg) == 0);
        assert(agg.enable != WCN_SHARED_RAIL_ON);
        assert(wcn_shared_bt_release_safe(&shared, r) == 1);
        if (r == WCN_BT_B3D_RES_RF_CLK2_PIN)
            assert(agg.enable == WCN_SHARED_RAIL_OFF);
        else
            assert(agg.enable == WCN_SHARED_RAIL_UNKNOWN);
    }
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));
}

static void test_shared_held_or_unknown_blocks_release_zero_io()
{
    struct Case {
        unsigned resource;
        unsigned consumer;
        uint8_t state;
        uint32_t voltage_uv;
        uint32_t load_ua;
        uint8_t expected_blocker;
    };
    const Case cases[] = {
        {WCN_BT_B3D_RES_S3, WCN_SHARED_CONSUMER_CAMERA,
         WCN_SHARED_RAIL_ON, 1352000u, 700u,
         WCN_SHARED_BLOCK_OTHER_ON_RELEASE},
        {WCN_BT_B3D_RES_S5, WCN_SHARED_CONSUMER_WIGIG,
         WCN_SHARED_RAIL_ON, 1800000u, 3000u,
         WCN_SHARED_BLOCK_OTHER_ON_RELEASE},
        {WCN_BT_B3D_RES_L7, WCN_SHARED_CONSUMER_ICNSS,
         WCN_SHARED_RAIL_ON, 1800000u, 2000u,
         WCN_SHARED_BLOCK_OTHER_ON_RELEASE},
        {WCN_BT_B3D_RES_L17, WCN_SHARED_CONSUMER_ICNSS,
         WCN_SHARED_RAIL_ON, 1304000u, 2000u,
         WCN_SHARED_BLOCK_OTHER_ON_RELEASE},
        {WCN_BT_B3D_RES_L25, WCN_SHARED_CONSUMER_ICNSS,
         WCN_SHARED_RAIL_ON, 3312000u, 2000u,
         WCN_SHARED_BLOCK_OTHER_ON_RELEASE},
        {WCN_BT_B3D_RES_RF_CLK2_PIN, WCN_SHARED_CONSUMER_ICNSS,
         WCN_SHARED_RAIL_ON, 0u, 0u,
         WCN_SHARED_BLOCK_OTHER_ON_RELEASE},
        {WCN_BT_B3D_RES_S3, WCN_SHARED_CONSUMER_CAMERA,
         WCN_SHARED_RAIL_UNKNOWN, 0u, 0u,
         WCN_SHARED_BLOCK_OTHER_UNKNOWN},
        {WCN_BT_B3D_RES_L7, WCN_SHARED_CONSUMER_ICNSS,
         WCN_SHARED_RAIL_UNKNOWN, 0u, 0u,
         WCN_SHARED_BLOCK_OTHER_UNKNOWN},
    };
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};

    for (const Case &c : cases) {
        wcn_shared_rail_model shared;
        wcn_shared_rails_init_known_off(&shared);
        set_shared_other(shared, c.resource, c.consumer, c.state,
                         c.voltage_uv, c.load_ua);
        Harness h(&shared);
        const uint32_t reads = h.fake.read_calls;
        const uint32_t writes = h.fake.write_calls;
        const uint32_t irqs = h.fake.irq_calls;
        const uint32_t next_id = h.entry.nextWireMessageId();
        const uint32_t submits = h.entry.submits(rpmshared::RpmConsumer::Bluetooth);
        assert(!h.adapter->reserveSequence(release_ops, 1u, 2u));
        assert(h.adapter->reservationToken() == 0u);
        assert(h.entry.reservedWireSlots() == 0u);
        assert(h.fake.read_calls == reads && h.fake.write_calls == writes &&
               h.fake.irq_calls == irqs);
        assert(h.entry.nextWireMessageId() == next_id);
        assert(h.entry.submits(rpmshared::RpmConsumer::Bluetooth) == submits);
        assert(h.published_ids.empty());
        const wcn_shared_bt_check &admission =
            h.adapter->lastSharedBlocker();
        assert(!admission.allowed);
        assert(admission.blocker == c.expected_blocker);
        assert(admission.resource == c.resource);
        assert(admission.consumer == c.consumer);

        // Even bypassing sequence admission, an actual active BT disable
        // frame must be refused before SharedEntry sees it.  Zero TX/IRQ,
        // no wire id consumed and no ledger entry allocated.
        struct wcn_bt_b3e_txn txn;
        std::memset(&txn, 0, sizeof(txn));
        txn.owner_session = h.entry.sessionGeneration();
        txn.owner_generation = h.entry.sessionBindingEpoch();
        txn.client = WCN_BT_B3E_CLIENT_BT;
        txn.resource = (uint8_t)c.resource;
        txn.set = WCN_BT_B3D_SET_ACTIVE;
        const struct wcn_bt_b3d_resource_desc *desc =
            wcn_bt_b3d_resource_desc(c.resource);
        txn.kind = desc->is_clock ? WCN_BT_B3E_TXN_CLOCK
                                  : WCN_BT_B3E_TXN_REGULATOR;
        txn.ack_required = 1u;
        txn.kvp_count = 1u;
        txn.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
        txn.kvp[0].key = desc->enable_key;
        txn.kvp[0].value = 0u;
        wcn_bt_b3e_delivery delivery;
        assert(h.adapter->submit(&txn, &delivery) == 0);
        assert(delivery.status == WCN_BT_B3E_DELIVERY_FAILED);
        const wcn_shared_bt_check &submitted =
            h.adapter->lastSharedBlocker();
        assert(!submitted.allowed);
        assert(submitted.resource == c.resource);
        assert(submitted.consumer == c.consumer);
        if (c.state == WCN_SHARED_RAIL_ON)
            assert(submitted.blocker == WCN_SHARED_BLOCK_OTHER_ON_DISABLE);
        else
            assert(submitted.blocker == WCN_SHARED_BLOCK_OTHER_UNKNOWN);
        assert(h.fake.read_calls == reads && h.fake.write_calls == writes &&
               h.fake.irq_calls == irqs);
        assert(h.entry.nextWireMessageId() == next_id);
        assert(h.entry.noWaitSubmits() == 0u);
        assert(h.published_ids.empty());
    }
}

static void test_shared_bob_exclusive_and_nowait_not_off()
{
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);
    assert(shared.rails[WCN_BT_B3D_RES_BOB_PIN1].potential_mask ==
           WCN_SHARED_BIT(WCN_SHARED_CONSUMER_BT));
    assert(wcn_shared_set_bt(&shared, WCN_BT_B3D_RES_BOB_PIN1,
                             WCN_SHARED_RAIL_ON, 3600000u, 0u) == 0);
    Harness h(&shared);
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(h.adapter->lastSharedBlocker().allowed == 1u);
    assert(h.adapter->releaseSequence());

    const uint32_t session = h.entry.sessionGeneration();
    const uint32_t generation = h.entry.sessionBindingEpoch();
    struct wcn_bt_b3e_txn no_wait = make_bob_swen0(session, generation);
    wcn_bt_b3e_delivery delivery;
    assert(h.adapter->submit(&no_wait, &delivery) == 0);
    assert(delivery.status == WCN_BT_B3E_DELIVERY_QUEUED_NO_ACK);
    assert(h.published_ids.size() == 1u);
    assert(h.published_txns.size() == 1u);
    assert(h.published_txns[0].resource == WCN_BT_B3D_RES_BOB_PIN1);
    assert(h.entry.noWaitSubmits() == 1u);
    struct wcn_shared_aggregate bob;
    assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_BOB_PIN1, &bob) == 0);
    assert(bob.enable == WCN_SHARED_RAIL_UNKNOWN);
    assert(bob.enable != WCN_SHARED_RAIL_OFF);
    assert(wcn_shared_bt_release_safe(&shared, WCN_BT_B3D_RES_BOB_PIN1) == 1);

    // The BOB voltage ACK does not confirm the earlier NoWait disable.  The
    // shared BT slot stays UNKNOWN, never a synthetic OFF baseline.
    struct wcn_bt_b3e_txn pcv1 = make_bob_pcv1_wait(session, generation);
    struct wcn_bt_b3e_model model;
    std::memset(&model, 0, sizeof(model));
    wcn_bt_power_b3e_init(&model, &warmup_submit, nullptr);
    assert(wcn_bt_power_b3e_bind_owner(&model, session, generation) ==
           WCN_BT_B3E_OK);
    assert(wcn_bt_b3e_submit_txn(&model, &pcv1) == WCN_BT_B3E_OK);
    assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_BOB_PIN1, &bob) == 0);
    assert(bob.enable == WCN_SHARED_RAIL_UNKNOWN);
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));
}

static void test_shared_state_change_blocks_later_conflicting_frame()
{
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);
    Harness h(&shared);
    wcn_bt_b3e_model model;
    assert(setup_b3e_model(&model, h, true, true) == WCN_BT_B3E_OK);
    const rpmadapter::B3ePowerOp acquire_ops[1] = {
        rpmadapter::B3ePowerOp::Acquire};
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(h.adapter->releaseSequence());

    h.published_ids.clear();
    h.published_frames.clear();
    h.published_txns.clear();
    h.inject_camera_on_s3_after = 1;  // set after the first release frame
    assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
    const int rc = wcn_bt_power_b3e_bt_release(&model);
    assert(rc != WCN_BT_B3E_OK);
    assert(rc == WCN_BT_B3E_ERR_DELIVERY_FAILED ||
           rc == WCN_BT_B3E_ERR_ROLLBACK_FAILED);
    const wcn_shared_bt_check &blocker = h.adapter->lastSharedBlocker();
    assert(!blocker.allowed);
    assert(blocker.resource == WCN_BT_B3D_RES_S3);
    assert(blocker.consumer == WCN_SHARED_CONSUMER_CAMERA);
    assert(blocker.blocker == WCN_SHARED_BLOCK_OTHER_ON_DISABLE ||
           blocker.blocker == WCN_SHARED_BLOCK_OTHER_ON_RELEASE);
    assert(!h.published_txns.empty());
    for (const struct wcn_bt_b3e_txn &txn : h.published_txns)
        assert(txn.resource != WCN_BT_B3D_RES_S3);
    assert(h.adapter->reservationToken() != 0u);
    assert(h.adapter->releaseSequence());
    assert(h.entry.reservedWireSlots() == 0u);

    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));
    assert(model.bt_held == 1u);
    struct wcn_shared_aggregate s3;
    assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_S3, &s3) == 0);
    assert(s3.enable == WCN_SHARED_RAIL_ON);
    assert(shared.rails[WCN_BT_B3D_RES_S3]
               .consumers[WCN_SHARED_CONSUMER_CAMERA].state ==
           WCN_SHARED_RAIL_ON);
}


static void test_shared_state_change_blocks_acquire_rollback()
{
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);
    Harness h(&shared);
    wcn_bt_b3e_model model;
    assert(setup_b3e_model(&model, h, true, true) == WCN_BT_B3E_OK);
    const rpmadapter::B3ePowerOp acquire_ops[1] = {
        rpmadapter::B3ePowerOp::Acquire};
    assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));

    // Acquire order: S3 enable, S5 voltage, S5 enable, L7 enable, ...
    // After S5 is confirmed, WiGig starts holding S5 and the next WaitAck
    // (L7) NACKs, forcing the B3e acquire rollback through run_bt_off.
    h.inject_wigig_on_s5_after = 3;
    h.nack_wait_index = 3;
    const int rc = wcn_bt_power_b3e_bt_acquire(&model);
    assert(rc == WCN_BT_B3E_ERR_ROLLBACK_FAILED ||
           rc == WCN_BT_B3E_ERR_DELIVERY_FAILED);
    const wcn_shared_bt_check &blocker = h.adapter->lastSharedBlocker();
    assert(!blocker.allowed);
    assert(blocker.resource == WCN_BT_B3D_RES_S5);
    assert(blocker.consumer == WCN_SHARED_CONSUMER_WIGIG);
    assert(blocker.blocker == WCN_SHARED_BLOCK_OTHER_ON_DISABLE ||
           blocker.blocker == WCN_SHARED_BLOCK_OTHER_ON_VOLTAGE_DOWN);
    assert(!h.published_txns.empty());

    // No rollback frame on S5 may be submitted after WiGig took the rail.
    bool saw_s5_after_injection = false;
    for (size_t i = 3u; i < h.published_txns.size(); ++i) {
        if (h.published_txns[i].resource == WCN_BT_B3D_RES_S5)
            saw_s5_after_injection = true;
    }
    assert(!saw_s5_after_injection);
    assert(h.adapter->reservationToken() != 0u);
    assert(h.adapter->releaseSequence());
    assert(h.entry.reservedWireSlots() == 0u);
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));

    struct wcn_shared_aggregate s5;
    assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_S5, &s5) == 0);
    assert(s5.enable == WCN_SHARED_RAIL_ON);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_WIGIG].state ==
           WCN_SHARED_RAIL_ON);
    assert(s5.voltage_uv >= 1800000u);
}


static struct wcn_bt_b3e_txn make_s3_enable_txn(Harness &h)
{
    struct wcn_bt_b3e_txn txn;
    std::memset(&txn, 0, sizeof(txn));
    txn.request_id = 0x55u;
    txn.owner_session = h.entry.sessionGeneration();
    txn.owner_generation = h.entry.sessionBindingEpoch();
    txn.client = WCN_BT_B3E_CLIENT_BT;
    txn.resource = WCN_BT_B3D_RES_S3;
    txn.set = WCN_BT_B3D_SET_ACTIVE;
    txn.kind = WCN_BT_B3E_TXN_REGULATOR;
    txn.ack_requested = 1u;
    txn.ack_required = 1u;
    txn.kvp_count = 1u;
    txn.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
    txn.kvp[0].key = WCN_BT_B3D_KEY_SWEN;
    txn.kvp[0].value = 1u;
    return txn;
}

static void test_shared_txn_validation_cross_field_count_and_roles()
{
    // These cross-field/count/client/set shapes are handcrafted malformed
    // transactions, not outputs of the current regulators/clock builders
    // (wcn_bt_b3e_build_regulator_txn and wcn_bt_b3e_clock_vote derive key
    // from field).  They prove the adapter cannot accept a future/handcrafted
    // mismatched request as a legal power operation before encode/submit.
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);

    struct wcn_bt_b3e_txn valid;
    std::memset(&valid, 0, sizeof(valid));
    valid.owner_session = 0x1111u;
    valid.owner_generation = 0x2222u;
    valid.request_id = 0x3333u;
    valid.client = WCN_BT_B3E_CLIENT_BT;
    valid.resource = WCN_BT_B3D_RES_S3;
    valid.set = WCN_BT_B3D_SET_ACTIVE;
    valid.kind = WCN_BT_B3E_TXN_REGULATOR;
    valid.ack_required = 1u;
    valid.kvp_count = 1u;
    valid.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
    valid.kvp[0].key = WCN_BT_B3D_KEY_SWEN;
    valid.kvp[0].value = 1u;

    struct wcn_shared_bt_check check;
    assert(wcn_shared_check_bt_txn(&shared, &valid, &check) == 0);
    assert(check.allowed && check.blocker == WCN_SHARED_BLOCK_NONE);

    // Cross-field: field says VOLTAGE but key is the ENABLE key.
    struct wcn_bt_b3e_txn bad = valid;
    bad.kvp[0].field = WCN_BT_B3D_FIELD_VOLTAGE;
    bad.kvp[0].key = WCN_BT_B3D_KEY_SWEN;
    bad.kvp[0].value = 1352000u;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_KEY);

    // Field unsupported by the resource (BOB has no current field).
    bad = valid;
    bad.resource = WCN_BT_B3D_RES_BOB_PIN1;
    bad.kvp[0].field = WCN_BT_B3D_FIELD_CURRENT;
    bad.kvp[0].key = WCN_BT_B3D_KEY_MA;
    bad.kvp[0].value = 1u;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_FIELD);

    // Count checks happen before walking the array.
    bad = valid;
    bad.kvp_count = 0u;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_KVP_COUNT);
    bad = valid;
    bad.kvp_count = WCN_BT_B3E_MAX_KVP + 1u;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_KVP_COUNT);

    // Non-BT client and unknown set are not silently skipped.
    bad = valid;
    bad.client = WCN_BT_B3E_CLIENT_OTHER;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_CLIENT);
    bad = valid;
    bad.set = WCN_BT_B3D_SET_COUNT;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_SET);
    bad = valid;
    bad.kind = WCN_BT_B3E_TXN_CLOCK;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_KIND);

    // Duplicate field is ambiguous even if both entries are identical.
    bad = valid;
    bad.kvp_count = 2u;
    bad.kvp[1] = bad.kvp[0];
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed &&
           check.blocker == WCN_SHARED_BLOCK_DUPLICATE_FIELD);

    // Value/unit constraints.
    bad = valid;
    bad.kvp[0].value = 2u;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_VALUE);
    bad = valid;
    bad.kvp[0].field = WCN_BT_B3D_FIELD_VOLTAGE;
    bad.kvp[0].key = WCN_BT_B3D_KEY_UV;
    bad.kvp[0].value = 0u;
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_VALUE);
    bad = valid;
    bad.kvp[0].field = WCN_BT_B3D_FIELD_CURRENT;
    bad.kvp[0].key = WCN_BT_B3D_KEY_MA;
    bad.kvp[0].value = 1000000u;  // microvolts/amps unit confusion
    assert(wcn_shared_check_bt_txn(&shared, &bad, &check) != 0);
    assert(!check.allowed && check.blocker == WCN_SHARED_BLOCK_VALUE);

    // Valid clock active and sleep-set transactions remain allowed specials.
    struct wcn_bt_b3e_txn clk = valid;
    clk.resource = WCN_BT_B3D_RES_RF_CLK2_PIN;
    clk.kind = WCN_BT_B3E_TXN_CLOCK;
    clk.set = WCN_BT_B3D_SET_ACTIVE;
    clk.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
    clk.kvp[0].key = WCN_BT_B3D_KEY_PCCB;
    clk.kvp[0].value = 1u;
    assert(wcn_shared_check_bt_txn(&shared, &clk, &check) == 0);
    struct wcn_bt_b3e_txn sleep = valid;
    sleep.resource = WCN_BT_B3D_RES_S5;
    sleep.set = WCN_BT_B3D_SET_SLEEP;
    sleep.buffered_sleep = 1u;
    sleep.ack_required = 0u;
    sleep.kvp[0].field = WCN_BT_B3D_FIELD_VOLTAGE;
    sleep.kvp[0].key = WCN_BT_B3D_KEY_UV;
    sleep.kvp[0].value = 1904000u;
    assert(wcn_shared_check_bt_txn(&shared, &sleep, &check) == 0);

    // Missing model is a blocker, never a silent bypass.
    assert(wcn_shared_check_bt_txn(nullptr, &valid, &check) != 0);
    assert(!check.allowed &&
           check.blocker == WCN_SHARED_BLOCK_MODEL_MISSING);

    // Protected HostAdapter (default Required) rejects missing model before
    // any reservation or SharedEntry submit.
    Harness control;
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    rpmadapter::HostAdapter strict_adapter(
        control.entry, rpmshared::RpmConsumer::Bluetooth,
        rpmadapter::AdapterHooks{&control, &Harness::published,
                                 &Harness::wait_ack});
    const uint32_t writes = control.fake.write_calls;
    const uint32_t irqs = control.fake.irq_calls;
    const uint32_t next_id = control.entry.nextWireMessageId();
    assert(!strict_adapter.reserveSequence(release_ops, 1u, 2u));
    assert(strict_adapter.lastSharedBlocker().blocker ==
           WCN_SHARED_BLOCK_MODEL_MISSING);
    assert(control.entry.reservedWireSlots() == 0u);
    assert(control.fake.write_calls == writes &&
           control.fake.irq_calls == irqs);
    assert(control.entry.nextWireMessageId() == next_id);
    struct wcn_bt_b3e_txn direct = make_s3_enable_txn(control);
    wcn_bt_b3e_delivery delivery;
    assert(strict_adapter.submit(&direct, &delivery) == 0);
    assert(delivery.status == WCN_BT_B3E_DELIVERY_FAILED);
    assert(strict_adapter.lastSharedBlocker().blocker ==
           WCN_SHARED_BLOCK_MODEL_MISSING);
    assert(control.fake.write_calls == writes &&
           control.fake.irq_calls == irqs);
    assert(control.entry.nextWireMessageId() == next_id);

    // The protected adapter also refuses an inconsistent handcrafted txn
    // before encode/submit: zero TX, IRQ, wire-id or ledger consumption.
    Harness h(&shared);
    const uint32_t h_writes = h.fake.write_calls;
    const uint32_t h_irqs = h.fake.irq_calls;
    const uint32_t h_next = h.entry.nextWireMessageId();
    struct wcn_bt_b3e_txn mismatch = make_s3_enable_txn(h);
    mismatch.kvp[0].field = WCN_BT_B3D_FIELD_VOLTAGE;
    mismatch.kvp[0].key = WCN_BT_B3D_KEY_SWEN;
    mismatch.kvp[0].value = 1352000u;
    wcn_bt_b3e_delivery d1;
    assert(h.adapter->submit(&mismatch, &d1) == 0);
    assert(d1.status == WCN_BT_B3E_DELIVERY_FAILED);
    assert(h.adapter->lastSharedBlocker().blocker == WCN_SHARED_BLOCK_KEY);
    struct wcn_bt_b3e_txn count_bad = make_s3_enable_txn(h);
    count_bad.kvp_count = WCN_BT_B3E_MAX_KVP + 1u;
    wcn_bt_b3e_delivery d2;
    assert(h.adapter->submit(&count_bad, &d2) == 0);
    assert(d2.status == WCN_BT_B3E_DELIVERY_FAILED);
    assert(h.adapter->lastSharedBlocker().blocker ==
           WCN_SHARED_BLOCK_KVP_COUNT);
    assert(h.fake.write_calls == h_writes && h.fake.irq_calls == h_irqs);
    assert(h.entry.nextWireMessageId() == h_next);
    assert(h.entry.noWaitSubmits() == 0u && h.published_ids.empty());
}

static void test_shared_ack_identity_verification()
{
    // The valid ACK/NACK/unpublished cases below run through the real fake
    // backend and current B3e path.  The biased delivery fields, fake ACK
    // without pending consumption and invalidate-owner-before-ACK cases are
    // explicit host-hook counterexamples used to prove HostAdapter does not
    // confirm shared state before wire/consumer/session/binding checks.
    struct wcn_bt_b3e_txn txn;
    wcn_bt_b3e_delivery delivery;

    // Normal WaitAck: the real pending wire id, Bluetooth consumer and the
    // original session/binding/request are all verified before confirmation.
    {
        wcn_shared_rail_model shared;
        wcn_shared_rails_init_known_off(&shared);
        Harness h(&shared);
        txn = make_s3_enable_txn(h);
        assert(h.adapter->submit(&txn, &delivery) == 0);
        assert(delivery.status == WCN_BT_B3E_DELIVERY_ACKED);
        assert(delivery.owner_session == txn.owner_session);
        assert(delivery.owner_generation == txn.owner_generation);
        assert(delivery.request_id == txn.request_id);
        assert(h.published_ids.size() == 1u);
        struct wcn_shared_aggregate agg;
        assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_S3, &agg) == 0);
        assert(agg.enable == WCN_SHARED_RAIL_ON);
        assert(shared.rails[WCN_BT_B3D_RES_S3]
                   .consumers[WCN_SHARED_CONSUMER_BT].state ==
               WCN_SHARED_RAIL_ON);
    }

    // ACK-time identity/request mismatch and fake/old reply paths must remain
    // UNKNOWN and must not confirm the shared BT slot.
    for (int mode_index = 0; mode_index < 5; ++mode_index) {
        wcn_shared_rail_model shared;
        wcn_shared_rails_init_known_off(&shared);
        if (mode_index == 4) {
            set_shared_other(shared, WCN_BT_B3D_RES_S3,
                             WCN_SHARED_CONSUMER_CAMERA,
                             WCN_SHARED_RAIL_ON, 1352000u, 700u);
        }
        Harness h(&shared);
        if (mode_index == 0) h.ack_owner_session_bias = 1u;
        else if (mode_index == 1) h.ack_owner_generation_bias = 1u;
        else if (mode_index == 2) h.ack_request_id_bias = 1u;
        else if (mode_index == 3) h.fake_ack_without_consume = true;
        else h.invalidate_owner_before_ack = true;
        txn = make_s3_enable_txn(h);
        const uint32_t owner_before = txn.owner_session;
        const uint32_t generation_before = txn.owner_generation;
        assert(h.adapter->submit(&txn, &delivery) == -1);
        assert(delivery.status == WCN_BT_B3E_DELIVERY_UNKNOWN);
        assert(delivery.owner_session == 0u &&
               delivery.owner_generation == 0u &&
               delivery.request_id == 0u);
        if (mode_index == 4) {
            assert(h.session.ownerGeneration() != owner_before ||
                   h.session.bindingEpoch() != generation_before ||
                   h.entry.hasPending());
            assert(shared.rails[WCN_BT_B3D_RES_S3]
                       .consumers[WCN_SHARED_CONSUMER_CAMERA].state ==
                   WCN_SHARED_RAIL_ON);
        }
        assert(shared.rails[WCN_BT_B3D_RES_S3]
                   .consumers[WCN_SHARED_CONSUMER_BT].state !=
               WCN_SHARED_RAIL_ON);
    }

    // Confirmed NACK: do not withdraw BT's previous shared state (and never
    // touch another consumer's vote).  This is distinct from an unpublished
    // refusal below.
    {
        wcn_shared_rail_model shared;
        wcn_shared_rails_init_known_off(&shared);
        assert(wcn_shared_set_bt(&shared, WCN_BT_B3D_RES_BOB_PIN1,
                                 WCN_SHARED_RAIL_ON, 3600000u, 0u) == 0);
        Harness h(&shared);
        h.nack_next_wait = true;
        txn = make_bob_pcv1_wait(h.entry.sessionGeneration(),
                                 h.entry.sessionBindingEpoch());
        txn.request_id = 0x77u;
        assert(h.adapter->submit(&txn, &delivery) == 0);
        assert(delivery.status == WCN_BT_B3E_DELIVERY_FAILED);
        struct wcn_shared_aggregate bob;
        assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_BOB_PIN1,
                                    &bob) == 0);
        assert(bob.enable == WCN_SHARED_RAIL_ON);
        assert(shared.rails[WCN_BT_B3D_RES_BOB_PIN1]
                   .consumers[WCN_SHARED_CONSUMER_BT].state ==
               WCN_SHARED_RAIL_ON);
    }

    // Unpublished refusal (entry no longer open): zero TX/IRQ and shared state
    // is untouched, not misclassified as a confirmed NACK.
    {
        wcn_shared_rail_model shared;
        wcn_shared_rails_init_known_off(&shared);
        assert(wcn_shared_set_bt(&shared, WCN_BT_B3D_RES_BOB_PIN1,
                                 WCN_SHARED_RAIL_ON, 3600000u, 0u) == 0);
        Harness h(&shared);
        assert(h.entry.release());
        const uint32_t writes = h.fake.write_calls;
        const uint32_t irqs = h.fake.irq_calls;
        const uint32_t next_id = h.entry.nextWireMessageId();
        txn = make_bob_pcv1_wait(h.entry.sessionGeneration(),
                                 h.entry.sessionBindingEpoch());
        txn.request_id = 0x78u;
        assert(h.adapter->submit(&txn, &delivery) == 0);
        assert(delivery.status == WCN_BT_B3E_DELIVERY_FAILED);
        assert(h.fake.write_calls == writes && h.fake.irq_calls == irqs);
        assert(h.entry.nextWireMessageId() == next_id);
        struct wcn_shared_aggregate bob;
        assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_BOB_PIN1,
                                    &bob) == 0);
        assert(bob.enable == WCN_SHARED_RAIL_ON);
    }
}

static uint64_t activeCellsMask(unsigned resource)
{
    uint64_t mask = 0u;
    for (unsigned field = 0u; field < WCN_BT_B3D_FIELD_COUNT; ++field) {
        mask |= wcn_bt_b3e_cell_bit(resource, WCN_BT_B3D_SET_ACTIVE,
                                    field);
    }
    return mask;
}

static void test_no_wait_release_readback_sync_and_reacquire()
{
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);
    Harness h(&shared);
    wcn_bt_b3e_model model;
    assert(setup_b3e_model(&model, h, true, true) == WCN_BT_B3E_OK);

    const rpmadapter::B3ePowerOp acquire_ops[1] = {
        rpmadapter::B3ePowerOp::Acquire};
    assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(h.adapter->releaseSequence());

    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_release(&model) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);
    assert(h.adapter->releaseSequence());

    // Local release is complete, but the NoWait cells are not remote proof.
    assert(model.local_release_complete == 1u && model.bt_held == 0u &&
           model.release_unconfirmed == 1u &&
           !wcn_bt_power_b3e_recovery_confirmed(&model));
    const uint64_t s5_enable =
        wcn_bt_b3e_cell_bit(WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
                            WCN_BT_B3D_FIELD_ENABLE);
    const uint64_t s5_voltage =
        wcn_bt_b3e_cell_bit(WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
                            WCN_BT_B3D_FIELD_VOLTAGE);
    assert(model.unconfirmed_mask & s5_enable);
    assert(model.unconfirmed_mask & s5_voltage);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_UNKNOWN);

    const uint32_t s5_enable_value =
        model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                     [WCN_BT_B3D_FIELD_ENABLE].wire;
    const uint64_t s5_enable_commit =
        model.last_commit_id[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                             [WCN_BT_B3D_FIELD_ENABLE];
    const uint64_t pending_before = model.unconfirmed_mask;
    const wcn_shared_consumer_state shared_before =
        shared.rails[WCN_BT_B3D_RES_S5].consumers[WCN_SHARED_CONSUMER_BT];

    // None of these are an attributable owner cell observation.
    bool synced = true;
    int rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::LocalCache, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_SOURCE && !synced);
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::OtherConsumerAggregate, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_SOURCE && !synced);
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::LateReply, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_SOURCE && !synced);

    // Stale, mismatched, cross-session and cross-generation owner claims are
    // rejected before any shared state changes.
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation,
        s5_enable_commit - 1u,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_STALE && !synced);
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value ^ 1u,
        model.owner_session, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_MISMATCH && !synced);
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session + 1u, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_ERR_SESSION && !synced);
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation + 1u, s5_enable_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_ERR_GENERATION && !synced);
    assert(model.unconfirmed_mask == pending_before);
    assert(std::memcmp(&shared.rails[WCN_BT_B3D_RES_S5]
                            .consumers[WCN_SHARED_CONSUMER_BT],
                       &shared_before, sizeof(shared_before)) == 0);

    // Partial S5 readback confirms only ENABLE.  VOLTAGE is still pending, so
    // the shared BT slot must remain UNKNOWN rather than becoming OFF.
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_OK && !synced);
    assert(model.unconfirmed_mask & s5_voltage);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_UNKNOWN);
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));

    // Repeating the same owner observation cannot confirm another cell.
    synced = true;
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE, s5_enable_value,
        model.owner_session, model.owner_generation, s5_enable_commit + 1u,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_NOT_PENDING && !synced);
    assert(model.unconfirmed_mask & s5_voltage);

    // The second S5 field completes only this rail's evidence.  Sync updates
    // the BT slot, while global recovery waits for every other rail/cell.
    const uint32_t s5_voltage_value =
        model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                     [WCN_BT_B3D_FIELD_VOLTAGE].wire;
    const uint64_t s5_voltage_commit =
        model.last_commit_id[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                             [WCN_BT_B3D_FIELD_VOLTAGE];
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_VOLTAGE, s5_voltage_value,
        model.owner_session, model.owner_generation, s5_voltage_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_OK && synced);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_OFF);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].voltage_uv == 0u);
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));

    // A buffered sleep cell with the opposite enable value must never be
    // mistaken for an active rail and overwrite the OFF active shared slot.
    struct wcn_bt_b3e_txn sleep_txn;
    std::memset(&sleep_txn, 0, sizeof(sleep_txn));
    sleep_txn.owner_session = model.owner_session;
    sleep_txn.owner_generation = model.owner_generation;
    sleep_txn.client = WCN_BT_B3E_CLIENT_BT;
    sleep_txn.resource = WCN_BT_B3D_RES_S5;
    sleep_txn.set = WCN_BT_B3D_SET_SLEEP;
    sleep_txn.kind = WCN_BT_B3E_TXN_REGULATOR;
    sleep_txn.buffered_sleep = 1u;
    sleep_txn.kvp_count = 1u;
    sleep_txn.kvp[0].field = WCN_BT_B3D_FIELD_ENABLE;
    sleep_txn.kvp[0].key = WCN_BT_B3D_KEY_SWEN;
    sleep_txn.kvp[0].value = 1u;
    assert(wcn_bt_b3e_submit_txn(&model, &sleep_txn) == WCN_BT_B3E_OK);
    const uint64_t sleep_cell =
        wcn_bt_b3e_cell_bit(WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
                            WCN_BT_B3D_FIELD_ENABLE);
    assert(model.unconfirmed_mask & sleep_cell);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_OFF);
    bool sleep_synced = true;
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_SLEEP,
        WCN_BT_B3D_FIELD_ENABLE,
        model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_SLEEP]
                     [WCN_BT_B3D_FIELD_ENABLE].wire,
        model.owner_session, model.owner_generation,
        model.last_commit_id[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_SLEEP]
                            [WCN_BT_B3D_FIELD_ENABLE],
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &sleep_synced);
    assert(rc == WCN_BT_B3E_OK && !sleep_synced);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_OFF);

    // Resolve every remaining pending cell.  Active cells sync only their own
    // BT slot once all active cells on that rail are gone; sleep observations
    // never alter the active shared slot.
    for (unsigned resource = 0u; resource < WCN_BT_B3D_RESOURCE_COUNT;
         ++resource) {
        for (unsigned set = 0u; set < WCN_BT_B3D_SET_COUNT; ++set) {
            for (unsigned field = 0u; field < WCN_BT_B3D_FIELD_COUNT;
                 ++field) {
                const uint64_t bit = wcn_bt_b3e_cell_bit(resource, set, field);
                if (!(model.unconfirmed_mask & bit))
                    continue;
                const uint32_t observed =
                    model.current[resource][set][field].wire;
                const uint64_t commit =
                    model.last_commit_id[resource][set][field];
                bool cell_synced = true;
                rc = h.adapter->applyBtReadback(
                    model, resource, set, field, observed,
                    model.owner_session, model.owner_generation, commit,
                    rpmadapter::BtReadbackSource::OwnerRuntimeCell,
                    &cell_synced);
                assert(rc == WCN_BT_B3E_OK);
                if (set == WCN_BT_B3D_SET_ACTIVE) {
                    const bool complete =
                        (model.unconfirmed_mask &
                         activeCellsMask(resource)) == 0u;
                    assert(cell_synced == complete);
                } else {
                    assert(!cell_synced);
                }
            }
        }
    }
    assert(wcn_bt_power_b3e_recovery_confirmed(&model));
    for (unsigned resource = 0u; resource < WCN_BT_B3D_RESOURCE_COUNT;
         ++resource) {
        assert(shared.rails[resource]
                   .consumers[WCN_SHARED_CONSUMER_BT].state ==
               WCN_SHARED_RAIL_OFF);
    }

    // Once all evidence is complete, the same B3e model can acquire again and
    // its enabled state agrees with every shared BT slot after the ACK path.
    assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(h.adapter->releaseSequence());
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));
    for (unsigned resource = 0u; resource < WCN_BT_B3D_RESOURCE_COUNT;
         ++resource) {
        const uint8_t shared_state =
            shared.rails[resource].consumers[WCN_SHARED_CONSUMER_BT].state;
        assert((shared_state == WCN_SHARED_RAIL_ON) ==
               (wcn_bt_b3e_enabled(&model, resource) != 0));
        assert(shared_state == WCN_SHARED_RAIL_ON);
    }
}

static void test_no_wait_readback_preserves_other_consumer_and_rejects_aggregate()
{
    wcn_shared_rail_model shared;
    wcn_shared_rails_init_known_off(&shared);
    Harness h(&shared);
    wcn_bt_b3e_model model;
    assert(setup_b3e_model(&model, h, true, true) == WCN_BT_B3E_OK);

    const rpmadapter::B3ePowerOp acquire_ops[1] = {
        rpmadapter::B3ePowerOp::Acquire};
    assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
    assert(h.adapter->releaseSequence());
    const rpmadapter::B3ePowerOp release_ops[1] = {
        rpmadapter::B3ePowerOp::Release};
    assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
    assert(wcn_bt_power_b3e_bt_release(&model) ==
           WCN_BT_B3E_ERR_UNCONFIRMED);
    assert(h.adapter->releaseSequence());

    // Another consumer acquires after the BT NoWait frames were queued but
    // before any independent owner readback.  Its state must never be used as
    // the BT observation and must never be overwritten by the BT sync.
    set_shared_other(shared, WCN_BT_B3D_RES_S5,
                     WCN_SHARED_CONSUMER_WIGIG, WCN_SHARED_RAIL_ON,
                     1800000u, 3000u);
    set_shared_other(shared, WCN_BT_B3D_RES_S3,
                     WCN_SHARED_CONSUMER_CAMERA, WCN_SHARED_RAIL_ON,
                     1352000u, 700u);
    struct wcn_shared_aggregate aggregate;
    assert(wcn_shared_aggregate(&shared, WCN_BT_B3D_RES_S5, &aggregate) == 0);
    assert(aggregate.enable == WCN_SHARED_RAIL_ON);
    assert(aggregate.voltage_uv == 1800000u);

    const uint64_t s5_voltage_commit =
        model.last_commit_id[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                             [WCN_BT_B3D_FIELD_VOLTAGE];
    bool synced = true;
    int rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_VOLTAGE, aggregate.voltage_uv,
        model.owner_session, model.owner_generation, s5_voltage_commit,
        rpmadapter::BtReadbackSource::OtherConsumerAggregate, &synced);
    assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_SOURCE && !synced);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_WIGIG].state ==
           WCN_SHARED_RAIL_ON);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_UNKNOWN);

    const uint64_t s5_enable_commit =
        model.last_commit_id[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                             [WCN_BT_B3D_FIELD_ENABLE];
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE,
        model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                     [WCN_BT_B3D_FIELD_ENABLE].wire,
        model.owner_session, model.owner_generation, s5_enable_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_OK && !synced);
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S5, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_VOLTAGE,
        model.current[WCN_BT_B3D_RES_S5][WCN_BT_B3D_SET_ACTIVE]
                     [WCN_BT_B3D_FIELD_VOLTAGE].wire,
        model.owner_session, model.owner_generation, s5_voltage_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_OK && synced);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_OFF);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_WIGIG].state ==
           WCN_SHARED_RAIL_ON);
    assert(shared.rails[WCN_BT_B3D_RES_S5]
               .consumers[WCN_SHARED_CONSUMER_WIGIG].voltage_uv ==
           1800000u);

    const uint64_t s3_enable_commit =
        model.last_commit_id[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                             [WCN_BT_B3D_FIELD_ENABLE];
    rc = h.adapter->applyBtReadback(
        model, WCN_BT_B3D_RES_S3, WCN_BT_B3D_SET_ACTIVE,
        WCN_BT_B3D_FIELD_ENABLE,
        model.current[WCN_BT_B3D_RES_S3][WCN_BT_B3D_SET_ACTIVE]
                     [WCN_BT_B3D_FIELD_ENABLE].wire,
        model.owner_session, model.owner_generation, s3_enable_commit,
        rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
    assert(rc == WCN_BT_B3E_OK && synced);
    assert(shared.rails[WCN_BT_B3D_RES_S3]
               .consumers[WCN_SHARED_CONSUMER_BT].state ==
           WCN_SHARED_RAIL_OFF);
    assert(shared.rails[WCN_BT_B3D_RES_S3]
               .consumers[WCN_SHARED_CONSUMER_CAMERA].state ==
           WCN_SHARED_RAIL_ON);
    assert(!wcn_bt_power_b3e_recovery_confirmed(&model));
}

static void test_late_no_wait_replies_never_auto_confirm_or_sync()
{
    for (int mode = 0; mode < 2; ++mode) {
        wcn_shared_rail_model shared;
        wcn_shared_rails_init_known_off(&shared);
        Harness h(&shared);
        h.nack_no_wait_late = mode != 0;
        wcn_bt_b3e_model model;
        assert(setup_b3e_model(&model, h, true, true) == WCN_BT_B3E_OK);
        const rpmadapter::B3ePowerOp acquire_ops[1] = {
            rpmadapter::B3ePowerOp::Acquire};
        assert(h.adapter->reserveSequence(acquire_ops, 1u, 2u));
        assert(wcn_bt_power_b3e_bt_acquire(&model) == WCN_BT_B3E_OK);
        assert(h.adapter->releaseSequence());
        const rpmadapter::B3ePowerOp release_ops[1] = {
            rpmadapter::B3ePowerOp::Release};
        assert(h.adapter->reserveSequence(release_ops, 1u, 2u));
        assert(wcn_bt_power_b3e_bt_release(&model) ==
               WCN_BT_B3E_ERR_UNCONFIRMED);
        assert(h.adapter->releaseSequence());

        if (mode == 0) {
            assert(h.late_ignored > 0u);
            assert(h.entry.noWaitNacks() == 0u);
        } else {
            assert(h.late_nacks > 0u);
            assert(h.entry.noWaitNacks() > 0u);
        }
        const uint64_t bob_enable =
            wcn_bt_b3e_cell_bit(WCN_BT_B3D_RES_BOB_PIN1,
                                WCN_BT_B3D_SET_ACTIVE,
                                WCN_BT_B3D_FIELD_ENABLE);
        assert(model.unconfirmed_mask & bob_enable);
        assert(shared.rails[WCN_BT_B3D_RES_BOB_PIN1]
                   .consumers[WCN_SHARED_CONSUMER_BT].state ==
               WCN_SHARED_RAIL_UNKNOWN);
        assert(!wcn_bt_power_b3e_recovery_confirmed(&model));

        const uint32_t observed =
            model.current[WCN_BT_B3D_RES_BOB_PIN1][WCN_BT_B3D_SET_ACTIVE]
                         [WCN_BT_B3D_FIELD_ENABLE].wire;
        const uint64_t commit =
            model.last_commit_id[WCN_BT_B3D_RES_BOB_PIN1]
                                [WCN_BT_B3D_SET_ACTIVE]
                                [WCN_BT_B3D_FIELD_ENABLE];
        bool synced = true;
        int rc = h.adapter->applyBtReadback(
            model, WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE,
            WCN_BT_B3D_FIELD_ENABLE, observed,
            model.owner_session, model.owner_generation, commit,
            rpmadapter::BtReadbackSource::LateReply, &synced);
        assert(rc == WCN_BT_B3E_ERR_CONFIRMATION_SOURCE && !synced);
        assert(model.unconfirmed_mask & bob_enable);
        assert(shared.rails[WCN_BT_B3D_RES_BOB_PIN1]
                   .consumers[WCN_SHARED_CONSUMER_BT].state ==
               WCN_SHARED_RAIL_UNKNOWN);
        assert(!wcn_bt_power_b3e_recovery_confirmed(&model));

        // Only the independent owner cell observation can settle this rail.
        rc = h.adapter->applyBtReadback(
            model, WCN_BT_B3D_RES_BOB_PIN1, WCN_BT_B3D_SET_ACTIVE,
            WCN_BT_B3D_FIELD_ENABLE, observed,
            model.owner_session, model.owner_generation, commit,
            rpmadapter::BtReadbackSource::OwnerRuntimeCell, &synced);
        assert(rc == WCN_BT_B3E_OK && synced);
        assert(shared.rails[WCN_BT_B3D_RES_BOB_PIN1]
                   .consumers[WCN_SHARED_CONSUMER_BT].state ==
               WCN_SHARED_RAIL_OFF);
        assert(!wcn_bt_power_b3e_recovery_confirmed(&model));
    }
}

int main()
{
    test_bob_nowait_then_wait_and_late_ack();
    test_no_wait_normal_reply_before_next_operation();
    test_wait_nack_is_failed_not_delivered_to_other_consumer();
    test_no_wait_nack_while_wait_pending();
    test_irq_failure_is_unknown_and_no_wait_not_queued();
    test_full_30_active_plus_3_buffered_sleep_replay();
    test_capacity_admission_boundary_interleaving_and_retry();
    test_capacity_admission_survives_rebuild();
    test_b3e_production_submit_still_rejects_bt();
    test_shared_off_preserves_historical_b3e_frames();
    test_shared_held_or_unknown_blocks_release_zero_io();
    test_shared_bob_exclusive_and_nowait_not_off();
    test_shared_state_change_blocks_later_conflicting_frame();
    test_shared_state_change_blocks_acquire_rollback();
    test_shared_txn_validation_cross_field_count_and_roles();
    test_shared_ack_identity_verification();
    test_no_wait_release_readback_sync_and_reacquire();
    test_no_wait_readback_preserves_other_consumer_and_rejects_aggregate();
    test_late_no_wait_replies_never_auto_confirm_or_sync();
    std::printf("PASS: B3e shared-entry wait-policy adapter regressions\n");
    return 0;
}
