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
    uint32_t bob_no_wait_id = 0u;
    bool bob_pair_seen = false;
    bool flush_no_wait_on_wait = true;
    bool nack_no_wait_late = false;
    bool nack_next_wait = false;
    uint32_t wait_acks = 0u;
    uint32_t wait_nacks = 0u;
    uint32_t late_ignored = 0u;
    uint32_t late_nacks = 0u;

    Harness() : arbiter(openPolicy()), slot(&arbiter), entry(&slot, &session)
    {
        openOwner(arbiter, slot, session, entry, fake);
        adapter = std::make_unique<rpmadapter::HostAdapter>(
            entry, rpmshared::RpmConsumer::Bluetooth,
            rpmadapter::AdapterHooks{this, &Harness::published,
                                     &Harness::wait_ack});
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
        const std::vector<uint8_t> reply =
            self->nack_next_wait ? innerErrorReply(wire_id)
                                 : innerReply(wire_id);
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
                                 &Harness::wait_ack});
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
    std::printf("PASS: B3e shared-entry wait-policy adapter regressions\n");
    return 0;
}