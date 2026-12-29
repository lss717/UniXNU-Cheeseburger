// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Host regression for the R2.3 Native production adapter.  It drives the
// same RpmSharedEntry / RpmProductionPort / RpmProductionHandshakeRunner code
// NativeCheeseburgerInput.cpp uses, with a fake ring backend instead of MMIO.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmProductionPortCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"
#include "CheeseburgerRpmSharedEntryCore.h"

namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmsharedport = cheeseburger_rpm_production_port;
namespace rpmslot = cheeseburger_rpm_session;
namespace rpmsession = cheeseburger_rpm_owner_session;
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

// Host-only policy: the shipped Native arbiter keeps the default constructor
// (production disabled, all evidence false).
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

static std::vector<uint8_t> innerReply(uint32_t message_id)
{
    std::vector<uint8_t> out;
    const uint32_t words[5] = {kRpmReplyMagic, 12u, kRpmReplyMsgIdType, 4u,
                               message_id};
    for (uint32_t w = 0u; w < 5u; ++w) {
        for (uint32_t i = 0u; i < 4u; ++i)
            out.push_back(static_cast<uint8_t>(
                (words[w] >> (8u * i)) & 0xffu));
    }
    return out;
}

static std::vector<uint32_t> dataFrame(uint32_t rcid, uint32_t intent,
                                       uint32_t cmd, const uint8_t *payload,
                                       uint32_t chunk, uint32_t left)
{
    const uint32_t padded = (chunk + 7u) & ~7u;
    std::vector<uint32_t> words(4u + padded / 4u, 0u);
    words[0] = (rcid << 16u) | cmd;
    words[1] = intent;
    words[2] = chunk;
    words[3] = left;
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

struct FakeBackend {
    FakeRpmRing *ring = nullptr;
    rpmslot::RpmSessionSlot *slot = nullptr;
    rpmshared::RpmSharedEntry *entry = nullptr;
    bool revoke_after_first_write = false;
    bool fail_irq = false;
    uint32_t backend_reads = 0u;
    uint32_t backend_writes = 0u;
    uint32_t backend_irqs = 0u;
    uint32_t reads_at_revoke = 0u;
    uint32_t writes_at_revoke = 0u;

    static uint32_t read32(void *context, uint32_t offset)
    {
        FakeBackend *b = static_cast<FakeBackend *>(context);
        ++b->backend_reads;
        return FakeRpmRing::read32(b->ring, offset);
    }

    static void write32(void *context, uint32_t offset, uint32_t value)
    {
        FakeBackend *b = static_cast<FakeBackend *>(context);
        ++b->backend_writes;
        FakeRpmRing::write32(b->ring, offset, value);
        if (b->revoke_after_first_write) {
            b->revoke_after_first_write = false;
            b->reads_at_revoke = b->backend_reads;
            b->writes_at_revoke = b->backend_writes;
            (void)b->slot->releaseGrant(
                rpmslot::RpmSessionRole::Production,
                b->entry->exclusiveGrant());
        }
    }

    static void barrier(void *context) { (void)context; }

    static bool notifyIrq(void *context)
    {
        FakeBackend *b = static_cast<FakeBackend *>(context);
        ++b->backend_irqs;
        if (b->fail_irq) return false;
        return FakeRpmRing::notifyIrq(b->ring);
    }

    rpmsharedport::RpmProductionBackend backend()
    {
        return {this, &read32, &write32, &barrier, &notifyIrq};
    }
};

struct Fixture {
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot;
    rpmsession::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry;
    FakeRpmRing fake;
    FakeBackend backend;
    rpmsharedport::RpmProductionPort port;

    explicit Fixture(bool open)
        : arbiter(open ? openPolicy() : rpmslot::RpmSessionPolicy{}),
          slot(&arbiter),
          entry(&slot, &session)
    {
        backend.ring = &fake;
        backend.slot = &slot;
        backend.entry = &entry;
    }
};

// Mirrors Native's order: authorize before any port open/map, then bind the
// credential-carrying port.
static void connectHandshake(Fixture &f)
{
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(f.entry.authorizeProduction(&blocker));
    assert(blocker == rpmslot::RpmSessionBlocker::None);
    assert(f.fake.write_calls == 0u);
    f.port.reset(&f.entry, f.backend.backend(), 0x778000u, 0x17911008u);
    assert(f.entry.bindAuthorizedHandshake(f.port.ops(), f.fake.layout));
    // The slot/arbiter keeps the Production transport grant; the bound
    // session is explicitly handshake-only and has no resource-submit lease.
    assert(f.slot.validForGrant(rpmslot::RpmSessionRole::Production, f.entry.exclusiveGrant()));
    assert(f.session.productionHandshakeOnly());
    assert(!f.session.resourceSubmitEnabled());
    assert(f.fake.write_calls == 0u);
}

static void driveToReady(Fixture &f,
                         rpmsharedport::RpmProductionHandshakeRunner &runner)
{
    assert(runner.start(0u));
    assert(f.fake.raw(f.fake.layout.tx) == 0u &&
           f.fake.raw(f.fake.layout.tx + 4u) == 8u);
    consumeTx(f.fake);

    uint32_t version_request[2] = {};
    buildRpmVersionRequest(version_request);
    uint32_t version_ack[2] = {};
    buildRpmVersionAck(version_ack);
    f.fake.pushRx(version_request, 2u);
    f.fake.pushRx(version_ack, 2u);
    assert(runner.poll(10u) ==
           rpmsharedport::RpmProductionHandshakeStage::VersionSent);
    consumeTx(f.fake);

    push(f.fake, openFrame(3u, "rpm_requests", 13u));
    push(f.fake, openFrame(4u, "glink_ssr", 10u));
    assert(runner.poll(20u) ==
           rpmsharedport::RpmProductionHandshakeStage::OpenSent);
    consumeTx(f.fake);

    uint32_t own_ack[2] = {};
    buildRpmOpenAck(1u, own_ack);
    f.fake.pushRx(own_ack, 2u);
    assert(runner.poll(30u) ==
           rpmsharedport::RpmProductionHandshakeStage::Ready);
    consumeTx(f.fake);
}

static void test_default_gate_zero_port_and_zero_io()
{
    Fixture f(false);
    // Native calls authorizeProduction before opening/mapping the port.  A
    // default policy must refuse here with no port open, no map, no queue
    // read and no write.
    const uint32_t reads = f.fake.read_calls;
    const uint32_t writes = f.fake.write_calls;
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    bool port_opened = false;
    if (f.entry.authorizeProduction(&blocker)) {
        port_opened = true;
    }
    assert(!port_opened);
    assert(blocker == rpmslot::RpmSessionBlocker::ProductionBackendDisabled);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Stopped);
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::SlotRefused);
    assert(f.fake.read_calls == reads && f.fake.write_calls == writes);
    assert(f.fake.irq_calls == 0u);
    assert(f.backend.backend_reads == 0u &&
           f.backend.backend_writes == 0u);
}

static void test_w1_compatibility_and_production_refusal()
{
    Fixture f(true);
    rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
    assert(f.slot.ensure(rpmslot::RpmSessionRole::W1Diagnostic, &blocker));
    assert(f.slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
    uint32_t callbacks = 0u;
    assert(rpmslot::rpmSessionWrite(
        f.slot, rpmslot::RpmSessionRole::W1Diagnostic, 0x1000u, 0x40u, 1u,
        [&callbacks](uintptr_t, uint32_t, uint32_t) { ++callbacks; }));
    assert(callbacks == 1u);

    const uint32_t reads = f.fake.read_calls;
    const uint32_t writes = f.fake.write_calls;
    bool port_opened = false;
    if (f.entry.authorizeProduction(&blocker)) port_opened = true;
    assert(!port_opened);
    assert(blocker == rpmslot::RpmSessionBlocker::Contended);
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::SlotRefused);
    assert(f.fake.read_calls == reads && f.fake.write_calls == writes);
    assert(f.slot.validFor(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(f.slot.releaseOwned(rpmslot::RpmSessionRole::W1Diagnostic));
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

static void test_normal_handshake_no_power_vote_and_release_order()
{
    Fixture f(true);
    connectHandshake(f);
    assert(f.backend.backend_reads > 0u);   // queue gate is read-only
    assert(f.backend.backend_writes == 0u);

    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    driveToReady(f, runner);
    assert(runner.stage() ==
           rpmsharedport::RpmProductionHandshakeStage::Ready);
    assert(runner.readyObserved() && runner.peerVersionRequestSeen() &&
           runner.peerVersionAckSeen() && runner.peerOpenRequestSeen() &&
           runner.peerOpenAckSeen() && runner.localOpenSent());
    // Handshake only: no consumer request / MX power vote was submitted.
    assert(f.entry.submits(rpmshared::RpmConsumer::Bluetooth) == 0u &&
           f.entry.submits(rpmshared::RpmConsumer::Wifi) == 0u &&
           f.entry.submits(rpmshared::RpmConsumer::Gpu) == 0u);
    assert(f.port.writes() == f.fake.write_calls);
    assert(f.port.irqs() == 4u && f.fake.irq_calls == 4u);

    const uint32_t tx_tail = f.fake.raw(f.fake.layout.tx);
    const uint32_t tx_head = f.fake.raw(f.fake.layout.tx + 4u);
    const uint32_t rx_tail = f.fake.raw(f.fake.layout.rx);
    const uint32_t rx_head = f.fake.raw(f.fake.layout.rx + 4u);
    const uint32_t reads_before_finish = f.port.reads();
    const uint32_t backend_reads_before_finish = f.backend.backend_reads;
    // finish() must release/abandon while the port is still mapped so unbind
    // can take its read-only queue snapshot, then the caller closes the port.
    assert(runner.finish());
    assert(f.backend.backend_reads > backend_reads_before_finish);
    assert(runner.cleanRelease());
    assert(f.port.reads() > reads_before_finish);
    assert(!f.slot.valid());
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Released);
    assert(f.fake.raw(f.fake.layout.tx) == tx_tail);
    assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head);
    assert(f.fake.raw(f.fake.layout.rx) == rx_tail);
    assert(f.fake.raw(f.fake.layout.rx + 4u) == rx_head);

    // After release the adapter credential is gone: no further ring write or
    // IRQ is possible through the port.
    const uint32_t writes_before = f.fake.write_calls;
    const uint32_t backend_reads_after_release = f.backend.backend_reads;
    const uint32_t backend_writes_after_release = f.backend.backend_writes;
    const uint32_t sentinel = f.port.read32(&f.port, 0x40u);
    assert(sentinel == 0xffffffffu);
    assert(f.port.readRefused());
    assert(f.backend.backend_reads == backend_reads_after_release);
    f.port.write32(&f.port, 0x40u, 1u);
    assert(f.port.failed());
    assert(!f.port.notifyIrq(&f.port));
    assert(f.fake.write_calls == writes_before);
    assert(f.backend.backend_writes == backend_writes_after_release);
    assert(f.port.writes() == f.fake.write_calls);
}

static void test_prebind_read_authorization_and_revoke_sentinel()
{
    // Authorized but not yet bound: the read-only queue gate may read through
    // the port (and only through a live exclusive grant).
    {
        Fixture f(true);
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(f.entry.authorizeProduction(&blocker));
        assert(f.entry.stage() == rpmshared::RpmSharedStage::Authorized);
        f.port.reset(&f.entry, f.backend.backend(), 0x778000u, 0x17911008u);
        f.fake.put(0x40u, 0x1234u);
        const uint32_t reads = f.backend.backend_reads;
        assert(f.port.read32(&f.port, 0x40u) == 0x1234u);
        assert(f.backend.backend_reads == reads + 1u);
        assert(!f.port.readRefused());
        assert(f.entry.bindAuthorizedHandshake(f.port.ops(), f.fake.layout));
    }

    // Revoked before bind: the pre-bind gate must not touch the backend and
    // must return the invalid sentinel, which makes the queue gate fail
    // (QueueInvalid) instead of looking like a zeroed empty queue.
    {
        Fixture f(true);
        rpmslot::RpmSessionBlocker blocker = rpmslot::RpmSessionBlocker::None;
        assert(f.entry.authorizeProduction(&blocker));
        f.port.reset(&f.entry, f.backend.backend(), 0x778000u, 0x17911008u);
        assert(f.slot.releaseGrant(rpmslot::RpmSessionRole::Production,
                                   f.entry.exclusiveGrant()));
        const uint32_t reads = f.backend.backend_reads;
        const uint32_t writes = f.backend.backend_writes;
        assert(!f.entry.bindAuthorizedHandshake(f.port.ops(),
                                                f.fake.layout));
        assert(f.entry.lastBlocker() ==
               rpmshared::RpmSharedBlocker::QueueInvalid);
        assert(f.port.readRefused());
        assert(f.backend.backend_reads == reads &&
               f.backend.backend_writes == writes);
        assert(f.fake.irq_calls == 0u);
        assert(f.port.read32(&f.port, 0x40u) == 0xffffffffu);
        assert(f.backend.backend_reads == reads);
    }
}

static void test_write_refusal_midframe_marks_uncertain_and_stops()
{
    Fixture f(true);
    connectHandshake(f);
    f.backend.revoke_after_first_write = true;

    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    const uint32_t tx_head_before = f.fake.raw(f.fake.layout.tx + 4u);
    const uint32_t tx_tail_before = f.fake.raw(f.fake.layout.tx);
    const uint32_t rx_tail_before = f.fake.raw(f.fake.layout.rx);
    assert(!runner.start(0u));
    assert(f.port.wrote());
    assert(f.port.readRefused());
    assert(f.port.writeRefused());
    assert(f.port.uncertain());
    assert(f.port.writes() == 1u);
    // From the moment of revocation the backend must see no further reads or
    // writes: the ring readback and all later accesses are denied in the port.
    assert(f.backend.backend_reads == f.backend.reads_at_revoke);
    assert(f.backend.backend_writes == f.backend.writes_at_revoke);
    assert(f.fake.irq_calls == 0u);
    assert(f.fake.raw(f.fake.layout.tx) == tx_tail_before);
    assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head_before);
    // The first FIFO word was written before the refusal and is not cleared.
    assert(f.fake.raw(f.fake.layout.tx + 8u) == 0x00010000u);

    // No automatic retry: the latched port refuses all further writes/IRQ.
    const uint32_t writes_before = f.fake.write_calls;
    f.port.write32(&f.port, 0x40u, 2u);
    assert(f.port.writes() == 1u);
    assert(f.fake.write_calls == writes_before);
    assert(!f.port.notifyIrq(&f.port));
    assert(f.fake.irq_calls == 0u);

    // finish() must clean this entry's own binding and claim even though the
    // write credential was revoked, and must do so with zero MMIO reads or
    // writes (no unbind snapshot read through the stale port).
    const uint32_t reads_before_finish = f.fake.read_calls;
    const uint32_t writes_before_finish = f.fake.write_calls;
    assert(!runner.finish());
    assert(f.fake.read_calls == reads_before_finish);
    assert(f.fake.write_calls == writes_before_finish);
    assert(f.backend.backend_reads == f.backend.reads_at_revoke);
    assert(f.backend.backend_writes == f.backend.writes_at_revoke);
    assert(!f.session.bound());
    assert(!f.session.exclusiveAccessClaimed());
    assert(!f.session.productionEnabled());
    assert(f.session.faulted());
    assert(!f.slot.valid());
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Released);
    assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head_before);
    assert(f.fake.raw(f.fake.layout.rx) == rx_tail_before);
    assert(f.port.uncertain() && f.port.writeRefused());

    // Second finish, delayed entry cleanup and delayed port callbacks must be
    // no-ops with zero further I/O; the old binding identity cannot touch a
    // new owner either.
    const uint32_t reads_after_finish = f.fake.read_calls;
    const uint32_t writes_after_finish = f.fake.write_calls;
    assert(!runner.finish());
    assert(!f.entry.abandon());
    assert(!f.entry.release());
    assert(!f.entry.sendVersionRequest());
    assert(!f.port.notifyIrq(&f.port));
    f.port.write32(&f.port, 0x40u, 3u);
    assert(f.port.read32(&f.port, 0x40u) == 0xffffffffu);
    assert(f.backend.backend_reads == f.backend.reads_at_revoke);
    assert(f.backend.backend_writes == f.backend.writes_at_revoke);
    assert(f.fake.read_calls == reads_after_finish);
    assert(f.fake.write_calls == writes_after_finish);
    assert(f.fake.irq_calls == 0u);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Released);

    // A new owner on the same session (fresh slot) must be able to claim it
    // after the dirty invalidation only if the session is not reusable; in
    // this design the faulted session refuses a new production bind with zero
    // I/O, while an old object still cannot clean/reset anything.
    rpmslot::RpmSessionSlot fresh_slot(&f.arbiter);
    rpmshared::RpmSharedEntry fresh(&fresh_slot, &f.session);
    assert(!fresh.acquireProduction(f.fake.ops(), f.fake.layout));
    assert(f.fake.read_calls == reads_after_finish);
    assert(f.fake.write_calls == writes_after_finish);
    assert(!f.session.bound() && !f.session.exclusiveAccessClaimed());
}

static void test_irq_failure_stops_without_retry()
{
    Fixture f(true);
    connectHandshake(f);
    f.backend.fail_irq = true;

    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    assert(!runner.start(0u));
    assert(f.port.irqRefused());
    assert(f.port.uncertain());
    assert(!f.port.writeRefused());
    assert(f.fake.irq_calls == 0u);
    // The head was already published before the IRQ failed; it must not be
    // cleared or retried.
    assert(f.fake.raw(f.fake.layout.tx + 4u) == 8u);
    assert(f.port.writes() == 3u);  // two FIFO words + published head
    const uint32_t writes_before = f.fake.write_calls;
    assert(!f.port.notifyIrq(&f.port));
    assert(f.fake.write_calls == writes_before);
    assert(!runner.finish());
    assert(!f.slot.valid());
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(f.fake.raw(f.fake.layout.tx + 4u) == 8u);
}

static void test_timeout_abandons_without_retry()
{
    Fixture f(true);
    connectHandshake(f);
    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    assert(runner.start(0u));
    consumeTx(f.fake);
    assert(runner.poll(1000u) ==
           rpmsharedport::RpmProductionHandshakeStage::VersionSent);
    assert(runner.poll(5000000u) ==
           rpmsharedport::RpmProductionHandshakeStage::TimedOut);
    assert(!runner.finish());
    assert(!f.slot.valid());
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
    assert(f.port.writes() == 3u);  // only the VERSION request, no retry
    assert(f.fake.raw(f.fake.layout.tx + 4u) == 8u);
    assert(f.fake.raw(f.fake.layout.rx) == 0u);
}

static void test_unknown_channel_data_stops_handshake()
{
    Fixture f(true);
    connectHandshake(f);
    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    assert(runner.start(0u));
    consumeTx(f.fake);

    // Peer opens rpm_requests so the remote rcid becomes known; the unknown
    // glink_ssr OPEN must be ignored without ACK and not stop the runner.
    push(f.fake, openFrame(3u, "rpm_requests", 13u));
    push(f.fake, openFrame(4u, "glink_ssr", 10u));
    assert(runner.poll(10u) ==
           rpmsharedport::RpmProductionHandshakeStage::VersionSent);
    consumeTx(f.fake);
    assert(f.entry.unknownControlCount() == 1u);

    const uint32_t rx_tail = f.fake.raw(f.fake.layout.rx);
    const std::vector<uint8_t> stray = innerReply(1u);
    push(f.fake, dataFrame(4u, 0u, 9u, stray.data(), 20u, 0u));
    assert(runner.poll(20u) ==
           rpmsharedport::RpmProductionHandshakeStage::Rejected);
    assert(f.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::UnroutableChannel);
    assert(f.entry.unknownChannelDataCount() == 1u);
    assert(f.fake.raw(f.fake.layout.rx) == rx_tail);  // not consumed
    assert(!runner.finish());
    assert(!f.slot.valid());
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

static void test_handshake_bind_rejects_submit_and_elevation()
{
    Fixture f(true);
    connectHandshake(f);

    // No in-place promotion: ProductionHandshake is already active, so the
    // full Production enabler must refuse and resourceSubmitEnabled stay false.
    assert(f.session.enableProduction(true) == false);
    assert(f.session.productionHandshakeOnly());
    assert(!f.session.resourceSubmitEnabled());
    assert(!f.session.productionTransport().valid());

    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    driveToReady(f, runner);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
    assert(f.session.productionHandshakeOnly());
    assert(!f.session.resourceSubmitEnabled());

    uint32_t request[kRpmRequestWordCount] = {};
    assert(buildMxRequest(7u, MxSet::Active, MxKey::Level, 128u, request));
    const uint32_t next_id = f.entry.nextWireMessageId();
    const uint32_t active = f.entry.activeWireTransactions();
    const uint32_t reserved = f.entry.reservedWireSlots();
    const uint32_t writes = f.fake.write_calls;
    const uint32_t reads = f.fake.read_calls;
    const uint32_t irqs = f.fake.irq_calls;
    const uint32_t tx_tail = f.fake.raw(f.fake.layout.tx);
    const uint32_t tx_head = f.fake.raw(f.fake.layout.tx + 4u);

    // SharedEntry's resource path and both wait policies must refuse before
    // allocating an ID, changing the ledger, or touching TX/IRQ.
    assert(!f.entry.submit(rpmshared::RpmConsumer::Bluetooth, request,
                           kRpmRequestWordCount));
    assert(f.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::TransportRefused);
    assert(!f.entry.submitV0WithPolicy(
        rpmshared::RpmConsumer::Bluetooth, request, kRpmRequestWordCount,
        cheeseburger_rpm_v0::RpmV0WaitMode::WaitAck,
        &cheeseburger_rpm_owner_transport::isValidOwnerMxRequest));
    assert(f.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::TransportRefused);
    assert(!f.entry.submitV0WithPolicy(
        rpmshared::RpmConsumer::Bluetooth, request, kRpmRequestWordCount,
        cheeseburger_rpm_v0::RpmV0WaitMode::NoWait,
        &cheeseburger_rpm_owner_transport::isValidOwnerMxRequest));
    assert(f.entry.lastBlocker() ==
           rpmshared::RpmSharedBlocker::TransportRefused);

    uint32_t token = 0x12345678u;
    assert(!f.entry.reserveWireGroup(rpmshared::RpmConsumer::Bluetooth, 1u,
                                     1u, &token));
    assert(token == 0x12345678u);
    assert(!f.entry.releaseWireGroup(rpmshared::RpmConsumer::Bluetooth, 1u));

    // Even a direct session TX call for an MX frame is refused by the
    // handshake-only role guard, not merely by SharedEntry's Open gate.
    const RpmTxResult tx = f.session.sendFrame(request,
                                               kRpmRequestWordCount * 4u);
    assert(tx.reason == RpmTxReason::InvalidArgument);

    assert(f.entry.nextWireMessageId() == next_id);
    assert(f.entry.activeWireTransactions() == active);
    assert(f.entry.reservedWireSlots() == reserved);
    assert(f.fake.write_calls == writes);
    assert(f.fake.read_calls == reads);
    assert(f.fake.irq_calls == irqs);
    assert(f.fake.raw(f.fake.layout.tx) == tx_tail);
    assert(f.fake.raw(f.fake.layout.tx + 4u) == tx_head);
    assert(f.entry.submits(rpmshared::RpmConsumer::Bluetooth) == 0u);
    assert(f.entry.noWaitSubmits() == 0u);
    assert(runner.finish());
    assert(!f.session.productionEnabled());
    assert(!f.session.resourceSubmitEnabled());
}

static void test_handshake_only_rejects_unexpected_rpm_data()
{
    Fixture f(true);
    connectHandshake(f);
    rpmsharedport::RpmProductionHandshakeRunner runner(f.entry, f.port,
                                                       5000000ull);
    assert(runner.start(0u));
    consumeTx(f.fake);

    const uint32_t rx_tail = f.fake.raw(f.fake.layout.rx);
    const uint32_t writes = f.fake.write_calls;
    const uint32_t irqs = f.fake.irq_calls;
    const std::vector<uint8_t> stray = innerReply(7u);
    push(f.fake, dataFrame(1u, 0u, 9u, stray.data(), 20u, 0u));
    assert(runner.poll(10u) ==
           rpmsharedport::RpmProductionHandshakeStage::Rejected);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Stopped);
    assert(f.fake.raw(f.fake.layout.rx) == rx_tail);
    assert(f.fake.write_calls == writes);
    assert(f.fake.irq_calls == irqs);
    assert(!runner.finish());
    assert(!f.slot.valid());
    assert(f.arbiter.activeRole() == rpmslot::RpmSessionRole::None);
}

int main()
{
    test_default_gate_zero_port_and_zero_io();
    test_w1_compatibility_and_production_refusal();
    test_normal_handshake_no_power_vote_and_release_order();
    test_handshake_bind_rejects_submit_and_elevation();
    test_handshake_only_rejects_unexpected_rpm_data();
    test_write_refusal_midframe_marks_uncertain_and_stops();
    test_prebind_read_authorization_and_revoke_sentinel();
    test_irq_failure_stops_without_retry();
    test_timeout_abandons_without_retry();
    test_unknown_channel_data_stops_handshake();
    std::printf("PASS: cheeseburger RPM production port/handshake regressions\n");
    return 0;
}
