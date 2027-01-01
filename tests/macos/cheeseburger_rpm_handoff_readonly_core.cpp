// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.85/R2.86 host regression for read-only RPM handoff inspection and the
// existing GLINK state machine.  No hardware MMIO is mapped; the fake ring is
// the only transport and all writes are counted.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "CheeseburgerRpmFakeMmio.h"
#include "CheeseburgerRpmHandoffReadOnlyCore.h"
#include "CheeseburgerRpmOwnerSessionCore.h"
#include "CheeseburgerRpmSharedEntryCore.h"
#include "CheeseburgerRpmSessionArbiter.h"
#include "CheeseburgerRpmSessionSlot.h"

using namespace cheeseburger_rpm_handoff;
using namespace cheeseburger_rpm_test;

namespace rpmshared = cheeseburger_rpm_shared_entry;
namespace rpmslot = cheeseburger_rpm_session;
namespace rpmsession = cheeseburger_rpm_owner_session;
using cheeseburger_rpm_ring::wrapOffset;

static RpmReadOnlyOps readOps(FakeRpmRing &fake)
{
    return RpmReadOnlyOps{&fake, &FakeRpmRing::read32};
}

static ColdHandoffRecord coldRecord(uint32_t next_id)
{
    return ColdHandoffRecord{1u, 40u, 7u, 0x7000u,
                             0x200u, 0x6f8u, 0x900u, 0x6f8u,
                             next_id, 0u};
}

static LiveHandoffRecord liveRecord(uint32_t tx_head, uint32_t rx_tail,
                                    uint32_t message_id, uint32_t remote_id)
{
    return LiveHandoffRecord{1u, 7u, 0x200u, 0x6f8u, 0x900u, 0x6f8u,
                             tx_head, rx_tail, message_id, remote_id, {0u, 0u}};
}

static void pushVersion(FakeRpmRing &fake, bool ack, uint32_t features)
{
    const uint32_t words[2] = {(1u << 16u) | (ack ? 1u : 0u), features};
    fake.pushRx(words, 2u);
}

static void test_cold_readonly_fence_and_preserved_versions()
{
    FakeRpmRing zero;
    HandoffSnapshot z = verifyColdHandoff(readOps(zero), coldRecord(2u));
    assert(z.reject == HandoffReject::None);
    assert(z.record_valid && z.layout_pvt1 && z.queue_stable);
    assert(z.tx_valid && z.rx_valid && z.tx_drained && z.rx_tail_zero);
    assert(z.local_fence_verified && z.cold_initialization_ready);
    assert(!z.live_adoption_ready);
    assert(z.initial_version_frames == 0u && z.initial_version_bytes == 0u);
    assert(z.rx_preserved && zero.write_calls == 0u && zero.irq_calls == 0u);
    assert(!z.remote_cleanup_proven && !z.exclusive_proven);

    FakeRpmRing with_versions;
    pushVersion(with_versions, false, 0x01020304u);
    pushVersion(with_versions, true, 0u);
    HandoffSnapshot v =
        verifyColdHandoff(readOps(with_versions), coldRecord(0x1234u));
    assert(v.reject == HandoffReject::None);
    assert(v.cold_initialization_ready && v.local_fence_verified);
    assert(v.initial_versions_valid && v.rx_preserved);
    assert(v.initial_version_frames == 2u && v.initial_version_bytes == 16u);
    assert(v.rx_tail == 0u && v.rx_head == 16u && v.rx_pending == 16u);
    assert(with_versions.raw(with_versions.layout.rx + 4u) == 16u);
    assert(with_versions.raw(with_versions.layout.rx) == 0u);
    assert(with_versions.write_calls == 0u && with_versions.irq_calls == 0u);

    FakeRpmRing maximum;
    for (unsigned i = 0u; i < 32u; ++i) pushVersion(maximum, (i & 1u) != 0u, 0u);
    HandoffSnapshot m =
        verifyColdHandoff(readOps(maximum), coldRecord(2u));
    assert(m.reject == HandoffReject::None);
    assert(m.initial_version_frames == 32u && m.rx_head == 256u);
    assert(maximum.write_calls == 0u && maximum.raw(maximum.layout.rx + 4u) == 256u);
}

static void test_cold_rejections_are_zero_write()
{
    auto expect = [](FakeRpmRing &fake, const ColdHandoffRecord &record,
                     HandoffReject reject) {
        const uint32_t writes = fake.write_calls;
        const uint32_t irqs = fake.irq_calls;
        HandoffSnapshot s = verifyColdHandoff(readOps(fake), record);
        assert(s.reject == reject);
        assert(!s.local_fence_verified && !s.cold_initialization_ready);
        assert(fake.write_calls == writes && fake.irq_calls == irqs);
    };

    FakeRpmRing bad_record;
    ColdHandoffRecord record = coldRecord(2u);
    record.flags = 6u;
    expect(bad_record, record, HandoffReject::InvalidRecord);

    FakeRpmRing layout;
    record = coldRecord(2u);
    record.tx_offset = 0x208u;
    expect(layout, record, HandoffReject::InvalidRecord);

    FakeRpmRing wrong_layout;
    record = coldRecord(2u);
    record.rx_length = 0x6f0u;
    HandoffSnapshot wrong = verifyColdHandoff(readOps(wrong_layout), record);
    assert(wrong.reject == HandoffReject::LayoutMismatch);
    assert(wrong_layout.write_calls == 0u);

    FakeRpmRing tx_pending;
    tx_pending.put(tx_pending.layout.tx + 4u, 8u);
    expect(tx_pending, coldRecord(2u), HandoffReject::TxNotDrained);

    FakeRpmRing rx_tail;
    rx_tail.put(rx_tail.layout.rx, 8u);
    expect(rx_tail, coldRecord(2u), HandoffReject::RxTailMismatch);

    FakeRpmRing too_many;
    too_many.put(too_many.layout.rx + 4u, 256u + 8u);
    expect(too_many, coldRecord(2u), HandoffReject::InitialVersionTooLarge);

    FakeRpmRing bad_channel;
    const uint32_t wrong_channel[2] = {(2u << 16u) | 0u, 0u};
    bad_channel.pushRx(wrong_channel, 2u);
    expect(bad_channel, coldRecord(2u), HandoffReject::InitialVersionInvalid);

    FakeRpmRing bad_command;
    const uint32_t wrong_command[2] = {(1u << 16u) | 2u, 0u};
    bad_command.pushRx(wrong_command, 2u);
    expect(bad_command, coldRecord(2u), HandoffReject::InitialVersionInvalid);

    FakeRpmRing bad_ack_parameter;
    const uint32_t bad_ack[2] = {(1u << 16u) | 1u, 1u};
    bad_ack_parameter.pushRx(bad_ack, 2u);
    expect(bad_ack_parameter, coldRecord(2u),
           HandoffReject::InitialVersionInvalid);

    FakeRpmRing unstable;
    unstable.tx_head_override = true;
    unstable.tx_head_override_value = 8u;
    expect(unstable, coldRecord(2u), HandoffReject::UnstableIndices);

    ColdHandoffRecord valid = coldRecord(2u);
    HandoffSnapshot null = verifyColdHandoff(RpmReadOnlyOps{}, valid);
    assert(null.reject == HandoffReject::NullOps && !null.local_fence_verified);
}

static void test_live_readonly_adoption_allows_remote_advance()
{
    FakeRpmRing fake;
    fake.put(fake.layout.tx, 0x40u);
    fake.put(fake.layout.tx + 4u, 0x40u);
    fake.put(fake.layout.rx, 0x18u);
    fake.put(fake.layout.rx + 4u, 0x20u);
    // Pending remote bytes at 0x18; keep them untouched and do not consume.
    fake.put(fake.layout.rx + 8u + 0x18u, (1u << 16u) | 0u);
    fake.put(fake.layout.rx + 8u + 0x1cu, 0u);

    LiveHandoffRecord record = liveRecord(0x40u, 0x18u, 9u, 3u);
    HandoffSnapshot s = verifyLiveHandoff(readOps(fake), record);
    assert(s.reject == HandoffReject::None);
    assert(s.tx_drained && s.tx_head == 0x40u && s.rx_tail == 0x18u);
    assert(s.rx_head == 0x20u && s.rx_pending == 8u);
    assert(s.local_fence_verified && s.live_adoption_ready);
    assert(s.rx_preserved && !s.cold_initialization_ready);
    assert(!s.remote_cleanup_proven && !s.exclusive_proven);
    assert(fake.write_calls == 0u && fake.irq_calls == 0u);
    assert(fake.raw(fake.layout.rx + 8u + 0x18u) == ((1u << 16u) | 0u));
    assert(fake.raw(fake.layout.rx + 8u + 0x1cu) == 0u);
}

static void test_live_rejections_are_zero_write()
{
    auto expect = [](FakeRpmRing &fake, const LiveHandoffRecord &record,
                     HandoffReject reject) {
        const uint32_t writes = fake.write_calls;
        HandoffSnapshot s = verifyLiveHandoff(readOps(fake), record);
        assert(s.reject == reject);
        assert(!s.local_fence_verified && !s.live_adoption_ready);
        assert(fake.write_calls == writes && fake.irq_calls == 0u);
    };

    FakeRpmRing record_bad;
    LiveHandoffRecord record = liveRecord(0u, 0u, 9u, 3u);
    record.reserved[0] = 1u;
    expect(record_bad, record, HandoffReject::InvalidRecord);

    FakeRpmRing remote_bad;
    record = liveRecord(0u, 0u, 9u, 0u);
    expect(remote_bad, record, HandoffReject::InvalidRecord);

    FakeRpmRing tx_not_drained;
    tx_not_drained.put(tx_not_drained.layout.tx, 0x10u);
    tx_not_drained.put(tx_not_drained.layout.tx + 4u, 0x18u);
    expect(tx_not_drained, liveRecord(0x18u, 0u, 9u, 3u),
           HandoffReject::TxNotDrained);

    FakeRpmRing tx_mismatch;
    tx_mismatch.put(tx_mismatch.layout.tx, 0x40u);
    tx_mismatch.put(tx_mismatch.layout.tx + 4u, 0x40u);
    expect(tx_mismatch, liveRecord(0x48u, 0u, 9u, 3u),
           HandoffReject::TxHeadMismatch);

    FakeRpmRing rx_mismatch;
    rx_mismatch.put(rx_mismatch.layout.rx, 0x18u);
    rx_mismatch.put(rx_mismatch.layout.rx + 4u, 0x18u);
    expect(rx_mismatch, liveRecord(0u, 0x20u, 9u, 3u),
           HandoffReject::RxTailMismatch);

    FakeRpmRing unstable;
    unstable.tx_head_override = true;
    unstable.tx_head_override_value = 8u;
    expect(unstable, liveRecord(0u, 0u, 9u, 3u),
           HandoffReject::UnstableIndices);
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
    const uint32_t words[5] = {
        0x00716572u, 12u, 0x2367736du, 4u, message_id
    };
    std::vector<uint8_t> out;
    out.reserve(20u);
    for (uint32_t word : words) {
        for (uint32_t i = 0u; i < 4u; ++i)
            out.push_back(static_cast<uint8_t>((word >> (8u * i)) & 0xffu));
    }
    return out;
}

static std::vector<uint32_t> dataFrame(uint32_t rcid, uint32_t cmd,
                                       const uint8_t *payload, uint32_t chunk)
{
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

static void consumeTx(FakeRpmRing &fake)
{
    fake.put(fake.layout.tx, fake.raw(fake.layout.tx + 4u));
}

static rpmslot::RpmSessionPolicy openPolicy()
{
    rpmslot::RpmSessionPolicy policy = {};
    policy.production_backend_enabled = true;
    policy.evidence.production_owner_ready = true;
    policy.evidence.owner_identity_verified = true;
    policy.evidence.global_single_reader_proven = true;
    policy.evidence.global_single_writer_proven = true;
    policy.evidence.transport_bound_to_owner = true;
    policy.evidence.rx_dispatch_owner_ready = true;
    policy.evidence.queues_quiescent = true;
    policy.evidence.owner_baseline_verified = true;
    policy.evidence.other_reader_or_writer_present = false;
    return policy;
}

struct Fixture {
    rpmslot::RpmSessionArbiter arbiter;
    rpmslot::RpmSessionSlot slot;
    rpmsession::RpmOwnerSessionCore session;
    rpmshared::RpmSharedEntry entry;
    FakeRpmRing fake;

    Fixture()
        : arbiter(openPolicy()), slot(&arbiter), entry(&slot, &session)
    {
    }
};

static void openLink(Fixture &f)
{
    assert(f.entry.acquireProduction(f.fake.ops(), f.fake.layout));
    assert(f.fake.write_calls == 0u);
    assert(f.entry.sendVersionRequest());
    consumeTx(f.fake);

    uint32_t version_request[2] = {};
    uint32_t version_ack[2] = {};
    cheeseburger_rpm_owner_transport::buildRpmVersionRequest(version_request);
    cheeseburger_rpm_owner_transport::buildRpmVersionAck(version_ack);
    f.fake.pushRx(version_request, 2u);
    f.fake.pushRx(version_ack, 2u);

    rpmshared::RpmSharedPollResult r = f.entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    assert(r.event == rpmshared::RpmSharedEvent::HandshakeControl && r.ack_sent);
    consumeTx(f.fake);

    r = f.entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed);
    consumeTx(f.fake);

    const std::vector<uint32_t> open = openFrame(3u, "rpm_requests", 13u);
    f.fake.pushRx(open.data(), static_cast<uint32_t>(open.size()));
    r = f.entry.poll();
    assert(r.session_status == rpmsession::RpmSessionPollStatus::Committed &&
           r.ack_sent);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::LocalOpenSent);
    consumeTx(f.fake);

    uint32_t own_ack[2] = {};
    cheeseburger_rpm_owner_transport::buildRpmOpenAck(1u, own_ack);
    f.fake.pushRx(own_ack, 2u);
    r = f.entry.poll();
    assert(r.event == rpmshared::RpmSharedEvent::LinkOpen);
    assert(f.entry.stage() == rpmshared::RpmSharedStage::Open);
}

static bool submitMx(Fixture &f, rpmshared::RpmConsumer consumer,
                     uint32_t message_id)
{
    uint32_t request[cheeseburger_rpm_mx::kRpmRequestWordCount] = {};
    if (!cheeseburger_rpm_mx::buildMxRequest(
            message_id, cheeseburger_rpm_mx::MxSet::Active,
            cheeseburger_rpm_mx::MxKey::Level, 128u, request))
        return false;
    return f.entry.submit(consumer, request,
                          cheeseburger_rpm_mx::kRpmRequestWordCount);
}

static void test_preserved_versions_and_existing_entry_perimeter()
{
    // The read-only verifier accepts and preserves the cold VERSION prefix.
    FakeRpmRing fake;
    pushVersion(fake, false, 0u);
    pushVersion(fake, true, 0u);
    HandoffSnapshot s = verifyColdHandoff(readOps(fake), coldRecord(2u));
    assert(s.reject == HandoffReject::None && s.rx_preserved);
    assert(fake.raw(fake.layout.rx) == 0u &&
           fake.raw(fake.layout.rx + 4u) == 16u);
    assert(fake.write_calls == 0u && fake.irq_calls == 0u);

    // The current production facade intentionally refuses a non-empty RX
    // queue.  It must reject without clearing or consuming the preserved
    // prefix.  This is the concrete integration gap for a future cold path.
    Fixture f;
    assert(!f.entry.acquireProduction(fake.ops(), fake.layout));
    assert(f.entry.lastBlocker() == rpmshared::RpmSharedBlocker::QueueNotEmpty);
    assert(fake.raw(fake.layout.rx) == 0u &&
           fake.raw(fake.layout.rx + 4u) == 16u);
    assert(fake.write_calls == 0u && fake.irq_calls == 0u);

    // Lower-level protocol code can consume those preserved VERSION frames
    // without a FIFO reset when bound directly by a host-only replay.  This
    // demonstrates the state machine, not production admission.
    rpmsession::RpmOwnerSessionCore session;
    assert(session.enableProduction(true));
    assert(session.bindProduction(fake.ops(), fake.layout));
    uint32_t local_version[2] = {};
    cheeseburger_rpm_owner_transport::buildRpmVersionRequest(local_version);
    assert(session.sendFrame(local_version, sizeof(local_version)).reason ==
           cheeseburger_rpm_ring::RpmTxReason::Published);
    consumeTx(fake);
    session.markVersionRequestSent();
    rpmsession::RpmSessionPollResult poll = session.pollOne();
    assert(poll.status == rpmsession::RpmSessionPollStatus::Committed &&
           poll.ack_marked_sent);
    assert(fake.raw(fake.layout.rx) == 8u);
    consumeTx(fake);
    poll = session.pollOne();
    assert(poll.status == rpmsession::RpmSessionPollStatus::Committed);
    assert(fake.raw(fake.layout.rx) == 16u && session.versioned());
    session.unbind();
}

static void test_stale_ack_exception_and_fallback()
{
    // Wrong/stale reply id terminates the active owner and is not delivered.
    {
        Fixture f;
        openLink(f);
        assert(submitMx(f, rpmshared::RpmConsumer::Wifi, 7u));
        consumeTx(f.fake);
        const std::vector<uint8_t> stale = innerReply(99u);
        const std::vector<uint32_t> frame =
            dataFrame(3u, 9u, stale.data(), static_cast<uint32_t>(stale.size()));
        f.fake.pushRx(frame.data(), static_cast<uint32_t>(frame.size()));
        rpmshared::RpmSharedPollResult r = f.entry.poll();
        assert(r.event == rpmshared::RpmSharedEvent::UnmatchedReply);
        assert(r.blocker == rpmshared::RpmSharedBlocker::UnmatchedReply);
        assert(f.entry.stopped());

        const uint32_t writes = f.fake.write_calls;
        uint32_t words[64] = {};
        uint32_t count = 0u;
        assert(!f.entry.receive(rpmshared::RpmConsumer::Wifi,
                                words, 64u, &count));
        assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 8u));
        assert(f.fake.write_calls == writes);
        assert(f.entry.abandon());
        assert(!f.slot.valid());
        const uint32_t writes_after_abandon = f.fake.write_calls;
        assert(!f.entry.abandon());
        assert(f.fake.write_calls == writes_after_abandon);
    }

    // A publish that may have reached the peer (IRQ failure) stops the owner;
    // the same id cannot be retried and cleanup releases the grant.
    {
        Fixture f;
        openLink(f);
        f.fake.irq_ok = false;
        assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 40u));
        assert(f.entry.lastBlocker() ==
               rpmshared::RpmSharedBlocker::TransportRefused);
        assert(f.entry.stopped() && !f.entry.hasPending());
        assert(f.entry.nextWireMessageId() == 41u);
        const uint32_t writes = f.fake.write_calls;
        assert(!submitMx(f, rpmshared::RpmConsumer::Wifi, 40u));
        assert(f.fake.write_calls == writes);
        assert(f.entry.abandon());
        assert(!f.slot.valid());
    }
}

int main()
{
    test_cold_readonly_fence_and_preserved_versions();
    test_cold_rejections_are_zero_write();
    test_live_readonly_adoption_allows_remote_advance();
    test_live_rejections_are_zero_write();
    test_preserved_versions_and_existing_entry_perimeter();
    test_stale_ack_exception_and_fallback();
    std::puts("PASS: R2.85/R2.86 RPM readonly handoff and GLINK replay");
    return 0;
}
