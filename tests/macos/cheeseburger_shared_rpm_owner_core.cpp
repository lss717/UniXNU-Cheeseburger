// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerSharedRpmOwnerCore.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <vector>

using namespace cheeseburger_rpm_owner;
using namespace cheeseburger_rpm_mx;
using namespace cheeseburger_shared_rpm_owner;

struct ReplayTransport : RpmTransport {
    std::array<std::array<uint32_t, kRpmRequestWordCount>, 4> expected = {{
        {{0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 1u, 0u,
          0x786d7772u, 0u, 12u, 0x6c766c76u, 4u, 128u}},
        {{0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 2u, 0u,
          0x786d7772u, 0u, 12u, 0x6e657773u, 4u, 1u}},
        {{0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 3u, 0u,
          0x786d7772u, 0u, 12u, 0x6c766c76u, 4u, 64u}},
        {{0x00010009u, 0u, 40u, 0u, 0x00716572u, 32u, 4u, 0u,
          0x786d7772u, 0u, 12u, 0x6e657773u, 4u, 0u}},
    }};
    std::vector<std::array<uint32_t, kRpmRequestWordCount> > writes;
    std::deque<std::array<uint32_t, 5> > replies;
    size_t next_index = 0;
    bool mismatch = false;
    bool fail_submit = false;
    unsigned submit_calls = 0;
    unsigned receive_calls = 0;

    bool submit(const uint32_t *words, uint32_t word_count) override
    {
        ++submit_calls;
        if (fail_submit || words == nullptr || word_count != kRpmRequestWordCount ||
            next_index >= expected.size()) {
            mismatch = true;
            return false;
        }
        std::array<uint32_t, kRpmRequestWordCount> actual = {};
        std::memcpy(actual.data(), words, sizeof(actual));
        if (actual != expected[next_index]) {
            mismatch = true;
            return false;
        }
        writes.push_back(actual);
        replies.push_back({kRpmReplyMagic, 12u, kRpmReplyMsgIdType, 4u, actual[6]});
        ++next_index;
        return true;
    }

    RpmReceiveStatus receive(uint32_t *words, uint32_t capacity_words,
                             uint32_t *word_count) override
    {
        ++receive_calls;
        if (word_count == nullptr) return RpmReceiveStatus::TransportError;
        *word_count = 0u;
        if (replies.empty()) return RpmReceiveStatus::NoFrame;
        if (words == nullptr || capacity_words < replies.front().size()) {
            replies.pop_front();
            return RpmReceiveStatus::TransportError;
        }
        const std::array<uint32_t, 5> reply = replies.front();
        replies.pop_front();
        std::memcpy(words, reply.data(), sizeof(reply));
        *word_count = static_cast<uint32_t>(reply.size());
        return RpmReceiveStatus::Frame;
    }
};

static RpmOwnerEvidence ready_evidence()
{
    RpmOwnerEvidence e = {};
    e.production_owner_ready = true;
    e.owner_identity_verified = true;
    e.global_single_reader_proven = true;
    e.global_single_writer_proven = true;
    e.transport_bound_to_owner = true;
    e.rx_dispatch_owner_ready = true;
    e.queues_quiescent = true;
    return e;
}

int main()
{
    // No owner proof means no Mx channel is handed out.
    {
        ReplayTransport t;
        SharedRpmOwner owner(&t);
        assert(owner.state() == OwnerState::Unbound);
        assert(owner.acquireMxChannel() == nullptr);
        RpmOwnerEvidence e = ready_evidence();
        e.global_single_reader_proven = false;
        assert(!owner.installProduction(e));
        assert(owner.state() == OwnerState::Unbound);
        assert(owner.acquireMxChannel() == nullptr);
        assert(t.submit_calls == 0u);
    }

    // W1 raw selection wins first and is permanent for this boot.  Even a
    // later optimistic production evidence cannot reclaim the rings.
    {
        ReplayTransport t;
        SharedRpmOwner owner(&t);
        assert(owner.selectW1RawDiagnostic());
        assert(owner.w1RawDiagnosticOwned());
        assert(!owner.installProduction(ready_evidence()));
        assert(owner.state() == OwnerState::W1RawDiagnostic);
        assert(owner.noteW1RawRingTouched());
        const RpmOwnerAssessment a = owner.assessment();
        assert(a.first_blocker == RpmOwnerBlocker::W1DiagnosticSelected);
        assert(a.blocker_mask & kRpmOwnerBlockerW1DiagnosticSelected);
        assert(a.blocker_mask & kRpmOwnerBlockerW1StateUnreconciled);
        assert(owner.acquireMxChannel() == nullptr);
        assert(t.submit_calls == 0u);
    }

    // A raw W1 selection or second reader/writer in the supplied evidence is
    // latched as quarantine, not forgotten on the next admission call.
    {
        ReplayTransport t;
        SharedRpmOwner owner(&t);
        RpmOwnerEvidence e = ready_evidence();
        e.other_reader_or_writer_present = true;
        assert(!owner.installProduction(e));
        assert(owner.state() == OwnerState::Quarantined);
        assert(!owner.installProduction(ready_evidence()));
        assert(owner.state() == OwnerState::Quarantined);
        assert(owner.acquireMxChannel() == nullptr);
        assert(t.submit_calls == 0u);
    }

    // Production is armed only when the one transport exists and all evidence
    // is complete; the channel is handed out exactly once and W1 is then shut
    // out for this owner.
    {
        ReplayTransport t;
        SharedRpmOwner owner(&t);
        assert(owner.installProduction(ready_evidence()));
        assert(owner.productionArmed());
        assert(!owner.selectW1RawDiagnostic());
        assert(!owner.noteW1RawRingTouched());
        RpmSingleReaderChannel *channel = owner.acquireMxChannel();
        assert(channel != nullptr);
        assert(owner.mxChannelAcquired());
        assert(owner.acquireMxChannel() == nullptr);
        assert(t.submit_calls == 0u);

        MxVoteManager mx(*channel, 1u, 1000u);
        assert(mx.establishBaseline(MxSet::Active, MxKey::Level, 64u,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Active, MxKey::Enable, 0u,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Sleep, MxKey::Level, 16u,
                                    MxBaselineSource::OwnerBoot));
        assert(mx.establishBaseline(MxSet::Sleep, MxKey::Enable, 0u,
                                    MxBaselineSource::OwnerBoot));

        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Level, 128u));
        assert(mx.setDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable, 1u));
        assert(mx.step(false, 0u).status == MxStepStatus::Submitted);
        assert(mx.step(false, 1u).status == MxStepStatus::Acked);
        assert(mx.step(false, 2u).status == MxStepStatus::Submitted);
        assert(mx.step(false, 3u).status == MxStepStatus::Acked);
        assert(mx.step(false, 4u).status == MxStepStatus::NoChange);

        assert(mx.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level));
        assert(mx.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable));
        assert(mx.step(false, 10u).status == MxStepStatus::Submitted);
        assert(mx.step(false, 11u).status == MxStepStatus::Acked);
        assert(mx.step(false, 12u).status == MxStepStatus::Submitted);
        assert(mx.step(false, 13u).status == MxStepStatus::Acked);
        assert(mx.step(false, 14u).status == MxStepStatus::NoChange);

        assert(t.next_index == 4u);
        assert(t.writes.size() == 4u);
        assert(!t.mismatch);
        assert(t.writes[0][13] == 128u && t.writes[1][13] == 1u);
        assert(t.writes[2][13] == 64u && t.writes[3][13] == 0u);
    }

    // A null transport is rejected even if a caller supplies optimistic
    // evidence.  The owner cannot fabricate a channel without a transport.
    {
        SharedRpmOwner owner(nullptr);
        assert(!owner.installProduction(ready_evidence()));
        assert(owner.acquireMxChannel() == nullptr);
    }

    // This class enforces one channel *through one SharedRpmOwner*.  Two
    // separately constructed RpmSingleReaderChannel objects can still claim
    // the same raw transport; therefore the global_single_reader/writer proof
    // remains mandatory and a production owner must never expose its transport.
    {
        ReplayTransport t;
        RpmSingleReaderChannel first(&t);
        RpmSingleReaderChannel second(&t);
        assert(first.claim(kMxChannelOwnerToken));
        assert(second.claim(kMxChannelOwnerToken));
        assert(!first.claim(kMxChannelOwnerToken));
        assert(!second.claim(kMxChannelOwnerToken));
    }

    std::puts("PASS: GPU-A2b.11 shared RPM owner hand-off/replay regressions");
    return 0;
}
