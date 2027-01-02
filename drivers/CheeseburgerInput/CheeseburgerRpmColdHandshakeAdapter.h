// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.88: default-off, host-only admission adapter for a v3 40-byte cold
// RPM/GLINK handoff.  It uses the single RpmSharedEntry/slot/session path and
// never binds a second owner.  The shipped Native path does not instantiate or
// call this adapter.  The adapter covers only the VERSION exchange; it has no
// OPEN/resource vote entry and never grants resource submission.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmHandoffReadOnlyCore.h"
#include "CheeseburgerRpmSharedEntryCore.h"

namespace cheeseburger_rpm_cold_handshake {

using cheeseburger_rpm_handoff::ColdHandoffRecord;
using cheeseburger_rpm_handoff::HandoffReject;
using cheeseburger_rpm_handoff::HandoffSnapshot;
using cheeseburger_rpm_handoff::RpmReadOnlyOps;
using cheeseburger_rpm_handoff::verifyColdHandoff;
using cheeseburger_rpm_owner_session::RpmSessionPollStatus;
using cheeseburger_rpm_rx::RpmRxFrameKind;
using cheeseburger_rpm_shared_entry::RpmColdHandshakeBindView;
using cheeseburger_rpm_shared_entry::RpmSharedBlocker;
using cheeseburger_rpm_shared_entry::RpmSharedEvent;
using cheeseburger_rpm_shared_entry::RpmSharedPollResult;
using cheeseburger_rpm_shared_entry::RpmSharedEntry;
using cheeseburger_rpm_shared_entry::RpmSharedStage;
using cheeseburger_rpm_session::RpmSessionBlocker;

// The adapter does not itself prove that a record came from this boot.  That
// evidence must be supplied by the caller (in R2.89: REBS/ADT/COM provenance).
// The enum keeps the distinction visible in every host result.
enum class OriginEvidence : uint8_t {
    Unverified = 0,
    VerifiedSameBootByCaller = 1,
};

struct Policy {
    bool host_simulation_enabled;
    OriginEvidence origin_evidence;
};

enum class Stage : uint8_t {
    Disabled = 0,
    Idle,
    Verified,
    Authorized,
    Bound,
    VersionSent,
    Versioned,
    Stopped,
};

static inline const char *stageName(Stage stage)
{
    switch (stage) {
    case Stage::Disabled: return "disabled";
    case Stage::Idle: return "idle";
    case Stage::Verified: return "verified";
    case Stage::Authorized: return "authorized";
    case Stage::Bound: return "bound";
    case Stage::VersionSent: return "version-sent";
    case Stage::Versioned: return "versioned";
    case Stage::Stopped: return "stopped";
    default: return "invalid";
    }
}

enum class Blocker : uint8_t {
    None = 0,
    Disabled,
    InvalidArgument,
    InvalidRecord,
    InvalidInitialQueue,
    InvalidInitialVersion,
    PrequeuedVersionAck,
    SourceNotVerified,
    PreflightChanged,
    SlotRefused,
    BindRefused,
    SnapshotChanged,
    WrongStage,
    TxFailed,
    OwnerLost,
    EntryStopped,
    ResourceForbidden,
};

static inline const char *blockerName(Blocker blocker)
{
    switch (blocker) {
    case Blocker::None: return "none";
    case Blocker::Disabled: return "disabled";
    case Blocker::InvalidArgument: return "invalid-argument";
    case Blocker::InvalidRecord: return "invalid-record";
    case Blocker::InvalidInitialQueue: return "invalid-initial-queue";
    case Blocker::InvalidInitialVersion: return "invalid-initial-version";
    case Blocker::PrequeuedVersionAck: return "prequeued-version-ack";
    case Blocker::SourceNotVerified: return "source-not-verified";
    case Blocker::PreflightChanged: return "preflight-changed";
    case Blocker::SlotRefused: return "slot-refused";
    case Blocker::BindRefused: return "bind-refused";
    case Blocker::SnapshotChanged: return "snapshot-changed";
    case Blocker::WrongStage: return "wrong-stage";
    case Blocker::TxFailed: return "tx-failed";
    case Blocker::OwnerLost: return "owner-lost";
    case Blocker::EntryStopped: return "entry-stopped";
    case Blocker::ResourceForbidden: return "resource-forbidden";
    default: return "invalid";
    }
}

enum class Step : uint8_t {
    Failed = 0,
    NoFrame,
    VersionRequestHandled,
    Versioned,
};

struct State {
    Stage stage;
    Blocker blocker;
    bool format_valid;
    bool session_fresh;
    OriginEvidence origin_evidence;
    bool local_fence_verified;
    bool rx_preserved;
    bool resources_allowed;
    // The final revalidation immediately before publishing VERSION is not
    // atomic with the FIFO head write and IRQ.  These stay false even on the
    // otherwise successful host model; only a future platform exclusion proof
    // could change that decision.
    bool publish_atomicity_proven;
    bool hardware_admission_allowed;
    uint32_t initial_version_requests;
    uint32_t initial_version_acks;
    uint32_t initial_version_bytes;
    uint32_t tx_tail;
    uint32_t tx_head;
    uint32_t rx_tail;
    uint32_t rx_head;
};

// The retained raw prefix is the exact bytes that were validated before bind.
// R2.89 will bind this entity to the same-boot REBS/ADT/COM evidence chain; the
// adapter itself only compares it against the ring at bind time.
struct InitialCapture {
    ColdHandoffRecord record;
    HandoffSnapshot handoff;
    uint32_t words[64];
    uint32_t word_count;
    uint32_t version_requests;
    uint32_t version_acks;
};

class ColdHandshakeAdapter final {
public:
    ColdHandshakeAdapter() = default;
    ColdHandshakeAdapter(RpmSharedEntry *entry, Policy policy)
        : entry_(entry), policy_(policy)
    {
        state_.stage = policy.host_simulation_enabled ? Stage::Idle
                                                       : Stage::Disabled;
        state_.blocker = policy.host_simulation_enabled
                             ? Blocker::None : Blocker::Disabled;
        state_.origin_evidence = policy.origin_evidence;
        state_.resources_allowed = false;
        state_.publish_atomicity_proven = false;
        state_.hardware_admission_allowed = false;
    }

    bool preflight(const RpmReadOnlyOps &read, const ColdHandoffRecord &record)
    {
        if (!policy_.host_simulation_enabled) {
            state_.stage = Stage::Disabled;
            state_.blocker = Blocker::Disabled;
            state_.resources_allowed = false;
            return false;
        }
        if (entry_ == nullptr || read.context == nullptr || read.read32 == nullptr) {
            stop(Blocker::InvalidArgument);
            return false;
        }
        if (state_.stage != Stage::Idle) {
            stop(Blocker::WrongStage);
            return false;
        }

        capture_ = InitialCapture{};
        capture_.record = record;
        capture_.handoff = verifyColdHandoff(read, record);
        if (capture_.handoff.reject != HandoffReject::None) {
            state_.blocker = mapHandoffReject(capture_.handoff.reject);
            state_.stage = Stage::Stopped;
            state_.format_valid = false;
            return false;
        }
        const cb_smem::RpmLayout layout = {
            record.tx_offset, record.tx_length, record.rx_offset, record.rx_length
        };
        capture_.word_count = capture_.handoff.rx_head / 4u;
        if (capture_.word_count > 64u) {
            stop(Blocker::InvalidInitialQueue);
            return false;
        }
        for (uint32_t i = 0u; i < capture_.word_count; ++i) {
            capture_.words[i] = read.read32(
                read.context, layout.rx + 8u + i * 4u);
        }
        uint32_t requests = 0u;
        uint32_t acks = 0u;
        for (uint32_t i = 0u; i < capture_.word_count; i += 2u) {
            const uint32_t word0 = capture_.words[i];
            const uint32_t word1 = capture_.words[i + 1u];
            const uint32_t command = word0 & 0xffffu;
            const uint32_t version = word0 >> 16u;
            if (version == 1u && command == 0u) {
                ++requests;
            } else if (version == 1u && command == 1u && word1 == 0u) {
                ++acks;
            } else {
                stop(Blocker::InvalidInitialVersion);
                return false;
            }
        }
        if (requests != capture_.handoff.initial_version_requests ||
            acks != capture_.handoff.initial_version_acks) {
            stop(Blocker::PreflightChanged);
            return false;
        }
        capture_.version_requests = requests;
        capture_.version_acks = acks;
        state_.format_valid = true;
        state_.session_fresh = acks == 0u;
        state_.initial_version_requests = requests;
        state_.initial_version_acks = acks;
        state_.initial_version_bytes = capture_.handoff.rx_head;
        state_.tx_tail = capture_.handoff.tx_tail;
        state_.tx_head = capture_.handoff.tx_head;
        state_.rx_tail = capture_.handoff.rx_tail;
        state_.rx_head = capture_.handoff.rx_head;
        state_.local_fence_verified = capture_.handoff.local_fence_verified;
        state_.rx_preserved = capture_.handoff.rx_preserved;

        // Freshness is intentionally checked before source provenance: an
        // already queued VERSION_ACK cannot become a response to our later
        // VERSION request even if the same-boot source claim is otherwise good.
        if (acks != 0u) {
            state_.blocker = Blocker::PrequeuedVersionAck;
            state_.stage = Stage::Stopped;
            return false;
        }
        if (policy_.origin_evidence !=
            OriginEvidence::VerifiedSameBootByCaller) {
            state_.blocker = Blocker::SourceNotVerified;
            state_.stage = Stage::Stopped;
            return false;
        }

        verified_context_ = read.context;
        verified_read32_ = read.read32;
        state_.blocker = Blocker::None;
        state_.stage = Stage::Verified;
        return true;
    }

    bool authorizeAndBind(const cheeseburger_rpm_ring::RpmRingOps &ops,
                          const cb_smem::RpmLayout &layout)
    {
        if (state_.stage != Stage::Verified) {
            stop(Blocker::WrongStage);
            return false;
        }
        if (entry_ == nullptr || ops.context != verified_context_ ||
            ops.read32 != verified_read32_ || !cb_smem::rpmPvt1(layout)) {
            stop(Blocker::InvalidArgument);
            return false;
        }
        RpmSessionBlocker slot_blocker = RpmSessionBlocker::None;
        if (!entry_->authorizeProduction(&slot_blocker)) {
            stop(Blocker::SlotRefused);
            return false;
        }
        state_.stage = Stage::Authorized;

        const RpmColdHandshakeBindView view = {
            capture_.handoff.tx_tail, capture_.handoff.tx_head,
            capture_.handoff.rx_tail, capture_.handoff.rx_head,
            capture_.word_count, capture_.words
        };
        if (!entry_->bindAuthorizedColdHandshake(ops, layout, view)) {
            const RpmSharedBlocker blocker = entry_->lastBlocker();
            state_.blocker = mapSharedBlocker(blocker);
            state_.stage = Stage::Stopped;
            return false;
        }
        if (!entry_->coldHandshakeBindingValid()) {
            (void)entry_->abandon();
            stop(Blocker::OwnerLost);
            return false;
        }
        bound_ops_ = ops;
        bound_layout_ = layout;
        state_.blocker = Blocker::None;
        state_.stage = Stage::Bound;
        state_.publish_atomicity_proven = false;
        state_.hardware_admission_allowed = false;
        return true;
    }

    bool sendLocalVersion()
    {
        if (state_.stage != Stage::Bound) {
            stop(Blocker::WrongStage);
            return false;
        }
        if (!entry_->coldHandshakeBindingValid()) {
            (void)entry_->abandon();
            stop(Blocker::OwnerLost);
            return false;
        }
        const RpmColdHandshakeBindView view = {
            capture_.handoff.tx_tail, capture_.handoff.tx_head,
            capture_.handoff.rx_tail, capture_.handoff.rx_head,
            capture_.word_count, capture_.words
        };
        if (!entry_->coldHandshakeSnapshotStillValid(bound_ops_,
                                                       bound_layout_, view)) {
            const Blocker blocker = mapSharedBlocker(entry_->lastBlocker());
            (void)entry_->abandon();
            stop(blocker);
            return false;
        }
        if (!entry_->sendVersionRequest()) {
            state_.blocker = entry_->lastBlocker() ==
                                     RpmSharedBlocker::InvalidStage
                                 ? Blocker::OwnerLost
                                 : Blocker::TxFailed;
            (void)entry_->abandon();
            state_.stage = Stage::Stopped;
            return false;
        }
        state_.blocker = Blocker::None;
        state_.stage = Stage::VersionSent;
        state_.publish_atomicity_proven = false;
        state_.hardware_admission_allowed = false;
        return true;
    }

    Step pollVersion()
    {
        if (state_.stage != Stage::VersionSent) {
            stop(Blocker::WrongStage);
            return Step::Failed;
        }
        const RpmSharedPollResult r = entry_->poll();
        if (r.session_status == RpmSessionPollStatus::Committed &&
            r.frame_kind == RpmRxFrameKind::VersionRequest)
            return Step::VersionRequestHandled;
        if (r.session_status == RpmSessionPollStatus::Committed &&
            r.frame_kind == RpmRxFrameKind::VersionAck) {
            state_.blocker = Blocker::None;
            state_.stage = Stage::Versioned;
            return Step::Versioned;
        }
        if (r.session_status == RpmSessionPollStatus::NoFrame &&
            r.event == RpmSharedEvent::Idle)
            return Step::NoFrame;

        state_.blocker = Blocker::EntryStopped;
        (void)entry_->abandon();
        state_.stage = Stage::Stopped;
        return Step::Failed;
    }

    bool abandon()
    {
        if (state_.stage == Stage::Stopped || state_.stage == Stage::Disabled)
            return false;
        bool released = true;
        if (state_.stage == Stage::Authorized || state_.stage == Stage::Bound ||
            state_.stage == Stage::VersionSent || state_.stage == Stage::Versioned) {
            released = entry_ != nullptr && entry_->abandon();
        }
        state_.stage = Stage::Stopped;
        if (!released && state_.blocker == Blocker::None)
            state_.blocker = Blocker::OwnerLost;
        return released;
    }

    const State &state() const { return state_; }
    const InitialCapture &capture() const { return capture_; }
    bool resourceSubmissionsAllowed() const { return false; }

private:
    void stop(Blocker blocker)
    {
        state_.stage = Stage::Stopped;
        state_.blocker = blocker;
        state_.resources_allowed = false;
        state_.publish_atomicity_proven = false;
        state_.hardware_admission_allowed = false;
    }

    static Blocker mapHandoffReject(HandoffReject reject)
    {
        switch (reject) {
        case HandoffReject::InitialVersionInvalid:
            return Blocker::InvalidInitialVersion;
        case HandoffReject::InvalidIndices:
        case HandoffReject::UnstableIndices:
        case HandoffReject::TxNotDrained:
        case HandoffReject::InitialVersionTooLarge:
            return Blocker::InvalidInitialQueue;
        case HandoffReject::InvalidRecord:
        case HandoffReject::LayoutMismatch:
            return Blocker::InvalidRecord;
        default:
            return Blocker::InvalidInitialQueue;
        }
    }

    static Blocker mapSharedBlocker(RpmSharedBlocker blocker)
    {
        switch (blocker) {
        case RpmSharedBlocker::ColdHandshakeChanged:
            return Blocker::SnapshotChanged;
        case RpmSharedBlocker::ColdHandshakeInitialAck:
            return Blocker::PrequeuedVersionAck;
        case RpmSharedBlocker::ColdHandshakeUnsupportedInitial:
            return Blocker::InvalidInitialVersion;
        case RpmSharedBlocker::QueueUnstable:
        case RpmSharedBlocker::QueueInvalid:
        case RpmSharedBlocker::QueueNotEmpty:
            return Blocker::InvalidInitialQueue;
        default:
            return Blocker::BindRefused;
        }
    }

    RpmSharedEntry *entry_ = nullptr;
    Policy policy_ = {};
    State state_ = {};
    InitialCapture capture_ = {};
    const void *verified_context_ = nullptr;
    uint32_t (*verified_read32_)(void *, uint32_t) = nullptr;
    cheeseburger_rpm_ring::RpmRingOps bound_ops_ = {};
    cb_smem::RpmLayout bound_layout_ = {};
};

}  // namespace cheeseburger_rpm_cold_handshake
