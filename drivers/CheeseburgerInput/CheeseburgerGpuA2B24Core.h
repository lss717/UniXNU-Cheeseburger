// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.24: default-off, isolated production-handshake diagnostic gate.
// This is a pure policy header: it maps no registers and has no MMIO path.
// The runtime caller must additionally supply global unique-access evidence;
// until that exists this gate is expected to stop at GlobalAccessUnproven.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmOwnerSessionCore.h"

namespace cheeseburger_gpu_a2b24 {

enum class GateDecision : uint8_t {
    Disabled = 0,
    Run,
    InvalidValue,
    W1Missing,
    W1NonZero,
    ProbeConflict,
    LocalOwnerUnproven,
    PredecessorUnproven,
    MappingLifecycleUnproven,
    GlobalAccessUnproven,
};

static inline const char *gateDecisionName(GateDecision decision)
{
    switch (decision) {
    case GateDecision::Disabled: return "disabled";
    case GateDecision::Run: return "run";
    case GateDecision::InvalidValue: return "invalid-value";
    case GateDecision::W1Missing: return "w1-missing";
    case GateDecision::W1NonZero: return "w1-nonzero";
    case GateDecision::ProbeConflict: return "probe-conflict";
    case GateDecision::LocalOwnerUnproven: return "local-owner-unproven";
    case GateDecision::PredecessorUnproven: return "predecessor-unproven";
    case GateDecision::MappingLifecycleUnproven: return "mapping-lifecycle-unproven";
    case GateDecision::GlobalAccessUnproven: return "global-access-unproven";
    default: return "invalid";
    }
}

struct GateInputs {
    bool requested_present;
    uint32_t requested_value;
    bool w1_present;
    uint32_t w1_value;
    bool other_probe_present;
    // Handshake-only admission is deliberately separated from the resource
    // vote baseline.  Active/Sleep rwmx baseline data is not an input here:
    // this path cannot submit a resource request.
    bool xnu_single_owner_claim_ready;
    bool predecessor_handoff_proven;
    bool mapping_irq_lifetime_proven;
    bool firmware_global_exclusion_proven;
};

struct GateResult {
    GateDecision decision;
    bool log;
};

static inline GateResult evaluateGate(const GateInputs &inputs)
{
    if (!inputs.requested_present)
        return {GateDecision::Disabled, false};
    if (inputs.requested_value != 1u)
        return {GateDecision::InvalidValue, true};
    if (!inputs.w1_present)
        return {GateDecision::W1Missing, true};
    if (inputs.w1_value != 0u)
        return {GateDecision::W1NonZero, true};
    if (inputs.other_probe_present)
        return {GateDecision::ProbeConflict, true};
    if (!inputs.xnu_single_owner_claim_ready)
        return {GateDecision::LocalOwnerUnproven, true};
    if (!inputs.predecessor_handoff_proven)
        return {GateDecision::PredecessorUnproven, true};
    if (!inputs.mapping_irq_lifetime_proven)
        return {GateDecision::MappingLifecycleUnproven, true};
    if (!inputs.firmware_global_exclusion_proven)
        return {GateDecision::GlobalAccessUnproven, true};
    return {GateDecision::Run, true};
}


enum class HandshakeStage : uint8_t {
    Idle = 0,
    OwnerBusy,
    BackendError,
    DirtyQueue,
    VersionSent,
    OpenSent,
    Ready,
    TimedOut,
    Rejected,
    Faulted,
};

static inline const char *handshakeStageName(HandshakeStage stage)
{
    switch (stage) {
    case HandshakeStage::Idle: return "idle";
    case HandshakeStage::OwnerBusy: return "owner-busy";
    case HandshakeStage::BackendError: return "backend-error";
    case HandshakeStage::DirtyQueue: return "dirty-queue";
    case HandshakeStage::VersionSent: return "version-sent";
    case HandshakeStage::OpenSent: return "open-sent";
    case HandshakeStage::Ready: return "ready";
    case HandshakeStage::TimedOut: return "timed-out";
    case HandshakeStage::Rejected: return "rejected";
    case HandshakeStage::Faulted: return "faulted";
    default: return "invalid";
    }
}

// The port is the injectable boundary.  Native supplies mappings and real
// callbacks; host tests supply the fake ring.  open()/close() are called only
// while the session's kernel-local exclusive access claim is held.
struct HandshakePort {
    void *context;
    bool (*open)(void *context);
    cheeseburger_rpm_ring::RpmRingOps (*ops)(void *context);
    cb_smem::RpmLayout (*layout)(void *context);
    void (*close)(void *context);
};

// Stepped handshake scheduler shared by Native's Run path and fake-MMIO
// replay.  It deliberately exposes no resource-submit operation.  The
// session is placed in ProductionHandshake role, so the lower layer's
// allowlist is active for every TX and RX in this whole lifetime.
class RpmHandshakeOnlyRunner {
public:
    RpmHandshakeOnlyRunner(cheeseburger_rpm_owner_session::RpmOwnerSessionCore &session,
                           const HandshakePort &port, uint64_t timeout_us)
        : session_(session), port_(port), timeout_us_(timeout_us)
    {
    }

    RpmHandshakeOnlyRunner(const RpmHandshakeOnlyRunner &) = delete;
    RpmHandshakeOnlyRunner &operator=(const RpmHandshakeOnlyRunner &) = delete;

    ~RpmHandshakeOnlyRunner() { (void)finish(); }

    bool start(uint64_t now_us)
    {
        if (started_ || finished_) return false;
        if (port_.open == nullptr || port_.ops == nullptr ||
            port_.layout == nullptr || port_.close == nullptr) {
            stage_ = HandshakeStage::BackendError;
            return false;
        }
        if (!session_.claimExclusiveAccess()) {
            stage_ = HandshakeStage::OwnerBusy;
            return false;
        }
        claimed_ = true;
        if (!port_.open(port_.context)) {
            stage_ = HandshakeStage::BackendError;
            (void)finish();
            return false;
        }
        port_opened_ = true;
        ops_ = port_.ops(port_.context);
        layout_ = port_.layout(port_.context);
        if (!cheeseburger_rpm_ring::validOps(ops_) ||
            !cb_smem::rpmPvt1(layout_)) {
            stage_ = HandshakeStage::BackendError;
            (void)finish();
            return false;
        }
        const cheeseburger_rpm_ring::RpmQueueState q =
            cheeseburger_rpm_ring::readQueues(ops_, layout_);
        if (!q.stable || !q.tx_valid || !q.rx_valid) {
            stage_ = HandshakeStage::DirtyQueue;
            (void)finish();
            return false;
        }
        if (q.tx_pending != 0u || q.rx_pending != 0u) {
            stage_ = HandshakeStage::DirtyQueue;
            (void)finish();
            return false;
        }
        if (!session_.enableProductionHandshakeOnly(true)) {
            stage_ = HandshakeStage::BackendError;
            (void)finish();
            return false;
        }
        enabled_by_us_ = true;
        if (!session_.bindProduction(ops_, layout_)) {
            stage_ = HandshakeStage::BackendError;
            (void)finish();
            return false;
        }
        bound_by_us_ = true;
        uint32_t version[2] = {};
        cheeseburger_rpm_owner_transport::buildRpmVersionRequest(version);
        const cheeseburger_rpm_ring::RpmTxResult tx =
            session_.sendFrame(version, sizeof(version));
        if (tx.reason != cheeseburger_rpm_ring::RpmTxReason::Published) {
            stage_ = HandshakeStage::BackendError;
            (void)finish();
            return false;
        }
        session_.markVersionRequestSent();
        started_us_ = now_us;
        started_ = true;
        stage_ = HandshakeStage::VersionSent;
        return true;
    }

    HandshakeStage poll(uint64_t now_us)
    {
        if (stage_ != HandshakeStage::VersionSent &&
            stage_ != HandshakeStage::OpenSent)
            return stage_;
        if (now_us < started_us_ ||
            now_us - started_us_ >= timeout_us_) {
            stage_ = HandshakeStage::TimedOut;
            return stage_;
        }
        for (uint32_t frames = 0u; frames < 16u; ++frames) {
            const cheeseburger_rpm_owner_session::RpmSessionPollResult r =
                session_.pollOne();
            if (r.status ==
                    cheeseburger_rpm_owner_session::RpmSessionPollStatus::NoFrame ||
                r.status ==
                    cheeseburger_rpm_owner_session::RpmSessionPollStatus::RingChanged)
                break;
            if (r.status !=
                cheeseburger_rpm_owner_session::RpmSessionPollStatus::Committed) {
                stage_ = (r.status ==
                          cheeseburger_rpm_owner_session::RpmSessionPollStatus::Rejected)
                             ? HandshakeStage::Rejected
                             : HandshakeStage::Faulted;
                break;
            }
            const cheeseburger_rpm_rx::RpmRxFrame &frame =
                session_.lastClassified();
            switch (frame.kind) {
            case cheeseburger_rpm_rx::RpmRxFrameKind::VersionRequest:
                peer_version_request_seen_ = true;
                break;
            case cheeseburger_rpm_rx::RpmRxFrameKind::VersionAck:
                peer_version_ack_seen_ = true;
                break;
            case cheeseburger_rpm_rx::RpmRxFrameKind::OpenRequest:
                peer_open_request_seen_ = true;
                break;
            case cheeseburger_rpm_rx::RpmRxFrameKind::OpenAck:
                peer_open_ack_seen_ = true;
                break;
            default:
                break;
            }
            if (!local_open_sent_ && session_.versioned() &&
                session_.remoteOpen()) {
                uint32_t open[6] = {};
                cheeseburger_rpm_owner_transport::buildRpmLocalOpenRequest(open);
                const cheeseburger_rpm_ring::RpmTxResult tx =
                    session_.sendFrame(open, sizeof(open));
                if (tx.reason !=
                        cheeseburger_rpm_ring::RpmTxReason::Published ||
                    !session_.markLocalOpenSent()) {
                    stage_ = HandshakeStage::Faulted;
                    break;
                }
                local_open_sent_ = true;
                stage_ = HandshakeStage::OpenSent;
            }
            if (session_.openReady()) {
                ready_observed_ = true;
                stage_ = HandshakeStage::Ready;
                break;
            }
        }
        return stage_;
    }

    bool finish()
    {
        if (finished_) return !finish_blocked_;
        finish_blocked_ = false;
        finish_blocker_ =
            cheeseburger_rpm_owner_session::RpmGenerationBlocker::None;
        if (bound_by_us_) {
            if (session_.bound()) session_.unbind();
            bound_by_us_ = false;
        }
        if (enabled_by_us_) {
            if (session_.productionEnabled() &&
                !session_.enableProductionHandshakeOnly(false)) {
                finish_blocked_ = true;
                finish_blocker_ = session_.lastTransitionBlocker();
            }
            enabled_by_us_ = false;
        }
        if (port_opened_ && port_.close != nullptr)
            port_.close(port_.context);
        port_opened_ = false;
        if (claimed_) {
            (void)session_.releaseExclusiveAccess();
            claimed_ = false;
        }
        finished_ = true;
        return !finish_blocked_;
    }

    HandshakeStage stage() const { return stage_; }
    bool started() const { return started_; }
    bool finished() const { return finished_; }
    bool finishBlocked() const { return finish_blocked_; }
    cheeseburger_rpm_owner_session::RpmGenerationBlocker finishBlocker() const
    {
        return finish_blocker_;
    }
    bool peerVersionRequestSeen() const { return peer_version_request_seen_; }
    bool peerVersionAckSeen() const { return peer_version_ack_seen_; }
    bool peerOpenRequestSeen() const { return peer_open_request_seen_; }
    bool peerOpenAckSeen() const { return peer_open_ack_seen_; }
    bool localOpenSent() const { return local_open_sent_; }
    bool readyObserved() const { return ready_observed_; }

private:
    cheeseburger_rpm_owner_session::RpmOwnerSessionCore &session_;
    HandshakePort port_ = {};
    uint64_t timeout_us_ = 0u;
    uint64_t started_us_ = 0u;
    cheeseburger_rpm_ring::RpmRingOps ops_ = {};
    cb_smem::RpmLayout layout_ = {};
    HandshakeStage stage_ = HandshakeStage::Idle;
    bool started_ = false;
    bool finished_ = false;
    bool claimed_ = false;
    bool port_opened_ = false;
    bool enabled_by_us_ = false;
    bool bound_by_us_ = false;
    bool finish_blocked_ = false;
    cheeseburger_rpm_owner_session::RpmGenerationBlocker finish_blocker_ =
        cheeseburger_rpm_owner_session::RpmGenerationBlocker::None;
    bool peer_version_request_seen_ = false;
    bool peer_version_ack_seen_ = false;
    bool peer_open_request_seen_ = false;
    bool peer_open_ack_seen_ = false;
    bool local_open_sent_ = false;
    bool ready_observed_ = false;
};

}  // namespace cheeseburger_gpu_a2b24
