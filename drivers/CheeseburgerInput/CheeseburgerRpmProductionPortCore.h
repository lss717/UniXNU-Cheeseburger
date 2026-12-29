// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// R2.3: production adapter shared by NativeCheeseburgerInput.cpp and the host
// replay.  The port turns the one RpmSharedEntry exclusive grant into a
// credential-carrying RpmRingOps transport:
//   * every ring write and IRQ notification goes through
//     RpmSharedEntry::writeGranted() (the legacy role-only gate rejects the
//     same lease);
//   * the first refused write or IRQ latches the port closed, so no later
//     publish/IRQ is attempted and no automatic retry is possible;
//   * if a write had already been performed before the refusal, the port is
//     marked uncertain.  It never clears TX/RX indices; the caller must stop
//     and abandon the lease.
//
// The handshake runner drives only the shared entry's VERSION/OPEN control
// path.  It never submits an MX request or a power vote.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmSharedEntryCore.h"

namespace cheeseburger_rpm_production_port {

using cheeseburger_rpm_mx::RpmReceiveStatus;
using cheeseburger_rpm_owner_session::RpmSessionPollResult;
using cheeseburger_rpm_owner_session::RpmSessionPollStatus;
using cheeseburger_rpm_ring::RpmRingOps;
using cheeseburger_rpm_rx::RpmRxFrameKind;
using cheeseburger_rpm_shared_entry::RpmSharedBlocker;
using cheeseburger_rpm_shared_entry::RpmSharedEntry;
using cheeseburger_rpm_shared_entry::RpmSharedEvent;
using cheeseburger_rpm_shared_entry::RpmSharedPollResult;
using cheeseburger_rpm_shared_entry::RpmSharedStage;

// Backend primitives; Native supplies MMIO, the host replay supplies a fake
// ring.  `write32`/`notifyIrq` are invoked only after the credential gate in
// RpmProductionPort passes.
struct RpmProductionBackend {
    void *context;
    uint32_t (*read32)(void *context, uint32_t offset);
    void (*write32)(void *context, uint32_t offset, uint32_t value);
    void (*barrier)(void *context);
    bool (*notifyIrq)(void *context);
};

class RpmProductionPort final {
public:
    constexpr RpmProductionPort() = default;

    void reset(RpmSharedEntry *entry, const RpmProductionBackend &backend,
               uintptr_t reg, uintptr_t irq)
    {
        entry_ = entry;
        backend_ = backend;
        reg_ = reg;
        irq_ = irq;
        wrote_ = false;
        read_refused_ = false;
        write_refused_ = false;
        irq_refused_ = false;
        uncertain_ = false;
        reads_ = 0u;
        writes_ = 0u;
        irqs_ = 0u;
    }

    void clear() { reset(nullptr, RpmProductionBackend{}, 0u, 0u); }

    static uint32_t read32(void *context, uint32_t offset)
    {
        RpmProductionPort *port =
            static_cast<RpmProductionPort *>(context);
        if (port == nullptr || port->backend_.read32 == nullptr)
            return 0xffffffffu;
        if (port->read_refused_ || port->write_refused_ ||
            port->irq_refused_ || port->uncertain_) {
            port->read_refused_ = true;
            return 0xffffffffu;
        }
        const bool allowed = port->entry_ != nullptr &&
            port->entry_->readGranted(port->reg_, offset);
        if (!allowed) {
            // Never return 0 here: 0 is a valid empty-queue index and would
            // be misinterpreted as a successful empty read.  0xffffffff is an
            // invalid index so the ring gate fails and the latch propagates
            // the fault to the adapter/runner.
            port->read_refused_ = true;
            return 0xffffffffu;
        }
        ++port->reads_;
        return port->backend_.read32(port->backend_.context, offset);
    }

    static void write32(void *context, uint32_t offset, uint32_t value)
    {
        RpmProductionPort *port =
            static_cast<RpmProductionPort *>(context);
        if (port == nullptr || port->backend_.write32 == nullptr)
            return;
        if (port->read_refused_ || port->write_refused_ ||
            port->irq_refused_ || port->uncertain_)
            return;
        const bool allowed = port->entry_ != nullptr &&
            port->entry_->writeGranted(
                port->reg_, offset, value,
                [port](uintptr_t, uint32_t o, uint32_t v) {
                    port->backend_.write32(port->backend_.context, o, v);
                    port->wrote_ = true;
                    ++port->writes_;
                });
        if (!allowed) {
            port->write_refused_ = true;
            if (port->wrote_) port->uncertain_ = true;
        }
    }

    static void barrier(void *context)
    {
        RpmProductionPort *port =
            static_cast<RpmProductionPort *>(context);
        if (port != nullptr && port->backend_.barrier != nullptr)
            port->backend_.barrier(port->backend_.context);
    }

    static bool notifyIrq(void *context)
    {
        RpmProductionPort *port =
            static_cast<RpmProductionPort *>(context);
        if (port == nullptr || port->backend_.notifyIrq == nullptr)
            return false;
        if (port->read_refused_ || port->write_refused_ ||
            port->irq_refused_ || port->uncertain_)
            return false;
        const bool allowed = port->entry_ != nullptr &&
            port->entry_->writeGranted(
                port->irq_, 0u, 1u,
                [](uintptr_t, uint32_t, uint32_t) {});
        if (!allowed) {
            port->irq_refused_ = true;
            if (port->wrote_) port->uncertain_ = true;
            return false;
        }
        ++port->irqs_;
        const bool ok = port->backend_.notifyIrq(port->backend_.context);
        if (!ok) {
            port->irq_refused_ = true;
            if (port->wrote_) port->uncertain_ = true;
        }
        return ok;
    }

    RpmRingOps ops() const
    {
        return {const_cast<RpmProductionPort *>(this), &read32, &write32,
                &barrier, &notifyIrq};
    }

    bool failed() const
    {
        return read_refused_ || write_refused_ || irq_refused_ || uncertain_;
    }
    bool readRefused() const { return read_refused_; }
    bool writeRefused() const { return write_refused_; }
    bool irqRefused() const { return irq_refused_; }
    bool uncertain() const { return uncertain_; }
    bool wrote() const { return wrote_; }
    uint32_t reads() const { return reads_; }
    uint32_t writes() const { return writes_; }
    uint32_t irqs() const { return irqs_; }

private:
    RpmSharedEntry *entry_ = nullptr;
    RpmProductionBackend backend_ = {};
    uintptr_t reg_ = 0u;
    uintptr_t irq_ = 0u;
    bool wrote_ = false;
    bool read_refused_ = false;
    bool write_refused_ = false;
    bool irq_refused_ = false;
    bool uncertain_ = false;
    uint32_t reads_ = 0u;
    uint32_t writes_ = 0u;
    uint32_t irqs_ = 0u;
};

enum class RpmProductionHandshakeStage : uint8_t {
    Idle = 0,
    VersionSent,
    OpenSent,
    Ready,
    TimedOut,
    Rejected,
    PortRefused,
    BackendError,
};

static inline const char *rpmProductionHandshakeStageName(
    RpmProductionHandshakeStage stage)
{
    switch (stage) {
    case RpmProductionHandshakeStage::Idle: return "idle";
    case RpmProductionHandshakeStage::VersionSent: return "version-sent";
    case RpmProductionHandshakeStage::OpenSent: return "open-sent";
    case RpmProductionHandshakeStage::Ready: return "ready";
    case RpmProductionHandshakeStage::TimedOut: return "timed-out";
    case RpmProductionHandshakeStage::Rejected: return "rejected";
    case RpmProductionHandshakeStage::PortRefused: return "port-refused";
    case RpmProductionHandshakeStage::BackendError: return "backend-error";
    default: return "invalid";
    }
}

// Drives VERSION/OPEN only.  No MX/resource frame can be emitted: start()
// sends the fixed VERSION request and poll() only consumes the shared
// entry's control responses.  On any failure the caller must call finish()
// before unmapping the port; finish() releases or abandons the lease while
// the port is still valid so unbind() can take the queue snapshot.
class RpmProductionHandshakeRunner final {
public:
    RpmProductionHandshakeRunner(RpmSharedEntry &entry,
                                 RpmProductionPort &port,
                                 uint64_t timeout_us)
        : entry_(entry), port_(port), timeout_us_(timeout_us)
    {
    }

    RpmProductionHandshakeRunner(const RpmProductionHandshakeRunner &) =
        delete;
    RpmProductionHandshakeRunner &operator=(
        const RpmProductionHandshakeRunner &) = delete;

    bool start(uint64_t now_us)
    {
        if (started_ || finished_) return false;
        if (port_.failed()) {
            stage_ = RpmProductionHandshakeStage::PortRefused;
            return false;
        }
        if (!entry_.sendVersionRequest()) {
            last_blocker_ = entry_.lastBlocker();
            stage_ = port_.failed()
                         ? RpmProductionHandshakeStage::PortRefused
                         : RpmProductionHandshakeStage::BackendError;
            return false;
        }
        if (port_.failed()) {
            stage_ = RpmProductionHandshakeStage::PortRefused;
            return false;
        }
        started_ = true;
        started_us_ = now_us;
        stage_ = RpmProductionHandshakeStage::VersionSent;
        return true;
    }

    RpmProductionHandshakeStage poll(uint64_t now_us)
    {
        if (stage_ != RpmProductionHandshakeStage::VersionSent &&
            stage_ != RpmProductionHandshakeStage::OpenSent)
            return stage_;
        if (now_us < started_us_ || now_us - started_us_ >= timeout_us_) {
            stage_ = RpmProductionHandshakeStage::TimedOut;
            return stage_;
        }
        for (uint32_t frames = 0u; frames < 16u; ++frames) {
            if (port_.failed()) {
                stage_ = RpmProductionHandshakeStage::PortRefused;
                return stage_;
            }
            const RpmSharedPollResult r = entry_.poll();
            if (r.session_status == RpmSessionPollStatus::Committed) {
                switch (r.frame_kind) {
                case RpmRxFrameKind::VersionRequest:
                    peer_version_request_ = true;
                    break;
                case RpmRxFrameKind::VersionAck:
                    peer_version_ack_ = true;
                    break;
                case RpmRxFrameKind::OpenRequest:
                    peer_open_request_ = true;
                    break;
                case RpmRxFrameKind::OpenAck:
                    peer_open_ack_ = true;
                    break;
                default:
                    break;
                }
            }
            if (port_.failed()) {
                stage_ = RpmProductionHandshakeStage::PortRefused;
                return stage_;
            }
            if (r.event == RpmSharedEvent::LinkOpen ||
                entry_.stage() == RpmSharedStage::Open) {
                ready_observed_ = true;
                stage_ = RpmProductionHandshakeStage::Ready;
                return stage_;
            }
            if (r.stopped) {
                last_blocker_ = r.blocker;
                stage_ = RpmProductionHandshakeStage::Rejected;
                return stage_;
            }
            if (entry_.stage() == RpmSharedStage::LocalOpenSent)
                local_open_sent_ = true;
            if (r.event == RpmSharedEvent::Idle ||
                r.event == RpmSharedEvent::RingChanged)
                break;
            if (r.event == RpmSharedEvent::UnknownControl)
                continue;  // glink_ssr OPEN: ignored, never ACKed
            if (r.event == RpmSharedEvent::HandshakeControl ||
                r.event == RpmSharedEvent::ReplyChunk)
                continue;
            // Reply/resource traffic is not allowed during handshake.
            last_blocker_ = r.blocker;
            stage_ = RpmProductionHandshakeStage::Rejected;
            return stage_;
        }
        if (entry_.stage() == RpmSharedStage::VersionSent) {
            stage_ = RpmProductionHandshakeStage::VersionSent;
        } else if (entry_.stage() == RpmSharedStage::LocalOpenSent) {
            local_open_sent_ = true;
            stage_ = RpmProductionHandshakeStage::OpenSent;
        } else if (entry_.stage() == RpmSharedStage::Open) {
            ready_observed_ = true;
            stage_ = RpmProductionHandshakeStage::Ready;
        } else if (entry_.stage() == RpmSharedStage::Stopped) {
            last_blocker_ = entry_.lastBlocker();
            stage_ = RpmProductionHandshakeStage::Rejected;
        }
        return stage_;
    }

    // Returns true only for a clean release after Ready.  Any other stage
    // uses abandon(), which drops the lease without touching any queue index.
    bool finish()
    {
        if (finished_) return clean_release_;
        finished_ = true;
        if (stage_ == RpmProductionHandshakeStage::Ready)
            clean_release_ = entry_.release();
        else {
            (void)entry_.abandon();
            clean_release_ = false;
        }
        return clean_release_;
    }

    RpmProductionHandshakeStage stage() const { return stage_; }
    bool started() const { return started_; }
    bool finished() const { return finished_; }
    bool readyObserved() const { return ready_observed_; }
    bool localOpenSent() const { return local_open_sent_; }
    bool peerVersionRequestSeen() const { return peer_version_request_; }
    bool peerVersionAckSeen() const { return peer_version_ack_; }
    bool peerOpenRequestSeen() const { return peer_open_request_; }
    bool peerOpenAckSeen() const { return peer_open_ack_; }
    bool cleanRelease() const { return clean_release_; }
    RpmSharedBlocker lastBlocker() const { return last_blocker_; }

private:
    RpmSharedEntry &entry_;
    RpmProductionPort &port_;
    uint64_t timeout_us_ = 0u;
    uint64_t started_us_ = 0u;
    bool started_ = false;
    bool finished_ = false;
    bool ready_observed_ = false;
    bool local_open_sent_ = false;
    bool peer_version_request_ = false;
    bool peer_version_ack_ = false;
    bool peer_open_request_ = false;
    bool peer_open_ack_ = false;
    bool clean_release_ = false;
    RpmProductionHandshakeStage stage_ =
        RpmProductionHandshakeStage::Idle;
    RpmSharedBlocker last_blocker_ = RpmSharedBlocker::None;
};

}  // namespace cheeseburger_rpm_production_port
