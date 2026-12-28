// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// B3i follow-up: the one main-tree RPM session slot.
//
// The raw W1 diagnostic and the isolated A2b24 production handshake share the
// single gRpmSessionArbiter, but they must never borrow or release each
// other's lease.  This slot records the role that acquired the lease and
// requires every operation to present the role it is exercising:
//
//   * ensure(role) succeeds only when the slot is empty (acquired through the
//     arbiter) or already holds exactly that role; a different role is refused
//     without touching the arbiter or the transport.
//   * releaseOwned(role) releases only a lease whose recorded role matches; a
//     mismatched caller cannot release another role's lease.
//   * rpmSessionWrite() is the role-checked write gate used by the Native ring
//     callbacks and the host replay.  It validates the requested role before
//     invoking the write and records W1's ring touch on the first allowed
//     diagnostic write.
//   * each role is attempted at most once per boot (the original
//     w1RpmSessionAttempted rule); after its lease is released it cannot
//     silently re-acquire.
//
// The arbiter inside the slot stays the only actual admission point.  This
// class only adds the role bookkeeping the shared static previously lacked.
#pragma once

#include <stdint.h>

#include "CheeseburgerRpmSessionArbiter.h"

namespace cheeseburger_rpm_session {

class RpmSessionSlot final {
public:
    constexpr RpmSessionSlot() = default;

    explicit RpmSessionSlot(RpmSessionArbiter *arbiter) : arbiter_(arbiter) {}

    bool ensure(RpmSessionRole requested, RpmSessionBlocker *blocker = nullptr)
    {
        if (blocker != nullptr) *blocker = RpmSessionBlocker::None;
        if (!isRole(requested)) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::InvalidArgument;
            return false;
        }
        if (lease_.valid()) {
            if (lease_.role() == requested)
                return true;
            if (blocker != nullptr) *blocker = RpmSessionBlocker::Contended;
            return false;
        }
        if (arbiter_ == nullptr) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::InvalidArgument;
            return false;
        }
        const uint32_t bit = roleBit(requested);
        if ((attempted_mask_ & bit) != 0u) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::Contended;
            return false;
        }
        attempted_mask_ |= bit;
        lease_ = (requested == RpmSessionRole::W1Diagnostic)
                     ? arbiter_->acquireDiagnostic(blocker)
                     : arbiter_->acquireProduction(blocker);
        if (!lease_.valid())
            return false;
        grant_token_ = 0u;
        if (lease_.role() != requested) {
            // Defensive: an arbiter must never hand back a different role.
            (void)lease_.release();
            lease_ = RpmTransportLease();
            if (blocker != nullptr) *blocker = RpmSessionBlocker::StaleLease;
            return false;
        }
        return true;
    }

    // Exclusive grant used by multi-entry owners (e.g. the shared RPM
    // facade).  Unlike ensure(), this never reuses an existing same-role
    // lease: the caller gets a token that is required for every later check
    // and release.  A second entry on the same slot is refused without
    // touching the first owner's lease.
    bool ensureExclusive(RpmSessionRole requested, uint32_t *token,
                         RpmSessionBlocker *blocker = nullptr)
    {
        if (token != nullptr) *token = 0u;
        if (blocker != nullptr) *blocker = RpmSessionBlocker::None;
        if (token == nullptr || !isRole(requested)) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::InvalidArgument;
            return false;
        }
        if (lease_.valid()) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::Contended;
            return false;
        }
        if (arbiter_ == nullptr) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::InvalidArgument;
            return false;
        }
        const uint32_t bit = roleBit(requested);
        if ((attempted_mask_ & bit) != 0u) {
            if (blocker != nullptr) *blocker = RpmSessionBlocker::Contended;
            return false;
        }
        attempted_mask_ |= bit;
        RpmTransportLease acquired =
            (requested == RpmSessionRole::W1Diagnostic)
                ? arbiter_->acquireDiagnostic(blocker)
                : arbiter_->acquireProduction(blocker);
        if (!acquired.valid())
            return false;
        if (acquired.role() != requested) {
            (void)acquired.release();
            if (blocker != nullptr) *blocker = RpmSessionBlocker::StaleLease;
            return false;
        }
        lease_ = acquired;
        uint32_t value = 0u;
        do {
            value = ++grant_counter_;
        } while (value == 0u);
        grant_token_ = value;
        *token = value;
        return true;
    }

    bool validForGrant(RpmSessionRole requested, uint32_t token) const
    {
        return token != 0u && grant_token_ == token &&
               lease_.valid() && lease_.role() == requested;
    }

    bool releaseGrant(RpmSessionRole requested, uint32_t token)
    {
        if (!validForGrant(requested, token))
            return false;
        const bool released = lease_.release();
        if (released) {
            lease_ = RpmTransportLease();
            grant_token_ = 0u;
        }
        return released;
    }

    bool valid() const { return lease_.valid(); }

    bool validFor(RpmSessionRole requested) const
    {
        return lease_.valid() && lease_.role() == requested;
    }

    RpmSessionRole role() const { return lease_.role(); }
    uint32_t ownerGeneration() const { return lease_.ownerGeneration(); }
    uint32_t bindingEpoch() const { return lease_.bindingEpoch(); }
    uint32_t flushEpoch() const { return lease_.flushEpoch(); }
    RpmTransportLease lease() const { return lease_; }

    // Release only when this slot holds exactly `requested`.  A mismatched
    // caller returns false and leaves the arbiter untouched.
    bool releaseOwned(RpmSessionRole requested)
    {
        if (!validFor(requested))
            return false;
        const bool released = lease_.release();
        if (released) {
            lease_ = RpmTransportLease();
            grant_token_ = 0u;
        }
        return released;
    }

    bool markDiagnosticRingTouched(RpmSessionRole requested)
    {
        if (requested != RpmSessionRole::W1Diagnostic || !validFor(requested))
            return false;
        return lease_.markDiagnosticRingTouched();
    }

    bool advanceFlushEpoch(RpmSessionRole requested, uint32_t *new_epoch = nullptr)
    {
        if (!validFor(requested))
            return false;
        return lease_.advanceFlushEpoch(new_epoch);
    }

    uint32_t attemptedRoles() const { return attempted_mask_; }

private:
    static bool isRole(RpmSessionRole role)
    {
        return role == RpmSessionRole::W1Diagnostic ||
               role == RpmSessionRole::Production;
    }

    static uint32_t roleBit(RpmSessionRole role)
    {
        switch (role) {
        case RpmSessionRole::W1Diagnostic: return 1u;
        case RpmSessionRole::Production: return 2u;
        default: return 0u;
        }
    }

    RpmSessionArbiter *arbiter_ = nullptr;
    RpmTransportLease lease_;
    uint32_t grant_counter_ = 0u;
    uint32_t grant_token_ = 0u;
    uint32_t attempted_mask_ = 0u;
};

// Role-checked write gate shared by the Native ring callbacks and host
// replay.  The write callback runs only after ownership for the requested
// role has been validated; a wrong role produces zero callback invocations.
template <typename WriteFn>
bool rpmSessionWrite(RpmSessionSlot &slot, RpmSessionRole requested,
                     uintptr_t base, uint32_t offset, uint32_t value,
                     WriteFn write)
{
    if (!slot.validFor(requested))
        return false;
    if (requested == RpmSessionRole::W1Diagnostic &&
        !slot.markDiagnosticRingTouched(requested))
        return false;
    write(base, offset, value);
    return true;
}

}  // namespace cheeseburger_rpm_session
