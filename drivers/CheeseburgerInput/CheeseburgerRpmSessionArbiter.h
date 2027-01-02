// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// B3i: minimal main-tree RPM session arbiter.
//
// The evidence fields and generation-scoped lease concept are adapted from the
// isolated GPU branch at d4aff299
// (drivers/CheeseburgerInput/CheeseburgerRpmOwnerCore.h and
// CheeseburgerRpmOwnerSessionCore.h).  This header deliberately does not copy
// the GPU Mx state machine, dispatch mailbox, reply reassembler, or ring code.
// It is the single arbitration point used by the existing W1 raw diagnostic
// and by a future production owner.  It is only kernel-local exclusion: it is
// not evidence of firmware ownership or of a valid regulator baseline.
#pragma once

#include <stdint.h>

namespace cheeseburger_rpm_session {

static constexpr uint32_t kRpmSessionFlagW1Selected = 1u << 1u;
static constexpr uint32_t kRpmSessionFlagW1RingTouched = 1u << 2u;

enum class RpmSessionRole : uint8_t {
    None = 0,
    W1Diagnostic = 1,
    Production = 2,
};

enum class RpmSessionBlocker : uint8_t {
    None = 0,
    Contended,
    ProductionBackendDisabled,
    OwnerEvidenceMissing,
    W1DiagnosticSelected,
    W1RingTouched,
    OtherReaderOrWriter,
    StaleLease,
    InvalidArgument,
};

static inline const char *rpmSessionRoleName(RpmSessionRole role)
{
    switch (role) {
    case RpmSessionRole::None: return "none";
    case RpmSessionRole::W1Diagnostic: return "w1-diagnostic";
    case RpmSessionRole::Production: return "production";
    default: return "invalid";
    }
}

static inline const char *rpmSessionBlockerName(RpmSessionBlocker blocker)
{
    switch (blocker) {
    case RpmSessionBlocker::None: return "none";
    case RpmSessionBlocker::Contended: return "contended";
    case RpmSessionBlocker::ProductionBackendDisabled: return "production-backend-disabled";
    case RpmSessionBlocker::OwnerEvidenceMissing: return "owner-evidence-missing";
    case RpmSessionBlocker::W1DiagnosticSelected: return "w1-diagnostic-selected";
    case RpmSessionBlocker::W1RingTouched: return "w1-ring-touched";
    case RpmSessionBlocker::OtherReaderOrWriter: return "other-reader-or-writer";
    case RpmSessionBlocker::StaleLease: return "stale-lease";
    case RpmSessionBlocker::InvalidArgument: return "invalid-argument";
    default: return "invalid";
    }
}

// These are evidence claims supplied by a future real owner.  The shipped
// arbiter leaves every field false and production disabled.  Local exclusion
// alone must never promote them to true.
struct RpmOwnerEvidence {
    bool production_owner_ready;
    bool owner_identity_verified;
    bool global_single_reader_proven;
    bool global_single_writer_proven;
    bool transport_bound_to_owner;
    bool rx_dispatch_owner_ready;
    bool queues_quiescent;
    // Communication/session owner baseline: no old-session or transport
    // state may be adopted as a fresh owner baseline.  This is NOT the
    // PMIC/GPU regulator baseline (that lives in PowerLeaseBaseline and
    // GpuSupplyInputs::shared_mx_baseline_known), and it must not be inferred
    // from a later VERSION/OPEN result.  The current all-or-nothing admission
    // still checks this bit for handshake-only service; changing that policy
    // requires a separate reviewed handshake permit, not a silent bypass.
    bool owner_baseline_verified;
    bool other_reader_or_writer_present;
};

struct RpmSessionPolicy {
    bool production_backend_enabled;
    RpmOwnerEvidence evidence;
};

static inline bool rpmOwnerEvidenceReady(const RpmOwnerEvidence &e)
{
    return e.production_owner_ready && e.owner_identity_verified &&
           e.global_single_reader_proven && e.global_single_writer_proven &&
           e.transport_bound_to_owner && e.rx_dispatch_owner_ready &&
           e.queues_quiescent && e.owner_baseline_verified &&
           !e.other_reader_or_writer_present;
}

class RpmSessionArbiter;

// Generation/binding/flush scoped capability.  It is a small copyable value,
// but every mutating operation rechecks the exact active lease in the arbiter.
class RpmTransportLease final {
public:
    constexpr RpmTransportLease() = default;

    bool valid() const;
    explicit operator bool() const { return valid(); }
    RpmSessionRole role() const { return role_; }
    uint32_t ownerGeneration() const { return owner_generation_; }
    uint32_t bindingEpoch() const { return binding_epoch_; }
    uint32_t flushEpoch() const;
    bool markDiagnosticRingTouched();
    bool advanceFlushEpoch(uint32_t *new_epoch = nullptr);
    bool release();

private:
    friend class RpmSessionArbiter;
    RpmTransportLease(RpmSessionArbiter *arbiter, RpmSessionRole role,
                      uint32_t owner_generation, uint32_t binding_epoch)
        : arbiter_(arbiter), role_(role),
          owner_generation_(owner_generation), binding_epoch_(binding_epoch)
    {
    }

    RpmSessionArbiter *arbiter_ = nullptr;
    RpmSessionRole role_ = RpmSessionRole::None;
    uint32_t owner_generation_ = 0u;
    uint32_t binding_epoch_ = 0u;
};

class RpmSessionArbiter final {
public:
    constexpr RpmSessionArbiter() = default;

    explicit RpmSessionArbiter(const RpmSessionPolicy &policy)
        : production_enabled_(policy.production_backend_enabled),
          evidence_(policy.evidence)
    {
    }

    RpmSessionArbiter(const RpmSessionArbiter &) = delete;
    RpmSessionArbiter &operator=(const RpmSessionArbiter &) = delete;

    RpmTransportLease acquireDiagnostic(RpmSessionBlocker *blocker = nullptr);
    RpmTransportLease acquireProduction(RpmSessionBlocker *blocker = nullptr);

    bool leaseValid(RpmSessionRole role, uint32_t owner_generation,
                    uint32_t binding_epoch) const;
    bool markDiagnosticRingTouched(RpmSessionRole role,
                                   uint32_t owner_generation,
                                   uint32_t binding_epoch);
    bool advanceFlushEpoch(RpmSessionRole role, uint32_t owner_generation,
                           uint32_t binding_epoch, uint32_t *new_epoch);
    bool releaseLease(RpmSessionRole role, uint32_t owner_generation,
                      uint32_t binding_epoch);

    RpmSessionRole activeRole() const;
    bool w1Selected() const;
    bool w1RingTouched() const;
    uint32_t flushEpoch() const;
    uint32_t acquisitionAttempts() const;
    uint32_t contentionCount() const;
    uint32_t nextGeneration() const;
    uint32_t nextBindingEpoch() const;

private:

    static uint64_t packLease(RpmSessionRole role, uint32_t generation,
                              uint32_t binding_epoch)
    {
        return (static_cast<uint64_t>(role) & 0xffu) |
               (static_cast<uint64_t>(generation) << 8u) |
               (static_cast<uint64_t>(binding_epoch) << 40u);
    }

    static RpmSessionRole unpackRole(uint64_t value)
    {
        return static_cast<RpmSessionRole>(value & 0xffu);
    }

    static uint32_t nextNonZero(uint32_t *counter, uint32_t mask)
    {
        for (;;) {
            uint32_t value = __atomic_add_fetch(counter, 1u, __ATOMIC_ACQ_REL) & mask;
            if (value != 0u)
                return value;
        }
    }

    void setBlocker(RpmSessionBlocker *out, RpmSessionBlocker blocker) const
    {
        if (out != nullptr)
            *out = blocker;
    }

    uint64_t activeLease_ = 0u;
    uint32_t flags_ = 0u;
    uint32_t flush_epoch_ = 0u;
    uint32_t generation_counter_ = 0u;
    uint32_t binding_counter_ = 0u;
    uint32_t attempts_ = 0u;
    uint32_t contentions_ = 0u;
    bool production_enabled_ = false;
    RpmOwnerEvidence evidence_ = {};
};

static inline RpmSessionBlocker productionBlocker(
    bool production_enabled, const RpmOwnerEvidence &evidence,
    uint32_t flags)
{
    if (!production_enabled)
        return RpmSessionBlocker::ProductionBackendDisabled;
    if (evidence.other_reader_or_writer_present)
        return RpmSessionBlocker::OtherReaderOrWriter;
    if (!rpmOwnerEvidenceReady(evidence))
        return RpmSessionBlocker::OwnerEvidenceMissing;
    if (flags & kRpmSessionFlagW1Selected)
        return RpmSessionBlocker::W1DiagnosticSelected;
    if (flags & kRpmSessionFlagW1RingTouched)
        return RpmSessionBlocker::W1RingTouched;
    return RpmSessionBlocker::None;
}

inline RpmTransportLease RpmSessionArbiter::acquireDiagnostic(
    RpmSessionBlocker *blocker)
{
    setBlocker(blocker, RpmSessionBlocker::None);
    __atomic_add_fetch(&attempts_, 1u, __ATOMIC_RELAXED);
    const uint32_t generation = nextNonZero(&generation_counter_, 0xffffffffu);
    const uint32_t binding = nextNonZero(&binding_counter_, 0xffffffu);
    const uint64_t desired = packLease(RpmSessionRole::W1Diagnostic,
                                       generation, binding);
    uint64_t expected = 0u;
    if (!__atomic_compare_exchange_n(&activeLease_, &expected, desired, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_add_fetch(&contentions_, 1u, __ATOMIC_RELAXED);
        setBlocker(blocker, RpmSessionBlocker::Contended);
        return {};
    }
    __atomic_fetch_or(&flags_, kRpmSessionFlagW1Selected, __ATOMIC_ACQ_REL);
    nextNonZero(&flush_epoch_, 0xffffffffu);
    return RpmTransportLease(this, RpmSessionRole::W1Diagnostic,
                             generation, binding);
}

inline RpmTransportLease RpmSessionArbiter::acquireProduction(
    RpmSessionBlocker *blocker)
{
    setBlocker(blocker, RpmSessionBlocker::None);
    __atomic_add_fetch(&attempts_, 1u, __ATOMIC_RELAXED);
    const uint32_t flags = __atomic_load_n(&flags_, __ATOMIC_ACQUIRE);
    const RpmSessionBlocker denied =
        productionBlocker(production_enabled_, evidence_, flags);
    if (denied != RpmSessionBlocker::None) {
        setBlocker(blocker, denied);
        return {};
    }
    const uint32_t generation = nextNonZero(&generation_counter_, 0xffffffffu);
    const uint32_t binding = nextNonZero(&binding_counter_, 0xffffffu);
    const uint64_t desired = packLease(RpmSessionRole::Production,
                                       generation, binding);
    uint64_t expected = 0u;
    if (!__atomic_compare_exchange_n(&activeLease_, &expected, desired, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_add_fetch(&contentions_, 1u, __ATOMIC_RELAXED);
        setBlocker(blocker, RpmSessionBlocker::Contended);
        return {};
    }
    nextNonZero(&flush_epoch_, 0xffffffffu);
    return RpmTransportLease(this, RpmSessionRole::Production,
                             generation, binding);
}

inline bool RpmSessionArbiter::leaseValid(
    RpmSessionRole role, uint32_t owner_generation,
    uint32_t binding_epoch) const
{
    if (role == RpmSessionRole::None || owner_generation == 0u ||
        binding_epoch == 0u)
        return false;
    const uint64_t expected = packLease(role, owner_generation, binding_epoch);
    return __atomic_load_n(&activeLease_, __ATOMIC_ACQUIRE) == expected;
}

inline bool RpmSessionArbiter::markDiagnosticRingTouched(
    RpmSessionRole role, uint32_t owner_generation, uint32_t binding_epoch)
{
    if (role != RpmSessionRole::W1Diagnostic ||
        !leaseValid(role, owner_generation, binding_epoch))
        return false;
    __atomic_fetch_or(&flags_, kRpmSessionFlagW1RingTouched, __ATOMIC_ACQ_REL);
    return true;
}

inline bool RpmSessionArbiter::advanceFlushEpoch(
    RpmSessionRole role, uint32_t owner_generation,
    uint32_t binding_epoch, uint32_t *new_epoch)
{
    if (!leaseValid(role, owner_generation, binding_epoch))
        return false;
    const uint32_t epoch = nextNonZero(&flush_epoch_, 0xffffffffu);
    if (new_epoch != nullptr)
        *new_epoch = epoch;
    return true;
}

inline bool RpmSessionArbiter::releaseLease(
    RpmSessionRole role, uint32_t owner_generation, uint32_t binding_epoch)
{
    uint64_t expected = packLease(role, owner_generation, binding_epoch);
    if (role == RpmSessionRole::None ||
        !__atomic_compare_exchange_n(&activeLease_, &expected, 0u, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;
    nextNonZero(&flush_epoch_, 0xffffffffu);
    return true;
}

inline RpmSessionRole RpmSessionArbiter::activeRole() const
{
    return unpackRole(__atomic_load_n(&activeLease_, __ATOMIC_ACQUIRE));
}

inline bool RpmSessionArbiter::w1Selected() const
{
    return (__atomic_load_n(&flags_, __ATOMIC_ACQUIRE) & kRpmSessionFlagW1Selected) != 0u;
}

inline bool RpmSessionArbiter::w1RingTouched() const
{
    return (__atomic_load_n(&flags_, __ATOMIC_ACQUIRE) & kRpmSessionFlagW1RingTouched) != 0u;
}

inline uint32_t RpmSessionArbiter::flushEpoch() const
{
    return __atomic_load_n(&flush_epoch_, __ATOMIC_ACQUIRE);
}

inline uint32_t RpmSessionArbiter::acquisitionAttempts() const
{
    return __atomic_load_n(&attempts_, __ATOMIC_ACQUIRE);
}

inline uint32_t RpmSessionArbiter::contentionCount() const
{
    return __atomic_load_n(&contentions_, __ATOMIC_ACQUIRE);
}

inline uint32_t RpmSessionArbiter::nextGeneration() const
{
    return __atomic_load_n(&generation_counter_, __ATOMIC_ACQUIRE);
}

inline uint32_t RpmSessionArbiter::nextBindingEpoch() const
{
    return __atomic_load_n(&binding_counter_, __ATOMIC_ACQUIRE) & 0xffffffu;
}

inline bool RpmTransportLease::valid() const
{
    return arbiter_ != nullptr &&
           arbiter_->leaseValid(role_, owner_generation_, binding_epoch_);
}

inline uint32_t RpmTransportLease::flushEpoch() const
{
    return arbiter_ != nullptr ? arbiter_->flushEpoch() : 0u;
}

inline bool RpmTransportLease::markDiagnosticRingTouched()
{
    return arbiter_ != nullptr &&
           arbiter_->markDiagnosticRingTouched(role_, owner_generation_,
                                               binding_epoch_);
}

inline bool RpmTransportLease::advanceFlushEpoch(uint32_t *new_epoch)
{
    return arbiter_ != nullptr &&
           arbiter_->advanceFlushEpoch(role_, owner_generation_,
                                       binding_epoch_, new_epoch);
}

inline bool RpmTransportLease::release()
{
    if (arbiter_ == nullptr)
        return false;
    const bool released = arbiter_->releaseLease(
        role_, owner_generation_, binding_epoch_);
    if (released) {
        arbiter_ = nullptr;
        role_ = RpmSessionRole::None;
        owner_generation_ = 0u;
        binding_epoch_ = 0u;
    }
    return released;
}

}  // namespace cheeseburger_rpm_session
