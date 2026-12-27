// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.9: pure offline dependency-lease coordinator for the supply path
// gdsc_gpu_gx -> gfx_corner -> PM8005 S1 + gfx_mem_acc + shared MX/rwmx.
// It contains no MMIO, SPMI, RPM or provider implementation.  The only state
// it carries is baseline/ownership bookkeeping; all hardware operations are
// injected callbacks so host tests can exercise failures without touching a
// device.  MxVoteManager remains the sole owner of the RPM request/reply state.
#pragma once

#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuSupplyCore.h"
#include "CheeseburgerRpmMxCore.h"
#include "CheeseburgerRpmOwnerCore.h"
#include "CheeseburgerGpuProviderResult.h"

namespace cheeseburger_gpu_power_lease {

using cheeseburger_gpu_supply::GpuSupplyInputs;
using cheeseburger_gpu_supply::GpuSupplyAssessment;
using cheeseburger_gpu_supply::assessGpuSupply;
using cheeseburger_gpu_supply::supplyBlockerName;
using cheeseburger_rpm_mx::MxClient;
using cheeseburger_rpm_mx::MxKey;
using cheeseburger_rpm_mx::MxSet;
using cheeseburger_rpm_mx::MxState;
using cheeseburger_rpm_mx::MxStepResult;
using cheeseburger_rpm_mx::MxVoteManager;
using cheeseburger_rpm_owner::RpmOwnerAssessment;
using cheeseburger_rpm_owner::RpmOwnerEvidence;
using cheeseburger_rpm_owner::assessRpmOwner;
using cheeseburger_rpm_owner::rpmOwnerBlockerName;
using cheeseburger_rpm_owner::rpmOwnerReady;
using cheeseburger_gpu_provider::ProviderOperationResult;
using cheeseburger_gpu_provider::ProviderOutcome;
using cheeseburger_gpu_provider::ProviderVerification;
using cheeseburger_gpu_provider::ProviderWriteEffect;
using cheeseburger_gpu_provider::providerCompleted;
using cheeseburger_gpu_provider::providerFailure;
using cheeseburger_gpu_provider::providerMayAffectResource;
using cheeseburger_gpu_provider::providerOperationCompleted;
using cheeseburger_gpu_provider::providerOutcomeName;

constexpr uint32_t kLeasePm8005EnableBit = 1U << 0U;
constexpr uint32_t kLeaseGfxCornerBit = 1U << 1U;
constexpr uint32_t kLeaseGfxMemAccBit = 1U << 2U;
constexpr uint32_t kLeaseSharedMxBit = 1U << 3U;
constexpr uint32_t kLeaseRootClockBit = 1U << 4U;
constexpr uint32_t kLeasePm8005VoltageBit = 1U << 5U;
constexpr uint32_t kLeasePm8005Bit = kLeasePm8005EnableBit | kLeasePm8005VoltageBit;

enum class LeaseState : uint8_t {
    Blocked = 0,
    AcquirePm8005Enable,
    AcquirePm8005Voltage,
    AcquireGfxCorner,
    AcquireGfxMemAcc,
    AcquireSharedMx,
    WaitingMxAcquire,
    AcquireRootClock,
    Ready,
    Releasing,
    WaitingMxWithdraw,
    Released,
    RolledBack,
    RetainedUnknown,
};

static inline const char *leaseStateName(LeaseState state)
{
    switch (state) {
    case LeaseState::Blocked: return "blocked";
    case LeaseState::AcquirePm8005Enable: return "acquire-pm8005-enable";
    case LeaseState::AcquirePm8005Voltage: return "acquire-pm8005-voltage";
    case LeaseState::AcquireGfxCorner: return "acquire-gfx-corner";
    case LeaseState::AcquireGfxMemAcc: return "acquire-mem-acc";
    case LeaseState::AcquireSharedMx: return "acquire-shared-mx";
    case LeaseState::WaitingMxAcquire: return "waiting-mx-acquire";
    case LeaseState::AcquireRootClock: return "acquire-root-clock";
    case LeaseState::Ready: return "ready";
    case LeaseState::Releasing: return "releasing";
    case LeaseState::WaitingMxWithdraw: return "waiting-mx-withdraw";
    case LeaseState::Released: return "released";
    case LeaseState::RolledBack: return "rolled-back";
    case LeaseState::RetainedUnknown: return "retained-unknown";
    default: return "invalid";
    }
}

enum class LeaseOp : uint8_t {
    Pm8005Enable = 1,
    Pm8005Disable,
    Pm8005SetVoltage,
    Pm8005RestoreVoltage,
    GfxCornerEnable,
    GfxCornerDisable,
    GfxMemAccSelect,
    GfxMemAccRestore,
    MxSetDemand,
    MxClearDemand,
    Gfx3dRootClockEnable,
    Gfx3dRootClockDisable,
};

static inline const char *leaseOpName(LeaseOp op)
{
    switch (op) {
    case LeaseOp::Pm8005Enable: return "pm8005-enable";
    case LeaseOp::Pm8005Disable: return "pm8005-disable";
    case LeaseOp::Pm8005SetVoltage: return "pm8005-set-voltage";
    case LeaseOp::Pm8005RestoreVoltage: return "pm8005-restore-voltage";
    case LeaseOp::GfxCornerEnable: return "gfx-corner-enable";
    case LeaseOp::GfxCornerDisable: return "gfx-corner-disable";
    case LeaseOp::GfxMemAccSelect: return "gfx-mem-acc-select";
    case LeaseOp::GfxMemAccRestore: return "gfx-mem-acc-restore";
    case LeaseOp::MxSetDemand: return "shared-mx-set-demand";
    case LeaseOp::MxClearDemand: return "shared-mx-clear-demand";
    case LeaseOp::Gfx3dRootClockEnable: return "gfx3d-root-clock-enable";
    case LeaseOp::Gfx3dRootClockDisable: return "gfx3d-root-clock-disable";
    default: return "invalid";
    }
}

struct PowerLeaseBaseline {
    bool pm8005_known;
    bool pm8005_enabled;
    uint32_t pm8005_set_uv;
    bool gfx_corner_known;
    bool gfx_corner_enabled;
    uint32_t gfx_corner;
    bool gfx_mem_acc_known;
    uint32_t gfx_mem_acc_selector;
    bool gfx3d_root_clock_known;
    bool gfx3d_root_clock_enabled;
    // True only when the provider has proved that no unmanaged consumer can
    // be disturbed by changing the shared PM8005/CPR4/mem-acc state.
    bool external_consumer_state_known;
    // Global RPM owner evidence.  A zero-initialized value blocks: a local
    // RpmSingleReaderChannel claim or a completed W1 raw diagnostic is never
    // sufficient to hand the shared rings to MxVoteManager.
    RpmOwnerEvidence rpm_owner;
};

struct PowerLeaseTargets {
    uint32_t pm8005_target_uv;
    uint32_t gfx_corner;
    uint32_t gfx_mem_acc_selector;
    uint32_t mx_active_level;
    uint32_t mx_active_enable;
};

struct PowerLeaseProvider {
    void *context;
    ProviderOperationResult (*pm8005_set_enabled)(void *context, bool enabled);
    ProviderOperationResult (*pm8005_set_voltage)(void *context, uint32_t uv);
    ProviderOperationResult (*gfx_corner_set_enabled)(void *context, bool enabled,
                                                       uint32_t corner);
    ProviderOperationResult (*gfx_mem_acc_set_selector)(void *context, uint32_t selector);
    ProviderOperationResult (*gfx3d_root_clock_set_enabled)(void *context, bool enabled);
};

struct PowerLeaseTraceEntry {
    LeaseOp op;
    bool ok;
};

constexpr uint32_t kPowerLeaseMaxTrace = 64U;

struct PowerLeaseResult {
    LeaseState state;
    const char *blocker;
    uint32_t held_mask;
    uint32_t retained_mask;
    uint32_t provider_calls;
    uint32_t mx_steps;
    uint32_t trace_count;
    PowerLeaseTraceEntry trace[kPowerLeaseMaxTrace];
    bool last_provider_result_valid;
    LeaseOp last_provider_op;
    ProviderOperationResult last_provider_result;
};

// The machine deliberately reuses cheeseburger_rpm_mx::MxVoteManager for all
// shared-MX state.  It never builds an RPM frame or interprets an ACK itself.
class SupplyLeaseMachine {
public:
    SupplyLeaseMachine(const GpuSupplyInputs &supply,
                       const PowerLeaseBaseline &baseline,
                       const PowerLeaseTargets &targets,
                       const PowerLeaseProvider &provider,
                       MxVoteManager &mx,
                       bool cx_hold_active = false)
        : supply_(supply), baseline_(baseline), targets_(targets),
          provider_(provider), mx_(mx), cx_hold_active_(cx_hold_active),
          assessment_(assessGpuSupply(supply)), state_(LeaseState::Blocked),
          blocker_("none"), held_mask_(0U), retained_mask_(0U),
          provider_calls_(0U), mx_steps_(0U), trace_count_(0U),
          own_pm8005_enable_(false), own_pm8005_voltage_(false),
          own_gfx_corner_(false), own_gfx_mem_acc_(false),
          own_root_clock_(false), mx_demands_set_(false), mx_applied_count_(0U),
          release_phase_(ReleasePhase::RootClock), withdraw_started_(false),
          last_provider_result_valid_(false), last_provider_op_(LeaseOp::Pm8005Enable),
          last_provider_result_()
    {
        memset(trace_, 0, sizeof(trace_));
        preflight();
    }

    const PowerLeaseResult result() const
    {
        PowerLeaseResult out;
        memset(&out, 0, sizeof(out));
        out.state = state_;
        out.blocker = blocker_;
        out.held_mask = held_mask_;
        out.retained_mask = retained_mask_;
        out.provider_calls = provider_calls_;
        out.mx_steps = mx_steps_;
        out.trace_count = trace_count_;
        memcpy(out.trace, trace_, sizeof(out.trace));
        if (out.trace_count > kPowerLeaseMaxTrace) out.trace_count = kPowerLeaseMaxTrace;
        out.last_provider_result_valid = last_provider_result_valid_;
        out.last_provider_op = last_provider_op_;
        out.last_provider_result = last_provider_result_;
        return out;
    }

    LeaseState state() const { return state_; }
    const char *blocker() const { return blocker_; }
    uint32_t heldMask() const { return held_mask_; }
    uint32_t retainedMask() const { return retained_mask_; }
    uint32_t providerCalls() const { return provider_calls_; }
    uint32_t mxSteps() const { return mx_steps_; }
    uint32_t traceCount() const { return trace_count_; }
    bool traceAt(uint32_t index, LeaseOp *op, bool *ok) const
    {
        if (index >= trace_count_ || index >= kPowerLeaseMaxTrace || op == nullptr || ok == nullptr)
            return false;
        *op = trace_[index].op;
        *ok = trace_[index].ok;
        return true;
    }

    // Advance all synchronous work and at most one asynchronous Mx round.
    // The caller supplies monotonic milliseconds and may call again while in
    // WaitingMxAcquire or WaitingMxWithdraw.
    void tick(uint64_t now_ms)
    {
        uint32_t guard = 0U;
        while (guard++ < 48U) {
            if (state_ == LeaseState::Blocked || state_ == LeaseState::Ready ||
                state_ == LeaseState::Released || state_ == LeaseState::RolledBack ||
                state_ == LeaseState::RetainedUnknown) {
                return;
            }
            if (state_ == LeaseState::Releasing) {
                advanceRelease(now_ms);
                if (state_ == LeaseState::WaitingMxWithdraw) return;
                continue;
            }
            if (state_ == LeaseState::WaitingMxWithdraw) {
                stepMxWithdraw(now_ms);
                if (state_ == LeaseState::WaitingMxWithdraw) return;
                continue;
            }
            if (state_ == LeaseState::WaitingMxAcquire) {
                stepMxAcquire(now_ms);
                if (state_ == LeaseState::WaitingMxAcquire) return;
                continue;
            }
            if (advanceAcquire(now_ms)) continue;
            return;
        }
        retainAll("lease-step-guard");
    }

    // Normal release after a successful Ready state.  It is also used by a
    // caller whose subsequent GX step failed after this lease became Ready.
    void release(uint64_t now_ms, const char *reason = "none")
    {
        if (state_ != LeaseState::Ready) return;
        if (reason != nullptr && strcmp(reason, "none") != 0) blocker_ = reason;
        beginRelease();
        tick(now_ms);
    }

private:
    enum class ReleasePhase : uint8_t {
        RootClock = 0,
        SharedMx,
        GfxMemAcc,
        GfxCorner,
        Pm8005Voltage,
        Pm8005Disable,
        Done,
    };

    void trace(LeaseOp op, bool ok)
    {
        if (trace_count_ < kPowerLeaseMaxTrace) {
            trace_[trace_count_].op = op;
            trace_[trace_count_].ok = ok;
            ++trace_count_;
        }
    }

    ProviderOperationResult missingProviderResult() const
    {
        return providerFailure(ProviderOutcome::InvalidState, ProviderWriteEffect::None,
                               ProviderVerification::NotRequired, false, false);
    }

    void rememberProviderResult(LeaseOp op, const ProviderOperationResult &result)
    {
        last_provider_result_valid_ = true;
        last_provider_op_ = op;
        last_provider_result_ = result;
        trace(op, providerOperationCompleted(result) && result.rollback_safe);
    }

    ProviderOperationResult callProvider(ProviderOperationResult (*fn)(void *, bool),
                                         bool value, LeaseOp op)
    {
        ++provider_calls_;
        const ProviderOperationResult result =
            fn != nullptr ? fn(provider_.context, value) : missingProviderResult();
        rememberProviderResult(op, result);
        return result;
    }

    ProviderOperationResult callVoltage(uint32_t voltage, LeaseOp op,
                                        ProviderOperationResult (*fn)(void *, uint32_t))
    {
        ++provider_calls_;
        const ProviderOperationResult result =
            fn != nullptr ? fn(provider_.context, voltage) : missingProviderResult();
        rememberProviderResult(op, result);
        return result;
    }

    ProviderOperationResult callCorner(uint32_t corner, bool enabled, LeaseOp op)
    {
        ++provider_calls_;
        const ProviderOperationResult result =
            provider_.gfx_corner_set_enabled != nullptr
                ? provider_.gfx_corner_set_enabled(provider_.context, enabled, corner)
                : missingProviderResult();
        rememberProviderResult(op, result);
        return result;
    }

    ProviderOperationResult callMemAcc(uint32_t selector, LeaseOp op)
    {
        ++provider_calls_;
        const ProviderOperationResult result =
            provider_.gfx_mem_acc_set_selector != nullptr
                ? provider_.gfx_mem_acc_set_selector(provider_.context, selector)
                : missingProviderResult();
        rememberProviderResult(op, result);
        return result;
    }

    bool acceptAcquireResult(const ProviderOperationResult &result, uint32_t bit,
                             bool &own, const char *fallback_reason)
    {
        const bool affected = providerMayAffectResource(result);
        if (affected) {
            own = result.held_by_us;
            held_mask_ |= bit;
        }
        if (!providerOperationCompleted(result)) {
            if (!result.rollback_safe) {
                retainAll(providerOutcomeName(result.outcome));
                return false;
            }
            startRollback(fallback_reason);
            return false;
        }
        if (!result.rollback_safe) {
            if (!affected) held_mask_ &= ~bit;
            retainAll("provider-step-not-rollback-safe");
            return false;
        }
        // A completed write with no retained ownership is only valid when no
        // physical change was made (the no-op path).  Do not let a provider
        // silently discard a rollback obligation.
        if (result.effect != ProviderWriteEffect::None && !result.held_by_us) {
            held_mask_ |= bit;
            retainAll("provider-effect-without-ownership");
            return false;
        }
        own = result.held_by_us;
        if (own) held_mask_ |= bit;
        else held_mask_ &= ~bit;
        return true;
    }

    bool acceptReleaseResult(const ProviderOperationResult &result, uint32_t bit,
                             bool &own, const char *fallback_reason)
    {
        if (providerOperationCompleted(result) && result.rollback_safe &&
            !result.held_by_us) {
            own = false;
            held_mask_ &= ~bit;
            return true;
        }
        if (providerMayAffectResource(result) || result.held_by_us) {
            own = true;
            held_mask_ |= bit;
        }
        if (providerOperationCompleted(result) && !result.held_by_us) {
            own = false;
            held_mask_ &= ~bit;
        }
        if (!result.rollback_safe || result.held_by_us || !providerOperationCompleted(result)) {
            retainAll(!result.rollback_safe ? providerOutcomeName(result.outcome)
                                             : fallback_reason);
            return false;
        }
        return true;
    }

    void preflight()
    {
        state_ = LeaseState::Blocked;
        blocker_ = "none";
        if (assessment_.first_blocker != cheeseburger_gpu_supply::SupplyBlocker::None) {
            blocker_ = supplyBlockerName(assessment_.first_blocker);
            return;
        }
        const RpmOwnerAssessment rpm_owner = assessRpmOwner(baseline_.rpm_owner);
        if (!rpmOwnerReady(rpm_owner)) {
            blocker_ = rpmOwnerBlockerName(rpm_owner.first_blocker);
            return;
        }
        if (cx_hold_active_) {
            blocker_ = "cx-hold-active";
            return;
        }
        if (!baseline_.pm8005_known || !baseline_.gfx_corner_known ||
            !baseline_.gfx_mem_acc_known || !baseline_.gfx3d_root_clock_known) {
            blocker_ = "lease-baseline-missing";
            return;
        }
        if (!baseline_.external_consumer_state_known) {
            blocker_ = "external-consumer-state-unknown";
            return;
        }
        if (baseline_.pm8005_set_uv < cheeseburger_gpu_supply::kPm8005MinUv ||
            baseline_.pm8005_set_uv > cheeseburger_gpu_supply::kPm8005MaxUv) {
            blocker_ = "pm8005-baseline-invalid";
            return;
        }
        const cheeseburger_gpu_supply::Pm8005Request target_plan =
            cheeseburger_gpu_supply::planPm8005S1Voltage(
                supply_.spmi_bus_owner_ready, supply_.pm8005_s1_provider_ready,
                targets_.pm8005_target_uv);
        if (target_plan.status != cheeseburger_gpu_supply::Pm8005RequestStatus::Ok) {
            blocker_ = "pm8005-target-invalid";
            return;
        }
        if (targets_.pm8005_target_uv != supply_.pm8005_target_uv) {
            blocker_ = "pm8005-target-mismatch";
            return;
        }
        if (baseline_.gfx_corner < 1U || baseline_.gfx_corner > 8U ||
            targets_.gfx_corner < 1U || targets_.gfx_corner > 8U ||
            baseline_.gfx_mem_acc_selector < 1U || baseline_.gfx_mem_acc_selector > 2U ||
            targets_.gfx_mem_acc_selector < 1U || targets_.gfx_mem_acc_selector > 2U) {
            blocker_ = "lease-target-range";
            return;
        }
        if (!cheeseburger_rpm_mx::mxValueValid(cheeseburger_rpm_mx::MxKey::Level,
                                                targets_.mx_active_level) ||
            !cheeseburger_rpm_mx::mxValueValid(cheeseburger_rpm_mx::MxKey::Enable,
                                                targets_.mx_active_enable)) {
            blocker_ = "mx-target-invalid";
            return;
        }
        if (mx_.state() != MxState::Active) {
            blocker_ = "mx-channel-not-active";
            return;
        }
        if (!mx_.cellKnown(MxSet::Active, MxKey::Level) ||
            !mx_.cellKnown(MxSet::Active, MxKey::Enable) ||
            !mx_.cellKnown(MxSet::Sleep, MxKey::Level) ||
            !mx_.cellKnown(MxSet::Sleep, MxKey::Enable)) {
            blocker_ = "mx-baseline-missing";
            return;
        }
        if (baseline_.gfx_corner_enabled &&
            baseline_.gfx_corner != targets_.gfx_corner) {
            blocker_ = "gfx-corner-already-enabled-other-corner";
            return;
        }
        state_ = LeaseState::AcquirePm8005Enable;
    }

    bool advanceAcquire(uint64_t now_ms)
    {
        switch (state_) {
        case LeaseState::AcquirePm8005Enable:
            if (!baseline_.pm8005_enabled) {
                const ProviderOperationResult result =
                    callProvider(provider_.pm8005_set_enabled, true, LeaseOp::Pm8005Enable);
                if (!acceptAcquireResult(result, kLeasePm8005EnableBit,
                                         own_pm8005_enable_, "pm8005-enable-failed"))
                    return true;
            }
            state_ = LeaseState::AcquirePm8005Voltage;
            return true;
        case LeaseState::AcquirePm8005Voltage:
            if (!baseline_.pm8005_enabled ||
                baseline_.pm8005_set_uv != targets_.pm8005_target_uv) {
                const ProviderOperationResult result =
                    callVoltage(targets_.pm8005_target_uv, LeaseOp::Pm8005SetVoltage,
                                provider_.pm8005_set_voltage);
                if (!acceptAcquireResult(result, kLeasePm8005VoltageBit,
                                         own_pm8005_voltage_, "pm8005-voltage-failed"))
                    return true;
            }
            state_ = LeaseState::AcquireGfxCorner;
            return true;
        case LeaseState::AcquireGfxCorner:
            if (!baseline_.gfx_corner_enabled) {
                const ProviderOperationResult result =
                    callCorner(targets_.gfx_corner, true, LeaseOp::GfxCornerEnable);
                if (!acceptAcquireResult(result, kLeaseGfxCornerBit, own_gfx_corner_,
                                         "gfx-corner-enable-failed"))
                    return true;
            }
            state_ = LeaseState::AcquireGfxMemAcc;
            return true;
        case LeaseState::AcquireGfxMemAcc:
            if (baseline_.gfx_mem_acc_selector != targets_.gfx_mem_acc_selector) {
                const ProviderOperationResult result =
                    callMemAcc(targets_.gfx_mem_acc_selector, LeaseOp::GfxMemAccSelect);
                if (!acceptAcquireResult(result, kLeaseGfxMemAccBit, own_gfx_mem_acc_,
                                         "gfx-mem-acc-failed"))
                    return true;
            }
            state_ = LeaseState::AcquireSharedMx;
            return true;
        case LeaseState::AcquireSharedMx:
            return acquireMx(now_ms);
        case LeaseState::AcquireRootClock:
            if (!baseline_.gfx3d_root_clock_enabled) {
                const ProviderOperationResult result = callProvider(
                    provider_.gfx3d_root_clock_set_enabled, true,
                    LeaseOp::Gfx3dRootClockEnable);
                if (!acceptAcquireResult(result, kLeaseRootClockBit, own_root_clock_,
                                         "gfx3d-root-clock-enable-failed"))
                    return true;
            }
            state_ = LeaseState::Ready;
            return false;
        default:
            return false;
        }
    }

    bool acquireMx(uint64_t now_ms)
    {
        if (!mx_demands_set_) {
            ++provider_calls_;
            const bool set_level = mx_.setDemand(MxClient::Gpu, MxSet::Active,
                                                  MxKey::Level, targets_.mx_active_level);
            const bool set_enable = mx_.setDemand(MxClient::Gpu, MxSet::Active,
                                                   MxKey::Enable, targets_.mx_active_enable);
            const bool ok = set_level && set_enable;
            trace(LeaseOp::MxSetDemand, ok);
            if (!ok) {
                cancelMxDemands();
                startRollback("mx-demand-rejected-locally");
                return true;
            }
            mx_demands_set_ = true;
            held_mask_ |= kLeaseSharedMxBit;
        }
        ++mx_steps_;
        const MxStepResult r = mx_.step(false, now_ms);
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::NoChange) {
            state_ = LeaseState::AcquireRootClock;
            return true;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::Acked) {
            ++mx_applied_count_;
            // There may be a second key still needing a request.
            return true;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::Submitted ||
            r.status == cheeseburger_rpm_mx::MxStepStatus::WaitingAck) {
            state_ = LeaseState::WaitingMxAcquire;
            return false;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::TimedOut ||
            r.state == MxState::Unknown) {
            retainAll(r.blocker != nullptr ? r.blocker : "mx-acquire-unknown");
            return false;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::ReplyRejected ||
            r.state == MxState::Rejected) {
            handleMxAcquireRejected();
            return state_ == LeaseState::Releasing;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::Blocked ||
            r.status == cheeseburger_rpm_mx::MxStepStatus::Unbound) {
            handleMxAcquireBlocked(r);
            return state_ == LeaseState::Releasing;
        }
        // Malformed, wrong-id, duplicate and late frames are consumed by the
        // manager; remain in the wait state and let the next tick advance time.
        state_ = LeaseState::WaitingMxAcquire;
        return false;
    }

    void stepMxAcquire(uint64_t now_ms)
    {
        ++mx_steps_;
        const MxStepResult r = mx_.step(false, now_ms);
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::Acked) {
            ++mx_applied_count_;
            state_ = LeaseState::AcquireSharedMx;
            return;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::NoChange) {
            state_ = LeaseState::AcquireRootClock;
            return;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::TimedOut ||
            r.state == MxState::Unknown) {
            retainAll(r.blocker != nullptr ? r.blocker : "mx-acquire-unknown");
            return;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::ReplyRejected ||
            r.state == MxState::Rejected) {
            handleMxAcquireRejected();
            return;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::Blocked ||
            r.status == cheeseburger_rpm_mx::MxStepStatus::Unbound) {
            handleMxAcquireBlocked(r);
            return;
        }
        // Submitted/WaitingAck or an ignored malformed/stale frame.
        state_ = LeaseState::WaitingMxAcquire;
    }

    const char *mxFailureBlocker(const MxStepResult &r, const char *fallback) const
    {
        return (r.blocker != nullptr && strcmp(r.blocker, "none") != 0)
                   ? r.blocker : fallback;
    }

    void cancelMxDemands()
    {
        mx_.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Level);
        mx_.clearDemand(MxClient::Gpu, MxSet::Active, MxKey::Enable);
        mx_demands_set_ = false;
        held_mask_ &= ~kLeaseSharedMxBit;
    }

    void handleMxAcquireRejected()
    {
        if (mx_applied_count_ == 0U) {
            cancelMxDemands();
            startRollback("mx-acquire-rejected");
            return;
        }
        // The first key was already acknowledged, so the terminal Rejected
        // state can no longer withdraw it through the manager.  Keep every
        // lower lease and the shared MX lease for external reconciliation.
        retainAll("mx-acquire-rejected-after-apply");
    }

    void handleMxAcquireBlocked(const MxStepResult &r)
    {
        const char *reason = mxFailureBlocker(r, "mx-acquire-blocked");
        if (mx_applied_count_ == 0U && !r.transport_called) {
            cancelMxDemands();
            startRollback(reason);
            return;
        }
        retainAll(reason);
    }

    void startRollback(const char *reason)
    {
        if (strcmp(blocker_, "none") == 0) blocker_ = reason;
        beginRelease();
    }

    void beginRelease()
    {
        release_phase_ = ReleasePhase::RootClock;
        withdraw_started_ = false;
        state_ = LeaseState::Releasing;
    }

    void advanceRelease(uint64_t now_ms)
    {
        switch (release_phase_) {
        case ReleasePhase::RootClock:
            if (own_root_clock_) {
                const ProviderOperationResult result = callProvider(
                    provider_.gfx3d_root_clock_set_enabled, false,
                    LeaseOp::Gfx3dRootClockDisable);
                if (!acceptReleaseResult(result, kLeaseRootClockBit, own_root_clock_,
                                         "rollback-root-clock-failed"))
                    return;
            }
            release_phase_ = ReleasePhase::SharedMx;
            return;
        case ReleasePhase::SharedMx:
            if (mx_demands_set_) {
                if (!withdraw_started_) {
                    ++provider_calls_;
                    const bool clear_level = mx_.clearDemand(MxClient::Gpu, MxSet::Active,
                                                             MxKey::Level);
                    const bool clear_enable = mx_.clearDemand(MxClient::Gpu, MxSet::Active,
                                                              MxKey::Enable);
                    const bool ok = clear_level && clear_enable;
                    trace(LeaseOp::MxClearDemand, ok);
                    if (!ok) {
                        retainAll("mx-clear-demand-rejected-locally");
                        return;
                    }
                    withdraw_started_ = true;
                }
                ++mx_steps_;
                const MxStepResult r = mx_.step(false, now_ms);
                if (r.status == cheeseburger_rpm_mx::MxStepStatus::Acked) {
                    // A second key may still need a withdrawal request.
                    return;
                }
                if (r.status == cheeseburger_rpm_mx::MxStepStatus::NoChange) {
                    mx_demands_set_ = false;
                    held_mask_ &= ~kLeaseSharedMxBit;
                    release_phase_ = ReleasePhase::GfxMemAcc;
                    return;
                }
                if (r.status == cheeseburger_rpm_mx::MxStepStatus::Submitted ||
                    r.status == cheeseburger_rpm_mx::MxStepStatus::WaitingAck) {
                    state_ = LeaseState::WaitingMxWithdraw;
                    return;
                }
                if (r.status == cheeseburger_rpm_mx::MxStepStatus::TimedOut ||
                    r.status == cheeseburger_rpm_mx::MxStepStatus::ReplyRejected ||
                    r.state == MxState::Unknown || r.state == MxState::Rejected ||
                    r.status == cheeseburger_rpm_mx::MxStepStatus::Blocked ||
                    r.status == cheeseburger_rpm_mx::MxStepStatus::Unbound) {
                    retainAll(mxFailureBlocker(r, "mx-withdraw-unknown"));
                    return;
                }
                state_ = LeaseState::WaitingMxWithdraw;
                return;
            }
            release_phase_ = ReleasePhase::GfxMemAcc;
            return;
        case ReleasePhase::GfxMemAcc:
            if (own_gfx_mem_acc_) {
                const ProviderOperationResult result = callMemAcc(
                    baseline_.gfx_mem_acc_selector, LeaseOp::GfxMemAccRestore);
                if (!acceptReleaseResult(result, kLeaseGfxMemAccBit, own_gfx_mem_acc_,
                                         "rollback-mem-acc-failed"))
                    return;
            }
            release_phase_ = ReleasePhase::GfxCorner;
            return;
        case ReleasePhase::GfxCorner:
            if (own_gfx_corner_) {
                const ProviderOperationResult result = callCorner(
                    baseline_.gfx_corner, false, LeaseOp::GfxCornerDisable);
                if (!acceptReleaseResult(result, kLeaseGfxCornerBit, own_gfx_corner_,
                                         "rollback-gfx-corner-failed"))
                    return;
            }
            release_phase_ = ReleasePhase::Pm8005Voltage;
            return;
        case ReleasePhase::Pm8005Voltage:
            if (own_pm8005_voltage_) {
                const ProviderOperationResult result = callVoltage(
                    baseline_.pm8005_set_uv, LeaseOp::Pm8005RestoreVoltage,
                    provider_.pm8005_set_voltage);
                if (!acceptReleaseResult(result, kLeasePm8005VoltageBit,
                                         own_pm8005_voltage_,
                                         "rollback-pm8005-voltage-failed"))
                    return;
            }
            release_phase_ = ReleasePhase::Pm8005Disable;
            return;
        case ReleasePhase::Pm8005Disable:
            if (own_pm8005_enable_) {
                const ProviderOperationResult result = callProvider(
                    provider_.pm8005_set_enabled, false, LeaseOp::Pm8005Disable);
                if (!acceptReleaseResult(result, kLeasePm8005EnableBit,
                                         own_pm8005_enable_,
                                         "rollback-pm8005-disable-failed"))
                    return;
            }
            release_phase_ = ReleasePhase::Done;
            return;
        case ReleasePhase::Done:
            state_ = strcmp(blocker_, "none") == 0 ? LeaseState::Released
                                                    : LeaseState::RolledBack;
            return;
        default:
            retainAll("rollback-invalid-phase");
            return;
        }
    }

    void stepMxWithdraw(uint64_t now_ms)
    {
        ++mx_steps_;
        const MxStepResult r = mx_.step(false, now_ms);
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::Acked) {
            state_ = LeaseState::Releasing;
            return;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::NoChange) {
            mx_demands_set_ = false;
            held_mask_ &= ~kLeaseSharedMxBit;
            release_phase_ = ReleasePhase::GfxMemAcc;
            state_ = LeaseState::Releasing;
            return;
        }
        if (r.status == cheeseburger_rpm_mx::MxStepStatus::TimedOut ||
            r.status == cheeseburger_rpm_mx::MxStepStatus::ReplyRejected ||
            r.state == MxState::Unknown || r.state == MxState::Rejected ||
            r.status == cheeseburger_rpm_mx::MxStepStatus::Blocked ||
            r.status == cheeseburger_rpm_mx::MxStepStatus::Unbound) {
            retainAll(mxFailureBlocker(r, "mx-withdraw-unknown"));
            return;
        }
        state_ = LeaseState::WaitingMxWithdraw;
    }

    void retainAll(const char *reason)
    {
        if (strcmp(blocker_, "none") == 0) blocker_ = reason;
        retained_mask_ = held_mask_;
        state_ = LeaseState::RetainedUnknown;
    }

    GpuSupplyInputs supply_;
    PowerLeaseBaseline baseline_;
    PowerLeaseTargets targets_;
    PowerLeaseProvider provider_;
    MxVoteManager &mx_;
    bool cx_hold_active_;
    GpuSupplyAssessment assessment_;

    LeaseState state_;
    const char *blocker_;
    uint32_t held_mask_;
    uint32_t retained_mask_;
    uint32_t provider_calls_;
    uint32_t mx_steps_;
    uint32_t trace_count_;
    PowerLeaseTraceEntry trace_[kPowerLeaseMaxTrace];

    bool own_pm8005_enable_;
    bool own_pm8005_voltage_;
    bool own_gfx_corner_;
    bool own_gfx_mem_acc_;
    bool own_root_clock_;
    bool mx_demands_set_;
    uint32_t mx_applied_count_;
    ReleasePhase release_phase_;
    bool withdraw_started_;
    bool last_provider_result_valid_;
    LeaseOp last_provider_op_;
    ProviderOperationResult last_provider_result_;
};

}  // namespace cheeseburger_gpu_power_lease
