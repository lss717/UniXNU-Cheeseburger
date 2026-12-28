// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.13: connects the concrete PM8005 S1 provider core to the typed
// supply-lease callback boundary.  No transport or MMIO is introduced here.
#pragma once

#include "CheeseburgerGpuProviderResult.h"
#include "CheeseburgerPmic8005ProviderCore.h"

namespace cheeseburger_gpu_pmic_adapter {

using cheeseburger_gpu_provider::ProviderOperationResult;
using cheeseburger_gpu_provider::ProviderOutcome;
using cheeseburger_gpu_provider::ProviderVerification;
using cheeseburger_gpu_provider::ProviderWriteEffect;
using cheeseburger_pmic8005::Pm8005ProviderOutcome;
using cheeseburger_pmic8005::Pm8005ProviderStats;
using cheeseburger_pmic8005::Pm8005S1ProviderCore;

static inline ProviderOperationResult adaptPm8005Result(
    Pm8005ProviderOutcome outcome, const Pm8005ProviderStats &stats,
    bool enable_resource)
{
    ProviderOperationResult r = {};
    r.held_by_us = enable_resource ? stats.own_enable : stats.own_voltage;
    r.rollback_safe = !stats.faulted;

    switch (outcome) {
    case Pm8005ProviderOutcome::Success:
        r.outcome = ProviderOutcome::Completed;
        r.effect = ProviderWriteEffect::Applied;
        r.verification = ProviderVerification::Verified;
        break;
    case Pm8005ProviderOutcome::NoChange:
        r.outcome = ProviderOutcome::NoChange;
        r.effect = ProviderWriteEffect::None;
        r.verification = ProviderVerification::Verified;
        break;
    case Pm8005ProviderOutcome::WriteUnknown:
        r.outcome = ProviderOutcome::WriteUnknown;
        r.effect = ProviderWriteEffect::Unknown;
        r.verification = ProviderVerification::NotRequired;
        r.rollback_safe = false;
        break;
    case Pm8005ProviderOutcome::ReadbackTimeout:
    case Pm8005ProviderOutcome::ReadbackFailed:
    case Pm8005ProviderOutcome::ReadbackMismatch:
        r.outcome = ProviderOutcome::VerificationFailed;
        r.effect = ProviderWriteEffect::Applied;
        r.verification = ProviderVerification::Failed;
        r.rollback_safe = false;
        break;
    case Pm8005ProviderOutcome::TimingFailed:
        r.outcome = ProviderOutcome::TimingFailed;
        r.effect = ProviderWriteEffect::Applied;
        r.verification = ProviderVerification::TimingFailed;
        r.rollback_safe = false;
        break;
    case Pm8005ProviderOutcome::Conflict:
        r.outcome = ProviderOutcome::Conflict;
        r.effect = ProviderWriteEffect::None;
        r.verification = ProviderVerification::Conflict;
        r.rollback_safe = false;
        break;
    case Pm8005ProviderOutcome::WriteRejected:
        r.outcome = ProviderOutcome::NotApplied;
        r.effect = ProviderWriteEffect::None;
        r.verification = ProviderVerification::Failed;
        // The concrete provider latches faulted for a rejected write.  A
        // definite not-applied result is still not safe to roll back unless
        // the provider explicitly says so; here it does not.
        r.rollback_safe = false;
        break;
    case Pm8005ProviderOutcome::InvalidVoltage:
    case Pm8005ProviderOutcome::InvalidState:
    case Pm8005ProviderOutcome::MissingIo:
    case Pm8005ProviderOutcome::BindingBlocked:
    case Pm8005ProviderOutcome::InvalidBaseline:
    case Pm8005ProviderOutcome::Faulted:
    default:
        r.outcome = ProviderOutcome::InvalidState;
        r.effect = ProviderWriteEffect::None;
        r.verification = ProviderVerification::NotRequired;
        r.rollback_safe = false;
        break;
    }
    return r;
}

static inline ProviderOperationResult pm8005SetEnabledCallback(void *context,
                                                               bool enabled)
{
    Pm8005S1ProviderCore *provider = static_cast<Pm8005S1ProviderCore *>(context);
    if (provider == nullptr) {
        return cheeseburger_gpu_provider::providerFailure(
            ProviderOutcome::InvalidState, ProviderWriteEffect::None,
            ProviderVerification::NotRequired, false, false);
    }
    const Pm8005ProviderOutcome outcome = provider->setEnabled(enabled);
    return adaptPm8005Result(outcome, provider->stats(), true);
}

static inline ProviderOperationResult pm8005SetVoltageCallback(void *context,
                                                               uint32_t uv)
{
    Pm8005S1ProviderCore *provider = static_cast<Pm8005S1ProviderCore *>(context);
    if (provider == nullptr) {
        return cheeseburger_gpu_provider::providerFailure(
            ProviderOutcome::InvalidState, ProviderWriteEffect::None,
            ProviderVerification::NotRequired, false, false);
    }
    const Pm8005ProviderOutcome outcome = provider->setVoltage(uv);
    return adaptPm8005Result(outcome, provider->stats(), false);
}

}  // namespace cheeseburger_gpu_pmic_adapter
