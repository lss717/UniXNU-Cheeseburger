// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.13: typed provider result shared by the supply-lease coordinator and
// concrete provider cores.  It distinguishes the physical write effect from
// verification and from whether the provider still owns a rollback obligation.
#pragma once

#include <stdint.h>

namespace cheeseburger_gpu_provider {

enum class ProviderOutcome : uint8_t {
    Completed = 0,
    NoChange,
    NotApplied,
    WriteUnknown,
    VerificationFailed,
    Conflict,
    TimingFailed,
    InvalidState,
};

enum class ProviderWriteEffect : uint8_t {
    None = 0,
    Applied,
    Unknown,
};

enum class ProviderVerification : uint8_t {
    NotRequired = 0,
    Verified,
    Failed,
    Conflict,
    TimingFailed,
};

struct ProviderOperationResult {
    ProviderOutcome outcome;
    ProviderWriteEffect effect;
    ProviderVerification verification;
    bool held_by_us;
    bool rollback_safe;
};

static inline const char *providerOutcomeName(ProviderOutcome outcome)
{
    switch (outcome) {
    case ProviderOutcome::Completed: return "completed";
    case ProviderOutcome::NoChange: return "no-change";
    case ProviderOutcome::NotApplied: return "not-applied";
    case ProviderOutcome::WriteUnknown: return "write-unknown";
    case ProviderOutcome::VerificationFailed: return "verification-failed";
    case ProviderOutcome::Conflict: return "conflict";
    case ProviderOutcome::TimingFailed: return "timing-failed";
    case ProviderOutcome::InvalidState: return "invalid-state";
    default: return "invalid";
    }
}

static inline const char *providerEffectName(ProviderWriteEffect effect)
{
    switch (effect) {
    case ProviderWriteEffect::None: return "none";
    case ProviderWriteEffect::Applied: return "applied";
    case ProviderWriteEffect::Unknown: return "unknown";
    default: return "invalid";
    }
}

static inline const char *providerVerificationName(ProviderVerification verification)
{
    switch (verification) {
    case ProviderVerification::NotRequired: return "not-required";
    case ProviderVerification::Verified: return "verified";
    case ProviderVerification::Failed: return "failed";
    case ProviderVerification::Conflict: return "conflict";
    case ProviderVerification::TimingFailed: return "timing-failed";
    default: return "invalid";
    }
}

static inline bool providerOperationCompleted(const ProviderOperationResult &r)
{
    return r.outcome == ProviderOutcome::Completed ||
           r.outcome == ProviderOutcome::NoChange;
}

static inline bool providerMayAffectResource(const ProviderOperationResult &r)
{
    return r.held_by_us || r.effect == ProviderWriteEffect::Applied ||
           r.effect == ProviderWriteEffect::Unknown;
}

static inline ProviderOperationResult providerCompleted(bool applied, bool held_by_us)
{
    ProviderOperationResult r = {};
    r.outcome = applied ? ProviderOutcome::Completed : ProviderOutcome::NoChange;
    r.effect = applied ? ProviderWriteEffect::Applied : ProviderWriteEffect::None;
    r.verification = ProviderVerification::Verified;
    r.held_by_us = held_by_us;
    r.rollback_safe = true;
    return r;
}

static inline ProviderOperationResult providerFailure(
    ProviderOutcome outcome, ProviderWriteEffect effect,
    ProviderVerification verification, bool held_by_us, bool rollback_safe)
{
    ProviderOperationResult r = {};
    r.outcome = outcome;
    r.effect = effect;
    r.verification = verification;
    r.held_by_us = held_by_us;
    r.rollback_safe = rollback_safe;
    return r;
}

}  // namespace cheeseburger_gpu_provider
