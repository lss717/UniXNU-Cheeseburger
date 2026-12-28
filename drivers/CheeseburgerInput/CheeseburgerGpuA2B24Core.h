// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.24: default-off, isolated production-handshake diagnostic gate.
// This is a pure policy header: it maps no registers and has no MMIO path.
// The runtime caller must additionally supply global unique-access evidence;
// until that exists this gate is expected to stop at GlobalAccessUnproven.
#pragma once

#include <stdint.h>

namespace cheeseburger_gpu_a2b24 {

enum class GateDecision : uint8_t {
    Disabled = 0,
    Run,
    InvalidValue,
    W1Missing,
    W1NonZero,
    ProbeConflict,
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
    bool global_access_proven;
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
    if (!inputs.global_access_proven)
        return {GateDecision::GlobalAccessUnproven, true};
    return {GateDecision::Run, true};
}

}  // namespace cheeseburger_gpu_a2b24
