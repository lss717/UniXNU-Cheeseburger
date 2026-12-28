// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.16: compose the A2b.15 PM8005 pre-write decision with the actual
// A2b.13 SPMI write gate.  This header is pure policy/encoding code: it has no
// MMIO, SPMI, RPM or production callback and it never authorizes a write.
#pragma once

#include <stdint.h>

#include "CheeseburgerGpuA2B15Core.h"
#include "CheeseburgerPmic8005SpmiWriteCore.h"

namespace cheeseburger_gpu_a2b16 {

using cheeseburger_gpu_a2b15::A2b15PrewriteDecision;
using cheeseburger_gpu_a2b15::A2b15PrewriteInputs;
using cheeseburger_gpu_a2b15::evaluateA2b15Prewrite;
using cheeseburger_gpu_a2b15::kPrewriteBlockerNone;
using cheeseburger_pmic8005_spmi::Pm8005SpmiAssessment;
using cheeseburger_pmic8005_spmi::Pm8005SpmiBlocker;
using cheeseburger_pmic8005_spmi::Pm8005SpmiEmitFn;
using cheeseburger_pmic8005_spmi::Pm8005SpmiOwnerGate;
using cheeseburger_pmic8005_spmi::Pm8005SpmiWriteResult;
using cheeseburger_pmic8005_spmi::assessPm8005SpmiGate;
using cheeseburger_pmic8005_spmi::spmiBlockerName;
using cheeseburger_pmic8005_spmi::writePm8005S1VoltagePair;
using cheeseburger_pmic::SpmiLane;

// The first three members come from the same A2b.15 input record.  The final
// two are call-site transaction facts: holding/reusing the PmicButtons lock
// and a dedicated observer lane is not inferred from an earlier snapshot.
struct A2b16Inputs {
    A2b15PrewriteInputs prewrite;
    bool transaction_shared_lock_held;
    bool transaction_dedicated_observer_lane_owned;
};

struct A2b16Decision {
    A2b15PrewriteDecision a2b15;
    Pm8005SpmiOwnerGate spmi_gate;
    Pm8005SpmiAssessment spmi_gate_assessment;

    // PM8005 S1 is an SPMI qcom,qpnp-regulator resource.  Its hardware access
    // path does not require an RPM vote.  The current A2b.13 write contract
    // deliberately adds RPM single-transport ownership and W1 exclusion as a
    // safety/interlock requirement; that is an implementation constraint, not
    // evidence that S1 itself has an RPM hardware dependency.
    bool s1_hardware_requires_rpm_owner;
    bool s1_current_impl_requires_rpm_owner;

    uint32_t s1_prewrite_non_rpm_blocker_mask;
    const char *s1_prewrite_non_rpm_first_blocker;
    bool s1_prewrite_non_rpm_ready;

    bool s1_current_impl_spmi_gate_ready;
    const char *s1_current_impl_spmi_gate_first_blocker;

    // True only for an explicitly injected host callback gate, never a
    // production write permit.  The A2b.13 gate still has to pass in full.
    bool s1_injected_emit_gate_ready;
    const char *s1_combined_first_blocker;
    bool authorizes_write;
    bool runtime_write_permit;
};

static inline A2b16Decision evaluateA2b16S1Gate(const A2b16Inputs &inputs)
{
    A2b16Decision out = {};
    out.a2b15 = evaluateA2b15Prewrite(inputs.prewrite);

    Pm8005SpmiOwnerGate gate = {};
    gate.shared_spmi_owner_ready =
        inputs.prewrite.pmic_buttons_shared_owner_ready &&
        out.a2b15.local_owner_verified;
    gate.shared_lock_held =
        inputs.transaction_shared_lock_held &&
        inputs.prewrite.pmic_buttons_shared_owner_ready;
    gate.dedicated_observer_lane_owned =
        inputs.transaction_dedicated_observer_lane_owned &&
        out.a2b15.shared_lock_lane_ready;
    gate.unique_ppid_514_ee0_mapping = out.a2b15.local_owner_verified;
    gate.write_owner_ee0 =
        out.a2b15.owner.write_owner_known &&
        out.a2b15.owner.write_owner == 0U;
    gate.mapped_apid = out.a2b15.local_owner_verified
        ? inputs.prewrite.observed.map_apid : 0xffffffffU;
    gate.rpm_owner = inputs.prewrite.rpm_owner;
    out.spmi_gate = gate;
    out.spmi_gate_assessment = assessPm8005SpmiGate(gate);

    out.s1_hardware_requires_rpm_owner = false;
    out.s1_current_impl_requires_rpm_owner = true;
    out.s1_prewrite_non_rpm_blocker_mask = out.a2b15.s1_blocker_mask;
    out.s1_prewrite_non_rpm_first_blocker = out.a2b15.s1_first_blocker;
    out.s1_prewrite_non_rpm_ready = out.a2b15.s1_preconditions_met;
    out.s1_current_impl_spmi_gate_ready =
        out.spmi_gate_assessment.first_blocker == Pm8005SpmiBlocker::None;
    out.s1_current_impl_spmi_gate_first_blocker =
        spmiBlockerName(out.spmi_gate_assessment.first_blocker);
    out.s1_injected_emit_gate_ready =
        out.s1_prewrite_non_rpm_ready && out.s1_current_impl_spmi_gate_ready;

    if (!out.s1_prewrite_non_rpm_ready)
        out.s1_combined_first_blocker = out.s1_prewrite_non_rpm_first_blocker;
    else if (!out.s1_current_impl_spmi_gate_ready)
        out.s1_combined_first_blocker = out.s1_current_impl_spmi_gate_first_blocker;
    else
        out.s1_combined_first_blocker = "none";

    out.authorizes_write = false;
    out.runtime_write_permit = false;
    return out;
}

// Test-only composition path: an injected callback can reach the A2b.13 core
// only after the A2b.15 non-RPM prewrite gate is already satisfied.  If that
// gate is blocked, neither the lane nor the callback is touched.  When it is
// satisfied, the unmodified A2b.13 gate still enforces owner/lock/lane/RPM/W1.
struct A2b16InjectedEmitResult {
    A2b16Decision decision;
    bool prewrite_blocked_before_spmi;
    bool spmi_gate_invoked;
    Pm8005SpmiWriteResult spmi;
};

static inline A2b16InjectedEmitResult attemptA2b16InjectedEmit(
    const A2b16Inputs &inputs, SpmiLane *lane, uint8_t lsb, uint8_t msb,
    Pm8005SpmiEmitFn emit, void *context)
{
    A2b16InjectedEmitResult out = {};
    out.decision = evaluateA2b16S1Gate(inputs);
    if (!out.decision.s1_prewrite_non_rpm_ready) {
        out.prewrite_blocked_before_spmi = true;
        return out;
    }
    out.spmi_gate_invoked = true;
    out.spmi = writePm8005S1VoltagePair(
        out.decision.spmi_gate, lane, lsb, msb, emit, context);
    return out;
}

}  // namespace cheeseburger_gpu_a2b16
