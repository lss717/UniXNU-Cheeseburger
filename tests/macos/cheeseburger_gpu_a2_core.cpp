// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2Core.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace cheeseburger_gpu_a2;

static CxGdscObservation cxRaw(uint32_t base, uint32_t hw_ctrl)
{
    return CxGdscObservation{base, hw_ctrl};
}

static Dependencies deps(ClockState ahb = ClockState::On,
                         ClockState bimc = ClockState::On,
                         ClockState gpu_bimc = ClockState::On,
                         ClockState cxo = ClockState::On)
{
    return Dependencies{ahb, bimc, gpu_bimc, cxo};
}

int main()
{
    // A2a is default-off, explicit-only, and never coexists with A1 or w1.
    assert(gpuA2aGate(false, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(gpuA2aGate(true, 0U, false, 0U, false, 0U) == GateDecision::Disabled);
    assert(gpuA2aGate(true, 1U, false, 0U, false, 0U) == GateDecision::Enabled);
    assert(gpuA2aGate(true, 1U, true, 0U, false, 0U) == GateDecision::Enabled);
    assert(gpuA2aGate(true, 1U, true, 1U, false, 0U) == GateDecision::ConflictW1);
    assert(gpuA2aGate(true, 1U, false, 0U, true, 1U) == GateDecision::ConflictA1);
    assert(gpuA2aGate(true, 1U, false, 0U, true, 0U) == GateDecision::Enabled);

    OnceGate once = {false};
    assert(once.tryEnter());
    assert(!once.tryEnter());

    // The pinned plan must include both CX register names and the PVT1 timeout.
    assert(pinnedA2aResourcePlanValid(kPinnedA2aResourcePlan));
    assert(kGdsTimeoutPolls == 500U);
    assert(kEnableMaxPolls == 1000U);
    assert(kEnablePollDelayUs == 1U);
    assert(kDisableSettleUs == 100U);
    A2aResourcePlan bad = kPinnedA2aResourcePlan;
    bad.cx_gdsc_hw_ctrl = kGpuccBase;
    assert(!pinnedA2aResourcePlanValid(bad));
    bad = kPinnedA2aResourcePlan;
    bad.no_status_check_on_disable = false;
    assert(!pinnedA2aResourcePlanValid(bad));
    bad = kPinnedA2aResourcePlan;
    bad.gpucc_cx_hw_ctrl_offset = bad.gpucc_bytes;
    assert(!pinnedA2aResourcePlanValid(bad));

    // Branch clock and core-bus decoders are independent.
    assert(branchClockState(0x00000001U) == ClockState::On);
    assert(branchClockState(0x20000001U) == ClockState::On);
    assert(branchClockState(0x80000000U) == ClockState::Off);
    assert(branchClockState(0xffffffffU) == ClockState::Unknown);
    assert(coreBusState(ClockState::On, ClockState::On) == CoreBusState::Ready);
    assert(coreBusState(ClockState::Off, ClockState::On) == CoreBusState::Incomplete);
    assert(coreBusState(ClockState::Unknown, ClockState::On) == CoreBusState::Unknown);

    // PVT1 CX register fields: PWR_ON=bit31, HW_CONTROL=bit1,
    // SW_COLLAPSE=bit0, and the hw_ctrl feedback value is decoded separately.
    CxGdscBits bits = decodeCxGdsc(cxRaw(0x00222001U, 0x00000000U));
    assert(bits.sw_collapse == 1U && bits.hw_control == 0U &&
           bits.sw_override == 0U && bits.pwr_on == 0U &&
           bits.hw_feedback_pwr_on == 0U && !bits.invalid_sentinel);
    assert(classifyCxState(cxRaw(0x00222001U, 0x00000000U)) == CxState::OffCollapsed);
    assert(classifyCxState(cxRaw(0x80222000U, 0x80000000U)) == CxState::On);
    assert(classifyCxState(cxRaw(0x80222001U, 0x80000000U)) ==
           CxState::ExternalOrPending);
    assert(classifyCxState(cxRaw(0x00222003U, 0x00000000U)) == CxState::HwControl);
    assert(classifyCxState(cxRaw(0x00222001U, 0x80000000U)) ==
           CxState::FeedbackConflict);
    assert(classifyCxState(cxRaw(0x00222000U, 0x00000000U)) == CxState::Unknown);
    assert(classifyCxState(cxRaw(0x00222005U, 0x00000000U)) == CxState::Unknown);
    assert(classifyCxState(cxRaw(0xffffffffU, 0xffffffffU)) == CxState::Unknown);

    // Every future operation is an exact single-bit change.
    assert(cxEnableWriteValue(0x00222001U) == 0x00222000U);
    assert(cxDisableWriteValue(0x00222000U) == 0x00222001U);

    // The current contract is deliberately unqualified.  Even with an ideal
    // snapshot it cannot reach a write, while the dependency reasons remain
    // individually visible in the plan.
    const CxGdscObservation off = cxRaw(0x00222001U, 0x00000000U);
    CxPlan plan = evaluateCxPlan(deps(), off, kCurrentWriteContract);
    assert(!plan.write_allowed && plan.owner == EvidenceState::Unproven &&
           plan.upstream == EvidenceState::Unproven &&
           plan.rollback == EvidenceState::Unproven &&
           !plan.write_path_enabled);
    assert(std::strcmp(evidenceStateName(plan.owner), "unproven") == 0);
    assert(std::strcmp(plan.reason, "write-contract-unqualified") == 0);

    const WriteContract qualified = {EvidenceState::Proven, EvidenceState::Proven,
                                     EvidenceState::Proven, true};
    plan = evaluateCxPlan(deps(), off, qualified);
    assert(plan.write_allowed && plan.core_bus_ok &&
           plan.owner == EvidenceState::Proven &&
           plan.upstream == EvidenceState::Proven &&
           plan.rollback == EvidenceState::Proven && plan.write_path_enabled);
    assert(std::strcmp(plan.reason, "write-ready") == 0);
    assert(std::strcmp(evidenceStateName(EvidenceState::Proven), "proven") == 0);
    assert(std::strcmp(evidenceStateName(EvidenceState::Unknown), "unknown") == 0);

    // Four admission questions stay independent.  "core_access" is always
    // blocked in this branch because no KGSL/SMMU/PAS/firmware evidence
    // exists; the other three follow the register observations only.
    {
        Admissions adm = evaluateAdmissions(deps(), plan);
        assert(adm.gpucc_access == Admission::Granted);
        assert(adm.bimc_bus == Admission::Granted);
        assert(adm.cx_operation == Admission::Granted);
        assert(adm.core_access == Admission::Blocked);
        assert(std::strcmp(admissionName(adm.core_access), "blocked") == 0);

        adm = evaluateAdmissions(deps(ClockState::Unknown, ClockState::On,
                                      ClockState::On, ClockState::On), plan);
        assert(adm.gpucc_access == Admission::Unknown);

        const Dependencies bus_off = deps(ClockState::On, ClockState::Off,
                                          ClockState::On, ClockState::On);
        adm = evaluateAdmissions(bus_off, evaluateCxPlan(bus_off, off, qualified));
        assert(adm.bimc_bus == Admission::Blocked);

        adm = evaluateAdmissions(deps(), evaluateCxPlan(deps(), off, kCurrentWriteContract));
        assert(adm.gpucc_access == Admission::Granted);
        assert(adm.bimc_bus == Admission::Granted);
        assert(adm.cx_operation == Admission::Blocked);
        assert(adm.core_access == Admission::Blocked);
    }

    // Each dependency is a separate fail-closed reason.
    plan = evaluateCxPlan(deps(ClockState::On, ClockState::Off,
                               ClockState::On, ClockState::On), off, qualified);
    assert(!plan.write_allowed && !plan.core_bus_ok);
    assert(std::strcmp(plan.reason, "core-bus-incomplete") == 0);
    plan = evaluateCxPlan(deps(ClockState::Off, ClockState::On,
                               ClockState::On, ClockState::On), off, qualified);
    assert(!plan.write_allowed);
    assert(std::strcmp(plan.reason, "gpucc-access-off") == 0);
    plan = evaluateCxPlan(deps(ClockState::On, ClockState::On,
                               ClockState::On, ClockState::Unknown), off, qualified);
    assert(std::strcmp(plan.reason, "cxo-unknown") == 0);
    plan = evaluateCxPlan(deps(), cxRaw(0x80222001U, 0x80000000U), qualified);
    assert(std::strcmp(plan.reason, "cx-external-or-pending") == 0);
    plan = evaluateCxPlan(deps(), cxRaw(0x80222000U, 0x80000000U), qualified);
    assert(std::strcmp(plan.reason, "cx-already-on") == 0);
    plan = evaluateCxPlan(deps(), cxRaw(0x00222003U, 0x00000000U), qualified);
    assert(std::strcmp(plan.reason, "cx-hw-control") == 0);
    plan = evaluateCxPlan(deps(), cxRaw(0x00222001U, 0x80000000U), qualified);
    assert(std::strcmp(plan.reason, "cx-feedback-conflict") == 0);
    plan = evaluateCxPlan(deps(), cxRaw(0x00222000U, 0x00000000U), qualified);
    assert(std::strcmp(plan.reason, "cx-state-unknown") == 0);
    plan = evaluateCxPlan(deps(), off,
                          WriteContract{EvidenceState::Unproven, EvidenceState::Proven,
                                        EvidenceState::Proven, true});
    assert(std::strcmp(plan.reason, "write-contract-unqualified") == 0);
    plan = evaluateCxPlan(deps(), off,
                          WriteContract{EvidenceState::Proven, EvidenceState::Proven,
                                        EvidenceState::Proven, false});
    assert(std::strcmp(plan.reason, "write-path-disabled") == 0);

    // Fully simulated successful sequence: enable write, bounded feedback
    // poll, one disable write, settle, then observed restored-off.
    plan = evaluateCxPlan(deps(), off, qualified);
    CxMachine machine = {};
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    assert(machine.phase == CxMachinePhase::EnableWrite && machine.writes == 0U);
    assert(cxMachineEnableWritten(machine) == CxMachineAction::PollEnable);
    assert(machine.writes == 1U && machine.own_vote);
    assert(cxMachineEnablePolled(machine, cxRaw(0x00222000U, 0x00000000U)) ==
           CxMachineAction::PollEnable);
    assert(cxMachineEnablePolled(machine, cxRaw(0x80222000U, 0x80000000U)) ==
           CxMachineAction::CheckBeforeDisable);
    assert(cxMachineDisableChecked(machine, cxRaw(0x80222000U, 0x80000000U)) ==
           CxMachineAction::WriteDisable);
    assert(cxMachineDisableWritten(machine) == CxMachineAction::ReadAfterDisable);
    assert(machine.writes == 2U && !machine.own_vote && machine.recovery_attempted);
    assert(cxMachineDisableObserved(machine, off) == CxMachineAction::None);
    assert(machine.phase == CxMachinePhase::Done);
    assert(std::strcmp(machineFirstError(machine), "none") == 0);
    assert(std::strcmp(machine.recovery, "restored-off") == 0);

    // Enable poll timeout must still issue the inverse disable write and report
    // the bounded timeout as first_error.
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    assert(cxMachineEnableWritten(machine) == CxMachineAction::PollEnable);
    CxMachineAction action = CxMachineAction::PollEnable;
    for (unsigned i = 0; i < kEnableMaxPolls; ++i) {
        action = cxMachineEnablePolled(machine, cxRaw(0x00222000U, 0x00000000U));
        if (i + 1U < kEnableMaxPolls) {
            assert(action == CxMachineAction::PollEnable);
        } else {
            assert(action == CxMachineAction::CheckBeforeDisable);
        }
    }
    assert(machine.enable_polls == kEnableMaxPolls);
    assert(std::strcmp(machineFirstError(machine), "enable-timeout") == 0);
    assert(cxMachineDisableChecked(machine, cxRaw(0x00222000U, 0x00000000U)) ==
           CxMachineAction::WriteDisable);
    assert(cxMachineDisableWritten(machine) == CxMachineAction::ReadAfterDisable);
    assert(cxMachineDisableObserved(machine, off) == CxMachineAction::None);
    assert(machine.writes == 2U);
    assert(std::strcmp(machineFirstError(machine), "enable-timeout") == 0);
    assert(std::strcmp(machine.recovery, "restored-off") == 0);

    // A shared-domain external vote can keep the rail on after our vote is
    // cleared.  Report vote-released-still-on, never claim power-off.
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    (void)cxMachineEnableWritten(machine);
    (void)cxMachineEnablePolled(machine, cxRaw(0x80222000U, 0x80000000U));
    (void)cxMachineDisableChecked(machine, cxRaw(0x80222000U, 0x80000000U));
    (void)cxMachineDisableWritten(machine);
    assert(cxMachineDisableObserved(machine, cxRaw(0x80222001U, 0x80000000U)) ==
           CxMachineAction::None);
    assert(machine.writes == 2U);
    assert(!machine.own_vote);
    assert(std::strcmp(machine.recovery, "vote-released-still-on") == 0);

    // Hardware-control race after our enable write: do not write disable while
    // HW_CONTROL is set; stop and report blocked rollback.
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    (void)cxMachineEnableWritten(machine);
    assert(cxMachineEnablePolled(machine, cxRaw(0x00222003U, 0x00000000U)) ==
           CxMachineAction::None);
    assert(machine.writes == 1U);
    assert(std::strcmp(machineFirstError(machine), "hw-control-raced") == 0);
    assert(std::strcmp(machine.recovery, "blocked-hw-control") == 0);

    // Feedback conflict while enabling is first_error, then rollback proceeds.
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    (void)cxMachineEnableWritten(machine);
    assert(cxMachineEnablePolled(machine, cxRaw(0x80222000U, 0x00000000U)) ==
           CxMachineAction::CheckBeforeDisable);
    assert(std::strcmp(machineFirstError(machine), "enable-feedback-conflict") == 0);
    assert(cxMachineDisableChecked(machine, cxRaw(0x80222000U, 0x00000000U)) ==
           CxMachineAction::WriteDisable);
    (void)cxMachineDisableWritten(machine);
    assert(cxMachineDisableObserved(machine, off) == CxMachineAction::None);
    assert(std::strcmp(machineFirstError(machine), "enable-feedback-conflict") == 0);
    assert(std::strcmp(machine.recovery, "restored-off") == 0);

    // If hardware control arrives before the restore write, Linux gdsc_disable
    // would return -EBUSY.  The model likewise issues no second write.
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    (void)cxMachineEnableWritten(machine);
    (void)cxMachineEnablePolled(machine, cxRaw(0x80222000U, 0x80000000U));
    assert(cxMachineDisableChecked(machine, cxRaw(0x80222002U, 0x80000000U)) ==
           CxMachineAction::None);
    assert(machine.writes == 1U);
    assert(std::strcmp(machineFirstError(machine), "hw-control-before-restore") == 0);
    assert(std::strcmp(machine.recovery, "blocked-hw-control") == 0);

    // A written collapse bit that does not stick is reported, not retried.
    assert(cxMachineBegin(machine, plan) == CxMachineAction::WriteEnable);
    (void)cxMachineEnableWritten(machine);
    (void)cxMachineEnablePolled(machine, cxRaw(0x80222000U, 0x80000000U));
    (void)cxMachineDisableChecked(machine, cxRaw(0x80222000U, 0x80000000U));
    (void)cxMachineDisableWritten(machine);
    assert(cxMachineDisableObserved(machine, cxRaw(0x00222000U, 0x00000000U)) ==
           CxMachineAction::None);
    assert(std::strcmp(machineFirstError(machine), "disable-write-not-stuck") == 0);
    assert(std::strcmp(machine.recovery, "write-not-stuck") == 0);

    std::puts("PASS: cheeseburger GPU-A2a core regressions");
    return 0;
}
