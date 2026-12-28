// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure host/kernel decisions for the GPU-A2a CX-GDSC boundary audit.
//
// A2a is deliberately zero-write in this tree.  This header models the exact
// CX GDSC register contract and a bounded, reversible future sequence so the
// decision logic can be host-tested without exposing an MMIO write path.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cheeseburger_gpu_a2 {

constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint64_t kGpuccBase = 0x05065000ULL;
constexpr uint32_t kGpuccBytes = 0x00009000U;
constexpr uint64_t kGpuCxGdscBase = 0x05066004ULL;
constexpr uint64_t kGpuCxGdscHwCtrl = 0x05066008ULL;

constexpr uint32_t kGccBimcGfxOffset = 0x00046040U;
constexpr uint32_t kGccGpuCfgAhbOffset = 0x00071004U;
constexpr uint32_t kGccGpuBimcGfxOffset = 0x00071010U;
constexpr uint32_t kGpuccCxoCbcrOffset = 0x00001020U;
constexpr uint32_t kGpuccCxGdscOffset = 0x00001004U;
constexpr uint32_t kGpuccCxHwCtrlOffset = 0x00001008U;

constexpr uint32_t kGccReadCount = 3U;
constexpr uint32_t kGpuccReadCount = 3U;
constexpr uint32_t kTotalReadCount = kGccReadCount + kGpuccReadCount;

// PVT1 /soc/qcom,gdsc@5066004: qcom,gds-timeout = <500> and
// qcom,no-status-check-on-disable.  The Linux driver uses the timeout as a
// loop count with 1 us between reads and retries one full pass when
// hw_ctrl_addr exists.  Disable skips the status poll and delays 100 us.
constexpr uint32_t kGdsTimeoutPolls = 500U;
constexpr uint32_t kEnableMaxPolls = 2U * kGdsTimeoutPolls;
constexpr uint32_t kEnablePollDelayUs = 1U;
constexpr uint32_t kDisableSettleUs = 100U;

constexpr uint32_t kSwCollapseMask = 1U << 0U;
constexpr uint32_t kHwControlMask = 1U << 1U;
constexpr uint32_t kSwOverrideMask = 1U << 2U;
constexpr uint32_t kPwrOnMask = 1U << 31U;

struct A2aResourcePlan {
    uint64_t gcc_base;
    uint32_t gcc_bytes;
    uint64_t gpucc_base;
    uint32_t gpucc_bytes;
    uint64_t cx_gdsc_base;
    uint64_t cx_gdsc_hw_ctrl;
    uint32_t gcc_bimc_gfx_offset;
    uint32_t gcc_gpu_cfg_ahb_offset;
    uint32_t gcc_gpu_bimc_gfx_offset;
    uint32_t gpucc_cxo_cbcr_offset;
    uint32_t gpucc_cx_gdsc_offset;
    uint32_t gpucc_cx_hw_ctrl_offset;
    uint32_t gds_timeout_polls;
    uint32_t disable_settle_us;
    bool no_status_check_on_disable;
    bool high_bank_bit_15;
    uint32_t initial_pwrlevel_6;
};

constexpr A2aResourcePlan kPinnedA2aResourcePlan = {
    kGccBase,
    kGccBytes,
    kGpuccBase,
    kGpuccBytes,
    kGpuCxGdscBase,
    kGpuCxGdscHwCtrl,
    kGccBimcGfxOffset,
    kGccGpuCfgAhbOffset,
    kGccGpuBimcGfxOffset,
    kGpuccCxoCbcrOffset,
    kGpuccCxGdscOffset,
    kGpuccCxHwCtrlOffset,
    kGdsTimeoutPolls,
    kDisableSettleUs,
    true,
    true,
    6U,
};

static inline bool rangeFits(uint64_t base, uint64_t bytes, uint64_t outer_base,
                             uint64_t outer_bytes)
{
    return bytes != 0U && outer_bytes != 0U && base >= outer_base &&
           base - outer_base <= outer_bytes &&
           bytes <= outer_bytes - (base - outer_base);
}

static inline bool pinnedA2aResourcePlanValid(const A2aResourcePlan &p)
{
    if (p.gcc_base != kGccBase || p.gcc_bytes != kGccBytes ||
        p.gpucc_base != kGpuccBase || p.gpucc_bytes != kGpuccBytes ||
        p.cx_gdsc_base != kGpuCxGdscBase || p.cx_gdsc_hw_ctrl != kGpuCxGdscHwCtrl ||
        p.gcc_bimc_gfx_offset != kGccBimcGfxOffset ||
        p.gcc_gpu_cfg_ahb_offset != kGccGpuCfgAhbOffset ||
        p.gcc_gpu_bimc_gfx_offset != kGccGpuBimcGfxOffset ||
        p.gpucc_cxo_cbcr_offset != kGpuccCxoCbcrOffset ||
        p.gpucc_cx_gdsc_offset != kGpuccCxGdscOffset ||
        p.gpucc_cx_hw_ctrl_offset != kGpuccCxHwCtrlOffset ||
        p.gds_timeout_polls != kGdsTimeoutPolls ||
        p.disable_settle_us != kDisableSettleUs ||
        !p.no_status_check_on_disable || !p.high_bank_bit_15 ||
        p.initial_pwrlevel_6 != 6U) {
        return false;
    }
    if (p.gcc_bimc_gfx_offset + 4U > p.gcc_bytes ||
        p.gcc_gpu_cfg_ahb_offset + 4U > p.gcc_bytes ||
        p.gcc_gpu_bimc_gfx_offset + 4U > p.gcc_bytes ||
        p.gpucc_cxo_cbcr_offset + 4U > p.gpucc_bytes ||
        p.gpucc_cx_gdsc_offset + 4U > p.gpucc_bytes ||
        p.gpucc_cx_hw_ctrl_offset + 4U > p.gpucc_bytes) {
        return false;
    }
    return rangeFits(p.cx_gdsc_base, 4U, p.gpucc_base, p.gpucc_bytes) &&
           rangeFits(p.cx_gdsc_hw_ctrl, 4U, p.gpucc_base, p.gpucc_bytes);
}

struct OnceGate {
    bool entered;

    bool tryEnter()
    {
        if (entered) return false;
        entered = true;
        return true;
    }
};

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled = 1,
    ConflictW1 = 2,
    ConflictA1 = 3,
};

static inline GateDecision gpuA2aGate(bool requested_parsed, uint32_t requested_value,
                                      bool w1_parsed, uint32_t w1_value,
                                      bool a1_parsed, uint32_t a1_value)
{
    if (!requested_parsed || requested_value != 1U) return GateDecision::Disabled;
    // Any active w1 diagnostic is a conflict, even if it has not opened its
    // RPM channel yet.  A w1=0 explicitly leaves the diagnostic disabled.
    if (w1_parsed && w1_value != 0U) return GateDecision::ConflictW1;
    // A1 is allowed to be selected alone; both probes must never run together.
    if (a1_parsed && a1_value == 1U) return GateDecision::ConflictA1;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::Disabled: return "disabled";
    default: return "enabled";
    }
}

enum class LogPolicyState : uint8_t {
    Absent = 0,
    Disabled = 1,
    Invalid = 2,
    Enabled = 3,
};

struct LogPolicy {
    LogPolicyState state;
    uint32_t debug_value;
    uint32_t sinks_value;
    uint32_t serial_value;
};

static inline uint32_t readLe32(const uint8_t *bytes)
{
    return static_cast<uint32_t>(bytes[0]) |
           (static_cast<uint32_t>(bytes[1]) << 8U) |
           (static_cast<uint32_t>(bytes[2]) << 16U) |
           (static_cast<uint32_t>(bytes[3]) << 24U);
}

static inline LogPolicy parseExactDebugLogPolicy(
    bool node_present, const uint8_t *debug_bytes, size_t debug_length,
    const uint8_t *sinks_bytes, size_t sinks_length,
    const uint8_t *serial_bytes, size_t serial_length)
{
    LogPolicy result = {node_present ? LogPolicyState::Disabled : LogPolicyState::Absent, 0U, 0U, 0U};
    if (!node_present) return result;
    if (debug_bytes == nullptr || sinks_bytes == nullptr || serial_bytes == nullptr ||
        debug_length != 4U || sinks_length != 4U || serial_length != 4U) {
        result.state = LogPolicyState::Invalid;
        return result;
    }
    result.debug_value = readLe32(debug_bytes);
    result.sinks_value = readLe32(sinks_bytes);
    result.serial_value = readLe32(serial_bytes);
    if ((result.debug_value & ~1U) != 0U || (result.sinks_value & ~2U) != 0U ||
        (result.serial_value & ~1U) != 0U) {
        result.state = LogPolicyState::Invalid;
        return result;
    }
    result.state = (result.debug_value == 1U && result.serial_value == 1U &&
                    result.sinks_value == 2U)
                       ? LogPolicyState::Enabled
                       : LogPolicyState::Disabled;
    return result;
}

static inline const char *logPolicyReason(LogPolicyState state)
{
    switch (state) {
    case LogPolicyState::Absent: return "log-policy-absent";
    case LogPolicyState::Invalid: return "log-policy-invalid";
    case LogPolicyState::Disabled: return "log-policy-disabled";
    case LogPolicyState::Enabled: return "log-policy-enabled";
    default: return "log-policy-invalid";
    }
}

static inline bool cStringBytesEqual(const uint8_t *data, size_t length,
                                     const char *expected)
{
    if (data == nullptr || expected == nullptr) return false;
    const size_t expected_length = strlen(expected);
    if (length == expected_length) return memcmp(data, expected, expected_length) == 0;
    return length == expected_length + 1U &&
           memcmp(data, expected, expected_length) == 0 &&
           data[expected_length] == 0U;
}

static inline bool nulStringListHas(const uint8_t *data, size_t length,
                                    const char *expected)
{
    if (data == nullptr || expected == nullptr || length == 0U) return false;
    const size_t expected_length = strlen(expected);
    size_t start = 0U;
    while (start < length) {
        size_t end = start;
        while (end < length && data[end] != 0U) ++end;
        if (end == length) return false;
        if (end - start == expected_length &&
            memcmp(data + start, expected, expected_length) == 0) {
            return true;
        }
        start = end + 1U;
    }
    return false;
}

static inline bool boardIdentityMatches(const uint8_t *board_id, size_t board_id_length,
                                        const uint8_t *compatible, size_t compatible_length)
{
    return cStringBytesEqual(board_id, board_id_length, "oneplus,cheeseburger") &&
           nulStringListHas(compatible, compatible_length, "oneplus,cheeseburger") &&
           nulStringListHas(compatible, compatible_length, "qcom,msm8998");
}

enum class ClockState : uint8_t {
    Off = 0,
    On = 1,
    Unknown = 2,
};

static inline const char *clockStateName(ClockState state)
{
    switch (state) {
    case ClockState::Off: return "off";
    case ClockState::On: return "on";
    default: return "unknown";
    }
}

static inline ClockState branchClockState(uint32_t raw)
{
    if (raw == 0xffffffffU) return ClockState::Unknown;
    const uint32_t status = (raw >> 28U) & 0xfU;
    if ((raw & 1U) != 0U && (status == 0U || status == 2U)) return ClockState::On;
    if ((raw & 1U) == 0U || status == 8U) return ClockState::Off;
    return ClockState::Unknown;
}

enum class CoreBusState : uint8_t {
    Ready = 0,
    Incomplete = 1,
    Unknown = 2,
};

static inline CoreBusState coreBusState(ClockState bimc_gfx, ClockState gpu_bimc_gfx)
{
    if (bimc_gfx == ClockState::On && gpu_bimc_gfx == ClockState::On) {
        return CoreBusState::Ready;
    }
    if (bimc_gfx == ClockState::Off || gpu_bimc_gfx == ClockState::Off) {
        return CoreBusState::Incomplete;
    }
    return CoreBusState::Unknown;
}

static inline const char *coreBusStateName(CoreBusState state)
{
    switch (state) {
    case CoreBusState::Ready: return "ready";
    case CoreBusState::Incomplete: return "incomplete";
    default: return "unknown";
    }
}

struct CxGdscObservation {
    uint32_t base_raw;
    uint32_t hw_ctrl_raw;
};

struct CxGdscBits {
    uint32_t sw_collapse;
    uint32_t hw_control;
    uint32_t sw_override;
    uint32_t pwr_on;
    uint32_t hw_feedback_pwr_on;
    bool invalid_sentinel;
};

static inline CxGdscBits decodeCxGdsc(const CxGdscObservation &raw)
{
    CxGdscBits bits = {};
    bits.sw_collapse = (raw.base_raw & kSwCollapseMask) != 0U ? 1U : 0U;
    bits.hw_control = (raw.base_raw & kHwControlMask) != 0U ? 1U : 0U;
    bits.sw_override = (raw.base_raw & kSwOverrideMask) != 0U ? 1U : 0U;
    bits.pwr_on = (raw.base_raw & kPwrOnMask) != 0U ? 1U : 0U;
    bits.hw_feedback_pwr_on = (raw.hw_ctrl_raw & kPwrOnMask) != 0U ? 1U : 0U;
    bits.invalid_sentinel = raw.base_raw == 0xffffffffU || raw.hw_ctrl_raw == 0xffffffffU;
    return bits;
}

enum class CxState : uint8_t {
    OffCollapsed = 0,
    On = 1,
    ExternalOrPending = 2,
    HwControl = 3,
    FeedbackConflict = 4,
    Unknown = 5,
};

static inline CxState classifyCxState(const CxGdscObservation &raw)
{
    const CxGdscBits bits = decodeCxGdsc(raw);
    if (bits.invalid_sentinel) return CxState::Unknown;
    if (bits.hw_control != 0U) return CxState::HwControl;
    if (bits.pwr_on != bits.hw_feedback_pwr_on) return CxState::FeedbackConflict;
    if (bits.sw_collapse != 0U && bits.pwr_on != 0U) return CxState::ExternalOrPending;
    if (bits.sw_collapse == 0U && bits.pwr_on != 0U && bits.sw_override == 0U) {
        return CxState::On;
    }
    if (bits.sw_collapse != 0U && bits.pwr_on == 0U && bits.sw_override == 0U) {
        return CxState::OffCollapsed;
    }
    return CxState::Unknown;
}

static inline const char *cxStateName(CxState state)
{
    switch (state) {
    case CxState::OffCollapsed: return "off-collapsed";
    case CxState::On: return "on";
    case CxState::ExternalOrPending: return "external-or-pending";
    case CxState::HwControl: return "hw-control";
    case CxState::FeedbackConflict: return "feedback-conflict";
    default: return "unknown";
    }
}

static inline const char *cxHolderName(CxState state)
{
    switch (state) {
    case CxState::OffCollapsed: return "none";
    case CxState::On: return "existing-on";
    case CxState::ExternalOrPending: return "external-or-pending";
    case CxState::HwControl: return "hardware-control";
    case CxState::FeedbackConflict: return "feedback-conflict";
    default: return "unknown";
    }
}

struct Dependencies {
    ClockState gpu_cfg_ahb;
    ClockState bimc_gfx;
    ClockState gpu_bimc_gfx;
    ClockState cxo;
};

// Evidence states describe what has been proven.  They are not measured
// register bits: "Unproven" is not a voltage reading and is not a claim that
// no other holder exists.
enum class EvidenceState : uint8_t {
    Unproven = 0,
    Proven = 1,
    Unknown = 2,
};

static inline const char *evidenceStateName(EvidenceState state)
{
    switch (state) {
    case EvidenceState::Proven: return "proven";
    case EvidenceState::Unknown: return "unknown";
    default: return "unproven";
    }
}

struct WriteContract {
    EvidenceState owner_exclusive;
    EvidenceState upstream_vdd_dig;
    EvidenceState rollback_verified;
    bool write_path_enabled;
};

// Current GPU branch has no regulator/GDSC owner, cannot verify the RPM-owned
// VDD_DIG rail, and cannot prove a shared-domain disable because PVT1 enables
// qcom,no-status-check-on-disable.  All three contract fields are unproven,
// not measured zero.  Keep the kernel path strictly zero-write.
constexpr WriteContract kCurrentWriteContract = {
    EvidenceState::Unproven,
    EvidenceState::Unproven,
    EvidenceState::Unproven,
    false,
};

struct CxPlan {
    bool write_allowed;
    EvidenceState owner;
    EvidenceState upstream;
    EvidenceState rollback;
    bool core_bus_ok;
    bool write_path_enabled;
    const char *reason;
    CoreBusState core_bus;
    CxState cx_state;
};

static inline CxPlan evaluateCxPlan(const Dependencies &deps,
                                    const CxGdscObservation &cx,
                                    const WriteContract &contract)
{
    CxPlan plan = {};
    plan.cx_state = classifyCxState(cx);
    plan.core_bus = coreBusState(deps.bimc_gfx, deps.gpu_bimc_gfx);
    plan.owner = contract.owner_exclusive;
    plan.upstream = contract.upstream_vdd_dig;
    plan.rollback = contract.rollback_verified;
    plan.core_bus_ok = plan.core_bus == CoreBusState::Ready;
    plan.write_path_enabled = contract.write_path_enabled;

    if (deps.gpu_cfg_ahb != ClockState::On) {
        plan.reason = deps.gpu_cfg_ahb == ClockState::Off
                          ? "gpucc-access-off" : "gpucc-access-unknown";
    } else if (deps.cxo != ClockState::On) {
        plan.reason = deps.cxo == ClockState::Off ? "cxo-off" : "cxo-unknown";
    } else if (plan.cx_state != CxState::OffCollapsed) {
        switch (plan.cx_state) {
        case CxState::HwControl: plan.reason = "cx-hw-control"; break;
        case CxState::FeedbackConflict: plan.reason = "cx-feedback-conflict"; break;
        case CxState::ExternalOrPending: plan.reason = "cx-external-or-pending"; break;
        case CxState::On: plan.reason = "cx-already-on"; break;
        default: plan.reason = "cx-state-unknown"; break;
        }
    } else if (!plan.core_bus_ok) {
        plan.reason = plan.core_bus == CoreBusState::Unknown
                          ? "core-bus-unknown" : "core-bus-incomplete";
    } else if (plan.owner != EvidenceState::Proven ||
               plan.upstream != EvidenceState::Proven ||
               plan.rollback != EvidenceState::Proven) {
        plan.reason = "write-contract-unqualified";
    } else if (!plan.write_path_enabled) {
        plan.reason = "write-path-disabled";
    } else {
        plan.write_allowed = true;
        plan.reason = "write-ready";
    }
    return plan;
}

enum class Admission : uint8_t {
    Granted = 0,
    Blocked = 1,
    Unknown = 2,
};

static inline const char *admissionName(Admission value)
{
    switch (value) {
    case Admission::Granted: return "granted";
    case Admission::Unknown: return "unknown";
    default: return "blocked";
    }
}

struct Admissions {
    Admission gpucc_access;
    Admission bimc_bus;
    Admission cx_operation;
    Admission core_access;
};

// Four independent admission questions for the A2a zero-write diagnostic:
//   * GPUCC register access needs GPU_CFG_AHB observed on;
//   * the GPU BImC path needs both BIMC_GFX and GPU_BIMC_GFX observed on;
//   * a CX operation additionally needs every CX gate and the full write
//     contract proven (EvidenceState::Proven);
//   * GPU core access has no KGSL/SMMU/PAS/firmware evidence in this branch
//     and is always blocked.  The core-bus register classification being
//     "incomplete" is not a claim that the CX power domain is off.
static inline Admissions evaluateAdmissions(const Dependencies &deps,
                                            const CxPlan &plan)
{
    Admissions a = {};
    if (deps.gpu_cfg_ahb == ClockState::On) {
        a.gpucc_access = Admission::Granted;
    } else if (deps.gpu_cfg_ahb == ClockState::Off) {
        a.gpucc_access = Admission::Blocked;
    } else {
        a.gpucc_access = Admission::Unknown;
    }

    if (plan.core_bus == CoreBusState::Ready) {
        a.bimc_bus = Admission::Granted;
    } else if (plan.core_bus == CoreBusState::Unknown) {
        a.bimc_bus = Admission::Unknown;
    } else {
        a.bimc_bus = Admission::Blocked;
    }

    a.cx_operation = plan.write_allowed ? Admission::Granted : Admission::Blocked;
    a.core_access = Admission::Blocked;
    return a;
}

static inline uint32_t cxEnableWriteValue(uint32_t base_raw)
{
    return base_raw & ~kSwCollapseMask;
}

static inline uint32_t cxDisableWriteValue(uint32_t base_raw)
{
    return base_raw | kSwCollapseMask;
}

enum class CxMachinePhase : uint8_t {
    Done = 0,
    EnableWrite = 1,
    EnableWait = 2,
    DisableCheck = 3,
    DisableWrite = 4,
    DisableSettle = 5,
};

enum class CxMachineAction : uint8_t {
    None = 0,
    WriteEnable = 1,
    PollEnable = 2,
    CheckBeforeDisable = 3,
    WriteDisable = 4,
    ReadAfterDisable = 5,
};

struct CxMachine {
    CxMachinePhase phase;
    uint32_t enable_polls;
    uint32_t writes;
    bool own_vote;
    bool recovery_attempted;
    const char *first_error;
    const char *recovery;
};

static inline void setFirstError(CxMachine &m, const char *reason)
{
    if (m.first_error == nullptr) m.first_error = reason;
}

static inline const char *machineFirstError(const CxMachine &m)
{
    return m.first_error == nullptr ? "none" : m.first_error;
}

static inline CxMachineAction cxMachineBegin(CxMachine &m, const CxPlan &plan)
{
    memset(&m, 0, sizeof(m));
    m.phase = CxMachinePhase::Done;
    m.recovery = "not-needed";
    if (!plan.write_allowed) {
        m.first_error = plan.reason;
        return CxMachineAction::None;
    }
    m.phase = CxMachinePhase::EnableWrite;
    return CxMachineAction::WriteEnable;
}

static inline CxMachineAction cxMachineEnableWritten(CxMachine &m)
{
    if (m.phase != CxMachinePhase::EnableWrite) return CxMachineAction::None;
    ++m.writes;
    m.own_vote = true;
    m.enable_polls = 0U;
    m.phase = CxMachinePhase::EnableWait;
    return CxMachineAction::PollEnable;
}

static inline CxMachineAction cxMachineEnablePolled(CxMachine &m,
                                                     const CxGdscObservation &cx)
{
    if (m.phase != CxMachinePhase::EnableWait) return CxMachineAction::None;
    const CxGdscBits bits = decodeCxGdsc(cx);
    const CxState state = classifyCxState(cx);

    if (bits.invalid_sentinel) {
        setFirstError(m, "enable-feedback-sentinel");
        m.recovery = "uncertain-invalid";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    if (state == CxState::HwControl) {
        setFirstError(m, "hw-control-raced");
        m.recovery = "blocked-hw-control";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    if (bits.sw_collapse != 0U) {
        setFirstError(m, "enable-not-effective");
        m.phase = CxMachinePhase::DisableCheck;
        return CxMachineAction::CheckBeforeDisable;
    }
    if (bits.pwr_on != 0U && bits.hw_feedback_pwr_on != 0U) {
        m.phase = CxMachinePhase::DisableCheck;
        return CxMachineAction::CheckBeforeDisable;
    }
    if (bits.pwr_on != bits.hw_feedback_pwr_on) {
        setFirstError(m, "enable-feedback-conflict");
        m.phase = CxMachinePhase::DisableCheck;
        return CxMachineAction::CheckBeforeDisable;
    }
    if (++m.enable_polls >= kEnableMaxPolls) {
        setFirstError(m, "enable-timeout");
        m.phase = CxMachinePhase::DisableCheck;
        return CxMachineAction::CheckBeforeDisable;
    }
    return CxMachineAction::PollEnable;
}

static inline CxMachineAction cxMachineDisableChecked(CxMachine &m,
                                                       const CxGdscObservation &cx)
{
    if (m.phase != CxMachinePhase::DisableCheck) return CxMachineAction::None;
    const CxGdscBits bits = decodeCxGdsc(cx);
    if (bits.invalid_sentinel) {
        setFirstError(m, "disable-check-sentinel");
        m.recovery = "uncertain-invalid";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    if (bits.hw_control != 0U) {
        setFirstError(m, "hw-control-before-restore");
        m.recovery = "blocked-hw-control";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    m.phase = CxMachinePhase::DisableWrite;
    return CxMachineAction::WriteDisable;
}

static inline CxMachineAction cxMachineDisableWritten(CxMachine &m)
{
    if (m.phase != CxMachinePhase::DisableWrite) return CxMachineAction::None;
    ++m.writes;
    m.own_vote = false;
    m.recovery_attempted = true;
    m.phase = CxMachinePhase::DisableSettle;
    return CxMachineAction::ReadAfterDisable;
}

static inline CxMachineAction cxMachineDisableObserved(CxMachine &m,
                                                        const CxGdscObservation &cx)
{
    if (m.phase != CxMachinePhase::DisableSettle) return CxMachineAction::None;
    const CxGdscBits bits = decodeCxGdsc(cx);
    if (bits.invalid_sentinel) {
        setFirstError(m, "disable-feedback-sentinel");
        m.recovery = "uncertain-invalid";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    if (bits.hw_control != 0U) {
        setFirstError(m, "hw-control-after-restore");
        m.recovery = "blocked-hw-control";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    if (bits.sw_collapse == 0U) {
        setFirstError(m, "disable-write-not-stuck");
        m.recovery = "write-not-stuck";
        m.phase = CxMachinePhase::Done;
        return CxMachineAction::None;
    }
    if (bits.pwr_on == 0U && bits.hw_feedback_pwr_on == 0U) {
        m.recovery = "restored-off";
    } else if (bits.pwr_on != 0U && bits.hw_feedback_pwr_on != 0U) {
        m.recovery = "vote-released-still-on";
    } else {
        setFirstError(m, "disable-feedback-conflict");
        m.recovery = "feedback-conflict";
    }
    m.phase = CxMachinePhase::Done;
    return CxMachineAction::None;
}

}  // namespace cheeseburger_gpu_a2
