// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure host/kernel decisions for the OnePlus 5 GPU-A1 read-only probe.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cheeseburger_gpu_a1 {

// The live UniXNU ADT carries this exact board identity in /unixnu,board-id.
constexpr const char kExpectedBoardId[] = "oneplus,cheeseburger";
constexpr const char kExpectedCompatibleBoard[] = "oneplus,cheeseburger";
constexpr const char kExpectedCompatibleSoc[] = "qcom,msm8998";

// Pinned from the 20G81 PVT1 vendor DTB and the LineageOS 9932c9e3 clock/GDSC
// sources.  These are a fixed board inventory, not a probe of arbitrary MMIO.
constexpr uint64_t kGccBase = 0x00100000ULL;
constexpr uint32_t kGccBytes = 0x000b0000U;
constexpr uint64_t kGpuccBase = 0x05065000ULL;
constexpr uint32_t kGpuccBytes = 0x00009000U;
constexpr uint64_t kKgslBase = 0x05000000ULL;
constexpr uint32_t kKgslBytes = 0x00040000U;
constexpr uint64_t kGpuCxGdscAddress = 0x05066004ULL;
constexpr uint64_t kGpuGxGdscAddress = 0x05066094ULL;
constexpr uint64_t kGpuReservedBase = 0x95600000ULL;
constexpr uint64_t kGpuReservedBytes = 0x00100000ULL;

constexpr uint32_t kGccBimcGfxCbcrOffset = 0x00046040U;
constexpr uint32_t kGccGpuCfgAhbCbcrOffset = 0x00071004U;
constexpr uint32_t kGccGpuBimcGfxCbcrOffset = 0x00071010U;
constexpr uint32_t kGpuccCxoCbcrOffset = 0x00001020U;
constexpr uint32_t kGpuccGfx3dCmdRcgrOffset = 0x00001070U;
constexpr uint32_t kGpuccGfx3dCbcrOffset = 0x00001098U;
constexpr uint32_t kGpuccCxGdscrOffset = 0x00001004U;
constexpr uint32_t kGpuccGxGdscrOffset = 0x00001094U;

constexpr uint32_t kGccReadCount = 3U;
constexpr uint32_t kGpuccReadCount = 5U;

struct ResourcePlan {
    uint64_t gcc_base;
    uint32_t gcc_bytes;
    uint64_t gpucc_base;
    uint32_t gpucc_bytes;
    uint64_t kgsl_base;
    uint32_t kgsl_bytes;
    uint64_t gpu_cx_gdsc;
    uint64_t gpu_gx_gdsc;
    uint64_t gpu_reserved_base;
    uint64_t gpu_reserved_bytes;
    uint32_t gcc_bimc_gfx_offset;
    uint32_t gcc_gpu_cfg_ahb_offset;
    uint32_t gcc_gpu_bimc_gfx_offset;
    uint32_t gpucc_cxo_cbcr_offset;
    uint32_t gpucc_gfx3d_rcgr_offset;
    uint32_t gpucc_gfx3d_cbcr_offset;
    uint32_t gpucc_cx_gdscr_offset;
    uint32_t gpucc_gx_gdscr_offset;
};

constexpr ResourcePlan kPinnedResourcePlan = {
    kGccBase,
    kGccBytes,
    kGpuccBase,
    kGpuccBytes,
    kKgslBase,
    kKgslBytes,
    kGpuCxGdscAddress,
    kGpuGxGdscAddress,
    kGpuReservedBase,
    kGpuReservedBytes,
    kGccBimcGfxCbcrOffset,
    kGccGpuCfgAhbCbcrOffset,
    kGccGpuBimcGfxCbcrOffset,
    kGpuccCxoCbcrOffset,
    kGpuccGfx3dCmdRcgrOffset,
    kGpuccGfx3dCbcrOffset,
    kGpuccCxGdscrOffset,
    kGpuccGxGdscrOffset,
};

static inline bool rangeFits(uint64_t base, uint64_t bytes, uint64_t outer_base,
                             uint64_t outer_bytes)
{
    return bytes != 0U && outer_bytes != 0U && base >= outer_base &&
           base - outer_base <= outer_bytes &&
           bytes <= outer_bytes - (base - outer_base);
}

static inline bool rangesOverlap(uint64_t a_base, uint64_t a_bytes,
                                 uint64_t b_base, uint64_t b_bytes)
{
    if (a_bytes == 0U || b_bytes == 0U) return false;
    const uint64_t a_end = a_base + a_bytes;
    const uint64_t b_end = b_base + b_bytes;
    return a_end > a_base && b_end > b_base && a_base < b_end && b_base < a_end;
}

static inline bool pinnedResourcePlanValid(const ResourcePlan &p)
{
    if (p.gcc_base != kGccBase || p.gcc_bytes != kGccBytes ||
        p.gpucc_base != kGpuccBase || p.gpucc_bytes != kGpuccBytes ||
        p.kgsl_base != kKgslBase || p.kgsl_bytes != kKgslBytes ||
        p.gpu_cx_gdsc != kGpuCxGdscAddress || p.gpu_gx_gdsc != kGpuGxGdscAddress ||
        p.gpu_reserved_base != kGpuReservedBase ||
        p.gpu_reserved_bytes != kGpuReservedBytes) {
        return false;
    }
    if (p.gcc_bimc_gfx_offset != kGccBimcGfxCbcrOffset ||
        p.gcc_gpu_cfg_ahb_offset != kGccGpuCfgAhbCbcrOffset ||
        p.gcc_gpu_bimc_gfx_offset != kGccGpuBimcGfxCbcrOffset ||
        p.gpucc_cxo_cbcr_offset != kGpuccCxoCbcrOffset ||
        p.gpucc_gfx3d_rcgr_offset != kGpuccGfx3dCmdRcgrOffset ||
        p.gpucc_gfx3d_cbcr_offset != kGpuccGfx3dCbcrOffset ||
        p.gpucc_cx_gdscr_offset != kGpuccCxGdscrOffset ||
        p.gpucc_gx_gdscr_offset != kGpuccGxGdscrOffset) {
        return false;
    }
    if (p.gcc_bimc_gfx_offset + 4U > p.gcc_bytes ||
        p.gcc_gpu_cfg_ahb_offset + 4U > p.gcc_bytes ||
        p.gcc_gpu_bimc_gfx_offset + 4U > p.gcc_bytes ||
        p.gpucc_cxo_cbcr_offset + 4U > p.gpucc_bytes ||
        p.gpucc_gfx3d_rcgr_offset + 4U > p.gpucc_bytes ||
        p.gpucc_gfx3d_cbcr_offset + 4U > p.gpucc_bytes ||
        p.gpucc_cx_gdscr_offset + 4U > p.gpucc_bytes ||
        p.gpucc_gx_gdscr_offset + 4U > p.gpucc_bytes) {
        return false;
    }
    if (!rangeFits(p.gpu_cx_gdsc, 4U, p.gpucc_base, p.gpucc_bytes) ||
        !rangeFits(p.gpu_gx_gdsc, 4U, p.gpucc_base, p.gpucc_bytes)) {
        return false;
    }
    return !rangesOverlap(p.gcc_base, p.gcc_bytes,
                          p.gpu_reserved_base, p.gpu_reserved_bytes) &&
           !rangesOverlap(p.gpucc_base, p.gpucc_bytes,
                          p.gpu_reserved_base, p.gpu_reserved_bytes) &&
           !rangesOverlap(p.kgsl_base, p.kgsl_bytes,
                          p.gpu_reserved_base, p.gpu_reserved_bytes);
}

static inline bool gpuA1Requested(bool parsed, uint32_t value)
{
    return parsed && value == 1U;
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
    return cStringBytesEqual(board_id, board_id_length, kExpectedBoardId) &&
           nulStringListHas(compatible, compatible_length, kExpectedCompatibleBoard) &&
           nulStringListHas(compatible, compatible_length, kExpectedCompatibleSoc);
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

// LineageOS clock-local2.c: bit 0 is the branch enable and bits 31:28 are the
// halt-status nibble (0x0 and 0x2 are on, 0x8 is off).  All other combinations
// are intentionally unknown and never qualify a deeper read.
static inline ClockState branchClockState(uint32_t raw)
{
    if (raw == 0xffffffffU) return ClockState::Unknown;
    const uint32_t status = (raw >> 28U) & 0xfU;
    if ((raw & 1U) != 0U && (status == 0U || status == 2U)) return ClockState::On;
    if ((raw & 1U) == 0U || status == 8U) return ClockState::Off;
    return ClockState::Unknown;
}

// LineageOS clock-local2.c rcg_is_enabled(): bit 31 set means the root is off.
static inline ClockState rcgClockState(uint32_t raw)
{
    if (raw == 0xffffffffU) return ClockState::Unknown;
    return (raw & 0x80000000U) != 0U ? ClockState::Off : ClockState::On;
}

enum class PowerState : uint8_t {
    Off = 0,
    On = 1,
    Unknown = 2,
};

static inline const char *powerStateName(PowerState state)
{
    switch (state) {
    case PowerState::Off: return "off";
    case PowerState::On: return "on";
    default: return "unknown";
    }
}

// LineageOS gdsc.c: bit 31 is the power status.  A powered state with either
// SW_COLLAPSE (bit 0) or HW_CONTROL (bit 1) set is not a verified stable HLOS
// state for this read-only probe.
static inline PowerState gpuPowerDomainState(uint32_t raw)
{
    if ((raw & 0x80000000U) == 0U) return PowerState::Off;
    if ((raw & 0x00000003U) != 0U) return PowerState::Unknown;
    return PowerState::On;
}

enum GccRegisterIndex : uint8_t {
    kGccBimcGfx = 0,
    kGccGpuBimcGfx = 1,
    kGccGpuCfgAhb = 2,
};

struct GccObservation {
    uint32_t raw[kGccReadCount];
    ClockState state[kGccReadCount];
};

enum class GpuccBusGate : uint8_t {
    Allowed = 0,
    Off = 1,
    Unknown = 2,
};

static inline GpuccBusGate gpuccBusGate(const GccObservation &gcc)
{
    switch (gcc.state[kGccGpuCfgAhb]) {
    case ClockState::On: return GpuccBusGate::Allowed;
    case ClockState::Off: return GpuccBusGate::Off;
    default: return GpuccBusGate::Unknown;
    }
}

static inline const char *gpuccBusGateReason(GpuccBusGate gate)
{
    switch (gate) {
    case GpuccBusGate::Off: return "gpucc-bus-off";
    case GpuccBusGate::Unknown: return "gpucc-bus-unknown";
    default: return "gpucc-bus-allowed";
    }
}

struct GpuccObservation {
    uint32_t cxo_cbcr;
    uint32_t gfx3d_rcgr;
    uint32_t gfx3d_cbcr;
    uint32_t cx_gdscr;
    uint32_t gx_gdscr;
    ClockState cxo_state;
    ClockState gfx3d_rcgr_state;
    ClockState gfx3d_cbcr_state;
    PowerState cx_power;
    PowerState gx_power;
};

enum class CoreDecision : uint8_t {
    DeferredA2 = 0,
    PowerOff = 1,
    PowerUnknown = 2,
    ClockOff = 3,
    ClockUnknown = 4,
    CoreBusOff = 5,
    CoreBusUnknown = 6,
};

static inline const char *coreDecisionReason(CoreDecision decision)
{
    switch (decision) {
    case CoreDecision::DeferredA2: return "a1-deferred-a2";
    case CoreDecision::PowerOff: return "power-off";
    case CoreDecision::PowerUnknown: return "power-unknown";
    case CoreDecision::ClockOff: return "clock-off";
    case CoreDecision::ClockUnknown: return "clock-unknown";
    case CoreDecision::CoreBusOff: return "core-bus-off";
    case CoreDecision::CoreBusUnknown: return "core-bus-unknown";
    default: return "power-unknown";
    }
}

static inline CoreDecision classifyCoreState(const GccObservation &gcc,
                                             const GpuccObservation &gpucc)
{
    if (gpucc.cx_power == PowerState::Off || gpucc.gx_power == PowerState::Off) {
        return CoreDecision::PowerOff;
    }
    if (gpucc.cx_power != PowerState::On || gpucc.gx_power != PowerState::On) {
        return CoreDecision::PowerUnknown;
    }
    if (gpucc.cxo_state == ClockState::Off ||
        gpucc.gfx3d_rcgr_state == ClockState::Off ||
        gpucc.gfx3d_cbcr_state == ClockState::Off) {
        return CoreDecision::ClockOff;
    }
    if (gpucc.cxo_state != ClockState::On ||
        gpucc.gfx3d_rcgr_state != ClockState::On ||
        gpucc.gfx3d_cbcr_state != ClockState::On) {
        return CoreDecision::ClockUnknown;
    }
    if (gcc.state[kGccBimcGfx] == ClockState::Off ||
        gcc.state[kGccGpuBimcGfx] == ClockState::Off) {
        return CoreDecision::CoreBusOff;
    }
    if (gcc.state[kGccBimcGfx] != ClockState::On ||
        gcc.state[kGccGpuBimcGfx] != ClockState::On) {
        return CoreDecision::CoreBusUnknown;
    }
    return CoreDecision::DeferredA2;
}

}  // namespace cheeseburger_gpu_a1
