// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.7: pure gate, resource-plan and five-row QFPROM decoding for the
// default-off CPR4 fuse read-only probe.  This header performs no MMIO.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "CheeseburgerGpuA1Core.h"

namespace cheeseburger_gpu_a2b7 {

constexpr uint64_t kFuseBase = 0x00784000ULL;
constexpr uint32_t kFuseSize = 0x00001000U;
constexpr uint32_t kFuseRowBytes = 8U;
constexpr uint32_t kFuseRowCount = 5U;
constexpr uint32_t kFuseRows[kFuseRowCount] = {39U, 41U, 65U, 66U, 100U};
constexpr uint32_t kFuseRowOffsets[kFuseRowCount] = {
    39U * kFuseRowBytes, 41U * kFuseRowBytes, 65U * kFuseRowBytes,
    66U * kFuseRowBytes, 100U * kFuseRowBytes,
};
constexpr uint32_t kReadCount = kFuseRowCount;
constexpr uint32_t kWriteCount = 0U;
constexpr uint32_t kCpr4InitCornerCount = 4U;
constexpr uint32_t kOffsetFuseBits = 4U;
constexpr uint32_t kOffsetFuseStepUv = 10000U;
constexpr uint32_t kAgingInitQuotDiffBits = 8U;
constexpr const char kCpr4Compatible[] =
    "qcom,cpr4-msm8998-v2-mmss-regulator";
constexpr const char kResourceNodeName[] = "unixnu-gpu-qfprom-a2b7";
constexpr const char kSourcePath[] = "/soc/cpr4-ctrl@5061000";
constexpr const char kExpectedBoardId[] = "oneplus,cheeseburger";
constexpr uint32_t kResourceSchema = 1U;
constexpr uint8_t kPinnedVendorDtbSha256[32] = {
    0x29U, 0xa5U, 0x0cU, 0x3eU, 0xcfU, 0x2eU, 0xdcU, 0x92U,
    0xe3U, 0x10U, 0x8dU, 0x8fU, 0xbfU, 0x33U, 0xf1U, 0x84U,
    0x77U, 0x97U, 0x66U, 0xd8U, 0x7bU, 0x07U, 0x96U, 0x76U,
    0x87U, 0x29U, 0xc3U, 0x9fU, 0x53U, 0x22U, 0x55U, 0xe1U,
};
constexpr uint32_t kExpectedFusingRev = 2U;
constexpr uint32_t kExpectedInitVoltageRaw[kCpr4InitCornerCount] = {7U, 4U, 5U, 4U};
constexpr uint32_t kExpectedForceHighestCorner = 0U;

struct FuseReadPlan {
    uint64_t base;
    uint32_t size;
    uint32_t row[kFuseRowCount];
    uint32_t offset[kFuseRowCount];
};

constexpr FuseReadPlan kPinnedFuseReadPlan = {
    kFuseBase,
    kFuseSize,
    {kFuseRows[0], kFuseRows[1], kFuseRows[2], kFuseRows[3], kFuseRows[4]},
    {kFuseRowOffsets[0], kFuseRowOffsets[1], kFuseRowOffsets[2],
     kFuseRowOffsets[3], kFuseRowOffsets[4]},
};

static inline bool fuseReadPlanValid(const FuseReadPlan &plan)
{
    if (plan.base != kFuseBase || plan.size != kFuseSize) return false;
    for (uint32_t i = 0U; i < kFuseRowCount; ++i) {
        if (plan.row[i] != kFuseRows[i] ||
            plan.offset[i] != plan.row[i] * kFuseRowBytes ||
            plan.offset[i] % kFuseRowBytes != 0U ||
            plan.offset[i] > plan.size ||
            plan.size - plan.offset[i] < kFuseRowBytes) {
            return false;
        }
        if (i > 0U && plan.row[i] <= plan.row[i - 1U]) return false;
    }
    return true;
}

static inline bool cpr4CompatibleMatches(const uint8_t *compatible,
                                         size_t length)
{
    return cheeseburger_gpu_a1::nulStringListHas(
        compatible, length, kCpr4Compatible);
}

struct PropertyView {
    const uint8_t *data;
    size_t length;
};

struct ResourceNodeProperties {
    PropertyView node_name;
    PropertyView schema;
    PropertyView board_id;
    PropertyView source_path;
    PropertyView source_compatible;
    PropertyView fuse_base;
    PropertyView fuse_size;
    PropertyView fuse_rows;
    PropertyView dtb_sha256;
    bool driver_match_property_present;
};

enum class ResourceGateStatus : uint8_t {
    Ok = 0,
    DriverMatchPropertyPresent,
    MissingResourceNode,
    MissingNodeName,
    BadNodeName,
    MissingSchema,
    BadSchema,
    MissingBoardId,
    BadBoardId,
    MissingSourcePath,
    BadSourcePath,
    MissingSourceCompatible,
    BadSourceCompatible,
    MissingFuseBase,
    BadFuseBase,
    MissingFuseSize,
    BadFuseSize,
    MissingRows,
    BadRows,
    MissingDtbSha256,
    BadDtbSha256,
};

static inline const char *resourceGateStatusName(ResourceGateStatus status)
{
    switch (status) {
    case ResourceGateStatus::Ok: return "ok";
    case ResourceGateStatus::DriverMatchPropertyPresent:
        return "resource-driver-match-property";
    case ResourceGateStatus::MissingResourceNode: return "resource-node-missing";
    case ResourceGateStatus::MissingNodeName: return "resource-node-name-missing";
    case ResourceGateStatus::BadNodeName: return "resource-node-name-mismatch";
    case ResourceGateStatus::MissingSchema: return "resource-schema-missing";
    case ResourceGateStatus::BadSchema: return "resource-schema-mismatch";
    case ResourceGateStatus::MissingBoardId: return "resource-board-id-missing";
    case ResourceGateStatus::BadBoardId: return "resource-board-id-mismatch";
    case ResourceGateStatus::MissingSourcePath: return "resource-source-path-missing";
    case ResourceGateStatus::BadSourcePath: return "resource-source-path-mismatch";
    case ResourceGateStatus::MissingSourceCompatible:
        return "resource-source-compatible-missing";
    case ResourceGateStatus::BadSourceCompatible:
        return "resource-source-compatible-mismatch";
    case ResourceGateStatus::MissingFuseBase: return "resource-fuse-base-missing";
    case ResourceGateStatus::BadFuseBase: return "resource-fuse-base-mismatch";
    case ResourceGateStatus::MissingFuseSize: return "resource-fuse-size-missing";
    case ResourceGateStatus::BadFuseSize: return "resource-fuse-size-mismatch";
    case ResourceGateStatus::MissingRows: return "resource-rows-missing";
    case ResourceGateStatus::BadRows: return "resource-rows-mismatch";
    case ResourceGateStatus::MissingDtbSha256: return "resource-dtb-sha-missing";
    case ResourceGateStatus::BadDtbSha256: return "resource-dtb-sha-mismatch";
    default: return "resource-invalid";
    }
}

static inline bool propertyPresent(const PropertyView &property)
{
    return property.data != nullptr && property.length != 0U;
}

static inline ResourceGateStatus validateResourceNode(
    const ResourceNodeProperties &resource)
{
    if (resource.driver_match_property_present)
        return ResourceGateStatus::DriverMatchPropertyPresent;
    if (!propertyPresent(resource.node_name))
        return ResourceGateStatus::MissingNodeName;
    if (!cheeseburger_gpu_a1::cStringBytesEqual(
            resource.node_name.data, resource.node_name.length,
            kResourceNodeName))
        return ResourceGateStatus::BadNodeName;
    if (!propertyPresent(resource.schema))
        return ResourceGateStatus::MissingSchema;
    if (resource.schema.length != 4U ||
        cheeseburger_gpu_a1::readLe32(resource.schema.data) != kResourceSchema)
        return ResourceGateStatus::BadSchema;
    if (!propertyPresent(resource.board_id))
        return ResourceGateStatus::MissingBoardId;
    if (!cheeseburger_gpu_a1::cStringBytesEqual(
            resource.board_id.data, resource.board_id.length, kExpectedBoardId))
        return ResourceGateStatus::BadBoardId;
    if (!propertyPresent(resource.source_path))
        return ResourceGateStatus::MissingSourcePath;
    if (!cheeseburger_gpu_a1::cStringBytesEqual(
            resource.source_path.data, resource.source_path.length, kSourcePath))
        return ResourceGateStatus::BadSourcePath;
    if (!propertyPresent(resource.source_compatible))
        return ResourceGateStatus::MissingSourceCompatible;
    if (!cheeseburger_gpu_a1::cStringBytesEqual(
            resource.source_compatible.data, resource.source_compatible.length,
            kCpr4Compatible))
        return ResourceGateStatus::BadSourceCompatible;
    if (!propertyPresent(resource.fuse_base))
        return ResourceGateStatus::MissingFuseBase;
    if (resource.fuse_base.length != 4U ||
        cheeseburger_gpu_a1::readLe32(resource.fuse_base.data) !=
            static_cast<uint32_t>(kFuseBase))
        return ResourceGateStatus::BadFuseBase;
    if (!propertyPresent(resource.fuse_size))
        return ResourceGateStatus::MissingFuseSize;
    if (resource.fuse_size.length != 4U ||
        cheeseburger_gpu_a1::readLe32(resource.fuse_size.data) != kFuseSize)
        return ResourceGateStatus::BadFuseSize;
    if (!propertyPresent(resource.fuse_rows))
        return ResourceGateStatus::MissingRows;
    if (resource.fuse_rows.length != kFuseRowCount * 4U)
        return ResourceGateStatus::BadRows;
    for (uint32_t i = 0U; i < kFuseRowCount; ++i) {
        if (cheeseburger_gpu_a1::readLe32(
                resource.fuse_rows.data + i * 4U) != kFuseRows[i])
            return ResourceGateStatus::BadRows;
    }
    if (!propertyPresent(resource.dtb_sha256))
        return ResourceGateStatus::MissingDtbSha256;
    if (resource.dtb_sha256.length != sizeof(kPinnedVendorDtbSha256))
        return ResourceGateStatus::BadDtbSha256;
    for (uint32_t i = 0U; i < sizeof(kPinnedVendorDtbSha256); ++i) {
        if (resource.dtb_sha256.data[i] != kPinnedVendorDtbSha256[i])
            return ResourceGateStatus::BadDtbSha256;
    }
    return ResourceGateStatus::Ok;
}

struct ProbeArg {
    bool present;
    uint32_t value;
};

static inline ProbeArg probeArg(bool present, uint32_t value)
{
    ProbeArg arg = {present, value};
    return arg;
}

struct GateInputs {
    ProbeArg requested;
    ProbeArg w1;
    ProbeArg a1;
    ProbeArg a2a;
    ProbeArg a2a1;
    ProbeArg a2a2;
    ProbeArg a2a3;
    ProbeArg a2b;
    ProbeArg a2b3;
    ProbeArg a2b4;
};

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled,
    ConflictW1,
    ConflictA1,
    ConflictA2A,
    ConflictA2A1,
    ConflictA2A2,
    ConflictA2A3,
    ConflictA2B,
    ConflictA2B3,
    ConflictA2B4,
};

static inline GateDecision a2b7Gate(const GateInputs &inputs)
{
    if (!inputs.requested.present || inputs.requested.value != 1U)
        return GateDecision::Disabled;
    if (inputs.w1.present && inputs.w1.value != 0U)
        return GateDecision::ConflictW1;
    if (inputs.a1.present && inputs.a1.value == 1U)
        return GateDecision::ConflictA1;
    if (inputs.a2a.present && inputs.a2a.value == 1U)
        return GateDecision::ConflictA2A;
    if (inputs.a2a1.present && inputs.a2a1.value == 1U)
        return GateDecision::ConflictA2A1;
    if (inputs.a2a2.present && inputs.a2a2.value == 1U)
        return GateDecision::ConflictA2A2;
    if (inputs.a2a3.present && inputs.a2a3.value == 1U)
        return GateDecision::ConflictA2A3;
    if (inputs.a2b.present && inputs.a2b.value == 1U)
        return GateDecision::ConflictA2B;
    if (inputs.a2b3.present && inputs.a2b3.value == 1U)
        return GateDecision::ConflictA2B3;
    if (inputs.a2b4.present && inputs.a2b4.value == 1U)
        return GateDecision::ConflictA2B4;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::Disabled: return "disabled";
    case GateDecision::Enabled: return "enabled";
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::ConflictA2A: return "a2a-conflict";
    case GateDecision::ConflictA2A1: return "a2a1-conflict";
    case GateDecision::ConflictA2A2: return "a2a2-conflict";
    case GateDecision::ConflictA2A3: return "a2a3-conflict";
    case GateDecision::ConflictA2B: return "a2b-conflict";
    case GateDecision::ConflictA2B3: return "a2b3-conflict";
    case GateDecision::ConflictA2B4: return "a2b4-conflict";
    default: return "invalid";
    }
}

static inline const char *precheckReason(GateDecision gate, bool log_enabled,
                                         bool board_ok,
                                         ResourceGateStatus resource_status)
{
    if (gate == GateDecision::Disabled) return "disabled";
    if (gate != GateDecision::Enabled) return gateDecisionReason(gate);
    if (!log_enabled) return "log-policy";
    if (!board_ok) return "wrong-board";
    if (resource_status != ResourceGateStatus::Ok)
        return resourceGateStatusName(resource_status);
    return "ok";
}

struct RowWords {
    uint64_t row39;
    uint64_t row41;
    uint64_t row65;
    uint64_t row66;
    uint64_t row100;
};

static inline uint32_t bitField(uint64_t word, uint32_t low, uint32_t high)
{
    if (low > high || high >= 64U) return 0U;
    const uint32_t width = high - low + 1U;
    const uint64_t mask = width == 64U ? ~0ULL : ((1ULL << width) - 1ULL);
    return static_cast<uint32_t>((word >> low) & mask);
}

static inline int32_t signedMagnitude(uint32_t raw, uint32_t bits,
                                      uint32_t step)
{
    const uint32_t sign_bit = 1U << (bits - 1U);
    const uint32_t magnitude = raw & (sign_bit - 1U);
    const int32_t signed_magnitude = static_cast<int32_t>(magnitude * step);
    return (raw & sign_bit) != 0U ? -signed_magnitude : signed_magnitude;
}

struct FuseFields {
    uint32_t fusing_rev;
    uint32_t limitation;
    uint32_t init_voltage[kCpr4InitCornerCount];
    uint32_t offset_voltage[kCpr4InitCornerCount];
    int32_t offset_voltage_uv[kCpr4InitCornerCount];
    uint32_t aging_init_quot_diff_raw;
    int32_t aging_init_quot_diff;
    uint32_t force_highest_corner;
};

static inline FuseFields extractFuseFields(const RowWords &rows)
{
    FuseFields fields = {};
    fields.fusing_rev = bitField(rows.row39, 48U, 50U);
    fields.limitation = bitField(rows.row41, 46U, 47U);
    fields.init_voltage[0] = bitField(rows.row65, 39U, 43U);
    fields.init_voltage[1] = bitField(rows.row65, 34U, 38U);
    fields.init_voltage[2] = bitField(rows.row65, 29U, 33U);
    fields.init_voltage[3] = bitField(rows.row65, 24U, 28U);
    fields.offset_voltage[0] = bitField(rows.row65, 56U, 59U);
    fields.offset_voltage[1] = bitField(rows.row65, 52U, 55U);
    fields.offset_voltage[2] = bitField(rows.row65, 48U, 51U);
    fields.offset_voltage[3] = bitField(rows.row65, 44U, 47U);
    fields.aging_init_quot_diff_raw =
        bitField(rows.row65, 60U, 63U) |
        (bitField(rows.row66, 0U, 3U) << 4U);
    fields.aging_init_quot_diff = signedMagnitude(
        fields.aging_init_quot_diff_raw, kAgingInitQuotDiffBits, 1U);
    fields.force_highest_corner = bitField(rows.row100, 45U, 45U);
    for (uint32_t i = 0U; i < kCpr4InitCornerCount; ++i) {
        fields.offset_voltage_uv[i] = signedMagnitude(
            fields.offset_voltage[i], kOffsetFuseBits, kOffsetFuseStepUv);
    }
    return fields;
}

enum class CaptureStatus : uint8_t {
    Ok = 0,
    FusingRevisionMismatch,
    LimitationMismatch,
    InitVoltageMismatch,
    ForceHighestMismatch,
};

static inline const char *captureStatusName(CaptureStatus status)
{
    switch (status) {
    case CaptureStatus::Ok: return "ok";
    case CaptureStatus::FusingRevisionMismatch: return "fusing-revision-mismatch";
    case CaptureStatus::LimitationMismatch: return "limitation-mismatch";
    case CaptureStatus::InitVoltageMismatch: return "init-voltage-mismatch";
    case CaptureStatus::ForceHighestMismatch: return "force-highest-mismatch";
    default: return "invalid";
    }
}

struct CaptureResult {
    CaptureStatus status;
    FuseFields fields;
    bool offset_zero_candidate;
};

static inline CaptureResult evaluateFuseRows(const RowWords &rows)
{
    CaptureResult result = {};
    result.fields = extractFuseFields(rows);
    result.offset_zero_candidate = true;
    for (uint32_t i = 0U; i < kCpr4InitCornerCount; ++i) {
        if (result.fields.offset_voltage[i] != 0U)
            result.offset_zero_candidate = false;
    }
    if (result.fields.fusing_rev != kExpectedFusingRev) {
        result.status = CaptureStatus::FusingRevisionMismatch;
        return result;
    }
    // The driver prints the same "none" string for limitation values 0 and 1.
    if (result.fields.limitation > 1U) {
        result.status = CaptureStatus::LimitationMismatch;
        return result;
    }
    for (uint32_t i = 0U; i < kCpr4InitCornerCount; ++i) {
        if (result.fields.init_voltage[i] != kExpectedInitVoltageRaw[i]) {
            result.status = CaptureStatus::InitVoltageMismatch;
            return result;
        }
    }
    if (result.fields.force_highest_corner != kExpectedForceHighestCorner) {
        result.status = CaptureStatus::ForceHighestMismatch;
        return result;
    }
    result.status = CaptureStatus::Ok;
    return result;
}

}  // namespace cheeseburger_gpu_a2b7
