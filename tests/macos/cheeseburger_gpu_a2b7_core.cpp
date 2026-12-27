// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2B7Core.h"

#include <cassert>
#include <cstring>

using namespace cheeseburger_gpu_a2b7;

static uint64_t putBits(uint64_t word, uint32_t low, uint32_t high, uint32_t value)
{
    const uint32_t width = high - low + 1U;
    const uint64_t mask = ((1ULL << width) - 1ULL) << low;
    return (word & ~mask) | (static_cast<uint64_t>(value) << low);
}

static RowWords makeRows(uint32_t rev = 2U, uint32_t limitation = 0U,
                         uint32_t init0 = 7U, uint32_t force = 0U,
                         uint32_t offset0 = 0U, uint32_t offset1 = 1U,
                         uint32_t offset2 = 8U, uint32_t offset3 = 15U)
{
    uint64_t row39 = putBits(0ULL, 48U, 50U, rev);
    uint64_t row41 = putBits(0ULL, 46U, 47U, limitation);
    uint64_t row65 = 0ULL;
    row65 = putBits(row65, 39U, 43U, init0);
    row65 = putBits(row65, 34U, 38U, 4U);
    row65 = putBits(row65, 29U, 33U, 5U);
    row65 = putBits(row65, 24U, 28U, 4U);
    row65 = putBits(row65, 56U, 59U, offset0);
    row65 = putBits(row65, 52U, 55U, offset1);
    row65 = putBits(row65, 48U, 51U, offset2);
    row65 = putBits(row65, 44U, 47U, offset3);
    row65 = putBits(row65, 60U, 63U, 0x9U);
    const uint64_t row66 = putBits(0ULL, 0U, 3U, 0x8U);
    const uint64_t row100 = putBits(0ULL, 45U, 45U, force);
    RowWords rows = {row39, row41, row65, row66, row100};
    return rows;
}

static PropertyView textView(const char *text)
{
    PropertyView view = {reinterpret_cast<const uint8_t *>(text),
                         std::strlen(text)};
    return view;
}

static ResourceNodeProperties validResource()
{
    static const uint8_t rows[20] = {
        0x27U, 0U, 0U, 0U, 0x29U, 0U, 0U, 0U, 0x41U, 0U,
        0U, 0U, 0x42U, 0U, 0U, 0U, 0x64U, 0U, 0U, 0U,
    };
    static uint32_t schema = kResourceSchema;
    static uint32_t fuse_base = static_cast<uint32_t>(kFuseBase);
    static uint32_t fuse_size = kFuseSize;
    ResourceNodeProperties resource = {};
    resource.node_name = textView(kResourceNodeName);
    resource.schema = {reinterpret_cast<const uint8_t *>(&schema), sizeof(schema)};
    resource.board_id = textView(kExpectedBoardId);
    resource.source_path = textView(kSourcePath);
    resource.source_compatible = textView(kCpr4Compatible);
    resource.fuse_base = {reinterpret_cast<const uint8_t *>(&fuse_base),
                          sizeof(fuse_base)};
    resource.fuse_size = {reinterpret_cast<const uint8_t *>(&fuse_size),
                          sizeof(fuse_size)};
    resource.fuse_rows = {rows, sizeof(rows)};
    resource.dtb_sha256 = {kPinnedVendorDtbSha256,
                           sizeof(kPinnedVendorDtbSha256)};
    resource.driver_match_property_present = false;
    return resource;
}

static GateInputs enabledInputs()
{
    GateInputs inputs = {};
    inputs.requested = probeArg(true, 1U);
    return inputs;
}

int main()
{
    assert(kFuseBase == 0x00784000ULL && kFuseSize == 0x1000U);
    assert(kReadCount == 5U && kWriteCount == 0U);
    assert(kFuseRows[0] == 39U && kFuseRows[1] == 41U &&
           kFuseRows[2] == 65U && kFuseRows[3] == 66U &&
           kFuseRows[4] == 100U);
    assert(kFuseRowOffsets[0] == 0x138U && kFuseRowOffsets[1] == 0x148U &&
           kFuseRowOffsets[2] == 0x208U && kFuseRowOffsets[3] == 0x210U &&
           kFuseRowOffsets[4] == 0x320U);
    assert(fuseReadPlanValid(kPinnedFuseReadPlan));
    assert(std::strcmp(kCpr4Compatible,
                       "qcom,cpr4-msm8998-v2-mmss-regulator") == 0);

    GateInputs inputs = {};
    assert(a2b7Gate(inputs) == GateDecision::Disabled);
    inputs.requested = probeArg(true, 2U);
    assert(a2b7Gate(inputs) == GateDecision::Disabled);
    inputs = enabledInputs();
    assert(a2b7Gate(inputs) == GateDecision::Enabled);

    struct ConflictCase {
        ProbeArg GateInputs::*field;
        GateDecision decision;
        const char *reason;
    };
    const ConflictCase conflicts[] = {
        {&GateInputs::w1, GateDecision::ConflictW1, "w1-conflict"},
        {&GateInputs::a1, GateDecision::ConflictA1, "a1-conflict"},
        {&GateInputs::a2a, GateDecision::ConflictA2A, "a2a-conflict"},
        {&GateInputs::a2a1, GateDecision::ConflictA2A1, "a2a1-conflict"},
        {&GateInputs::a2a2, GateDecision::ConflictA2A2, "a2a2-conflict"},
        {&GateInputs::a2a3, GateDecision::ConflictA2A3, "a2a3-conflict"},
        {&GateInputs::a2b, GateDecision::ConflictA2B, "a2b-conflict"},
        {&GateInputs::a2b3, GateDecision::ConflictA2B3, "a2b3-conflict"},
        {&GateInputs::a2b4, GateDecision::ConflictA2B4, "a2b4-conflict"},
    };
    for (const ConflictCase &item : conflicts) {
        inputs = enabledInputs();
        inputs.*item.field = probeArg(true, 1U);
        assert(a2b7Gate(inputs) == item.decision);
        assert(std::strcmp(gateDecisionReason(item.decision), item.reason) == 0);
        assert(std::strcmp(precheckReason(item.decision, true, true, ResourceGateStatus::Ok),
                           item.reason) == 0);
    }
    inputs = enabledInputs();
    inputs.w1 = probeArg(true, 0U);
    assert(a2b7Gate(inputs) == GateDecision::Enabled);
    inputs.a2b4 = probeArg(true, 0U);
    assert(a2b7Gate(inputs) == GateDecision::Enabled);

    assert(std::strcmp(precheckReason(GateDecision::Enabled, false, true, ResourceGateStatus::Ok),
                       "log-policy") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, false, ResourceGateStatus::Ok),
                       "wrong-board") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, true, ResourceGateStatus::MissingResourceNode),
                       "resource-node-missing") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, true, ResourceGateStatus::Ok),
                       "ok") == 0);

    const uint8_t compatibles[] =
        "qcom,cpr4-msm8998-v2-mmss-regulator\0qcom,cpr4-msm8998-v1-mmss-regulator\0";
    assert(cpr4CompatibleMatches(compatibles, sizeof(compatibles) - 1U));
    const uint8_t wrong_compatibles[] = "qcom,cpr4-msm8998-v1-mmss-regulator\0";
    assert(!cpr4CompatibleMatches(wrong_compatibles,
                                  sizeof(wrong_compatibles) - 1U));
    assert(!cpr4CompatibleMatches(nullptr, 0U));

    FuseReadPlan bad_plan = kPinnedFuseReadPlan;
    bad_plan.base = 0x00780000ULL;
    assert(!fuseReadPlanValid(bad_plan));
    bad_plan = kPinnedFuseReadPlan;
    bad_plan.offset[2] = 0x204U;
    assert(!fuseReadPlanValid(bad_plan));
    bad_plan = kPinnedFuseReadPlan;
    bad_plan.row[4] = 101U;
    assert(!fuseReadPlanValid(bad_plan));

    assert(bitField(0xfedcba9876543210ULL, 4U, 7U) == 0x1U);
    assert(signedMagnitude(0U, 4U, 10000U) == 0);
    assert(signedMagnitude(1U, 4U, 10000U) == 10000);
    assert(signedMagnitude(7U, 4U, 10000U) == 70000);
    assert(signedMagnitude(8U, 4U, 10000U) == 0);
    assert(signedMagnitude(9U, 4U, 10000U) == -10000);
    assert(signedMagnitude(15U, 4U, 10000U) == -70000);
    assert(signedMagnitude(0x89U, 8U, 1U) == -9);

    RowWords rows = makeRows();
    rows.row39 |= 0x0000ffffffffffffULL | 0xfff8000000000000ULL;
    rows.row41 |= 0x00003fffffffffffULL | 0xffff000000000000ULL;
    rows.row65 |= 0x0000000000ffffffULL;
    rows.row100 |= 0x00001fffffffffffULL | 0xffffc00000000000ULL;
    CaptureResult result = evaluateFuseRows(rows);
    assert(result.status == CaptureStatus::Ok);
    assert(std::strcmp(captureStatusName(result.status), "ok") == 0);
    assert(result.fields.fusing_rev == 2U);
    assert(result.fields.limitation == 0U);
    assert(result.fields.init_voltage[0] == 7U &&
           result.fields.init_voltage[1] == 4U &&
           result.fields.init_voltage[2] == 5U &&
           result.fields.init_voltage[3] == 4U);
    assert(result.fields.offset_voltage[0] == 0U &&
           result.fields.offset_voltage[1] == 1U &&
           result.fields.offset_voltage[2] == 8U &&
           result.fields.offset_voltage[3] == 15U);
    assert(result.fields.offset_voltage_uv[0] == 0 &&
           result.fields.offset_voltage_uv[1] == 10000 &&
           result.fields.offset_voltage_uv[2] == 0 &&
           result.fields.offset_voltage_uv[3] == -70000);
    assert(result.fields.aging_init_quot_diff_raw == 0x89U);
    assert(result.fields.aging_init_quot_diff == -9);
    assert(result.fields.force_highest_corner == 0U);
    assert(!result.offset_zero_candidate);

    CaptureResult zero = evaluateFuseRows(
        makeRows(2U, 0U, 7U, 0U, 0U, 0U, 0U, 0U));
    assert(zero.status == CaptureStatus::Ok && zero.offset_zero_candidate);

    result = evaluateFuseRows(makeRows(1U));
    assert(result.status == CaptureStatus::FusingRevisionMismatch);
    assert(std::strcmp(captureStatusName(result.status),
                       "fusing-revision-mismatch") == 0);
    result = evaluateFuseRows(makeRows(2U, 2U));
    assert(result.status == CaptureStatus::LimitationMismatch);
    result = evaluateFuseRows(makeRows(2U, 1U));
    assert(result.status == CaptureStatus::Ok);
    result = evaluateFuseRows(makeRows(2U, 0U, 6U));
    assert(result.status == CaptureStatus::InitVoltageMismatch);
    result = evaluateFuseRows(makeRows(2U, 0U, 7U, 1U));
    assert(result.status == CaptureStatus::ForceHighestMismatch);

    ResourceNodeProperties resource = validResource();
    assert(validateResourceNode(resource) == ResourceGateStatus::Ok);
    assert(std::strcmp(resourceGateStatusName(ResourceGateStatus::Ok), "ok") == 0);

    ResourceNodeProperties bad_resource = resource;
    bad_resource.driver_match_property_present = true;
    assert(validateResourceNode(bad_resource) ==
           ResourceGateStatus::DriverMatchPropertyPresent);
    bad_resource = resource;
    bad_resource.node_name = textView("unixnu-gpu-qfprom-wrong");
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadNodeName);
    bad_resource = resource;
    bad_resource.schema = {};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::MissingSchema);
    bad_resource = resource;
    uint32_t bad_schema = 2U;
    bad_resource.schema = {reinterpret_cast<const uint8_t *>(&bad_schema),
                           sizeof(bad_schema)};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadSchema);
    bad_resource = resource;
    bad_resource.board_id = textView("other-board");
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadBoardId);
    bad_resource = resource;
    bad_resource.source_path = textView("/soc/cpr4-ctrl@5060000");
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadSourcePath);
    bad_resource = resource;
    bad_resource.source_compatible = textView("qcom,cpr4-msm8998-v1-mmss-regulator");
    assert(validateResourceNode(bad_resource) ==
           ResourceGateStatus::BadSourceCompatible);
    bad_resource = resource;
    uint32_t bad_base = 0x00780000U;
    bad_resource.fuse_base = {reinterpret_cast<const uint8_t *>(&bad_base),
                              sizeof(bad_base)};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadFuseBase);
    bad_resource = resource;
    uint32_t bad_size = 0x2000U;
    bad_resource.fuse_size = {reinterpret_cast<const uint8_t *>(&bad_size),
                              sizeof(bad_size)};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadFuseSize);
    bad_resource = resource;
    uint8_t bad_rows[20] = {0};
    bad_resource.fuse_rows = {bad_rows, sizeof(bad_rows)};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadRows);
    bad_resource = resource;
    uint8_t bad_dtb[32] = {0};
    bad_resource.dtb_sha256 = {bad_dtb, sizeof(bad_dtb)};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::BadDtbSha256);
    bad_resource = resource;
    bad_resource.fuse_rows = {};
    assert(validateResourceNode(bad_resource) == ResourceGateStatus::MissingRows);

    assert(std::strcmp(resourceGateStatusName(ResourceGateStatus::MissingResourceNode),
                       "resource-node-missing") == 0);

    return 0;
}
