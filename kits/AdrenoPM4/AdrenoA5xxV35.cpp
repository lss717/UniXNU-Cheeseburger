// SPDX-License-Identifier: MIT
#include "AdrenoA5xxV35.h"

#include <cstring>
#include <initializer_list>

namespace adreno_a5xx_host::v35 {
namespace {

constexpr uint64_t kU64Max = UINT64_MAX;
constexpr uint32_t kWidth = v31::kWidth;
constexpr uint32_t kHeight = v31::kHeight;
constexpr uint32_t kPitch = v31::kPitch;
constexpr uint32_t kFrameBytes = v31::kFrameBytes;
constexpr uint32_t kBr = (kWidth - 1u) | ((kHeight - 1u) << 16);
constexpr uint32_t kTargetInfo = 0x30u | (1u << 13); // RB5_BGRA8 + WXYZ swap
constexpr uint32_t kTargetPitch = kPitch >> 6;
constexpr uint32_t kTargetArrayPitch = kFrameBytes >> 6;
constexpr uint32_t kPowerValue = 3u; // A540 num_sp_cores(4) - 1
constexpr uint32_t kSpFsOutputCntl = 1u | (0xFCu << 5) | (0xFCu << 13);
constexpr uint32_t kPcPrimitiveCntl = v31::kLinkedFinalMaxLoc | 0x400u;

constexpr uint32_t kCpSetDrawState = 0x43u;
constexpr uint32_t kCpSetVisibilityOverride = 0x64u;
constexpr uint32_t kCpSetRenderMode = 0x6Cu;
constexpr uint32_t kCpSkipIb2EnableGlobal = 0x1Du;
constexpr uint32_t kCpEventWrite = 0x46u;
constexpr uint32_t kCpNop = 0x10u;
constexpr uint32_t kCpWaitForIdle = 0x26u;
constexpr uint32_t kCpLoadState4 = 0x30u;
constexpr uint32_t kCpDrawIndxOffset = 0x38u;

constexpr uint32_t kEventCacheFlushTs = 4u;
constexpr uint32_t kEventPcCcuInvalidateColor = 25u;
constexpr uint32_t kEventLrzFlush = 38u;
constexpr uint32_t kEventPcCcuFlushColorTs = 29u;
constexpr uint32_t kEventPcCcuFlushDepthTs = 28u;

constexpr uint32_t kRegUcheCacheInvalidateMinLo = 0x0E91u;
constexpr uint32_t kRegRbModeCntl = 0x0CC6u;
constexpr uint32_t kRegRbDbgEcoCntl = 0x0CC4u;
constexpr uint32_t kRegVfdModeCntl = 0x0E42u;
constexpr uint32_t kRegPcModeCntl = 0x0D02u;
constexpr uint32_t kRegSpModeCntl = 0x0EC2u;
constexpr uint32_t kRegSpDbgEcoCntl = 0x0EC0u;
constexpr uint32_t kRegHlsqDbgEcoCntl = 0x0E04u;
constexpr uint32_t kRegVpcDbgEcoCntl = 0x0E60u;
constexpr uint32_t kRegTpl1ModeCntl = 0x0F02u;
constexpr uint32_t kRegHlsqTimeoutThreshold0 = 0x0E00u;
constexpr uint32_t kRegHlsqModeCntl = 0x0E06u;
constexpr uint32_t kRegVpcModeCntl = 0x0E62u;
constexpr uint32_t kRegGrasScBinCntl = 0xE0A1u;
constexpr uint32_t kRegVpcFsPrimitiveIdCntl = 0xE2A0u;
constexpr uint32_t kRegVpcSoOverride = 0xE2A2u;
constexpr uint32_t kRegPcGsParam = 0xE38Eu;
constexpr uint32_t kRegPcHsParam = 0xE38Fu;
constexpr uint32_t kRegTpl1TpFsRotationCntl = 0xE764u;
constexpr uint32_t kRegSpHsCtrlReg0 = 0xE600u;
constexpr uint32_t kRegSpGsCtrlReg0 = 0xE640u;
constexpr uint32_t kRegTpl1VsTexCount = 0xE700u;
constexpr uint32_t kRegTpl1FsTexCount = 0xE750u;
constexpr uint32_t kRegRbClearCntl = 0xE21Cu;
constexpr uint32_t kRegPcPowerCntl = 0xE3B0u;
constexpr uint32_t kRegVfdPowerCntl = 0xE4F0u;
constexpr uint32_t kRegRbCcuCntl = 0x0CC7u;
constexpr uint32_t kRegRbCntl = 0xE140u;
constexpr uint32_t kRegRbRenderCntl = 0xE141u;
constexpr uint32_t kRegGrasScCntl = 0xE0A0u;
constexpr uint32_t kRegRbDepthBufferInfo = 0xE1B2u;
constexpr uint32_t kRegGrasSuDepthBufferInfo = 0xE098u;
constexpr uint32_t kRegRbDepthFlagBufferBaseLo = 0xE240u;
constexpr uint32_t kRegRbStencilInfo = 0xE1C1u;
constexpr uint32_t kRegRbMrtBufInfo = 0xE152u;
constexpr uint32_t kRegSpFsMrtReg = 0xE5D3u;
constexpr uint32_t kRegRbMrtFlagBuffer = 0xE243u;
constexpr uint32_t kRegTpl1TpRasMsaaCntl = 0xE704u;
constexpr uint32_t kRegRbRasMsaaCntl = 0xE142u;
constexpr uint32_t kRegGrasScRasMsaaCntl = 0xE0A2u;
constexpr uint32_t kRegGrasLrzCntl = 0xE100u;
constexpr uint32_t kRegGrasSuLayered = 0xE093u;
constexpr uint32_t kRegVpcSoBufCntl = 0xE2A1u;
constexpr uint32_t kRegVpcSoBufferBaseLo0 = 0xE2A7u;
constexpr uint32_t kRegVpcSoBufferOffset0 = 0xE2ABu;
constexpr uint32_t kRegVpcSoFlushBaseLo0 = 0xE2ACu;
constexpr uint32_t kRegVpcSoBufferBaseLo1 = 0xE2AEu;
constexpr uint32_t kRegVpcSoBufferOffset1 = 0xE2B2u;
constexpr uint32_t kRegVpcSoBufferOffset2 = 0xE2B9u;
constexpr uint32_t kRegVpcSoBufferOffset3 = 0xE2C0u;
constexpr uint32_t kRegPcGsLayered = 0xE38Du;
constexpr uint32_t kRegUnknownE004 = 0xE004u;
constexpr uint32_t kRegUnknownE5Ab = 0xE5ABu;
constexpr uint32_t kRegUnknownE5C2 = 0xE5C2u;
constexpr uint32_t kRegUnknownE5Dbu = 0xE5DBu;
constexpr uint32_t kRegUnknownE7C0 = 0xE7C0u;
constexpr uint32_t kRegUnknownE7C5 = 0xE7C5u;
constexpr uint32_t kRegUnknownE7Ca = 0xE7CAu;
constexpr uint32_t kRegUnknownE7Cf = 0xE7CFu;
constexpr uint32_t kRegUnknownE7D4 = 0xE7D4u;
constexpr uint32_t kRegUnknownE7D9 = 0xE7D9u;
constexpr uint32_t kRegGrasScScreenScissorTl0 = 0xE0AAu;
constexpr uint32_t kRegGrasScViewportScissorTl0 = 0xE0CAu;
constexpr uint32_t kRegGrasScWindowScissorTl = 0xE0EAu;
constexpr uint32_t kRegRbWindowOffset = 0xE1D0u;
constexpr uint32_t kRegRbResolveCntl1 = 0xE211u;
constexpr uint32_t kRegPcRasterCntl = 0xE388u;
constexpr uint32_t kRegGrasSuConservativeRasCntl = 0xE099u;
constexpr uint32_t kRegGrasScScreenScissorCntl = 0xE0A4u;
constexpr uint32_t kRegSpVsConfigMaxConst = 0xE58Au;
constexpr uint32_t kRegSpFsConfigMaxConst = 0xE58Bu;
constexpr uint32_t kRegUnknownE292 = 0xE292u;
constexpr uint32_t kRegHlsqUpdateCntl = 0xE78Au;
constexpr uint32_t kRegPcRestartIndex = 0xE38Cu;
constexpr uint32_t kRegGrasClVportXoffset0 = 0xE010u;
constexpr uint32_t kRegRbMrtControl0 = 0xE150u;
constexpr uint32_t kRegRbMrtBlendControl0 = 0xE151u;
constexpr uint32_t kRegSpBlendCntl = 0xE5C9u;
constexpr uint32_t kRegRbBlendCntl = 0xE1A9u;
constexpr uint32_t kRegRbRenderComponents = 0xE147u;
constexpr uint32_t kRegRbFsOutputCntl = 0xE146u;
constexpr uint32_t kRegSpFsOutputCntl = 0xE5CAu;
constexpr uint32_t kRegRbAlphaControl = 0xE1A8u;
constexpr uint32_t kRegRbStencilControl = 0xE1C0u;
constexpr uint32_t kRegRbStencilRefMask = 0xE1C6u;
constexpr uint32_t kRegRbDepthCntl = 0xE1B1u;
constexpr uint32_t kRegRbDepthPlaneCntl = 0xE1B0u;
constexpr uint32_t kRegGrasSuDepthPlaneCntl = 0xE094u;
constexpr uint32_t kRegGrasSuCntl = 0xE090u;
constexpr uint32_t kRegGrasSuPointMinMax = 0xE091u;
constexpr uint32_t kRegGrasSuPointSize = 0xE092u;
constexpr uint32_t kRegGrasSuPolyOffsetScale = 0xE095u;
constexpr uint32_t kRegGrasClCntl = 0xE000u;
constexpr uint32_t kRegPcPrimitiveCntl = 0xE384u;
constexpr uint32_t kRegVfdIndexOffset = 0xE408u;
constexpr uint32_t kRegHlsqVsConfig = 0xE78Bu;
constexpr uint32_t kRegVfdControl0 = 0xE400u;
constexpr uint32_t kRegSpVsObjStartLo = 0xE5ACu;
constexpr uint32_t kRegSpFsObjStartLo = 0xE5C3u;
constexpr uint32_t kRegVfdFetch = 0xE40Au;

constexpr uint32_t kGrasSuCnltFixed = 0x10u;
constexpr uint32_t kGrasSuPointMinMaxFixed = 0x00100010u;
constexpr uint32_t kGrasSuPointSizeFixed = 0x10u;
constexpr uint32_t kRbMrtControlFixed = 0x7E0u;
constexpr uint32_t kRbBlendCntlFixed = 0xFFFF0000u;
constexpr uint32_t kSpBlendCntlFixed = 0x100u;
constexpr uint32_t kRbDepthCntlNoDepth = 0x1Cu;
constexpr uint32_t kRbDepthCntlPolluted = 0x5Fu;

uint32_t float_bits(float value)
{
    uint32_t bits = 0u;
    std::memcpy(&bits, &value, sizeof(bits));
    return bits;
}

bool valid_span(uint64_t address, uint64_t size)
{
    return size != 0u && address <= kU64Max - (size - 1u);
}

bool sum_fits(uint64_t a, uint64_t b, uint64_t *out = nullptr)
{
    if (a > kU64Max - b) return false;
    if (out != nullptr) *out = a + b;
    return true;
}

enum class OpKind : uint8_t {
    BeginStage = 0u,
    EndStage,
    NopSkip,
    Pkt4,
    Pkt7,
    WaitIdle,
    Reloc4,
    Reloc7,
    ProgramVfdChunk,
};

struct SpecOp {
    OpKind kind = OpKind::Pkt4;
    Stage stage = Stage::Count;
    uint32_t a = 0u;
    std::array<uint32_t, 7u> values{};
    uint8_t count = 0u;
    uint8_t field = 0u;
    uint8_t site = 0u;
    uint8_t buffer_kind = 0u;
    uint32_t addend = 0u;
    uint32_t access_size = 0u;
    uint32_t required_length = 0u;
    bool write = false;
};

struct OpList {
    std::array<SpecOp, 256u> ops{};
    size_t count = 0u;

    bool push(const SpecOp &op)
    {
        if (count >= ops.size()) return false;
        ops[count++] = op;
        return true;
    }

    bool begin(Stage stage)
    {
        SpecOp op{};
        op.kind = OpKind::BeginStage;
        op.stage = stage;
        return push(op);
    }

    bool end(Stage stage)
    {
        SpecOp op{};
        op.kind = OpKind::EndStage;
        op.stage = stage;
        return push(op);
    }

    bool nop(uint32_t payload_count)
    {
        SpecOp op{};
        op.kind = OpKind::NopSkip;
        op.count = static_cast<uint8_t>(payload_count);
        return push(op);
    }

    bool wait()
    {
        SpecOp op{};
        op.kind = OpKind::WaitIdle;
        return push(op);
    }

    bool program_chunk()
    {
        SpecOp op{};
        op.kind = OpKind::ProgramVfdChunk;
        return push(op);
    }

    bool pkt4(uint32_t reg, std::initializer_list<uint32_t> values)
    {
        SpecOp op{};
        op.kind = OpKind::Pkt4;
        op.a = reg;
        op.count = static_cast<uint8_t>(values.size());
        size_t i = 0u;
        for (uint32_t value : values) {
            if (i >= op.values.size()) return false;
            op.values[i++] = value;
        }
        return op.count <= 7u && push(op);
    }

    bool pkt7(uint32_t opcode, std::initializer_list<uint32_t> values)
    {
        SpecOp op{};
        op.kind = OpKind::Pkt7;
        op.a = opcode;
        op.count = static_cast<uint8_t>(values.size());
        size_t i = 0u;
        for (uint32_t value : values) {
            if (i >= op.values.size()) return false;
            op.values[i++] = value;
        }
        return op.count <= 7u && push(op);
    }

    bool reloc4(uint32_t reg, std::initializer_list<uint32_t> values,
                uint8_t field, RelocSiteV35 site, BufferKind kind,
                uint32_t addend, uint32_t access_size, bool write,
                uint32_t required_length, Stage stage)
    {
        SpecOp op{};
        op.kind = OpKind::Reloc4;
        op.a = reg;
        op.count = static_cast<uint8_t>(values.size());
        op.field = field;
        op.site = static_cast<uint8_t>(site);
        op.buffer_kind = static_cast<uint8_t>(kind);
        op.addend = addend;
        op.access_size = access_size;
        op.write = write;
        op.required_length = required_length;
        op.stage = stage;
        size_t i = 0u;
        for (uint32_t value : values) {
            if (i >= op.values.size()) return false;
            op.values[i++] = value;
        }
        if (field + 1u >= op.count) return false;
        op.values[field] = 0u;
        op.values[field + 1u] = 0u;
        return push(op);
    }

    bool reloc7(uint32_t opcode, std::initializer_list<uint32_t> values,
                uint8_t field, RelocSiteV35 site, BufferKind kind,
                uint32_t addend, uint32_t access_size, bool write,
                uint32_t required_length, Stage stage)
    {
        SpecOp op{};
        op.kind = OpKind::Reloc7;
        op.a = opcode;
        op.count = static_cast<uint8_t>(values.size());
        op.field = field;
        op.site = static_cast<uint8_t>(site);
        op.buffer_kind = static_cast<uint8_t>(kind);
        op.addend = addend;
        op.access_size = access_size;
        op.write = write;
        op.required_length = required_length;
        op.stage = stage;
        size_t i = 0u;
        for (uint32_t value : values) {
            if (i >= op.values.size()) return false;
            op.values[i++] = value;
        }
        if (field + 1u >= op.count) return false;
        op.values[field] = 0u;
        op.values[field + 1u] = 0u;
        return push(op);
    }
};


bool add_pollution_ops(OpList &ops)
{
    if (!ops.begin(Stage::PriorPollution)) return false;
    if (!ops.pkt4(kRegGrasScScreenScissorTl0, {0u, 0u})) return false;
    if (!ops.pkt4(kRegGrasScViewportScissorTl0, {0u, 0u})) return false;
    if (!ops.pkt4(kRegGrasScWindowScissorTl, {0u, 0u})) return false;
    if (!ops.pkt4(kRegGrasClVportXoffset0, {0u, 0u, 0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegRbMrtBufInfo, {0u, 0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegRbRenderComponents, {0u})) return false;
    if (!ops.pkt4(kRegRbDepthCntl, {kRbDepthCntlPolluted})) return false;
    if (!ops.pkt4(kRegSpBlendCntl, {0x1FFu})) return false;
    if (!ops.pkt4(kRegRbBlendCntl, {0xFFu})) return false;
    if (!ops.pkt4(kRegRbRenderCntl, {0u})) return false;
    if (!ops.pkt4(kRegGrasScCntl, {0u})) return false;
    return ops.end(Stage::PriorPollution);
}

bool build_ops(uint32_t sequence, uint32_t extra_leading_nops, bool prior_pollution, OpList &ops)
{
    if (extra_leading_nops > 16u) return false;
    if (extra_leading_nops != 0u && !ops.nop(extra_leading_nops)) return false;
    if (prior_pollution && !add_pollution_ops(ops)) return false;

    const std::array<uint32_t, 6u> viewport = {
        float_bits(static_cast<float>(kWidth) / 2.0f),
        float_bits(static_cast<float>(kWidth) / 2.0f),
        float_bits(static_cast<float>(kHeight) / 2.0f),
        float_bits(static_cast<float>(kHeight) / 2.0f),
        float_bits(0.5f), float_bits(0.5f),
    };
    if (!ops.begin(Stage::Restore)) return false;
    if (!ops.pkt7(kCpSetRenderMode, {1u, 0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUcheCacheInvalidateMinLo, {0u, 0u, 0u, 0u, 0x12u})) return false;
    if (!ops.wait()) return false;
    if (!ops.pkt4(kRegHlsqUpdateCntl, {0x000FFFFFu})) return false;
    if (!ops.pkt4(kRegPcRestartIndex, {0xFFFFFFFFu})) return false;
    if (!ops.pkt4(kRegPcRasterCntl, {0x12u})) return false;
    if (!ops.pkt4(kRegGrasSuPointMinMax, {0xFFC00010u, 0x8u})) return false;
    if (!ops.pkt4(kRegGrasSuConservativeRasCntl, {0u})) return false;
    if (!ops.pkt4(kRegGrasScScreenScissorCntl, {0u})) return false;
    if (!ops.pkt4(kRegSpVsConfigMaxConst, {0u})) return false;
    if (!ops.pkt4(kRegSpFsConfigMaxConst, {0u})) return false;
    if (!ops.pkt4(kRegUnknownE292, {0u, 0u})) return false;
    if (!ops.pkt4(kRegRbModeCntl, {0x44u})) return false;
    if (!ops.pkt4(kRegRbDbgEcoCntl, {0x00100000u})) return false;
    if (!ops.pkt4(kRegVfdModeCntl, {0u})) return false;
    if (!ops.pkt4(kRegPcModeCntl, {0x1Fu})) return false;
    if (!ops.pkt4(kRegSpModeCntl, {0x1Eu})) return false;
    if (!ops.pkt4(kRegSpDbgEcoCntl, {0x800u})) return false;
    if (!ops.pkt4(kRegHlsqDbgEcoCntl, {0u})) return false;
    if (!ops.pkt4(kRegVpcDbgEcoCntl, {0x800400u})) return false;
    if (!ops.pkt4(kRegTpl1ModeCntl, {0x544u})) return false;
    if (!ops.pkt4(kRegHlsqTimeoutThreshold0, {0x80u, 0u})) return false;
    if (!ops.pkt4(kRegVpcDbgEcoCntl, {0x400u})) return false;
    if (!ops.pkt4(kRegHlsqModeCntl, {1u})) return false;
    if (!ops.pkt4(kRegVpcModeCntl, {0u})) return false;
    if (!ops.pkt7(kCpSetDrawState, {0x00040000u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegGrasSuConservativeRasCntl, {0u})) return false;
    if (!ops.pkt4(kRegGrasScBinCntl, {0u})) return false;
    if (!ops.pkt4(kRegGrasScBinCntl, {0u})) return false;
    if (!ops.pkt4(kRegVpcFsPrimitiveIdCntl, {0xFFu})) return false;
    if (!ops.pkt4(kRegVpcSoOverride, {1u})) return false;
    if (!ops.pkt4(kRegVpcSoBufferBaseLo0, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegVpcSoFlushBaseLo0, {0u, 0u})) return false;
    if (!ops.pkt4(kRegPcGsParam, {0u})) return false;
    if (!ops.pkt4(kRegPcHsParam, {0u})) return false;
    if (!ops.pkt4(kRegTpl1TpFsRotationCntl, {0u})) return false;
    if (!ops.pkt4(kRegUnknownE004, {0u})) return false;
    if (!ops.pkt4(kRegGrasSuLayered, {0u})) return false;
    if (!ops.pkt4(kRegVpcSoBufCntl, {0u})) return false;
    if (!ops.pkt4(kRegVpcSoBufferOffset0, {0u})) return false;
    if (!ops.pkt4(kRegPcGsLayered, {0u})) return false;
    if (!ops.pkt4(kRegUnknownE5Ab, {0u})) return false;
    if (!ops.pkt4(kRegUnknownE5C2, {0u})) return false;
    if (!ops.pkt4(kRegVpcSoBufferBaseLo1, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegVpcSoBufferOffset1, {0u, 0u, 0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegVpcSoBufferOffset2, {0u, 0u, 0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegVpcSoBufferOffset3, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE5Dbu, {0u})) return false;
    if (!ops.pkt4(kRegSpHsCtrlReg0, {0u})) return false;
    if (!ops.pkt4(kRegSpGsCtrlReg0, {0u})) return false;
    if (!ops.pkt4(kRegTpl1VsTexCount, {0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegTpl1FsTexCount, {0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE7C0, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE7C5, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE7Ca, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE7Cf, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE7D4, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegUnknownE7D9, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegRbClearCntl, {0u})) return false;
    if (!ops.end(Stage::Restore)) return false;

    if (!ops.begin(Stage::SysmemPrep)) return false;
    if (!ops.pkt4(kRegGrasLrzCntl, {1u})) return false;
    if (!ops.pkt7(kCpEventWrite, {kEventLrzFlush})) return false;
    if (!ops.pkt4(kRegGrasLrzCntl, {0u})) return false;
    if (!ops.pkt7(kCpSkipIb2EnableGlobal, {0u})) return false;
    if (!ops.pkt7(kCpEventWrite, {kEventPcCcuInvalidateColor})) return false;
    if (!ops.pkt4(kRegPcPowerCntl, {kPowerValue})) return false;
    if (!ops.pkt4(kRegVfdPowerCntl, {kPowerValue})) return false;
    if (!ops.wait()) return false;
    if (!ops.pkt4(kRegRbCcuCntl, {0x10000000u})) return false;
    if (!ops.pkt4(kRegRbCntl, {0x00020000u})) return false;
    if (!ops.pkt4(kRegGrasScWindowScissorTl, {0u, kBr})) return false;
    if (!ops.pkt4(kRegRbResolveCntl1, {0u, kBr})) return false;
    if (!ops.pkt4(kRegRbWindowOffset, {0u})) return false;
    if (!ops.pkt4(kRegVpcSoOverride, {0u})) return false;
    if (!ops.pkt7(kCpSetVisibilityOverride, {1u})) return false;
    if (!ops.pkt4(kRegRbDepthBufferInfo, {0u, 0u, 0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegGrasSuDepthBufferInfo, {0u})) return false;
    if (!ops.pkt4(kRegRbDepthFlagBufferBaseLo, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegRbStencilInfo, {0u})) return false;
    for (uint32_t i = 0u; i < 8u; ++i) {
        if (i == 0u) {
            if (!ops.reloc4(kRegRbMrtBufInfo,
                            {kTargetInfo, kTargetPitch, kTargetArrayPitch, 0u, 0u},
                            3u, RelocSiteV35::Target, BufferKind::Target,
                            0u, kFrameBytes, true, kFrameBytes,
                            Stage::SysmemPrep))
                return false;
            if (!ops.pkt4(kRegSpFsMrtReg + i, {0x30u})) return false;
        } else {
            if (!ops.pkt4(kRegRbMrtBufInfo + 7u * i,
                          {0u, 0u, 0u, 0u, 0u})) return false;
            if (!ops.pkt4(kRegSpFsMrtReg + i, {0u})) return false;
        }
        if (!ops.pkt4(kRegRbMrtFlagBuffer + 4u * i,
                      {0u, 0u, 0u, 0u})) return false;
    }
    if (!ops.pkt4(kRegTpl1TpRasMsaaCntl, {0u, 4u})) return false;
    if (!ops.pkt4(kRegRbRasMsaaCntl, {0u, 4u})) return false;
    if (!ops.pkt4(kRegGrasScRasMsaaCntl, {0u, 4u})) return false;
    if (!ops.end(Stage::SysmemPrep)) return false;

    if (!ops.begin(Stage::DrawState)) return false;
    if (!ops.pkt4(kRegGrasScScreenScissorTl0, {0u, kBr})) return false;
    if (!ops.pkt4(kRegGrasScViewportScissorTl0, {0u, kBr})) return false;
    if (!ops.pkt4(kRegGrasClVportXoffset0,
                  {viewport[0], viewport[1], viewport[2],
                   viewport[3], viewport[4], viewport[5]})) return false;
    if (!ops.pkt4(kRegRbMrtControl0, {kRbMrtControlFixed})) return false;
    if (!ops.pkt4(kRegRbMrtBlendControl0, {0u})) return false;
    if (!ops.pkt4(kRegSpBlendCntl, {kSpBlendCntlFixed})) return false;
    if (!ops.pkt4(kRegRbBlendCntl, {kRbBlendCntlFixed})) return false;
    if (!ops.pkt4(kRegRbRenderComponents, {0xFu})) return false;
    if (!ops.pkt4(kRegRbFsOutputCntl, {1u})) return false;
    if (!ops.pkt4(kRegSpFsOutputCntl, {kSpFsOutputCntl})) return false;
    if (!ops.pkt4(kRegRbAlphaControl, {0u})) return false;
    if (!ops.pkt4(kRegRbStencilControl, {0u})) return false;
    if (!ops.pkt4(kRegRbStencilRefMask, {0u, 0u})) return false;
    if (!ops.pkt4(kRegRbDepthCntl, {kRbDepthCntlNoDepth})) return false;
    if (!ops.pkt4(kRegRbDepthPlaneCntl, {0u})) return false;
    if (!ops.pkt4(kRegGrasSuDepthPlaneCntl, {0u})) return false;
    if (!ops.pkt4(kRegGrasSuCntl, {kGrasSuCnltFixed})) return false;
    if (!ops.pkt4(kRegGrasSuPointMinMax, {kGrasSuPointMinMaxFixed})) return false;
    if (!ops.pkt4(kRegGrasSuPointSize, {kGrasSuPointSizeFixed})) return false;
    if (!ops.pkt4(kRegGrasSuPolyOffsetScale, {0u, 0u, 0u})) return false;
    if (!ops.pkt4(kRegGrasClCntl, {0u})) return false;
    if (!ops.pkt4(kRegPcPrimitiveCntl, {kPcPrimitiveCntl})) return false;
    if (!ops.end(Stage::DrawState)) return false;

    if (!ops.begin(Stage::ProgramVfd)) return false;
    if (!ops.program_chunk()) return false;
    if (!ops.end(Stage::ProgramVfd)) return false;

    if (!ops.begin(Stage::Draw)) return false;
    if (!ops.pkt4(kRegVfdIndexOffset, {0u, 0u})) return false;
    if (!ops.pkt4(kRegPcRestartIndex, {0xFFFFFFFFu})) return false;
    if (!ops.pkt4(kRegRbRenderCntl, {0x8u})) return false;
    if (!ops.pkt4(kRegGrasScCntl, {0x8u})) return false;
    if (!ops.reloc7(kCpDrawIndxOffset,
                    {0x404u, 1u, 3u, 0u, 0u, 0u, 3u}, 4u,
                    RelocSiteV35::Index, BufferKind::Index, 0u, 6u, false, 6u,
                    Stage::Draw)) return false;
    if (!ops.end(Stage::Draw)) return false;

    if (!ops.begin(Stage::SysmemFini)) return false;
    if (!ops.pkt7(kCpSkipIb2EnableGlobal, {0u})) return false;
    if (!ops.pkt4(kRegGrasLrzCntl, {1u})) return false;
    if (!ops.pkt7(kCpEventWrite, {kEventLrzFlush})) return false;
    if (!ops.pkt4(kRegGrasLrzCntl, {0u})) return false;
    if (!ops.reloc7(kCpEventWrite, {kEventPcCcuFlushColorTs, 0u, 0u, 0u},
                    1u, RelocSiteV35::SysmemFlushColor, BufferKind::Marker,
                    0u, 4u, true, 16u, Stage::SysmemFini)) return false;
    if (!ops.reloc7(kCpEventWrite, {kEventPcCcuFlushDepthTs, 0u, 0u, 0u},
                    1u, RelocSiteV35::SysmemFlushDepth, BufferKind::Marker,
                    0u, 4u, true, 16u, Stage::SysmemFini)) return false;
    if (!ops.end(Stage::SysmemFini)) return false;

    if (!ops.begin(Stage::Fence)) return false;
    if (!ops.reloc7(kCpEventWrite, {kEventCacheFlushTs, 0u, 0u, sequence},
                    1u, RelocSiteV35::CompletionFence, BufferKind::Marker,
                    8u, 4u, true, 16u, Stage::Fence)) return false;
    return ops.end(Stage::Fence);
}


struct V31ChunkInfo {
    V31CommandBuffer buffer{};
    std::array<AdrenoPM4Packet, 128u> packets{};
    size_t packet_count = 0u;
    size_t start_packet = 0u;
    size_t end_packet = 0u;
};

Status build_v31_chunk(uint32_t sequence, V31ChunkInfo *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    V31ChunkInfo info{};
    Status s = v31::encode_triangle(sequence, info.buffer);
    if (s != Status::Ok) return s;
    const AdrenoPM4Status ps = AdrenoPM4Plan(
        info.buffer.words.data(), info.buffer.count, info.packets.data(),
        info.packets.size(), &info.packet_count);
    if (ps != AdrenoPM4Success)
        return ps == AdrenoPM4Capacity ? Status::Capacity : Status::InvalidArgument;
    bool started = false;
    for (size_t i = 0u; i < info.packet_count; ++i) {
        const AdrenoPM4Packet &p = info.packets[i];
        if (!started && p.type == 4u && p.identifier == kRegHlsqVsConfig) {
            info.start_packet = i;
            started = true;
        }
        if (started && p.type == 4u && p.identifier == kRegVfdControl0) {
            info.end_packet = i;
            *out = info;
            return Status::Ok;
        }
    }
    return Status::InvalidArgument;
}

struct ChunkReloc {
    bool active = false;
    RelocSiteV35 site = RelocSiteV35::Count;
    BufferKind kind = BufferKind::Count;
    uint32_t addend = 0u;
    uint32_t access_size = 0u;
    bool write = false;
    uint32_t required_length = 0u;
};

ChunkReloc chunk_reloc_for(const AdrenoPM4Packet &packet)
{
    if (packet.type != 4u) return {};
    if (packet.identifier == kRegSpVsObjStartLo)
        return {true, RelocSiteV35::VsObject, BufferKind::VsCode, 0u, 128u,
                false, 128u};
    if (packet.identifier == kRegSpFsObjStartLo)
        return {true, RelocSiteV35::FsObject, BufferKind::FsCode, 0u, 128u,
                false, 128u};
    if (packet.identifier == kRegVfdFetch)
        return {true, RelocSiteV35::VertexFetch0, BufferKind::Vertex, 0u,
                36u, false, 36u};
    if (packet.identifier == kRegVfdFetch + 4u)
        return {true, RelocSiteV35::VertexFetch1, BufferKind::Vertex, 8u,
                28u, false, 36u};
    return {};
}

Status append_nop(V35CommandBuffer &out, uint32_t payload_count)
{
    if (payload_count > 16u) return Status::InvalidArgument;
    std::array<uint32_t, 16u> zeros{};
    return out.appendType7(kCpNop, zeros.data(), payload_count);
}

Status append_op(const SpecOp &op, uint32_t sequence,
                 const V31ChunkInfo &chunk, V35CommandBuffer &out,
                 std::array<RelocationSlot, kMaxRelocations> *slots,
                 size_t *slot_count,
                 std::array<StateSpan, kMaxStages> *spans,
                 size_t *span_count,
                 std::array<uint32_t, kMaxStages> *stage_starts,
                 std::array<std::pair<uint32_t, uint32_t>, 2u> *code_spans,
                 size_t *code_span_count)
{
    (void)sequence;
    switch (op.kind) {
    case OpKind::BeginStage: {
        const size_t idx = static_cast<size_t>(op.stage);
        if (idx >= kMaxStages) return Status::InvalidArgument;
        (*stage_starts)[idx] = static_cast<uint32_t>(out.count);
        return Status::Ok;
    }
    case OpKind::EndStage: {
        const size_t idx = static_cast<size_t>(op.stage);
        if (idx >= kMaxStages || *span_count >= kMaxStages)
            return Status::InvalidArgument;
        (*spans)[(*span_count)++] = StateSpan{
            op.stage, (*stage_starts)[idx], static_cast<uint32_t>(out.count)};
        return Status::Ok;
    }
    case OpKind::NopSkip:
        return append_nop(out, op.count);
    case OpKind::Pkt4:
        return out.appendRegisterWrite(op.a, op.values.data(), op.count);
    case OpKind::Pkt7:
        return out.appendType7(op.a, op.values.data(), op.count);
    case OpKind::WaitIdle:
        return out.appendWaitForIdle();
    case OpKind::Reloc4: {
        if (*slot_count >= kMaxRelocations) return Status::Capacity;
        const size_t before = out.count;
        Status s = out.appendRegisterWrite(op.a, op.values.data(), op.count);
        if (s != Status::Ok) return s;
        (*slots)[(*slot_count)++] = RelocationSlot{
            static_cast<RelocSiteV35>(op.site),
            static_cast<BufferKind>(op.buffer_kind),
            op.addend, static_cast<uint32_t>(before + 1u + op.field),
            op.access_size, op.write, op.required_length, op.stage};
        return Status::Ok;
    }
    case OpKind::Reloc7: {
        if (*slot_count >= kMaxRelocations) return Status::Capacity;
        const size_t before = out.count;
        Status s = out.appendType7(op.a, op.values.data(), op.count);
        if (s != Status::Ok) return s;
        (*slots)[(*slot_count)++] = RelocationSlot{
            static_cast<RelocSiteV35>(op.site),
            static_cast<BufferKind>(op.buffer_kind),
            op.addend, static_cast<uint32_t>(before + 1u + op.field),
            op.access_size, op.write, op.required_length, op.stage};
        return Status::Ok;
    }
    case OpKind::ProgramVfdChunk: {
        for (size_t pi = chunk.start_packet; pi <= chunk.end_packet; ++pi) {
            const AdrenoPM4Packet &p = chunk.packets[pi];
            const size_t before = out.count;
            if (p.type == 4u) {
                std::array<uint32_t, 8u> payload{};
                if (p.payload_words > payload.size())
                    return Status::InvalidArgument;
                for (uint32_t i = 0u; i < p.payload_words; ++i)
                    payload[i] = chunk.buffer.words[p.header_word + 1u + i];
                const ChunkReloc rel = chunk_reloc_for(p);
                if (rel.active) {
                    if (p.payload_words < 2u || *slot_count >= kMaxRelocations)
                        return Status::Capacity;
                    payload[0] = 0u;
                    payload[1] = 0u;
                    (*slots)[(*slot_count)++] = RelocationSlot{
                        rel.site, rel.kind, rel.addend,
                        static_cast<uint32_t>(before + 1u), rel.access_size,
                        rel.write, rel.required_length, Stage::ProgramVfd};
                }
                Status s = out.appendRegisterWrite(p.identifier,
                                                   payload.data(), p.payload_words);
                if (s != Status::Ok) return s;
            } else if (p.type == 7u) {
                const uint32_t *payload =
                    chunk.buffer.words.data() + p.header_word + 1u;
                const bool code = p.identifier == kCpLoadState4 &&
                                  p.payload_words == 35u;
                Status s = out.appendType7(p.identifier, payload,
                                           p.payload_words);
                if (s != Status::Ok) return s;
                if (code && *code_span_count < code_spans->size()) {
                    (*code_spans)[(*code_span_count)++] = {
                        static_cast<uint32_t>(before + 4u),
                        static_cast<uint32_t>(before + 4u + 32u)};
                }
            } else {
                return Status::InvalidArgument;
            }
        }
        return Status::Ok;
    }
    default:
        return Status::InvalidArgument;
    }
}

Status emit_ops(const OpList &ops, uint32_t sequence,
                const V31ChunkInfo &chunk, V35Template *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    V35Template templ{};
    std::array<uint32_t, kMaxStages> stage_starts{};
    Status s = Status::Ok;
    for (size_t i = 0u; i < ops.count; ++i) {
        s = append_op(ops.ops[i], sequence, chunk, templ.words,
                      &templ.slots, &templ.slot_count,
                      &templ.state_spans, &templ.state_span_count,
                      &stage_starts, &templ.code_spans,
                      &templ.code_span_count);
        if (s != Status::Ok) return s;
    }
    templ.sequence = sequence;
    *out = templ;
    return Status::Ok;
}


Status set_register(RegisterState &regs, uint32_t reg, uint32_t value)
{
    return regs.set(reg, value);
}

Status decode_chunk(const V31ChunkInfo &chunk,
                    const std::array<AdrenoPM4Packet, kMaxPackets> &packets,
                    size_t packet_count, size_t *packet_index,
                    uint32_t *word_cursor, V35Decoded *out)
{
    for (size_t fi = chunk.start_packet; fi <= chunk.end_packet; ++fi) {
        if (*packet_index >= packet_count) return Status::InvalidArgument;
        const AdrenoPM4Packet &expected = chunk.packets[fi];
        const AdrenoPM4Packet &actual = packets[*packet_index];
        if (actual.header_word != *word_cursor ||
            actual.type != expected.type ||
            actual.identifier != expected.identifier ||
            actual.payload_words != expected.payload_words)
            return Status::InvalidArgument;
        const ChunkReloc rel = chunk_reloc_for(expected);
        if (actual.type == 4u) {
            if (rel.active) {
                if (actual.payload_words < 2u ||
                    out->observed_count >= kMaxRelocations)
                    return Status::Capacity;
                const uint32_t lo = out->words.words[actual.header_word + 1u];
                const uint32_t hi = out->words.words[actual.header_word + 2u];
                for (uint32_t i = 0u; i < actual.payload_words; ++i) {
                    const uint32_t got = out->words.words[actual.header_word + 1u + i];
                    if (i >= 2u && got !=
                        chunk.buffer.words[expected.header_word + 1u + i])
                        return Status::InvalidArgument;
                    Status s = set_register(out->registers,
                                            actual.identifier + i, got);
                    if (s != Status::Ok) return s;
                }
                RelocationSlot slot{};
                slot.site = rel.site;
                slot.kind = rel.kind;
                slot.addend = rel.addend;
                slot.word_index = actual.header_word + 1u;
                slot.access_size = rel.access_size;
                slot.write = rel.write;
                slot.required_valid_length = rel.required_length;
                slot.stage = Stage::ProgramVfd;
                out->observed[out->observed_count++] = ObservedRelocation{
                    slot, static_cast<uint64_t>(lo) |
                          (static_cast<uint64_t>(hi) << 32)};
            } else {
                for (uint32_t i = 0u; i < actual.payload_words; ++i) {
                    const uint32_t got = out->words.words[actual.header_word + 1u + i];
                    if (got != chunk.buffer.words[expected.header_word + 1u + i])
                        return Status::InvalidArgument;
                    Status s = set_register(out->registers,
                                            actual.identifier + i, got);
                    if (s != Status::Ok) return s;
                }
            }
        } else if (actual.type == 7u) {
            for (uint32_t i = 0u; i < actual.payload_words; ++i) {
                if (out->words.words[actual.header_word + 1u + i] !=
                    chunk.buffer.words[expected.header_word + 1u + i])
                    return Status::InvalidArgument;
            }
            if (actual.identifier == kCpLoadState4 && actual.payload_words == 35u) {
                const uint32_t d0 = out->words.words[actual.header_word + 1u];
                const uint32_t d1 = out->words.words[actual.header_word + 2u];
                if (((d0 >> 16) & 0x3u) == 0u && (d1 & 0x3u) == 0u) {
                    if (out->code_span_count >= out->code_spans.size())
                        return Status::Capacity;
                    out->code_spans[out->code_span_count++] = {
                        actual.header_word + 4u, actual.header_word + 4u + 32u};
                }
            }
        } else {
            return Status::InvalidArgument;
        }
        *word_cursor = actual.header_word + 1u + actual.payload_words;
        ++*packet_index;
    }
    return Status::Ok;
}

Status decode_v35_impl(const V35CommandBuffer &words, uint32_t sequence,
                       uint32_t extra_leading_nops, bool prior_pollution,
                       V35Decoded *out)
{
    if (out == nullptr || extra_leading_nops > 16u)
        return Status::InvalidArgument;
    OpList ops{};
    if (!build_ops(sequence, extra_leading_nops, prior_pollution, ops))
        return Status::InvalidArgument;
    V31ChunkInfo chunk{};
    Status s = build_v31_chunk(sequence, &chunk);
    if (s != Status::Ok) return s;
    V35Decoded decoded{};
    decoded.words = words;
    std::array<AdrenoPM4Packet, kMaxPackets> packets{};
    size_t packet_count = 0u;
    const AdrenoPM4Status ps = AdrenoPM4Plan(
        words.words.data(), words.count, packets.data(), packets.size(),
        &packet_count);
    if (ps != AdrenoPM4Success)
        return ps == AdrenoPM4Capacity ? Status::Capacity : Status::InvalidArgument;
    size_t pi = 0u;
    uint32_t cursor = 0u;
    std::array<uint32_t, kMaxStages> stage_starts{};
    for (size_t oi = 0u; oi < ops.count; ++oi) {
        const SpecOp &op = ops.ops[oi];
        if (op.kind == OpKind::BeginStage) {
            const size_t idx = static_cast<size_t>(op.stage);
            stage_starts[idx] = pi < packet_count ? packets[pi].header_word
                                                  : words.count;
            continue;
        }
        if (op.kind == OpKind::EndStage) {
            if (decoded.state_span_count >= decoded.state_spans.size())
                return Status::Capacity;
            decoded.state_spans[decoded.state_span_count++] = StateSpan{
                op.stage, stage_starts[static_cast<size_t>(op.stage)],
                static_cast<uint32_t>(pi < packet_count
                    ? packets[pi].header_word : words.count)};
            continue;
        }
        if (pi >= packet_count) return Status::InvalidArgument;
        const AdrenoPM4Packet &packet = packets[pi];
        if (op.kind == OpKind::NopSkip) {
            if (packet.type != 7u || packet.identifier != kCpNop ||
                packet.payload_words != op.count || packet.header_word != cursor)
                return Status::InvalidArgument;
            cursor = packet.header_word + 1u + packet.payload_words;
            ++pi;
        } else if (op.kind == OpKind::WaitIdle) {
            if (packet.type != 7u || packet.identifier != kCpWaitForIdle ||
                packet.payload_words != 0u || packet.header_word != cursor)
                return Status::InvalidArgument;
            cursor = packet.header_word + 1u;
            ++pi;
        } else if (op.kind == OpKind::Pkt4 || op.kind == OpKind::Reloc4) {
            if (packet.type != 4u || packet.identifier != op.a ||
                packet.payload_words != op.count || packet.header_word != cursor)
                return Status::InvalidArgument;
            for (uint32_t i = 0u; i < op.count; ++i) {
                const uint32_t got = words.words[packet.header_word + 1u + i];
                const bool addr = op.kind == OpKind::Reloc4 &&
                                  (i == op.field || i == op.field + 1u);
                if (!addr && got != op.values[i]) return Status::InvalidArgument;
                s = set_register(decoded.registers,
                                 packet.identifier + i, got);
                if (s != Status::Ok) return s;
            }
            if (op.kind == OpKind::Reloc4) {
                if (decoded.observed_count >= kMaxRelocations)
                    return Status::Capacity;
                const uint32_t lo = words.words[packet.header_word + 1u + op.field];
                const uint32_t hi = words.words[packet.header_word + 2u + op.field];
                RelocationSlot slot{};
                slot.site = static_cast<RelocSiteV35>(op.site);
                slot.kind = static_cast<BufferKind>(op.buffer_kind);
                slot.addend = op.addend;
                slot.word_index = packet.header_word + 1u + op.field;
                slot.access_size = op.access_size;
                slot.write = op.write;
                slot.required_valid_length = op.required_length;
                slot.stage = op.stage;
                decoded.observed[decoded.observed_count++] = ObservedRelocation{
                    slot, static_cast<uint64_t>(lo) |
                          (static_cast<uint64_t>(hi) << 32)};
            }
            cursor = packet.header_word + 1u + packet.payload_words;
            ++pi;
        } else if (op.kind == OpKind::Pkt7 || op.kind == OpKind::Reloc7) {
            if (packet.type != 7u || packet.identifier != op.a ||
                packet.payload_words != op.count || packet.header_word != cursor)
                return Status::InvalidArgument;
            for (uint32_t i = 0u; i < op.count; ++i) {
                const uint32_t got = words.words[packet.header_word + 1u + i];
                const bool addr = op.kind == OpKind::Reloc7 &&
                                  (i == op.field || i == op.field + 1u);
                if (!addr && got != op.values[i]) return Status::InvalidArgument;
            }
            if (op.kind == OpKind::Reloc7) {
                if (decoded.observed_count >= kMaxRelocations)
                    return Status::Capacity;
                const uint32_t lo = words.words[packet.header_word + 1u + op.field];
                const uint32_t hi = words.words[packet.header_word + 2u + op.field];
                RelocationSlot slot{};
                slot.site = static_cast<RelocSiteV35>(op.site);
                slot.kind = static_cast<BufferKind>(op.buffer_kind);
                slot.addend = op.addend;
                slot.word_index = packet.header_word + 1u + op.field;
                slot.access_size = op.access_size;
                slot.write = op.write;
                slot.required_valid_length = op.required_length;
                slot.stage = op.stage;
                decoded.observed[decoded.observed_count++] = ObservedRelocation{
                    slot, static_cast<uint64_t>(lo) |
                          (static_cast<uint64_t>(hi) << 32)};
            }
            cursor = packet.header_word + 1u + packet.payload_words;
            ++pi;
        } else if (op.kind == OpKind::ProgramVfdChunk) {
            s = decode_chunk(chunk, packets, packet_count, &pi, &cursor,
                             &decoded);
            if (s != Status::Ok) return s;
        } else {
            return Status::InvalidArgument;
        }
    }
    if (pi != packet_count || cursor != words.count)
        return Status::InvalidArgument;
    for (size_t i = 0u; i < decoded.observed_count; ++i) {
        const uint32_t start = decoded.observed[i].slot.word_index;
        const uint32_t end = start + 2u;
        for (size_t j = 0u; j < decoded.code_span_count; ++j) {
            if (start < decoded.code_spans[j].second &&
                decoded.code_spans[j].first < end)
                return Status::InvalidArgument;
        }
        decoded.addresses[static_cast<size_t>(decoded.observed[i].slot.site)] =
            decoded.observed[i].address;
    }
    decoded.packet_count = static_cast<uint32_t>(packet_count);
    *out = decoded;
    return Status::Ok;
}

}  // namespace


Status RegisterState::set(uint32_t reg, uint32_t value)
{
    for (size_t i = 0u; i < count; ++i) {
        if (registers[i] == reg) {
            values[i] = value;
            return Status::Ok;
        }
    }
    if (count >= registers.size()) return Status::Capacity;
    registers[count] = reg;
    values[count] = value;
    ++count;
    return Status::Ok;
}

bool RegisterState::get(uint32_t reg, uint32_t *value) const
{
    for (size_t i = 0u; i < count; ++i) {
        if (registers[i] == reg) {
            if (value != nullptr) *value = values[i];
            return true;
        }
    }
    return false;
}

static bool same_slot(const RelocationSlot &a, const RelocationSlot &b)
{
    return a.site == b.site && a.kind == b.kind && a.addend == b.addend &&
           a.word_index == b.word_index && a.access_size == b.access_size &&
           a.write == b.write &&
           a.required_valid_length == b.required_valid_length &&
           a.stage == b.stage;
}

static const v33::ControlledBuffer *find_buffer(
    const v33::BufferTable &table, BufferKind kind)
{
    for (const v33::ControlledBuffer &buffer : table.buffers)
        if (buffer.kind == kind) return &buffer;
    return nullptr;
}

Status build_v35_template(uint32_t sequence, V35Template &out,
                          uint32_t extra_leading_nops,
                          bool prior_pollution)
{
    OpList ops{};
    if (!build_ops(sequence, extra_leading_nops, prior_pollution, ops))
        return Status::InvalidArgument;
    V31ChunkInfo chunk{};
    Status s = build_v31_chunk(sequence, &chunk);
    if (s != Status::Ok) return s;
    V35Template templ{};
    s = emit_ops(ops, sequence, chunk, &templ);
    if (s != Status::Ok) return s;
    templ.sequence = sequence;
    templ.extra_leading_nops = extra_leading_nops;
    templ.prior_pollution = prior_pollution;
    s = validate_v35_template(templ, nullptr);
    if (s != Status::Ok) return s;
    out = templ;
    return Status::Ok;
}

Status decode_v35_stream(const V35CommandBuffer &words,
                         uint32_t sequence, uint32_t extra_leading_nops,
                         bool prior_pollution, V35Decoded *out)
{
    return decode_v35_impl(words, sequence, extra_leading_nops,
                           prior_pollution, out);
}

Status validate_v35_template(const V35Template &templ, V35Decoded *decoded)
{
    V35Decoded observed{};
    Status s = decode_v35_impl(templ.words, templ.sequence,
                               templ.extra_leading_nops,
                               templ.prior_pollution, &observed);
    if (s != Status::Ok) return s;
    if (observed.observed_count != templ.slot_count) return Status::InvalidArgument;
    for (size_t i = 0u; i < templ.slot_count; ++i) {
        if (!same_slot(observed.observed[i].slot, templ.slots[i]))
            return Status::InvalidArgument;
        if (observed.observed[i].address != 0u) return Status::InvalidArgument;
    }
    if (observed.code_span_count != templ.code_span_count)
        return Status::InvalidArgument;
    for (size_t i = 0u; i < templ.code_span_count; ++i)
        if (observed.code_spans[i] != templ.code_spans[i])
            return Status::InvalidArgument;
    if (observed.state_span_count != templ.state_span_count)
        return Status::InvalidArgument;
    for (size_t i = 0u; i < templ.state_span_count; ++i) {
        const StateSpan &a = observed.state_spans[i];
        const StateSpan &b = templ.state_spans[i];
        if (a.stage != b.stage || a.first_word != b.first_word ||
            a.end_word != b.end_word)
            return Status::InvalidArgument;
    }
    if (decoded != nullptr) *decoded = observed;
    return Status::Ok;
}

Status bind_v35_plan(const V35Template &templ,
                     const v33::BufferTable &table, V35Plan *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    Status s = v33::validate_layout(table);
    if (s != Status::Ok) return s;
    V35Plan plan{};
    if (templ.slot_count > plan.relocations.size()) return Status::Capacity;
    for (size_t i = 0u; i < templ.slot_count; ++i) {
        const RelocationSlot &slot = templ.slots[i];
        const v33::ControlledBuffer *buffer = find_buffer(table, slot.kind);
        if (buffer == nullptr) return Status::IovaNoMapping;
        plan.relocations[i] = BoundRelocation{slot, buffer->handle,
                                              buffer->generation};
        for (size_t j = 0u; j < i; ++j)
            if (plan.relocations[j].slot.site == slot.site)
                return Status::InvalidArgument;
    }
    plan.count = templ.slot_count;
    *out = plan;
    return Status::Ok;
}

static Status resolve_v35_bound(const v33::BufferTable &table,
                                const v33::ResolvedLayout &resolved,
                                const BoundRelocation &bound,
                                uint64_t *out)
{
    if (out == nullptr) return Status::InvalidArgument;
    const RelocationSlot &slot = bound.slot;
    const v33::ControlledBuffer *buffer = find_buffer(table, slot.kind);
    if (buffer == nullptr) return Status::IovaNoMapping;
    if (buffer->handle != bound.handle) return Status::IovaNoMapping;
    if (buffer->generation != bound.generation)
        return Status::IovaStaleGeneration;
    if (!buffer->active) return Status::IovaNoMapping;
    if (slot.write && !buffer->writable) return Status::IovaReadOnly;
    if (!slot.write && !buffer->readable) return Status::IovaInaccessible;
    if (buffer->valid_length != slot.required_valid_length)
        return Status::InvalidArgument;
    if (static_cast<uint64_t>(slot.addend) + slot.access_size >
        buffer->valid_length)
        return Status::IovaRange;
    uint64_t mapping_end = 0u;
    if (!sum_fits(buffer->data_offset,
                  static_cast<uint64_t>(slot.addend) + slot.access_size,
                  &mapping_end) || mapping_end > buffer->mapping_size)
        return Status::IovaRange;
    const uint64_t base = resolved.by_kind(slot.kind).iova;
    uint64_t address = 0u;
    if (!sum_fits(base, slot.addend, &address) ||
        !valid_span(address, slot.access_size))
        return Status::IovaOverflow;
    *out = address;
    return Status::Ok;
}

Status validate_v35_plan(const V35Template &templ,
                         const v33::BufferTable &table,
                         const V35Plan &plan,
                         std::array<uint64_t, kMaxRelocations> *addresses)
{
    Status s = validate_v35_template(templ, nullptr);
    if (s != Status::Ok) return s;
    if (plan.count != templ.slot_count) return Status::InvalidArgument;
    v33::ResolvedLayout resolved{};
    s = v33::resolve_layout(table, &resolved);
    if (s != Status::Ok) return s;
    std::array<uint64_t, kMaxRelocations> values{};
    for (size_t i = 0u; i < plan.count; ++i) {
        const BoundRelocation &bound = plan.relocations[i];
        if (!same_slot(bound.slot, templ.slots[i])) return Status::InvalidArgument;
        uint64_t address = 0u;
        s = resolve_v35_bound(table, resolved, bound, &address);
        if (s != Status::Ok) return s;
        const size_t site = static_cast<size_t>(bound.slot.site);
        if (site >= values.size()) return Status::InvalidArgument;
        values[site] = address;
    }
    if (addresses != nullptr) *addresses = values;
    return Status::Ok;
}

Status apply_v35_template(const V35Template &templ,
                          const v33::BufferTable &table,
                          const V35Plan *plan,
                          V35CommandBuffer *out_words,
                          V35Decoded *out_decoded,
                          V35Plan *out_plan)
{
    if (out_words == nullptr) return Status::InvalidArgument;
    V35Plan local_plan{};
    if (plan == nullptr) {
        Status s = bind_v35_plan(templ, table, &local_plan);
        if (s != Status::Ok) return s;
        plan = &local_plan;
    }
    std::array<uint64_t, kMaxRelocations> addresses{};
    Status s = validate_v35_plan(templ, table, *plan, &addresses);
    if (s != Status::Ok) return s;
    V35CommandBuffer result = templ.words;
    for (size_t i = 0u; i < plan->count; ++i) {
        const RelocationSlot &slot = plan->relocations[i].slot;
        const uint64_t address = addresses[static_cast<size_t>(slot.site)];
        result.words[slot.word_index] = static_cast<uint32_t>(address);
        result.words[slot.word_index + 1u] =
            static_cast<uint32_t>(address >> 32);
    }
    V35Decoded decoded{};
    s = decode_v35_impl(result, templ.sequence, templ.extra_leading_nops,
                        templ.prior_pollution, &decoded);
    if (s != Status::Ok) return s;
    if (decoded.observed_count != templ.slot_count)
        return Status::InvalidArgument;
    for (size_t i = 0u; i < templ.slot_count; ++i) {
        if (!same_slot(decoded.observed[i].slot, templ.slots[i]))
            return Status::InvalidArgument;
        const uint64_t expected =
            addresses[static_cast<size_t>(templ.slots[i].site)];
        if (decoded.observed[i].address != expected)
            return Status::InvalidArgument;
    }
    for (size_t i = 0u; i < templ.code_span_count; ++i) {
        const auto span = templ.code_spans[i];
        for (uint32_t j = span.first; j < span.second; ++j)
            if (result.words[j] != templ.words.words[j]) return Status::InvalidArgument;
    }
    bool permitted[2048]{};
    for (size_t i = 0u; i < plan->count; ++i) {
        const uint32_t index = plan->relocations[i].slot.word_index;
        if (index >= 2047u) return Status::InvalidArgument;
        permitted[index] = true;
        permitted[index + 1u] = true;
    }
    for (size_t i = 0u; i < result.count; ++i)
        if (result.words[i] != templ.words.words[i] && !permitted[i])
            return Status::InvalidArgument;
    *out_words = result;
    if (out_decoded != nullptr) *out_decoded = decoded;
    if (out_plan != nullptr) *out_plan = *plan;
    return Status::Ok;
}

Status relocate_v35_triangle(const V35Template &templ,
                             const v33::BufferTable &table,
                             V35CommandBuffer *out)
{
    return apply_v35_template(templ, table, nullptr, out, nullptr, nullptr);
}

Status enqueue_v35_triangle(RingV35 &ring,
                            const V35Template &templ,
                            const v33::BufferTable &table,
                            RingReservation *reservation,
                            V35CommandBuffer *out)
{
    V35CommandBuffer relocated{};
    Status s = relocate_v35_triangle(templ, table, &relocated);
    if (s != Status::Ok) return s;
    RingReservation local{};
    s = ring.allocate(relocated.words.data(), relocated.count, &local);
    if (s != Status::Ok) return s;
    if (reservation != nullptr) *reservation = local;
    if (out != nullptr) *out = relocated;
    return Status::Ok;
}

Status execute_v35_decoded(const V35Decoded &decoded,
                           const v33::BufferTable &table,
                           v31::Framebuffer *frame)
{
    if (frame == nullptr) return Status::InvalidArgument;
    v33::ResolvedLayout resolved{};
    Status s = v33::resolve_layout(table, &resolved);
    if (s != Status::Ok) return s;
    const auto expect_addr = [&decoded](RelocSiteV35 site, uint64_t value) {
        return decoded.addresses[static_cast<size_t>(site)] == value;
    };
    const v33::ResolvedBuffer &target = resolved.by_kind(BufferKind::Target);
    const v33::ResolvedBuffer &vertex = resolved.by_kind(BufferKind::Vertex);
    const v33::ResolvedBuffer &index = resolved.by_kind(BufferKind::Index);
    const v33::ResolvedBuffer &marker = resolved.by_kind(BufferKind::Marker);
    const v33::ResolvedBuffer &vs = resolved.by_kind(BufferKind::VsCode);
    const v33::ResolvedBuffer &fs = resolved.by_kind(BufferKind::FsCode);
    if (!target.writable || !marker.writable || !vertex.readable ||
        !index.readable || !vs.readable || !fs.readable)
        return Status::IovaInaccessible;
    if (!expect_addr(RelocSiteV35::Target, target.iova) ||
        !expect_addr(RelocSiteV35::VertexFetch0, vertex.iova) ||
        !expect_addr(RelocSiteV35::VertexFetch1, vertex.iova + 8u) ||
        !expect_addr(RelocSiteV35::VsObject, vs.iova) ||
        !expect_addr(RelocSiteV35::FsObject, fs.iova) ||
        !expect_addr(RelocSiteV35::Index, index.iova) ||
        !expect_addr(RelocSiteV35::SysmemFlushColor, marker.iova) ||
        !expect_addr(RelocSiteV35::SysmemFlushDepth, marker.iova) ||
        !expect_addr(RelocSiteV35::CompletionFence, marker.iova + 8u))
        return Status::InvalidArgument;
    if (decoded.code_span_count != 2u) return Status::InvalidArgument;
    const std::array<const std::array<uint32_t, 32u> *, 2u> binaries = {
        &v31::kVsBinaryWords, &v31::kFsBinaryWords};
    for (size_t i = 0u; i < decoded.code_span_count; ++i) {
        const auto span = decoded.code_spans[i];
        if (span.first + binaries[i]->size() > decoded.words.count)
            return Status::InvalidArgument;
        for (size_t j = 0u; j < binaries[i]->size(); ++j)
            if (decoded.words.words[span.first + j] != (*binaries[i])[j])
                return Status::InvalidArgument;
    }
    uint32_t value = 0u;
    if (!decoded.registers.get(kRegGrasScScreenScissorCntl, &value) ||
        value != 0u)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegVpcSoOverride, &value) || value != 0u)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegRbMrtBufInfo, &value) ||
        value != kTargetInfo)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegRbMrtBufInfo + 1u, &value) ||
        value != kTargetPitch)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegRbMrtBufInfo + 2u, &value) ||
        value != kTargetArrayPitch)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegRbDepthCntl, &value) ||
        value != kRbDepthCntlNoDepth)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegSpBlendCntl, &value) ||
        value != kSpBlendCntlFixed)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegRbBlendCntl, &value) ||
        value != kRbBlendCntlFixed)
        return Status::InvalidArgument;
    if (!decoded.registers.get(kRegGrasLrzCntl, &value) || value != 0u)
        return Status::InvalidArgument;

    v31::DecodedStream bridge{};
    bridge.bgra8 = true;
    bridge.width = kWidth;
    bridge.height = kHeight;
    bridge.pitch = kPitch;
    bridge.target_size = kFrameBytes;
    bridge.target_iova = target.iova;
    bridge.draw_count = 3u;
    bridge.draw_index_iova = index.iova;
    bridge.fence_address = marker.iova + 8u;
    for (uint32_t j = 0u; j < 2u; ++j) {
        uint32_t lo = 0u, hi = 0u, size = 0u, stride = 0u, instr = 0u, dest = 0u;
        if (!decoded.registers.get(kRegVfdFetch + 4u * j, &lo) ||
            !decoded.registers.get(kRegVfdFetch + 4u * j + 1u, &hi) ||
            !decoded.registers.get(kRegVfdFetch + 4u * j + 2u, &size) ||
            !decoded.registers.get(kRegVfdFetch + 4u * j + 3u, &stride) ||
            !decoded.registers.get(0xE48Au + 2u * j, &instr) ||
            !decoded.registers.get(0xE4CAu + j, &dest))
            return Status::InvalidArgument;
        bridge.vfd_fetch_base[j] = static_cast<uint64_t>(lo) |
                                   (static_cast<uint64_t>(hi) << 32);
        bridge.vfd_fetch_size[j] = size;
        bridge.vfd_fetch_stride[j] = stride;
        bridge.vfd_decode_instr[j] = instr;
        bridge.vfd_dest_cntl[j] = dest;
    }
    for (uint32_t i = 0u; i < 6u; ++i) {
        if (!decoded.registers.get(kRegGrasClVportXoffset0 + i,
                                   &bridge.viewport_bits[i]))
            return Status::InvalidArgument;
    }
    return v31::execute_decoded_triangle_with_vertex_base(
        bridge, vertex.iova, *frame);
}

Status replay_v35_state(const V35Decoded &decoded, RegisterState *state)
{
    if (state == nullptr) return Status::InvalidArgument;
    *state = decoded.registers;
    return Status::Ok;
}


KernelResources kernel_layout_a()
{
    return { "kernel_a", kKernelUserIbBaseA, kKernelPageSize,
             kKernelMemstoreBaseA, kKernelPageSize,
             kKernelMemstoreValidLength };
}

KernelResources kernel_layout_b()
{
    return { "kernel_b", kKernelUserIbBaseB, kKernelPageSize,
             kKernelMemstoreBaseB, kKernelPageSize,
             kKernelMemstoreValidLength };
}

Status validate_kernel_resources(const KernelResources &resources,
                                 uint64_t user_ib_bytes)
{
    if (resources.name == nullptr || resources.name[0] == '\0')
        return Status::InvalidArgument;
    const uint64_t page = kKernelPageSize;
    if (resources.user_ib_iova % page != 0u ||
        resources.memstore_iova % page != 0u)
        return Status::InvalidArgument;
    if (resources.user_ib_mapping_size < page ||
        resources.memstore_mapping_size < page ||
        resources.user_ib_mapping_size % page != 0u ||
        resources.memstore_mapping_size % page != 0u ||
        resources.user_ib_mapping_size > 0x1000000u ||
        resources.memstore_mapping_size > 0x1000000u)
        return Status::InvalidArgument;
    if (user_ib_bytes != 0u &&
        (user_ib_bytes > resources.user_ib_mapping_size ||
         (user_ib_bytes & 3u) != 0u))
        return Status::InvalidArgument;
    if (resources.memstore_valid_length < 12u ||
        resources.memstore_valid_length > resources.memstore_mapping_size)
        return Status::InvalidArgument;
    if (!valid_span(resources.user_ib_iova, resources.user_ib_mapping_size) ||
        !valid_span(resources.memstore_iova, resources.memstore_mapping_size))
        return Status::IovaOverflow;
    const uint64_t u_end = resources.user_ib_iova +
                           resources.user_ib_mapping_size - 1u;
    const uint64_t m_end = resources.memstore_iova +
                           resources.memstore_mapping_size - 1u;
    if (!(u_end < resources.memstore_iova || m_end < resources.user_ib_iova))
        return Status::IovaOverlap;
    return Status::Ok;
}

Status build_kernel_submission(const uint32_t *user_ib_words,
                               size_t user_ib_dwords,
                               uint32_t kernel_seq,
                               uint32_t context_timestamp,
                               uint32_t rb_timestamp,
                               const KernelResources &resources,
                               KernelCommandBuffer *out)
{
    if (out == nullptr || user_ib_words == nullptr || user_ib_dwords == 0u ||
        user_ib_dwords > 0x3FFFu)
        return Status::InvalidArgument;
    if (user_ib_dwords > resources.user_ib_mapping_size / 4u)
        return Status::Capacity;
    Status s = validate_kernel_resources(resources, user_ib_dwords * 4u);
    if (s != Status::Ok) return s;
    KernelCommandBuffer result{};
    result.clear();
    const uint32_t ib_lo = static_cast<uint32_t>(resources.user_ib_iova);
    const uint32_t ib_hi = static_cast<uint32_t>(resources.user_ib_iova >> 32);
    const uint32_t start[] = { kKgslStartOfIbIdentifier };
    s = result.appendType7(kCpNop, start, 1u);
    if (s != Status::Ok) return s;
    const uint32_t ib_payload[] = {
        ib_lo, ib_hi, static_cast<uint32_t>(user_ib_dwords) };
    s = result.appendType7(kCpIndirectBufferPfe, ib_payload, 3u);
    if (s != Status::Ok) return s;
    const uint32_t end[] = { kKgslEndOfIbIdentifier };
    s = result.appendType7(kCpNop, end, 1u);
    if (s != Status::Ok) return s;
    const uint64_t ref_addr = resources.memstore_iova + kKernelRefWaitOffset;
    const uint32_t ref_payload[] = {
        static_cast<uint32_t>(ref_addr),
        static_cast<uint32_t>(ref_addr >> 32), kernel_seq };
    s = result.appendType7(kCpMemWrite, ref_payload, 3u);
    if (s != Status::Ok) return s;
    const uint64_t ctx_addr = resources.memstore_iova + kKernelContextEopOffset;
    s = result.appendEventWrite(ctx_addr,
                                kEventCacheFlushTs | 0x80000000u,
                                context_timestamp);
    if (s != Status::Ok) return s;
    const uint64_t rb_addr = resources.memstore_iova + kKernelRbEopOffset;
    const uint32_t rb_payload[] = {
        static_cast<uint32_t>(rb_addr),
        static_cast<uint32_t>(rb_addr >> 32), rb_timestamp };
    s = result.appendType7(kCpMemWrite, rb_payload, 3u);
    if (s != Status::Ok) return s;
    *out = result;
    return Status::Ok;
}

Status decode_kernel_submission(const uint32_t *words, size_t word_count,
                                const KernelResources &resources,
                                uint32_t expected_user_ib_dwords,
                                KernelDecoded *out)
{
    if (words == nullptr || word_count == 0u || out == nullptr)
        return Status::InvalidArgument;
    Status s = validate_kernel_resources(resources);
    if (s != Status::Ok) return s;
    KernelCommandBuffer buffer{};
    buffer.clear();
    if (word_count > buffer.words.size()) return Status::Capacity;
    for (size_t i = 0u; i < word_count; ++i) buffer.words[i] = words[i];
    buffer.count = word_count;
    std::array<AdrenoPM4Packet, 8u> packets{};
    size_t packet_count = 0u;
    const AdrenoPM4Status ps = AdrenoPM4Plan(
        words, word_count, packets.data(), packets.size(), &packet_count);
    if (ps != AdrenoPM4Success)
        return ps == AdrenoPM4Capacity ? Status::Capacity : Status::InvalidArgument;
    if (packet_count != 6u) return Status::InvalidArgument;
    const auto shape = [](const AdrenoPM4Packet &p, uint32_t id,
                          uint32_t payload) {
        return p.type == 7u && p.identifier == id && p.payload_words == payload;
    };
    if (!shape(packets[0], kCpNop, 1u) ||
        !shape(packets[1], kCpIndirectBufferPfe, 3u) ||
        !shape(packets[2], kCpNop, 1u) ||
        !shape(packets[3], kCpMemWrite, 3u) ||
        !shape(packets[4], kCpEventWrite, 4u) ||
        !shape(packets[5], kCpMemWrite, 3u))
        return Status::InvalidArgument;
    uint32_t cursor = 0u;
    for (size_t i = 0u; i < packet_count; ++i) {
        if (packets[i].header_word != cursor) return Status::InvalidArgument;
        cursor += 1u + packets[i].payload_words;
    }
    if (cursor != word_count) return Status::InvalidArgument;
    if (words[packets[0].header_word + 1u] != kKgslStartOfIbIdentifier ||
        words[packets[2].header_word + 1u] != kKgslEndOfIbIdentifier)
        return Status::InvalidArgument;
    const uint32_t ib_dwords = words[packets[1].header_word + 3u];
    if (ib_dwords == 0u || ib_dwords > resources.user_ib_mapping_size / 4u)
        return Status::InvalidArgument;
    if (expected_user_ib_dwords != 0u &&
        ib_dwords != expected_user_ib_dwords)
        return Status::InvalidArgument;
    const uint64_t ib_iova = static_cast<uint64_t>(
        words[packets[1].header_word + 1u]) |
        (static_cast<uint64_t>(words[packets[1].header_word + 2u]) << 32);
    if (ib_iova != resources.user_ib_iova) return Status::InvalidArgument;
    const uint64_t ref_addr = static_cast<uint64_t>(
        words[packets[3].header_word + 1u]) |
        (static_cast<uint64_t>(words[packets[3].header_word + 2u]) << 32);
    const uint32_t ref_value = words[packets[3].header_word + 3u];
    if (ref_addr != resources.memstore_iova + kKernelRefWaitOffset)
        return Status::InvalidArgument;
    const uint32_t flags = words[packets[4].header_word + 1u];
    const uint64_t ctx_addr = static_cast<uint64_t>(
        words[packets[4].header_word + 2u]) |
        (static_cast<uint64_t>(words[packets[4].header_word + 3u]) << 32);
    const uint32_t ctx_value = words[packets[4].header_word + 4u];
    if (ctx_addr != resources.memstore_iova + kKernelContextEopOffset ||
        (flags & 0xFFu) != kEventCacheFlushTs ||
        (flags & 0x80000000u) == 0u)
        return Status::InvalidArgument;
    const uint64_t rb_addr = static_cast<uint64_t>(
        words[packets[5].header_word + 1u]) |
        (static_cast<uint64_t>(words[packets[5].header_word + 2u]) << 32);
    const uint32_t rb_value = words[packets[5].header_word + 3u];
    if (rb_addr != resources.memstore_iova + kKernelRbEopOffset)
        return Status::InvalidArgument;
    KernelDecoded decoded{};
    decoded.words = buffer;
    decoded.resources = resources;
    decoded.ib_iova = ib_iova;
    decoded.ib_dwords = ib_dwords;
    decoded.ref_wait_ts = { ref_addr, ref_value,
                            static_cast<uint32_t>(packets[3].header_word) };
    decoded.context_eop = { kEventCacheFlushTs, flags, ctx_addr, ctx_value,
                            static_cast<uint32_t>(packets[4].header_word) };
    decoded.rb_eop = { rb_addr, rb_value,
                       static_cast<uint32_t>(packets[5].header_word) };
    decoded.packet_count = static_cast<uint32_t>(packet_count);
    *out = decoded;
    return Status::Ok;
}

Status KernelCompletion::register_decoded(const KernelDecoded &decoded,
                                          bool has_range,
                                          uint32_t ring_start,
                                          uint32_t ring_end)
{
    if (!decoded.kernel_irq_requested() ||
        binding_count_ >= bindings_.size())
        return Status::InvalidArgument;
    const uint32_t sequence = decoded.context_eop.value;
    Status s = model_.register_fence(sequence, sequence, has_range,
                                     ring_start, ring_end, nullptr);
    if (s != Status::Ok) return s;
    bindings_[binding_count_++] = { model_.generation(), sequence,
                                    decoded.context_eop.address };
    return Status::Ok;
}

const KernelBinding *KernelCompletion::find_binding(uint32_t generation,
                                                    uint32_t sequence) const
{
    for (size_t i = 0u; i < binding_count_; ++i)
        if (bindings_[i].generation == generation &&
            bindings_[i].sequence == sequence)
            return &bindings_[i];
    return nullptr;
}

CompletionEvent KernelCompletion::inject_irq(const KernelDecoded &decoded,
                                             const uint32_t *generation)
{
    return model_.inject_irq(decoded.context_eop.value, generation);
}

CompletionEvent KernelCompletion::inject_rptr(uint32_t rptr,
                                               const uint32_t *generation)
{
    return model_.inject_rptr(rptr, generation);
}

CompletionEvent KernelCompletion::inject_context_write(
    const KernelEventWrite &event, const uint32_t *generation)
{
    const uint32_t gen = generation == nullptr ? model_.generation() : *generation;
    if (gen != model_.generation()) {
        // Delegate stale-generation accounting to the V1 model.
        return model_.inject_writeback(event.value, event.value, generation);
    }
    const KernelBinding *binding = find_binding(gen, event.value);
    if (binding == nullptr) return CompletionEvent::WritebackIgnored;
    if (event.address != binding->address)
        return CompletionEvent::WritebackAddressMismatch;
    return model_.inject_writeback(event.value, event.value, generation);
}

CompletionEvent KernelCompletion::inject_decoded_write(
    const KernelDecoded &decoded, const uint32_t *generation)
{
    return inject_context_write(decoded.context_eop, generation);
}

CompletionEvent KernelCompletion::timeout(uint32_t sequence)
{
    return model_.timeout(sequence);
}

uint32_t KernelCompletion::reopen()
{
    binding_count_ = 0u;
    return model_.reopen();
}

}  // namespace adreno_a5xx_host::v35
