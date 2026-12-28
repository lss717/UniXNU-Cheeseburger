// SPDX-License-Identifier: MIT
#include "AdrenoA5xxV31.h"

#include <cmath>
#include <cstring>
#include <initializer_list>

namespace adreno_a5xx_host::v31 {
namespace {

// Mesa 25.0.7 a5xx.xml register indices.
constexpr uint32_t kRegGrasClCntl = 0xE000u;
constexpr uint32_t kRegGrasVsClCntl = 0xE001u;
constexpr uint32_t kRegGrasCntl = 0xE005u;
constexpr uint32_t kRegGrasClVportXoffset0 = 0xE010u;
constexpr uint32_t kRegGrasSuCntl = 0xE090u;
constexpr uint32_t kRegGrasSuPointMinmax = 0xE091u;
constexpr uint32_t kRegGrasSuPointSize = 0xE092u;
constexpr uint32_t kRegGrasSuDepthPlaneCntl = 0xE094u;
constexpr uint32_t kRegGrasSuPolyOffsetScale = 0xE095u;
constexpr uint32_t kRegGrasSuDepthBufferInfo = 0xE098u;
constexpr uint32_t kRegGrasScCntl = 0xE0A0u;
constexpr uint32_t kRegGrasScRasMsaaCntl = 0xE0A2u;
constexpr uint32_t kRegGrasScDestMsaaCntl = 0xE0A3u;
constexpr uint32_t kRegGrasScScreenScissorCntl = 0xE0A4u;
constexpr uint32_t kRegGrasScScreenScissorTl0 = 0xE0AAu;
constexpr uint32_t kRegGrasScScreenScissorBr0 = 0xE0ABu;
constexpr uint32_t kRegGrasScViewportScissorTl0 = 0xE0CAu;
constexpr uint32_t kRegGrasScWindowScissorTl = 0xE0EAu;
constexpr uint32_t kRegRbCcuCntl = 0x0CC7u;
constexpr uint32_t kRegRbCntl = 0xE140u;
constexpr uint32_t kRegRbRenderCntl = 0xE141u;
constexpr uint32_t kRegRbRasMsaaCntl = 0xE142u;
constexpr uint32_t kRegRbDestMsaaCntl = 0xE143u;
constexpr uint32_t kRegRbRenderControl0 = 0xE144u;
constexpr uint32_t kRegRbRenderControl1 = 0xE145u;
constexpr uint32_t kRegRbFsOutputCntl = 0xE146u;
constexpr uint32_t kRegRbRenderComponents = 0xE147u;
constexpr uint32_t kRegRbMrtControl0 = 0xE150u;
constexpr uint32_t kRegRbMrtBlendControl0 = 0xE151u;
constexpr uint32_t kRegRbMrtBufInfo0 = 0xE152u;
constexpr uint32_t kRegRbMrtPitch0 = 0xE153u;
constexpr uint32_t kRegRbMrtArrayPitch0 = 0xE154u;
constexpr uint32_t kRegRbMrtBaseLo0 = 0xE155u;
constexpr uint32_t kRegRbMrtBaseHi0 = 0xE156u;
constexpr uint32_t kRegRbBlendCntl = 0xE1A9u;
constexpr uint32_t kRegRbAlphaControl = 0xE1A8u;
constexpr uint32_t kRegRbDepthPlaneCntl = 0xE1B0u;
constexpr uint32_t kRegRbDepthCntl = 0xE1B1u;
constexpr uint32_t kRegRbDepthBufferInfo = 0xE1B2u;
constexpr uint32_t kRegRbStencilControl = 0xE1C0u;
constexpr uint32_t kRegRbStencilInfo = 0xE1C1u;
constexpr uint32_t kRegRbStencilRefmask = 0xE1C6u;
constexpr uint32_t kRegRbWindowOffset = 0xE1D0u;
constexpr uint32_t kRegRbDepthFlagBufferBaseLo = 0xE240u;
constexpr uint32_t kRegRbResolveCntl1 = 0xE211u;
constexpr uint32_t kRegPcRasterCntl = 0xE388u;
constexpr uint32_t kRegPcClipCntl = 0xE389u;
constexpr uint32_t kRegPcPrimitiveCntl = 0xE384u;
constexpr uint32_t kRegPcPrimVtxCntl = 0xE385u;
constexpr uint32_t kRegPcRestartIndex = 0xE38Cu;
constexpr uint32_t kRegVpcCntl0 = 0xE280u;
constexpr uint32_t kRegVpcVaryingInterp = 0xE282u;
constexpr uint32_t kRegVpcVaryingPsRepl = 0xE28Au;
constexpr uint32_t kRegVpcVarDisable = 0xE294u;
constexpr uint32_t kRegVpcGsSivCntl = 0xE298u;
constexpr uint32_t kRegVpcClipCntl = 0xE29Au;
constexpr uint32_t kRegVpcPack = 0xE29Du;
constexpr uint32_t kRegVpcSoOverride = 0xE2A2u;
constexpr uint32_t kRegVfdControl0 = 0xE400u;
constexpr uint32_t kRegVfdControl1 = 0xE401u;
constexpr uint32_t kRegVfdIndexOffset = 0xE408u;
constexpr uint32_t kRegVfdFetch = 0xE40Au;
constexpr uint32_t kRegVfdDecode = 0xE48Au;
constexpr uint32_t kRegVfdDestCntl = 0xE4CAu;
constexpr uint32_t kRegSpSpCntl = 0xE580u;
constexpr uint32_t kRegSpVsConfig = 0xE584u;
constexpr uint32_t kRegSpFsConfig = 0xE585u;
constexpr uint32_t kRegSpCsConfig = 0xE589u;
constexpr uint32_t kRegSpVsConfigMaxConst = 0xE58Au;
constexpr uint32_t kRegSpVsCtrlReg0 = 0xE590u;
constexpr uint32_t kRegSpPrimitiveCntl = 0xE592u;
constexpr uint32_t kRegSpVsOut = 0xE593u;
constexpr uint32_t kRegSpVsVpcDst = 0xE5A3u;
constexpr uint32_t kRegSpVsObjStartLo = 0xE5ACu;
constexpr uint32_t kRegSpFsCtrlReg0 = 0xE5C0u;
constexpr uint32_t kRegSpFsObjStartLo = 0xE5C3u;
constexpr uint32_t kRegSpBlendCntl = 0xE5C9u;
constexpr uint32_t kRegSpFsOutputCntl = 0xE5CAu;
constexpr uint32_t kRegSpFsOutput = 0xE5CBu;
constexpr uint32_t kRegSpFsMrt = 0xE5D3u;
constexpr uint32_t kRegTpl1TpRasMsaaCntl = 0xE704u;
constexpr uint32_t kRegHlsqControl0 = 0xE784u;
constexpr uint32_t kRegHlsqControl1 = 0xE785u;
constexpr uint32_t kRegHlsqControl2 = 0xE786u;
constexpr uint32_t kRegHlsqControl3 = 0xE787u;
constexpr uint32_t kRegHlsqControl4 = 0xE788u;
constexpr uint32_t kRegHlsqUpdateCntl = 0xE78Au;
constexpr uint32_t kRegHlsqVsConfig = 0xE78Bu;
constexpr uint32_t kRegHlsqFsConfig = 0xE78Cu;
constexpr uint32_t kRegHlsqCsConfig = 0xE790u;
constexpr uint32_t kRegHlsqVsCntl = 0xE791u;
constexpr uint32_t kRegHlsqFsCntl = 0xE792u;
constexpr uint32_t kRegHlsqVsConstlen = 0xE7C3u;
constexpr uint32_t kRegHlsqFsConstlen = 0xE7D7u;

constexpr uint32_t kCpLoadState4 = 0x30u;
constexpr uint32_t kCpWaitForIdle = 0x26u;
constexpr uint32_t kCpDrawIndxOffset = 0x38u;
constexpr uint32_t kCpEventWrite = 0x46u;
constexpr uint32_t kSb4VsShader = 0x8u;
constexpr uint32_t kSb4FsShader = 0xCu;
constexpr uint32_t kSt4Shader = 0u;
constexpr uint32_t kSs4Direct = 0u;
constexpr uint32_t kRb5R8g8b8a8Unorm = 0x30u;
constexpr uint32_t kSwapWxyz = 1u;
constexpr uint32_t kVfmt5_8_8_8_8Unorm = 0x30u;
constexpr uint32_t kVfmt5_32_32Float = 0x67u;
constexpr uint32_t kDrawPrimTriangleList = 4u;
constexpr uint32_t kDrawSrcDma = 0u;
constexpr uint32_t kDrawIndex16 = 1u;
constexpr uint32_t kEventCacheFlushTs = 4u;
constexpr uint32_t kEventWriteIrq = 0x80000000u;

constexpr std::array<uint8_t, kVertexBytes> kVertexData = {
    0x00u, 0x00u, 0x40u, 0xbfu, 0xcdu, 0xccu, 0x0cu, 0xbfu,
    0xf0u, 0x10u, 0x20u, 0xffu,
    0x33u, 0x33u, 0x33u, 0x3fu, 0x33u, 0x33u, 0xb3u, 0xbeu,
    0x10u, 0xe0u, 0x40u, 0xffu,
    0xcdu, 0xccu, 0x4cu, 0xbdu, 0x66u, 0x66u, 0x26u, 0x3fu,
    0x20u, 0x40u, 0xf0u, 0xffu,
};
constexpr std::array<uint8_t, kIndexBytes> kIndexData = {
    0x00u, 0x00u, 0x01u, 0x00u, 0x02u, 0x00u,
};

bool power_of_two(uint64_t value)
{
    return value != 0u && (value & (value - 1u)) == 0u;
}

bool range_last(uint64_t address, uint64_t size, uint64_t *last)
{
    if (size == 0u || size - 1u > UINT64_MAX - address) return false;
    *last = address + size - 1u;
    return true;
}

bool valid_span(uint64_t first, uint64_t last)
{
    return first <= last;
}

bool overlaps(uint64_t first_a, uint64_t last_a, uint64_t first_b, uint64_t last_b)
{
    return valid_span(first_a, last_a) && valid_span(first_b, last_b) &&
           first_a <= last_b && first_b <= last_a;
}

uint32_t float_bits(float value)
{
    uint32_t bits = 0u;
    std::memcpy(&bits, &value, sizeof(bits));
    return bits;
}

double float_from_bits(uint32_t bits)
{
    float value = 0.0f;
    std::memcpy(&value, &bits, sizeof(value));
    return static_cast<double>(value);
}

Status append_reg(V31CommandBuffer &out, uint32_t reg,
                  std::initializer_list<uint32_t> values)
{
    return out.appendRegisterWrite(reg, values.begin(), values.size());
}

Status append_shader(V31CommandBuffer &out, uint32_t block,
                     uint32_t instrlen, const uint32_t *code, size_t code_words)
{
    if (code_words != 32u || instrlen != 1u) return Status::InvalidArgument;
    std::array<uint32_t, 3u + 32u> payload{};
    payload[0] = ((kSs4Direct & 0x3u) << 16) |
                 ((block & 0xFu) << 18) |
                 ((instrlen & 0x3FFu) << 22);
    payload[1] = kSt4Shader & 0x3u;
    payload[2] = 0u;
    std::memcpy(&payload[3], code, code_words * sizeof(uint32_t));
    return out.appendType7(kCpLoadState4, payload.data(), payload.size());
}

Status append_shader_object(V31CommandBuffer &out, uint32_t base_reg,
                            uint64_t iova)
{
    const uint32_t payload[6] = {
        static_cast<uint32_t>(iova),
        static_cast<uint32_t>(iova >> 32),
        0u, 0u, 0u, 0u,
    };
    return out.appendRegisterWrite(base_reg, payload, 6u);
}

uint32_t sp_xs_config(bool enabled, uint32_t constoff, uint32_t instroff)
{
    return (enabled ? 1u : 0u) | ((constoff & 0x3Fu) << 1) |
           ((instroff & 0x7Fu) << 8);
}

uint32_t sp_xs_ctrl(uint32_t max_reg, int32_t max_half_reg,
                    uint32_t instrlen, bool varying)
{
    const uint32_t half = max_half_reg >= 0 ? static_cast<uint32_t>(max_half_reg + 1) : 0u;
    const uint32_t full = max_reg + 1u;
    return 0x2u | ((instrlen != 0u ? 1u : 0u) << 2) |
           ((half & 0x3Fu) << 4) | ((full & 0x3Fu) << 10) |
           (varying ? (1u << 16) : 0u);
}

}  // namespace

ResourceLayout case_layout()
{
    ResourceLayout layout{};
    const auto set = [&layout](ResourceKind kind, uint32_t owner,
                               uint64_t address, uint64_t size,
                               uint64_t alignment, bool readable, bool writable,
                               uint64_t block_first, uint64_t block_last) {
        auto &space = layout.spaces[static_cast<size_t>(kind)];
        space = ResourceSpace{kind, owner, address, size, alignment,
                              readable, writable, block_first, block_last};
    };
    set(ResourceKind::Target, 1u, kTargetIova, kFrameBytes, 64u, true, true,
        kTargetIova - kGuardBytes, kTargetIova + kFrameBytes - 1u + kGuardBytes);
    set(ResourceKind::Vertex, 2u, kVertexIova, kVertexBytes, 64u, true, false,
        kVertexIova - kGuardBytes, kVertexIova + kVertexBytes - 1u + kGuardBytes);
    set(ResourceKind::Index, 3u, kIndexIova, kIndexBytes, 64u, true, false,
        kIndexIova - kGuardBytes, kIndexIova + kIndexBytes - 1u + kGuardBytes);
    set(ResourceKind::Marker, 4u, kMarkerIova, kMarkerBytes, 64u, true, true,
        kMarkerIova - kGuardBytes, kMarkerIova + kMarkerBytes - 1u + kGuardBytes);
    set(ResourceKind::VsCode, 5u, kVsCodeIova,
        static_cast<uint64_t>(kVsBinaryWords.size() * 4u), kProgramAlignmentBytes,
        true, false, kVsCodeIova, kVsCodeIova + kCodePageBytes - 1u);
    set(ResourceKind::FsCode, 6u, kFsCodeIova,
        static_cast<uint64_t>(kFsBinaryWords.size() * 4u), kProgramAlignmentBytes,
        true, false, kFsCodeIova, kFsCodeIova + kCodePageBytes - 1u);
    return layout;
}

Status validate_resource_layout(const ResourceLayout &layout)
{
    const ResourceLayout expected = case_layout();
    // Check ownership-block alias before field equality so an explicit alias
    // mutation is reported as IovaOverlap rather than a generic mismatch.
    for (const ResourceSpace &space : layout.spaces) {
        uint64_t data_last = 0u;
        if (!range_last(space.address, space.size, &data_last) ||
            !valid_span(space.block_first, space.block_last) ||
            space.block_first > space.address || space.block_last < data_last)
            return Status::IovaRange;
    }
    for (size_t i = 0u; i < layout.spaces.size(); ++i)
        for (size_t j = i + 1u; j < layout.spaces.size(); ++j)
            if (overlaps(layout.spaces[i].block_first, layout.spaces[i].block_last,
                         layout.spaces[j].block_first, layout.spaces[j].block_last))
                return Status::IovaOverlap;
    for (size_t i = 0u; i < layout.spaces.size(); ++i) {
        const ResourceSpace &space = layout.spaces[i];
        const ResourceSpace &fixed = expected.spaces[i];
        if (space.kind != fixed.kind || space.owner_id != fixed.owner_id ||
            space.address != fixed.address || space.size != fixed.size ||
            space.alignment != fixed.alignment || !power_of_two(space.alignment) ||
            space.address % space.alignment != 0u ||
            space.block_first != fixed.block_first ||
            space.block_last != fixed.block_last ||
            space.readable != fixed.readable || space.writable != fixed.writable)
            return Status::InvalidArgument;
    }
    if (kVsBinaryWords.size() * 4u != kVsInstrlenGroups * kProgramInstructionGroupBytes ||
        kFsBinaryWords.size() * 4u != kFsInstrlenGroups * kProgramInstructionGroupBytes)
        return Status::InvalidArgument;
    return Status::Ok;
}

Status ResourceLedger::acquire(const ResourceLayout &layout, uint32_t *generation)
{
    const Status layout_status = validate_resource_layout(layout);
    if (layout_status != Status::Ok) return layout_status;
    if (active_) return Status::InvalidArgument;
    ++generation_;
    if (generation_ == 0u) ++generation_;
    for (size_t i = 0u; i < mappings_.size(); ++i) {
        const ResourceSpace &space = layout.spaces[i];
        IovaMapping &mapping = mappings_[i];
        mapping = IovaMapping{};
        mapping.address = space.address;
        mapping.size = space.size;
        mapping.last = space.last();
        mapping.guard_before = space.address - space.block_first;
        mapping.guard_after = space.block_last - space.last();
        mapping.block_start = space.block_first;
        mapping.block_last = space.block_last;
        mapping.owner = space.owner_id;
        mapping.generation = generation_;
        mapping.readable = space.readable;
        mapping.writable = space.writable;
        mapping.active = true;
    }
    active_ = true;
    if (generation != nullptr) *generation = generation_;
    return Status::Ok;
}

Status ResourceLedger::validate(ResourceKind kind, uint64_t address,
                                uint64_t size, bool write,
                                const uint32_t *generation) const
{
    if (!active_ || kind < ResourceKind::Target || kind >= ResourceKind::Count)
        return Status::IovaNoMapping;
    if (generation != nullptr && *generation != generation_)
        return Status::IovaStaleGeneration;
    const IovaMapping &mapping = mappings_[static_cast<size_t>(kind)];
    uint64_t last = 0u;
    if (!range_last(address, size, &last)) return Status::IovaOverflow;
    if (address < mapping.address || last > mapping.last)
        return Status::IovaNoMapping;
    if (write && !mapping.writable) return Status::IovaReadOnly;
    if (!mapping.readable && !mapping.writable) return Status::IovaInaccessible;
    return Status::Ok;
}

Status ResourceLedger::release()
{
    if (!active_) return Status::InvalidArgument;
    active_ = false;
    for (IovaMapping &mapping : mappings_) mapping.active = false;
    return Status::Ok;
}

}  // namespace adreno_a5xx_host::v31
namespace adreno_a5xx_host::v31 {
namespace {

Status append_fixed_pipeline(V31CommandBuffer &out)
{
    const uint32_t br = (kWidth - 1u) | ((kHeight - 1u) << 16);
    const uint32_t vport_xoff = float_bits(static_cast<float>(kWidth) / 2.0f);
    const uint32_t vport_xscale = vport_xoff;
    const uint32_t vport_yoff = float_bits(static_cast<float>(kHeight) / 2.0f);
    const uint32_t vport_yscale = vport_yoff;
    const uint32_t half = float_bits(0.5f);
    const uint32_t mrt_info = kRb5R8g8b8a8Unorm | (kSwapWxyz << 13);
    const uint32_t mrt_buf[5] = {
        mrt_info, kPitch >> 6, kFrameBytes >> 6,
        static_cast<uint32_t>(kTargetIova), static_cast<uint32_t>(kTargetIova >> 32),
    };
    const uint32_t resolve[2] = {0u, br};
    Status s = Status::Ok;

#define APPEND(reg, ...) do { \
    s = append_reg(out, (reg), {__VA_ARGS__}); \
    if (s != Status::Ok) return s; \
} while (0)

    APPEND(kRegRbCcuCntl, 0x10000000u);
    APPEND(kRegRbCntl, 0x00020000u);
    APPEND(kRegGrasScCntl, 0x8u);
    APPEND(kRegGrasScScreenScissorCntl, 0u);
    APPEND(kRegGrasScScreenScissorTl0, 0u, br);
    APPEND(kRegGrasScViewportScissorTl0, 0u, br);
    APPEND(kRegGrasScWindowScissorTl, 0u, br);
    APPEND(kRegRbWindowOffset, 0u);
    APPEND(kRegVpcSoOverride, 0u);
    APPEND(kRegTpl1TpRasMsaaCntl, 0u, 4u);
    APPEND(kRegRbRasMsaaCntl, 0u, 4u);
    APPEND(kRegGrasScRasMsaaCntl, 0u, 4u);
    APPEND(kRegRbDepthBufferInfo, 0u, 0u, 0u, 0u, 0u);
    APPEND(kRegGrasSuDepthBufferInfo, 0u);
    APPEND(kRegRbDepthFlagBufferBaseLo, 0u, 0u, 0u);
    APPEND(kRegRbStencilInfo, 0u);
    APPEND(kRegGrasClVportXoffset0, vport_xoff, vport_xscale, vport_yoff, vport_yscale, half, half);
    APPEND(kRegRbMrtControl0, 0x7E0u);
    APPEND(kRegRbMrtBlendControl0, 0u);
    APPEND(kRegSpBlendCntl, 0x100u);
    APPEND(kRegRbBlendCntl, 0xFFFF0000u);
    APPEND(kRegRbRenderComponents, 0xFu);
    APPEND(kRegRbFsOutputCntl, 1u);
    APPEND(kRegSpFsOutputCntl, 0x1F9F81u);
    APPEND(kRegSpFsMrt, kRb5R8g8b8a8Unorm);
    APPEND(kRegRbAlphaControl, 0u);
    APPEND(kRegRbStencilControl, 0u);
    APPEND(kRegRbStencilRefmask, 0u, 0u);
    APPEND(kRegRbDepthCntl, 0x1Cu);
    APPEND(kRegRbDepthPlaneCntl, 0u);
    APPEND(kRegGrasSuDepthPlaneCntl, 0u);
    APPEND(kRegGrasSuCntl, 0x10u);
    APPEND(kRegGrasSuPointMinmax, 0x00100010u);
    APPEND(kRegGrasSuPointSize, 0x10u);
    APPEND(kRegGrasSuPolyOffsetScale, 0u, 0u, 0u);
    APPEND(kRegPcRasterCntl, 0x12u);
    APPEND(kRegGrasClCntl, 0u);
    APPEND(kRegPcPrimitiveCntl, 0x408u);
    s = out.appendRegisterWrite(kRegRbMrtBufInfo0, mrt_buf, 5u);
    if (s != Status::Ok) return s;
    s = out.appendRegisterWrite(kRegRbResolveCntl1, resolve, 2u);
    if (s != Status::Ok) return s;
    APPEND(kRegRbRenderCntl, 0x8u);
#undef APPEND
    return Status::Ok;
}

Status append_program_state(V31CommandBuffer &out)
{
    const uint32_t vs_config = sp_xs_config(true, 0u, 0u);
    const uint32_t fs_config = sp_xs_config(true, 0u, 64u - kFsInstrlenGroups);
    const uint32_t vs_cntl = kVsInstrlenGroups << 1;
    const uint32_t fs_cntl = kFsInstrlenGroups << 1;
    const uint32_t vs_ctrl = sp_xs_ctrl(1u, -1, kVsInstrlenGroups, false);
    const uint32_t fs_ctrl = sp_xs_ctrl(1u, -1, kFsInstrlenGroups, true) | 0x40002u;
    const uint32_t sp_vs_out = (kLinkedColorRegid & 0xFFu) |
        ((kLinkedColorCompMask & 0xFu) << 8) |
        ((kVsPositionRegid & 0xFFu) << 16) | (0xFu << 24);
    const uint32_t sp_vs_vpc_dst = (kLinkedColorLoc & 0xFFu) |
        ((kLinkedPrePositionMaxLoc & 0xFFu) << 8);
    const uint32_t vpc_cntl0 = (kLinkedFinalMaxLoc & 0x7Fu) |
        (1u << 11) | (1u << 16);
    const uint32_t vpc_pack = (kFsTotalIn & 0xFFu) | (0xFFu << 8);
    const uint32_t vs_out_020 = 0u;
    Status s = Status::Ok;

#define APPEND(reg, ...) do { \
    s = append_reg(out, (reg), {__VA_ARGS__}); \
    if (s != Status::Ok) return s; \
} while (0)

    APPEND(kRegHlsqVsConfig, vs_config, fs_config, 0u, 0u, 0u);
    APPEND(kRegHlsqCsConfig, 0u);
    APPEND(kRegHlsqVsCntl, vs_cntl, fs_cntl, 0u, 0u, 0u);
    APPEND(kRegSpVsConfig, vs_config, fs_config, 0u, 0u, 0u);
    APPEND(kRegSpCsConfig, 0u);
    APPEND(kRegSpVsConfigMaxConst, 0u, 0u);
    APPEND(kRegHlsqVsConstlen, kVsConstlenVec4, kVsInstrlenGroups);
    APPEND(kRegHlsqFsConstlen, kFsConstlenVec4, kFsInstrlenGroups);
    APPEND(kRegSpVsCtrlReg0, vs_ctrl);
    APPEND(kRegSpFsCtrlReg0, fs_ctrl);
    APPEND(kRegVpcVarDisable, ~kLinkedColorCompMask, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);
    APPEND(kRegSpVsOut, sp_vs_out);
    APPEND(kRegSpVsVpcDst, sp_vs_vpc_dst);
    s = append_shader_object(out, kRegSpVsObjStartLo, kVsCodeIova);
    if (s != Status::Ok) return s;
    s = append_shader_object(out, kRegSpFsObjStartLo, kFsCodeIova);
    if (s != Status::Ok) return s;
    s = append_shader(out, kSb4VsShader, kVsInstrlenGroups,
                      kVsBinaryWords.data(), kVsBinaryWords.size());
    if (s != Status::Ok) return s;
    s = append_shader(out, kSb4FsShader, kFsInstrlenGroups,
                      kFsBinaryWords.data(), kFsBinaryWords.size());
    if (s != Status::Ok) return s;
    APPEND(kRegPcPrimVtxCntl, vs_out_020);
    APPEND(kRegSpPrimitiveCntl, kLinkedFinalCount);
    APPEND(kRegVpcCntl0, vpc_cntl0);
    APPEND(kRegHlsqControl0, 0x00000880u, 0x0000003Fu, 0xFCFCFCFCu, 0x00FCFC00u, 0xFCFCFCFCu);
    APPEND(kRegHlsqUpdateCntl, 0x020FFFFFu);
    APPEND(kRegVpcGsSivCntl, 0x0000FFFFu);
    APPEND(kRegSpSpCntl, 0x00000010u);
    APPEND(kRegGrasCntl, 0x1u);
    APPEND(kRegRbRenderControl0, 0x1u, 0x0u);
    APPEND(kRegSpFsOutput, kFsOutputRegid, 0xFCu, 0xFCu, 0xFCu, 0xFCu, 0xFCu, 0xFCu, 0xFCu);
    APPEND(kRegVpcPack, vpc_pack);
    APPEND(kRegVpcVaryingInterp, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    APPEND(kRegVpcVaryingPsRepl, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    APPEND(kRegGrasVsClCntl, 0u);
    APPEND(kRegVpcClipCntl, 0x00FFFF00u);
    APPEND(kRegPcClipCntl, 0u);
    APPEND(kRegVfdControl1, 0x00FCFCFCu, 0x0000FCFCu, 0x0000FCFCu, 0x000000FCu, 0u);
#undef APPEND
    return Status::Ok;
}

Status append_vfd_state(V31CommandBuffer &out)
{
    const uint32_t fetch0[4] = {
        static_cast<uint32_t>(kVertexIova), static_cast<uint32_t>(kVertexIova >> 32),
        kVertexBytes, kVertexStride,
    };
    const uint32_t fetch1[4] = {
        static_cast<uint32_t>(kVertexIova + 8u),
        static_cast<uint32_t>((kVertexIova + 8u) >> 32),
        kVertexBytes - 8u, kVertexStride,
    };
    const uint32_t decode0[2] = {
        (0u & 0x1Fu) | (kVfmt5_32_32Float << 20) |
            (0u << 28) | (1u << 30) | (1u << 31), 1u,
    };
    const uint32_t decode1[2] = {
        (1u & 0x1Fu) | (kVfmt5_8_8_8_8Unorm << 20) |
            (0u << 28) | (1u << 30) | (1u << 31), 1u,
    };
    const uint32_t dest0 = (kVsIn0Regid << 4) | kVsIn0CompMask;
    const uint32_t dest1 = (kVsIn1Regid << 4) | kVsIn1CompMask;
    Status s = Status::Ok;
#define APPEND(reg, ...) do { \
    s = append_reg(out, (reg), {__VA_ARGS__}); \
    if (s != Status::Ok) return s; \
} while (0)
    s = out.appendRegisterWrite(kRegVfdFetch, fetch0, 4u);
    if (s != Status::Ok) return s;
    s = out.appendRegisterWrite(kRegVfdDecode, decode0, 2u);
    if (s != Status::Ok) return s;
    APPEND(kRegVfdDestCntl, dest0);
    s = out.appendRegisterWrite(kRegVfdFetch + 4u, fetch1, 4u);
    if (s != Status::Ok) return s;
    s = out.appendRegisterWrite(kRegVfdDecode + 2u, decode1, 2u);
    if (s != Status::Ok) return s;
    APPEND(kRegVfdDestCntl + 1u, dest1);
    APPEND(kRegVfdControl0, 2u);
#undef APPEND
    return Status::Ok;
}

}  // namespace

Status encode_triangle(uint32_t fence_sequence, V31CommandBuffer &out)
{
    const ResourceLayout layout = case_layout();
    const Status layout_status = validate_resource_layout(layout);
    if (layout_status != Status::Ok) return layout_status;
    out.clear();
    Status s = append_fixed_pipeline(out);
    if (s != Status::Ok) return s;
    s = append_program_state(out);
    if (s != Status::Ok) return s;
    s = append_vfd_state(out);
    if (s != Status::Ok) return s;

    const uint32_t index_lo = static_cast<uint32_t>(kIndexIova);
    const uint32_t index_hi = static_cast<uint32_t>(kIndexIova >> 32);
    s = append_reg(out, kRegVfdIndexOffset, {0u, 0u});
    if (s != Status::Ok) return s;
    s = append_reg(out, kRegPcRestartIndex, {0xFFFFFFFFu});
    if (s != Status::Ok) return s;
    s = append_reg(out, kRegRbRenderCntl, {0x8u});
    if (s != Status::Ok) return s;
    s = out.appendWaitForIdle();
    if (s != Status::Ok) return s;
    const uint32_t draw0 = kDrawPrimTriangleList |
                          (kDrawSrcDma << 6) | (kDrawIndex16 << 10);
    const uint32_t draw_payload[7] = {draw0, 1u, 3u, 0u, index_lo, index_hi, 3u};
    s = out.appendType7(kCpDrawIndxOffset, draw_payload, 7u);
    if (s != Status::Ok) return s;
    s = out.appendEventWrite(kMarkerIova,
                             kEventCacheFlushTs | kEventWriteIrq,
                             fence_sequence);
    if (s != Status::Ok) return s;
    if (out.count != kStreamDwords) return Status::InvalidArgument;
    return Status::Ok;
}

Status encode_triangle_bounded(uint32_t fence_sequence, uint32_t *out_words,
                               size_t capacity)
{
    V31CommandBuffer temp{};
    const Status encoded = encode_triangle(fence_sequence, temp);
    if (encoded != Status::Ok) return encoded;
    if (capacity < temp.count) return Status::Capacity;
    if (out_words == nullptr) return Status::InvalidArgument;
    std::memcpy(out_words, temp.words.data(), temp.count * sizeof(uint32_t));
    return Status::Ok;
}

}  // namespace adreno_a5xx_host::v31
namespace adreno_a5xx_host::v31 {
namespace {

struct RegisterMap {
    std::array<uint32_t, 256> regs{};
    std::array<uint32_t, 256> values{};
    size_t count = 0u;

    Status set(uint32_t reg, uint32_t value)
    {
        for (size_t i = 0u; i < count; ++i) {
            if (regs[i] == reg) {
                values[i] = value;
                return Status::Ok;
            }
        }
        if (count >= regs.size()) return Status::Capacity;
        regs[count] = reg;
        values[count] = value;
        ++count;
        return Status::Ok;
    }

    bool get(uint32_t reg, uint32_t &value) const
    {
        for (size_t i = 0u; i < count; ++i) {
            if (regs[i] == reg) {
                value = values[i];
                return true;
            }
        }
        return false;
    }
};

Status decode_vfd_attribute(const DecodedStream &decoded, uint32_t attribute,
                            uint32_t vertex_index, uint64_t vertex_base_iova,
                            std::array<uint32_t, 4> &components)
{
    if (attribute >= 2u) return Status::InvalidArgument;
    const uint64_t base = decoded.vfd_fetch_base[attribute];
    const uint32_t size = decoded.vfd_fetch_size[attribute];
    const uint32_t stride = decoded.vfd_fetch_stride[attribute];
    const uint32_t instr = decoded.vfd_decode_instr[attribute];
    const uint32_t fmt = (instr >> 20) & 0xFFu;
    const uint32_t swap = (instr >> 28) & 0x3u;
    const uint64_t offset = static_cast<uint64_t>(vertex_index) * stride;
    const uint32_t read_size = fmt == kVfmt5_32_32Float ? 8u : 4u;
    if (offset + read_size > size) return Status::IovaRange;
    if (base < vertex_base_iova) return Status::IovaRange;
    const uint64_t base_relative = base - vertex_base_iova;
    if (base_relative > kVertexBytes) return Status::IovaRange;
    const uint64_t relative = base_relative + offset;
    if (relative > kVertexBytes || read_size > kVertexBytes - relative)
        return Status::IovaRange;
    components.fill(0u);
    if (fmt == kVfmt5_32_32Float) {
        std::memcpy(&components[0], kVertexData.data() + relative, 4u);
        std::memcpy(&components[1], kVertexData.data() + relative + 4u, 4u);
        return Status::Ok;
    }
    if (fmt == kVfmt5_8_8_8_8Unorm) {
        const uint8_t *raw = kVertexData.data() + relative;
        uint8_t ordered[4] = {raw[0], raw[1], raw[2], raw[3]};
        if (swap == 1u) {
            ordered[0] = raw[2];
            ordered[2] = raw[0];
        } else if (swap != 0u) {
            return Status::InvalidArgument;
        }
        for (size_t i = 0u; i < 4u; ++i)
            components[i] = static_cast<uint32_t>(ordered[i]);
        return Status::Ok;
    }
    return Status::InvalidArgument;
}

}  // namespace

Status decode_triangle(const V31CommandBuffer &buffer, DecodedStream &out)
{
    return decode_triangle_with_bindings(buffer, TriangleBindings{}, out);
}

Status decode_triangle_with_bindings(const V31CommandBuffer &buffer,
                                     const TriangleBindings &bindings,
                                     DecodedStream &out)
{
    out = DecodedStream{};
    if (bindings.vertex_iova > UINT64_MAX - 8u) return Status::IovaOverflow;
    if (buffer.count != kStreamDwords) return Status::InvalidArgument;
    const Status layout_status = validate_resource_layout(case_layout());
    if (layout_status != Status::Ok) return layout_status;

    AdrenoPM4Packet packets[128] = {};
    size_t packet_count = 0u;
    const AdrenoPM4Status plan_status = AdrenoPM4Plan(
        buffer.words.data(), buffer.count, packets, 128u, &packet_count);
    if (plan_status != AdrenoPM4Success)
        return plan_status == AdrenoPM4Capacity ? Status::Capacity : Status::InvalidArgument;

    RegisterMap registers{};
    bool vs_load_seen = false;
    bool fs_load_seen = false;
    bool draw_seen = false;
    bool fence_seen = false;
    bool wait_seen = false;
    uint64_t fence_value_u64 = 0u;
    uint32_t fence_flags = 0u;
    uint64_t fence_packet_index = 0u;
    uint64_t draw_packet_index = 0u;
    uint64_t draw_index_iova = 0u;
    uint32_t draw_count = 0u;

    for (size_t packet_index = 0u; packet_index < packet_count; ++packet_index) {
        const AdrenoPM4Packet &packet = packets[packet_index];
        if (packet.type == 4u) {
            for (uint32_t offset = 0u; offset < packet.payload_words; ++offset) {
                const Status s = registers.set(
                    packet.identifier + offset,
                    buffer.words[packet.header_word + 1u + offset]);
                if (s != Status::Ok) return s;
            }
            continue;
        }
        if (packet.identifier == kCpLoadState4 && packet.payload_words == 35u) {
            const uint32_t d0 = buffer.words[packet.header_word + 1u];
            const uint32_t d1 = buffer.words[packet.header_word + 2u];
            const uint32_t d2 = buffer.words[packet.header_word + 3u];
            const uint32_t block = (d0 >> 18) & 0xFu;
            const uint32_t src = (d0 >> 16) & 0x3u;
            const uint32_t dst = d0 & 0x3FFFu;
            const uint32_t units = (d0 >> 22) & 0x3FFu;
            if (src != kSs4Direct || (d1 & 0x3u) != kSt4Shader || d2 != 0u ||
                dst != 0u)
                return Status::InvalidArgument;
            const uint32_t *code = buffer.words.data() + packet.header_word + 4u;
            if (block == kSb4VsShader && !vs_load_seen) {
                if (units != kVsInstrlenGroups ||
                    std::memcmp(code, kVsBinaryWords.data(), kVsBinaryWords.size() * 4u) != 0)
                    return Status::InvalidArgument;
                out.vs_load_packet_index = packet_index;
                vs_load_seen = true;
            } else if (block == kSb4FsShader && !fs_load_seen) {
                if (units != kFsInstrlenGroups ||
                    std::memcmp(code, kFsBinaryWords.data(), kFsBinaryWords.size() * 4u) != 0)
                    return Status::InvalidArgument;
                out.fs_load_packet_index = packet_index;
                fs_load_seen = true;
            } else {
                return Status::InvalidArgument;
            }
            continue;
        }
        if (packet.identifier == kCpWaitForIdle && packet.payload_words == 0u) {
            if (wait_seen) return Status::InvalidArgument;
            wait_seen = true;
            continue;
        }
        if (packet.identifier == kCpDrawIndxOffset && packet.payload_words == 7u) {
            if (draw_seen) return Status::InvalidArgument;
            const uint32_t draw0 = buffer.words[packet.header_word + 1u];
            const uint32_t instances = buffer.words[packet.header_word + 2u];
            draw_count = buffer.words[packet.header_word + 3u];
            const uint32_t first = buffer.words[packet.header_word + 4u];
            const uint32_t lo = buffer.words[packet.header_word + 5u];
            const uint32_t hi = buffer.words[packet.header_word + 6u];
            const uint32_t max_indices = buffer.words[packet.header_word + 7u];
            if ((draw0 & 0x3Fu) != kDrawPrimTriangleList ||
                ((draw0 >> 6) & 0x3u) != kDrawSrcDma ||
                ((draw0 >> 8) & 0x3u) != 0u ||
                ((draw0 >> 10) & 0x3u) != kDrawIndex16 ||
                instances != 1u || draw_count != 3u || first != 0u ||
                max_indices != 3u)
                return Status::InvalidArgument;
            draw_index_iova = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
            draw_packet_index = packet_index;
            draw_seen = true;
            continue;
        }
        if (packet.identifier == kCpEventWrite && packet.payload_words == 4u) {
            if (fence_seen) return Status::InvalidArgument;
            fence_flags = buffer.words[packet.header_word + 1u];
            const uint32_t lo = buffer.words[packet.header_word + 2u];
            const uint32_t hi = buffer.words[packet.header_word + 3u];
            fence_value_u64 = buffer.words[packet.header_word + 4u];
            out.fence_address = static_cast<uint64_t>(lo) |
                                (static_cast<uint64_t>(hi) << 32);
            out.fence_value = static_cast<uint32_t>(fence_value_u64);
            out.fence_flags = fence_flags;
            fence_packet_index = packet_index;
            fence_seen = true;
            continue;
        }
        return Status::InvalidArgument;
    }

    if (!vs_load_seen || !fs_load_seen || !draw_seen || !fence_seen || !wait_seen)
        return Status::InvalidArgument;
    out.packet_count = static_cast<uint32_t>(packet_count);
    out.register_count = static_cast<uint32_t>(registers.count);
    out.draw_packet_index = draw_packet_index;
    out.fence_packet_index = fence_packet_index;
    out.draw_index_iova = draw_index_iova;
    out.draw_count = draw_count;
    if (fence_packet_index <= draw_packet_index || fence_packet_index + 1u != packet_count)
        return Status::InvalidArgument;
    if ((fence_flags & 0xFFu) != kEventCacheFlushTs ||
        (fence_flags & kEventWriteIrq) == 0u)
        return Status::InvalidArgument;

    const uint32_t vs_config = sp_xs_config(true, 0u, 0u);
    const uint32_t fs_config = sp_xs_config(true, 0u, 64u - kFsInstrlenGroups);
    const uint32_t vs_cntl = kVsInstrlenGroups << 1;
    const uint32_t fs_cntl = kFsInstrlenGroups << 1;
    const uint32_t vs_ctrl = sp_xs_ctrl(1u, -1, kVsInstrlenGroups, false);
    const uint32_t fs_ctrl = sp_xs_ctrl(1u, -1, kFsInstrlenGroups, true) | 0x40002u;
    const uint32_t sp_vs_out = (kLinkedColorRegid & 0xFFu) |
        ((kLinkedColorCompMask & 0xFu) << 8) |
        ((kVsPositionRegid & 0xFFu) << 16) | (0xFu << 24);
    const uint32_t sp_vs_vpc_dst = (kLinkedColorLoc & 0xFFu) |
        ((kLinkedPrePositionMaxLoc & 0xFFu) << 8);
    const uint32_t vpc_cntl0 = (kLinkedFinalMaxLoc & 0x7Fu) |
        (1u << 11) | (1u << 16);
    const uint32_t vpc_pack = (kFsTotalIn & 0xFFu) | (0xFFu << 8);
    const uint32_t pc_primitive = (kLinkedFinalMaxLoc & 0x7Fu) | 0x400u;
    const uint32_t sp_fs_output_cntl = 1u | (0xFCu << 5) | (0xFCu << 13);
    auto expect = [&registers](uint32_t reg, uint32_t value) {
        uint32_t actual = 0u;
        return registers.get(reg, actual) && actual == value;
    };
    if (!expect(kRegHlsqVsConfig, vs_config) ||
        !expect(kRegHlsqFsConfig, fs_config) ||
        !expect(kRegHlsqVsCntl, vs_cntl) ||
        !expect(kRegHlsqFsCntl, fs_cntl) ||
        !expect(kRegSpVsConfig, vs_config) ||
        !expect(kRegSpFsConfig, fs_config) ||
        !expect(kRegSpVsCtrlReg0, vs_ctrl) ||
        !expect(kRegSpFsCtrlReg0, fs_ctrl) ||
        !expect(kRegHlsqVsConstlen, kVsConstlenVec4) ||
        !expect(kRegHlsqVsConstlen + 1u, kVsInstrlenGroups) ||
        !expect(kRegHlsqFsConstlen, kFsConstlenVec4) ||
        !expect(kRegHlsqFsConstlen + 1u, kFsInstrlenGroups) ||
        !expect(kRegSpVsOut, sp_vs_out) ||
        !expect(kRegSpVsVpcDst, sp_vs_vpc_dst) ||
        !expect(kRegSpPrimitiveCntl, kLinkedFinalCount) ||
        !expect(kRegVpcCntl0, vpc_cntl0) ||
        !expect(kRegVpcPack, vpc_pack) ||
        !expect(kRegSpFsOutputCntl, sp_fs_output_cntl) ||
        !expect(kRegRbRenderComponents, 0xFu) ||
        !expect(kRegRbMrtControl0, 0x7E0u) ||
        !expect(kRegRbBlendCntl, 0xFFFF0000u) ||
        !expect(kRegSpBlendCntl, 0x100u) ||
        !expect(kRegVpcVarDisable, ~kLinkedColorCompMask) ||
        !expect(kRegVpcVarDisable + 1u, 0xFFFFFFFFu) ||
        !expect(kRegVpcVarDisable + 2u, 0xFFFFFFFFu) ||
        !expect(kRegVpcVarDisable + 3u, 0xFFFFFFFFu) ||
        !expect(kRegSpFsOutput, kFsOutputRegid) ||
        !expect(kRegVfdControl0, 2u) ||
        !expect(kRegRbRenderCntl, 0x8u) ||
        !expect(kRegGrasScCntl, 0x8u) ||
        !expect(kRegVfdIndexOffset, 0u) ||
        !expect(kRegVfdIndexOffset + 1u, 0u) ||
        !expect(kRegSpFsMrt, kRb5R8g8b8a8Unorm) ||
        !expect(kRegGrasScDestMsaaCntl, 4u) ||
        !expect(kRegRbDestMsaaCntl, 4u) ||
        !expect(kRegRbRenderControl1, 0u) ||
        !expect(kRegHlsqControl0, 0x00000880u) ||
        !expect(kRegHlsqControl1, 0x0000003Fu) ||
        !expect(kRegHlsqControl2, 0xFCFCFCFCu) ||
        !expect(kRegHlsqControl3, 0x00FCFC00u) ||
        !expect(kRegHlsqControl4, 0xFCFCFCFCu) ||
        !expect(kRegPcPrimitiveCntl, pc_primitive))
        return Status::InvalidArgument;
    for (uint32_t i = 1u; i < 8u; ++i) {
        if (!expect(kRegSpFsOutput + i, 0xFCu) ||
            !expect(kRegVpcVaryingInterp + i - 1u, 0u) ||
            !expect(kRegVpcVaryingPsRepl + i - 1u, 0u))
            return Status::InvalidArgument;
    }
    if (!expect(kRegVpcVaryingInterp + 7u, 0u) ||
        !expect(kRegVpcVaryingPsRepl + 7u, 0u))
        return Status::InvalidArgument;

    // Six-dword SP object packets: low/high object address, private-memory
    // parameter, address low/high and size.  Direct CP_LOAD_STATE4 and the
    // object address are tracked independently; this validates both.
    auto check_object = [&registers](uint32_t base, uint64_t expected) {
        uint32_t lo = 0u, hi = 0u, pvt_param = 0u, pvt_lo = 0u,
                 pvt_hi = 0u, pvt_size = 0u;
        if (!registers.get(base, lo) || !registers.get(base + 1u, hi) ||
            !registers.get(base + 2u, pvt_param) ||
            !registers.get(base + 3u, pvt_lo) ||
            !registers.get(base + 4u, pvt_hi) ||
            !registers.get(base + 5u, pvt_size))
            return false;
        return (static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32)) == expected &&
               pvt_param == 0u && pvt_lo == 0u && pvt_hi == 0u && pvt_size == 0u;
    };
    if (!check_object(kRegSpVsObjStartLo, bindings.vs_code_iova) ||
        !check_object(kRegSpFsObjStartLo, bindings.fs_code_iova))
        return Status::InvalidArgument;
    out.vs_object_iova = bindings.vs_code_iova;
    out.fs_object_iova = bindings.fs_code_iova;

    // VFD state and target geometry.
    const uint64_t fetch_base[2] = {bindings.vertex_iova,
                                    bindings.vertex_iova + 8u};
    const uint32_t fetch_size[2] = {kVertexBytes, kVertexBytes - 8u};
    const uint32_t fetch_stride[2] = {kVertexStride, kVertexStride};
    const uint32_t decode_instr[2] = {
        (0u & 0x1Fu) | (kVfmt5_32_32Float << 20) | (0u << 28) |
            (1u << 30) | (1u << 31),
        (1u & 0x1Fu) | (kVfmt5_8_8_8_8Unorm << 20) | (0u << 28) |
            (1u << 30) | (1u << 31),
    };
    const uint32_t dest[2] = {
        (kVsIn0Regid << 4) | kVsIn0CompMask,
        (kVsIn1Regid << 4) | kVsIn1CompMask,
    };
    for (uint32_t j = 0u; j < 2u; ++j) {
        uint32_t lo = 0u, hi = 0u, size = 0u, stride = 0u, instr = 0u, d = 0u;
        if (!registers.get(kRegVfdFetch + 4u * j, lo) ||
            !registers.get(kRegVfdFetch + 4u * j + 1u, hi) ||
            !registers.get(kRegVfdFetch + 4u * j + 2u, size) ||
            !registers.get(kRegVfdFetch + 4u * j + 3u, stride) ||
            !registers.get(kRegVfdDecode + 2u * j, instr) ||
            !registers.get(kRegVfdDestCntl + j, d))
            return Status::InvalidArgument;
        out.vfd_fetch_base[j] = static_cast<uint64_t>(lo) |
                               (static_cast<uint64_t>(hi) << 32);
        out.vfd_fetch_size[j] = size;
        out.vfd_fetch_stride[j] = stride;
        out.vfd_decode_instr[j] = instr;
        out.vfd_dest_cntl[j] = d;
        if ((static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32)) !=
            (j == 0u ? fetch_base[0] : fetch_base[1]) ||
            size != fetch_size[j] || stride != fetch_stride[j] ||
            instr != decode_instr[j] || d != dest[j])
            return Status::InvalidArgument;
    }
    if (!expect(kRegVfdIndexOffset, 0u))
        return Status::InvalidArgument;
    out.vfd_index_offset = 0u;
    uint32_t instance_offset = 0u;
    if (!registers.get(kRegVfdIndexOffset + 1u, instance_offset) ||
        instance_offset != 0u)
        return Status::InvalidArgument;
    out.vfd_instance_offset = instance_offset;

    uint32_t scissor_br = 0u, mrt_info = 0u, mrt_pitch = 0u, array_pitch = 0u;
    uint32_t base_lo = 0u, base_hi = 0u;
    if (!registers.get(kRegGrasScScreenScissorBr0, scissor_br) ||
        !registers.get(kRegRbMrtBufInfo0, mrt_info) ||
        !registers.get(kRegRbMrtPitch0, mrt_pitch) ||
        !registers.get(kRegRbMrtArrayPitch0, array_pitch) ||
        !registers.get(kRegRbMrtBaseLo0, base_lo) ||
        !registers.get(kRegRbMrtBaseHi0, base_hi))
        return Status::InvalidArgument;
    if ((mrt_info & 0xFFu) != kRb5R8g8b8a8Unorm ||
        ((mrt_info >> 13) & 0x3u) != kSwapWxyz)
        return Status::InvalidArgument;
    out.width = (scissor_br & 0x7FFFu) + 1u;
    out.height = ((scissor_br >> 16) & 0x7FFFu) + 1u;
    out.pitch = mrt_pitch << 6;
    out.target_size = static_cast<uint64_t>(array_pitch) << 6;
    out.target_iova = static_cast<uint64_t>(base_lo) |
                      (static_cast<uint64_t>(base_hi) << 32);
    out.bgra8 = true;
    if (out.width != kWidth || out.height != kHeight || out.pitch != kPitch ||
        out.target_size != kFrameBytes || out.target_iova != bindings.target_iova)
        return Status::InvalidArgument;
    if (draw_index_iova != bindings.index_iova ||
        out.fence_address != bindings.marker_iova)
        return Status::InvalidArgument;

    const uint32_t vport_regs[6] = {
        kRegGrasClVportXoffset0,
        kRegGrasClVportXoffset0 + 1u,
        kRegGrasClVportXoffset0 + 2u,
        kRegGrasClVportXoffset0 + 3u,
        kRegGrasClVportXoffset0 + 4u,
        kRegGrasClVportXoffset0 + 5u,
    };
    for (size_t i = 0u; i < out.viewport_bits.size(); ++i) {
        uint32_t value = 0u;
        if (!registers.get(vport_regs[i], value)) return Status::InvalidArgument;
        out.viewport_bits[i] = value;
    }
    const uint32_t expected_vport[6] = {
        float_bits(static_cast<float>(kWidth) / 2.0f),
        float_bits(static_cast<float>(kWidth) / 2.0f),
        float_bits(static_cast<float>(kHeight) / 2.0f),
        float_bits(static_cast<float>(kHeight) / 2.0f),
        float_bits(0.5f),
        float_bits(0.5f),
    };
    for (size_t i = 0u; i < 6u; ++i)
        if (out.viewport_bits[i] != expected_vport[i]) return Status::InvalidArgument;
    return Status::Ok;
}

}  // namespace adreno_a5xx_host::v31
namespace adreno_a5xx_host::v31 {
namespace {

constexpr double kVertices[3][2] = {
    {-0.75, -0.55},
    {0.70, -0.35},
    {-0.05, 0.65},
};
constexpr uint8_t kVertexColors[3][4] = {
    {240u, 16u, 32u, 255u},
    {16u, 224u, 64u, 255u},
    {32u, 64u, 240u, 255u},
};

uint8_t quantize_unorm(double value)
{
    if (value < 0.0) value = 0.0;
    if (value > 1.0) value = 1.0;
    const double scaled = std::floor(value * 255.0 + 0.5);
    if (scaled <= 0.0) return 0u;
    if (scaled >= 255.0) return 255u;
    return static_cast<uint8_t>(scaled);
}

void write_rgba_as_bgra(Framebuffer &frame, uint32_t x, uint32_t y,
                        const double rgba[4])
{
    const uint8_t q[4] = {
        quantize_unorm(rgba[0]), quantize_unorm(rgba[1]),
        quantize_unorm(rgba[2]), quantize_unorm(rgba[3]),
    };
    const size_t offset = static_cast<size_t>(y) * kPitch + x * 4u;
    frame.bytes[offset + 0u] = q[2];
    frame.bytes[offset + 1u] = q[1];
    frame.bytes[offset + 2u] = q[0];
    frame.bytes[offset + 3u] = q[3];
}

void init_sentinel_bytes(Framebuffer &frame)
{
    frame.bytes.fill(kSentinel);
    frame.size = kFrameBytes;
}

}  // namespace

Status init_sentinel(Framebuffer &frame)
{
    init_sentinel_bytes(frame);
    return Status::Ok;
}

Status cpu_reference_triangle(Framebuffer &frame)
{
    init_sentinel_bytes(frame);
    double sx[3] = {0.0, 0.0, 0.0};
    double sy[3] = {0.0, 0.0, 0.0};
    for (size_t i = 0u; i < 3u; ++i) {
        sx[i] = kVertices[i][0] * (kWidth / 2.0) + (kWidth / 2.0);
        sy[i] = kVertices[i][1] * (kHeight / 2.0) + (kHeight / 2.0);
    }
    const double det = (sx[1] - sx[0]) * (sy[2] - sy[0]) -
                       (sy[1] - sy[0]) * (sx[2] - sx[0]);
    if (std::fabs(det) < 1e-12) return Status::InvalidArgument;
    for (uint32_t y = 0u; y < kHeight; ++y) {
        const double py = static_cast<double>(y) + 0.5;
        for (uint32_t x = 0u; x < kWidth; ++x) {
            const double px = static_cast<double>(x) + 0.5;
            const double w0 = ((sx[1] - px) * (sy[2] - py) -
                               (sy[1] - py) * (sx[2] - px)) / det;
            const double w1 = ((sx[2] - px) * (sy[0] - py) -
                               (sy[2] - py) * (sx[0] - px)) / det;
            const double w2 = 1.0 - w0 - w1;
            if (w0 < 0.0 || w1 < 0.0 || w2 < 0.0) continue;
            const double weights[3] = {w0, w1, w2};
            double rgba[4] = {0.0, 0.0, 0.0, 0.0};
            for (uint32_t channel = 0u; channel < 4u; ++channel) {
                double value = 0.0;
                for (uint32_t i = 0u; i < 3u; ++i)
                    value += weights[i] * (static_cast<double>(kVertexColors[i][channel]) / 255.0);
                rgba[channel] = value;
            }
            write_rgba_as_bgra(frame, x, y, rgba);
        }
    }
    return Status::Ok;
}

Status execute_decoded_triangle(const DecodedStream &decoded,
                                const ResourceLedger &resources,
                                Framebuffer &frame)
{
    if (!decoded.bgra8 || decoded.width != kWidth || decoded.height != kHeight ||
        decoded.pitch != kPitch || decoded.target_size != kFrameBytes ||
        decoded.target_iova != kTargetIova || decoded.draw_count != 3u ||
        decoded.draw_index_iova != kIndexIova || decoded.fence_address != kMarkerIova)
        return Status::InvalidArgument;
    Status s = resources.validate(ResourceKind::Target, kTargetIova,
                                  kFrameBytes, true, nullptr);
    if (s != Status::Ok) return s;
    s = resources.validate(ResourceKind::Vertex, kVertexIova, kVertexBytes,
                           false, nullptr);
    if (s != Status::Ok) return s;
    s = resources.validate(ResourceKind::Index, kIndexIova, kIndexBytes,
                           false, nullptr);
    if (s != Status::Ok) return s;
    s = resources.validate(ResourceKind::Marker, kMarkerIova, 4u, true, nullptr);
    if (s != Status::Ok) return s;
    s = resources.validate(ResourceKind::VsCode, kVsCodeIova,
                           kVsBinaryWords.size() * 4u, false, nullptr);
    if (s != Status::Ok) return s;
    s = resources.validate(ResourceKind::FsCode, kFsCodeIova,
                           kFsBinaryWords.size() * 4u, false, nullptr);
    if (s != Status::Ok) return s;
    return execute_decoded_triangle_with_vertex_base(decoded, kVertexIova, frame);
}

Status execute_decoded_triangle_with_vertex_base(const DecodedStream &decoded,
                                                 uint64_t vertex_base_iova,
                                                 Framebuffer &frame)
{
    if (!decoded.bgra8 || decoded.width != kWidth || decoded.height != kHeight ||
        decoded.pitch != kPitch || decoded.target_size != kFrameBytes ||
        decoded.draw_count != 3u)
        return Status::InvalidArgument;

    const uint32_t indices[3] = {
        static_cast<uint32_t>(kIndexData[0]) | (static_cast<uint32_t>(kIndexData[1]) << 8),
        static_cast<uint32_t>(kIndexData[2]) | (static_cast<uint32_t>(kIndexData[3]) << 8),
        static_cast<uint32_t>(kIndexData[4]) | (static_cast<uint32_t>(kIndexData[5]) << 8),
    };
    double clip[3][4] = {};
    double color[3][4] = {};
    Status s = Status::Ok;
    for (uint32_t i = 0u; i < 3u; ++i) {
        std::array<uint32_t, 4> pos_bits{};
        std::array<uint32_t, 4> color_bits{};
        s = decode_vfd_attribute(decoded, 0u, indices[i], vertex_base_iova,
                                 pos_bits);
        if (s != Status::Ok) return s;
        s = decode_vfd_attribute(decoded, 1u, indices[i], vertex_base_iova,
                                 color_bits);
        if (s != Status::Ok) return s;
        // Audited semantic mirror of v31_attr_vs: clip(x,y,0,1), color attr.
        clip[i][0] = float_from_bits(pos_bits[0]);
        clip[i][1] = float_from_bits(pos_bits[1]);
        clip[i][2] = 0.0;
        clip[i][3] = 1.0;
        for (uint32_t c = 0u; c < 4u; ++c)
            color[i][c] = static_cast<double>(color_bits[c]) / 255.0;
    }

    init_sentinel_bytes(frame);
    const double xoff = float_from_bits(decoded.viewport_bits[0]);
    const double xscale = float_from_bits(decoded.viewport_bits[1]);
    const double yoff = float_from_bits(decoded.viewport_bits[2]);
    const double yscale = float_from_bits(decoded.viewport_bits[3]);
    double sx[3] = {};
    double sy[3] = {};
    double cw[3] = {};
    for (uint32_t i = 0u; i < 3u; ++i) {
        const double w = clip[i][3];
        if (std::fabs(w) < 1e-12) return Status::InvalidArgument;
        sx[i] = (clip[i][0] / w) * xscale + xoff;
        sy[i] = (clip[i][1] / w) * yscale + yoff;
        cw[i] = w;
    }
    const double ax = sx[0], ay = sy[0];
    const double bx = sx[1], by = sy[1];
    const double cx = sx[2], cy = sy[2];
    const double area = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax);
    if (std::fabs(area) < 1e-12) return Status::InvalidArgument;

    for (uint32_t y = 0u; y < kHeight; ++y) {
        const double py = static_cast<double>(y) + 0.5;
        for (uint32_t x = 0u; x < kWidth; ++x) {
            const double px = static_cast<double>(x) + 0.5;
            const double c0 = (bx - ax) * (py - ay) - (by - ay) * (px - ax);
            const double c1 = (cx - bx) * (py - by) - (cy - by) * (px - bx);
            const double c2 = (ax - cx) * (py - cy) - (ay - cy) * (px - cx);
            const bool inside = area > 0.0
                ? (c0 >= 0.0 && c1 >= 0.0 && c2 >= 0.0)
                : (c0 <= 0.0 && c1 <= 0.0 && c2 <= 0.0);
            if (!inside) continue;
            const double w0 = c1 / area;
            const double w1 = c2 / area;
            const double w2 = c0 / area;
            const double p0 = w0 / cw[0];
            const double p1 = w1 / cw[1];
            const double p2 = w2 / cw[2];
            const double denom = p0 + p1 + p2;
            if (std::fabs(denom) < 1e-12) return Status::InvalidArgument;
            const double l0 = p0 / denom;
            const double l1 = p1 / denom;
            const double l2 = p2 / denom;
            double rgba[4] = {};
            for (uint32_t c = 0u; c < 4u; ++c) {
                rgba[c] = l0 * color[0][c] + l1 * color[1][c] + l2 * color[2][c];
            }
            write_rgba_as_bgra(frame, x, y, rgba);
        }
    }
    return Status::Ok;
}

bool tail_sentinels_intact(const Framebuffer &frame)
{
    if (frame.size != kFrameBytes || kRowTailBytes == 0u) return false;
    for (uint32_t y = 0u; y < kHeight; ++y) {
        const uint8_t *tail = frame.bytes.data() +
            static_cast<size_t>(y) * kPitch + kActiveRowBytes;
        for (uint32_t i = 0u; i < kRowTailBytes; ++i)
            if (tail[i] != kSentinel) return false;
    }
    return true;
}

}  // namespace adreno_a5xx_host::v31