// SPDX-License-Identifier: MIT
#ifndef ADRENO_A5XX_V31_H
#define ADRENO_A5XX_V31_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "AdrenoA5xxHost.h"
#include "AdrenoA5xxV31Program.h"

namespace adreno_a5xx_host::v31 {

inline constexpr uint32_t kWidth = 63u;
inline constexpr uint32_t kHeight = 37u;
inline constexpr uint32_t kPitch = 320u;
inline constexpr uint32_t kActiveRowBytes = kWidth * 4u;
inline constexpr uint32_t kRowTailBytes = kPitch - kActiveRowBytes;
inline constexpr uint32_t kFrameBytes = kPitch * kHeight;
inline constexpr uint32_t kVertexStride = 12u;
inline constexpr uint32_t kVertexBytes = kVertexStride * 3u;
inline constexpr uint32_t kIndexBytes = 6u;
inline constexpr uint32_t kMarkerBytes = 16u;
inline constexpr uint32_t kGuardBytes = 0x1000u;
inline constexpr uint32_t kCodePageBytes = 0x1000u;
inline constexpr uint32_t kStreamDwords = 344u;
inline constexpr uint8_t kSentinel = 0xA5u;
inline constexpr uint32_t kV31FenceSequence = 0x22220001u;

inline constexpr uint64_t kTargetIova = 0x0000000300000000ULL;
inline constexpr uint64_t kVertexIova = 0x0000000400000000ULL;
inline constexpr uint64_t kIndexIova = 0x0000000500000000ULL;
inline constexpr uint64_t kMarkerIova = 0x0000000600000000ULL;
inline constexpr uint64_t kVsCodeIova = 0x0000000700000000ULL;
inline constexpr uint64_t kFsCodeIova = 0x0000000700001000ULL;

enum class ResourceKind : uint8_t {
    Target = 0u,
    Vertex = 1u,
    Index = 2u,
    Marker = 3u,
    VsCode = 4u,
    FsCode = 5u,
    Count = 6u,
};

struct ResourceSpace {
    ResourceKind kind = ResourceKind::Target;
    uint32_t owner_id = 0u;
    uint64_t address = 0u;
    uint64_t size = 0u;
    uint64_t alignment = 1u;
    bool readable = false;
    bool writable = false;
    uint64_t block_first = 0u;
    uint64_t block_last = 0u;

    uint64_t last() const { return address + size - 1u; }
};

struct ResourceLayout {
    std::array<ResourceSpace, static_cast<size_t>(ResourceKind::Count)> spaces{};
};

struct Framebuffer {
    std::array<uint8_t, kFrameBytes> bytes{};
    size_t size = 0u;
};

struct TriangleBindings {
    uint64_t target_iova = kTargetIova;
    uint64_t vertex_iova = kVertexIova;
    uint64_t index_iova = kIndexIova;
    uint64_t marker_iova = kMarkerIova;
    uint64_t vs_code_iova = kVsCodeIova;
    uint64_t fs_code_iova = kFsCodeIova;
};

struct DecodedStream {
    uint64_t target_iova = 0u;
    uint64_t target_size = 0u;
    uint32_t pitch = 0u;
    uint32_t width = 0u;
    uint32_t height = 0u;
    bool bgra8 = false;
    uint64_t vs_object_iova = 0u;
    uint64_t fs_object_iova = 0u;
    uint64_t vs_load_packet_index = 0u;
    uint64_t fs_load_packet_index = 0u;
    uint64_t draw_packet_index = 0u;
    uint64_t fence_packet_index = 0u;
    uint64_t draw_index_iova = 0u;
    uint64_t fence_address = 0u;
    uint32_t fence_value = 0u;
    uint32_t fence_flags = 0u;
    uint32_t draw_count = 0u;
    uint32_t packet_count = 0u;
    uint32_t register_count = 0u;
    std::array<uint64_t, 2> vfd_fetch_base{};
    std::array<uint32_t, 2> vfd_fetch_size{};
    std::array<uint32_t, 2> vfd_fetch_stride{};
    std::array<uint32_t, 2> vfd_decode_instr{};
    std::array<uint32_t, 2> vfd_dest_cntl{};
    std::array<uint32_t, 6> viewport_bits{};
    uint32_t vfd_index_offset = 0u;
    uint32_t vfd_instance_offset = 0u;
};

class ResourceLedger {
public:
    Status acquire(const ResourceLayout &layout, uint32_t *generation = nullptr);
    Status validate(ResourceKind kind, uint64_t address, uint64_t size,
                    bool write, const uint32_t *generation = nullptr) const;
    Status release();
    bool active() const { return active_; }
    uint32_t generation() const { return generation_; }

private:
    std::array<IovaMapping, static_cast<size_t>(ResourceKind::Count)> mappings_{};
    bool active_ = false;
    uint32_t generation_ = 0u;
};

ResourceLayout case_layout();
Status validate_resource_layout(const ResourceLayout &layout);

Status encode_triangle(uint32_t fence_sequence, V31CommandBuffer &out);
Status encode_triangle_bounded(uint32_t fence_sequence, uint32_t *out,
                               size_t capacity);
Status decode_triangle(const V31CommandBuffer &buffer, DecodedStream &out);
Status decode_triangle_with_bindings(const V31CommandBuffer &buffer,
                                     const TriangleBindings &bindings,
                                     DecodedStream &out);

Status init_sentinel(Framebuffer &frame);
Status cpu_reference_triangle(Framebuffer &frame);
Status execute_decoded_triangle(const DecodedStream &decoded,
                                const ResourceLedger &resources,
                                Framebuffer &frame);
Status execute_decoded_triangle_with_vertex_base(const DecodedStream &decoded,
                                                 uint64_t vertex_base_iova,
                                                 Framebuffer &frame);
bool tail_sentinels_intact(const Framebuffer &frame);

}  // namespace adreno_a5xx_host::v31

#endif