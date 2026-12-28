// SPDX-License-Identifier: MIT
#ifndef ADRENO_A5XX_V33_H
#define ADRENO_A5XX_V33_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "AdrenoA5xxV31.h"

namespace adreno_a5xx_host::v33 {

using Status = adreno_a5xx_host::Status;
using V31CommandBuffer = adreno_a5xx_host::V31CommandBuffer;
using RingV31 = adreno_a5xx_host::RingV31;

inline constexpr size_t kBufferKindCount = 6u;
inline constexpr size_t kRelocationSiteCount = 7u;

enum class BufferKind : uint8_t {
    Target = 0u,
    Vertex,
    Index,
    Marker,
    VsCode,
    FsCode,
    Count,
};

enum class RelocSite : uint8_t {
    Target = 0u,
    VsObject,
    FsObject,
    VertexFetch0,
    VertexFetch1,
    Index,
    Fence,
    Count,
};

struct ControlledBuffer {
    BufferKind kind = BufferKind::Target;
    uint32_t handle = 0u;
    uint32_t generation = 0u;
    uint32_t owner_id = 0u;
    uint64_t mapping_iova = 0u;
    uint64_t mapping_size = 0u;
    uint64_t data_offset = 0u;
    uint64_t valid_length = 0u;
    uint64_t guard_before = 0u;
    uint64_t guard_after = 0u;
    bool readable = false;
    bool writable = false;
    bool active = false;
};

struct BufferTable {
    std::array<ControlledBuffer, kBufferKindCount> buffers{};
};

struct ResolvedBuffer {
    BufferKind kind = BufferKind::Target;
    uint32_t handle = 0u;
    uint32_t generation = 0u;
    uint32_t owner_id = 0u;
    uint64_t mapping_iova = 0u;
    uint64_t mapping_size = 0u;
    uint64_t data_offset = 0u;
    uint64_t valid_length = 0u;
    uint64_t iova = 0u;
    uint64_t block_first = 0u;
    uint64_t block_last = 0u;
    bool readable = false;
    bool writable = false;
};

struct ResolvedLayout {
    std::array<ResolvedBuffer, kBufferKindCount> buffers{};

    const ResolvedBuffer &by_kind(BufferKind kind) const
    {
        return buffers[static_cast<size_t>(kind)];
    }
};

struct RelocationSiteSpec {
    RelocSite site = RelocSite::Target;
    BufferKind kind = BufferKind::Target;
    uint32_t packet_index = 0u;
    uint32_t packet_offset = 0u;
    uint32_t packet_type = 0u;
    uint32_t packet_identifier = 0u;
    uint32_t payload_words = 0u;
    uint32_t payload_offset = 0u;
    uint32_t dword_index = 0u;
    uint32_t addend = 0u;
    uint32_t access_size = 0u;
    bool write = false;
    uint32_t required_valid_length = 0u;
};

struct Relocation {
    RelocSite site = RelocSite::Count;
    BufferKind kind = BufferKind::Count;
    uint32_t handle = 0u;
    uint32_t generation = 0u;
    uint32_t word_index = 0u;
    uint32_t addend = 0u;
    uint32_t access_size = 0u;
    bool write = false;
};

struct RelocationPlan {
    std::array<Relocation, kRelocationSiteCount> relocations{};
};

const std::array<RelocationSiteSpec, kRelocationSiteCount> &relocation_sites();

BufferTable layout_a();
BufferTable layout_b();

Status validate_layout(const BufferTable &table);
Status resolve_layout(const BufferTable &table, ResolvedLayout *out);

Status build_relocation_plan(const V31CommandBuffer &template_buffer,
                             const BufferTable &table,
                             RelocationPlan *out);
Status validate_relocation_plan(const V31CommandBuffer &template_buffer,
                                const BufferTable &table,
                                const RelocationPlan &plan);
Status apply_relocation_plan(const V31CommandBuffer &template_buffer,
                             const BufferTable &table,
                             const RelocationPlan &plan,
                             V31CommandBuffer *out);
Status relocate_triangle(const V31CommandBuffer &template_buffer,
                         const BufferTable &table,
                         V31CommandBuffer *out);
Status enqueue_triangle(RingV31 &ring,
                        const V31CommandBuffer &template_buffer,
                        const BufferTable &table,
                        RingReservation *reservation = nullptr,
                        V31CommandBuffer *out = nullptr);

}  // namespace adreno_a5xx_host::v33

#endif
