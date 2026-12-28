// SPDX-License-Identifier: MIT
#ifndef ADRENO_A5XX_V34_H
#define ADRENO_A5XX_V34_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "AdrenoA5xxV31.h"
#include "AdrenoA5xxV33.h"

namespace adreno_a5xx_host::v34 {

using Status = adreno_a5xx_host::Status;
using V34CommandBuffer = adreno_a5xx_host::V34CommandBuffer;
using RingV34 = adreno_a5xx_host::RingV34;
using BufferKind = v33::BufferKind;

inline constexpr size_t kMaxRelocations = 9u;
inline constexpr size_t kMaxStages = 8u;
inline constexpr size_t kMaxPackets = 256u;
inline constexpr size_t kMaxRegisters = 512u;

enum class Stage : uint8_t {
    PriorPollution = 0u,
    Restore,
    SysmemPrep,
    DrawState,
    ProgramVfd,
    Draw,
    SysmemFini,
    Fence,
    Count,
};

enum class RelocSiteV34 : uint8_t {
    Target = 0u,
    VsObject,
    FsObject,
    VertexFetch0,
    VertexFetch1,
    Index,
    SysmemFlushColor,
    SysmemFlushDepth,
    CompletionFence,
    Count,
};

struct RelocationSlot {
    RelocSiteV34 site = RelocSiteV34::Count;
    BufferKind kind = BufferKind::Count;
    uint32_t addend = 0u;
    uint32_t word_index = 0u;
    uint32_t access_size = 0u;
    bool write = false;
    uint32_t required_valid_length = 0u;
    Stage stage = Stage::Count;
};

struct BoundRelocation {
    RelocationSlot slot{};
    uint32_t handle = 0u;
    uint32_t generation = 0u;
};

struct V34Plan {
    std::array<BoundRelocation, kMaxRelocations> relocations{};
    size_t count = 0u;
};

struct StateSpan {
    Stage stage = Stage::Count;
    uint32_t first_word = 0u;
    uint32_t end_word = 0u;
};

struct V34Template {
    V34CommandBuffer words{};
    std::array<RelocationSlot, kMaxRelocations> slots{};
    size_t slot_count = 0u;
    std::array<StateSpan, kMaxStages> state_spans{};
    size_t state_span_count = 0u;
    std::array<std::pair<uint32_t, uint32_t>, 2u> code_spans{};
    size_t code_span_count = 0u;
    uint32_t sequence = 0u;
    uint32_t extra_leading_nops = 0u;
    bool prior_pollution = false;
};

struct RegisterState {
    std::array<uint32_t, kMaxRegisters> registers{};
    std::array<uint32_t, kMaxRegisters> values{};
    size_t count = 0u;

    Status set(uint32_t reg, uint32_t value);
    bool get(uint32_t reg, uint32_t *value = nullptr) const;
};

struct ObservedRelocation {
    RelocationSlot slot{};
    uint64_t address = 0u;
};

struct V34Decoded {
    V34CommandBuffer words{};
    std::array<ObservedRelocation, kMaxRelocations> observed{};
    size_t observed_count = 0u;
    std::array<uint64_t, kMaxRelocations> addresses{};
    std::array<StateSpan, kMaxStages> state_spans{};
    size_t state_span_count = 0u;
    std::array<std::pair<uint32_t, uint32_t>, 2u> code_spans{};
    size_t code_span_count = 0u;
    RegisterState registers{};
    uint32_t packet_count = 0u;
};

Status build_v34_template(uint32_t sequence, V34Template &out,
                          uint32_t extra_leading_nops = 0u,
                          bool prior_pollution = false);
Status decode_v34_stream(const V34CommandBuffer &words,
                         uint32_t sequence, uint32_t extra_leading_nops,
                         bool prior_pollution, V34Decoded *out);

Status validate_v34_template(const V34Template &templ,
                             V34Decoded *decoded = nullptr);

Status bind_v34_plan(const V34Template &templ,
                     const v33::BufferTable &table,
                     V34Plan *out);
Status validate_v34_plan(const V34Template &templ,
                         const v33::BufferTable &table,
                         const V34Plan &plan,
                         std::array<uint64_t, kMaxRelocations> *addresses = nullptr);
Status apply_v34_template(const V34Template &templ,
                          const v33::BufferTable &table,
                          const V34Plan *plan,
                          V34CommandBuffer *out_words,
                          V34Decoded *out_decoded = nullptr,
                          V34Plan *out_plan = nullptr);
Status relocate_v34_triangle(const V34Template &templ,
                             const v33::BufferTable &table,
                             V34CommandBuffer *out);
Status enqueue_v34_triangle(RingV34 &ring,
                            const V34Template &templ,
                            const v33::BufferTable &table,
                            RingReservation *reservation = nullptr,
                            V34CommandBuffer *out = nullptr);
Status execute_v34_decoded(const V34Decoded &decoded,
                           const v33::BufferTable &table,
                           v31::Framebuffer *frame);
Status replay_v34_state(const V34Decoded &decoded,
                        RegisterState *state);

}  // namespace adreno_a5xx_host::v34

#endif
