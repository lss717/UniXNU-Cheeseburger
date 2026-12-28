// SPDX-License-Identifier: MIT
#ifndef ADRENO_A5XX_V35_H
#define ADRENO_A5XX_V35_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

#include "AdrenoA5xxV31.h"
#include "AdrenoA5xxV33.h"

namespace adreno_a5xx_host::v35 {

using Status = adreno_a5xx_host::Status;
using V35CommandBuffer = adreno_a5xx_host::V34CommandBuffer;
using RingV35 = adreno_a5xx_host::RingV34;
using KernelCommandBuffer = adreno_a5xx_host::FixedPm4Buffer;
using CompletionEvent = adreno_a5xx_host::CompletionEvent;
using CompletionModel = adreno_a5xx_host::CompletionModel;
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

enum class RelocSiteV35 : uint8_t {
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
    RelocSiteV35 site = RelocSiteV35::Count;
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

struct V35Plan {
    std::array<BoundRelocation, kMaxRelocations> relocations{};
    size_t count = 0u;
};

struct StateSpan {
    Stage stage = Stage::Count;
    uint32_t first_word = 0u;
    uint32_t end_word = 0u;
};

struct V35Template {
    V35CommandBuffer words{};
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

struct V35Decoded {
    V35CommandBuffer words{};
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

Status build_v35_template(uint32_t sequence, V35Template &out,
                          uint32_t extra_leading_nops = 0u,
                          bool prior_pollution = false);
Status decode_v35_stream(const V35CommandBuffer &words,
                         uint32_t sequence, uint32_t extra_leading_nops,
                         bool prior_pollution, V35Decoded *out);

Status validate_v35_template(const V35Template &templ,
                             V35Decoded *decoded = nullptr);

Status bind_v35_plan(const V35Template &templ,
                     const v33::BufferTable &table,
                     V35Plan *out);
Status validate_v35_plan(const V35Template &templ,
                         const v33::BufferTable &table,
                         const V35Plan &plan,
                         std::array<uint64_t, kMaxRelocations> *addresses = nullptr);
Status apply_v35_template(const V35Template &templ,
                          const v33::BufferTable &table,
                          const V35Plan *plan,
                          V35CommandBuffer *out_words,
                          V35Decoded *out_decoded = nullptr,
                          V35Plan *out_plan = nullptr);
Status relocate_v35_triangle(const V35Template &templ,
                             const v33::BufferTable &table,
                             V35CommandBuffer *out);
Status enqueue_v35_triangle(RingV35 &ring,
                            const V35Template &templ,
                            const v33::BufferTable &table,
                            RingReservation *reservation = nullptr,
                            V35CommandBuffer *out = nullptr);
Status execute_v35_decoded(const V35Decoded &decoded,
                           const v33::BufferTable &table,
                           v31::Framebuffer *frame);
Status replay_v35_state(const V35Decoded &decoded,
                        RegisterState *state);


// ---------------------------------------------------------------------------
// LineageOS A5xx kernel-ring wrapper and V1 completion adapter.
// ---------------------------------------------------------------------------
inline constexpr uint32_t kCpMemWrite = 0x3Du;
inline constexpr uint32_t kCpIndirectBufferPfe = 0x3Fu;
inline constexpr uint32_t kKgslStartOfIbIdentifier = 0x2EADEABEu;
inline constexpr uint32_t kKgslEndOfIbIdentifier = 0x2ABEDEADu;
inline constexpr uint64_t kKernelUserIbBaseA = 0x000000A234567000ULL;
inline constexpr uint64_t kKernelMemstoreBaseA = 0x0000009123450000ULL;
inline constexpr uint64_t kKernelUserIbBaseB = 0x000000C345678000ULL;
inline constexpr uint64_t kKernelMemstoreBaseB = 0x000000B456789000ULL;
inline constexpr uint32_t kKernelPageSize = 4096u;
inline constexpr uint32_t kKernelMemstoreValidLength = 16u;
inline constexpr uint32_t kKernelRefWaitOffset = 0u;
inline constexpr uint32_t kKernelContextEopOffset = 4u;
inline constexpr uint32_t kKernelRbEopOffset = 8u;
inline constexpr size_t kKernelMaxBindings = 16u;

struct KernelResources {
    const char *name = nullptr;
    uint64_t user_ib_iova = 0u;
    uint64_t user_ib_mapping_size = 0u;
    uint64_t memstore_iova = 0u;
    uint64_t memstore_mapping_size = 0u;
    uint32_t memstore_valid_length = kKernelMemstoreValidLength;
};

KernelResources kernel_layout_a();
KernelResources kernel_layout_b();
Status validate_kernel_resources(const KernelResources &resources,
                                 uint64_t user_ib_bytes = 0u);

struct KernelWrite {
    uint64_t address = 0u;
    uint32_t value = 0u;
    uint32_t packet_offset = 0u;
};

struct KernelEventWrite {
    uint32_t event_id = 0u;
    uint32_t flags = 0u;
    uint64_t address = 0u;
    uint32_t value = 0u;
    uint32_t packet_offset = 0u;
};

struct KernelDecoded {
    KernelCommandBuffer words{};
    KernelResources resources{};
    uint64_t ib_iova = 0u;
    uint32_t ib_dwords = 0u;
    KernelWrite ref_wait_ts{};
    KernelEventWrite context_eop{};
    KernelWrite rb_eop{};
    uint32_t packet_count = 0u;

    bool kernel_irq_requested() const {
        return (context_eop.flags & 0x80000000u) != 0u;
    }
};

Status build_kernel_submission(const uint32_t *user_ib_words,
                               size_t user_ib_dwords,
                               uint32_t kernel_seq,
                               uint32_t context_timestamp,
                               uint32_t rb_timestamp,
                               const KernelResources &resources,
                               KernelCommandBuffer *out);
Status decode_kernel_submission(const uint32_t *words, size_t word_count,
                                const KernelResources &resources,
                                uint32_t expected_user_ib_dwords,
                                KernelDecoded *out);

struct KernelBinding {
    uint32_t generation = 0u;
    uint32_t sequence = 0u;
    uint64_t address = 0u;
};

class KernelCompletion {
public:
    Status register_decoded(const KernelDecoded &decoded,
                            bool has_range = false,
                            uint32_t ring_start = 0u,
                            uint32_t ring_end = 0u);
    CompletionEvent inject_irq(const KernelDecoded &decoded,
                               const uint32_t *generation = nullptr);
    CompletionEvent inject_rptr(uint32_t rptr,
                                const uint32_t *generation = nullptr);
    CompletionEvent inject_context_write(const KernelEventWrite &event,
                                         const uint32_t *generation = nullptr);
    CompletionEvent inject_decoded_write(const KernelDecoded &decoded,
                                         const uint32_t *generation = nullptr);
    CompletionEvent timeout(uint32_t sequence);
    uint32_t reopen();

    uint32_t generation() const { return model_.generation(); }
    uint32_t completed_count() const { return model_.completed_count(); }
    uint32_t stale_generation_events() const {
        return model_.stale_generation_events();
    }
    const CompletionModel &model() const { return model_; }
    const KernelBinding *find_binding(uint32_t generation,
                                      uint32_t sequence) const;

private:
    CompletionModel model_{};
    std::array<KernelBinding, kKernelMaxBindings> bindings_{};
    size_t binding_count_ = 0u;
};

}  // namespace adreno_a5xx_host::v35

#endif
