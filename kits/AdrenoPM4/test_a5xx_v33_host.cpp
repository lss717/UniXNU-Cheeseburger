// SPDX-License-Identifier: MIT
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "AdrenoA5xxV33.h"

using namespace adreno_a5xx_host::v33;
namespace v31 = adreno_a5xx_host::v31;
using adreno_a5xx_host::CompletionEvent;
using adreno_a5xx_host::CompletionModel;
using adreno_a5xx_host::FenceRecord;
using adreno_a5xx_host::FenceState;
using adreno_a5xx_host::RingReservation;
using adreno_a5xx_host::RingV31;
using adreno_a5xx_host::Status;
using adreno_a5xx_host::V31CommandBuffer;
using adreno_a5xx_host::kRingFill;

namespace {
constexpr uint32_t kStreamDwords = v31::kStreamDwords;
}  // namespace

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        std::exit(1); \
    } \
} while (0)

static void write_file(const std::string &dir, const std::string &name,
                       const uint8_t *data, size_t size)
{
    std::ofstream file(dir + "/" + name, std::ios::binary);
    CHECK(static_cast<bool>(file));
    file.write(reinterpret_cast<const char *>(data),
               static_cast<std::streamsize>(size));
    CHECK(static_cast<bool>(file));
}

static void print_words(const V31CommandBuffer &words)
{
    std::printf("[");
    for (size_t i = 0u; i < words.count; ++i)
        std::printf("%s%u", i ? "," : "", words.words[i]);
    std::printf("]");
}

static std::array<uint8_t, 4> read_rgba(const v31::Framebuffer &frame,
                                        uint32_t x, uint32_t y)
{
    const size_t off = static_cast<size_t>(y) * v31::kPitch + x * 4u;
    return {frame.bytes[off + 2u], frame.bytes[off + 1u],
            frame.bytes[off + 0u], frame.bytes[off + 3u]};
}

static bool same_prefix(const V31CommandBuffer &a, const V31CommandBuffer &b,
                        size_t begin, size_t end)
{
    for (size_t i = begin; i < end; ++i)
        if (a.words[i] != b.words[i]) return false;
    return true;
}

static bool only_permitted_changed(const V31CommandBuffer &base,
                                   const V31CommandBuffer &relocated,
                                   const RelocationPlan &plan,
                                   uint32_t *changed, size_t *changed_count)
{
    bool permitted[kStreamDwords] = {};
    for (const Relocation &rel : plan.relocations) {
        if (rel.word_index >= kStreamDwords - 1u) return false;
        permitted[rel.word_index] = true;
        permitted[rel.word_index + 1u] = true;
    }
    size_t count = 0u;
    for (size_t i = 0u; i < kStreamDwords; ++i) {
        if (base.words[i] == relocated.words[i]) continue;
        if (!permitted[i]) return false;
        if (changed != nullptr && changed_count != nullptr && count < 32u)
            changed[count] = static_cast<uint32_t>(i);
        ++count;
    }
    if (changed_count != nullptr) *changed_count = count;
    return true;
}

struct LayoutCheck {
    V31CommandBuffer relocated{};
    ResolvedLayout resolved{};
    v31::Framebuffer decoded_frame{};
    v31::Framebuffer reference_frame{};
    bool only_permitted = false;
    bool code_unchanged = false;
    uint32_t changed[32]{};
    size_t changed_count = 0u;
    RingReservation ring_reservation{};
    uint32_t ring_wptr = 0u;
    uint32_t ring_pad_header = 0u;
    bool ring_last_untouched = false;
    bool ring_wrapped = false;
    bool fence_pending = false;
    bool fence_completed = false;
    bool fence_no_fill = false;
    bool carry_observed = false;
};

static LayoutCheck check_layout(const V31CommandBuffer &template_words,
                                const BufferTable &table,
                                const std::string &name,
                                const std::string &dir)
{
    LayoutCheck result{};
    CHECK(validate_layout(table) == Status::Ok);
    CHECK(resolve_layout(table, &result.resolved) == Status::Ok);
    CHECK(relocate_triangle(template_words, table, &result.relocated) == Status::Ok);
    CHECK(result.relocated.count == kStreamDwords);

    v31::TriangleBindings bindings{};
    bindings.target_iova = result.resolved.by_kind(BufferKind::Target).iova;
    bindings.vertex_iova = result.resolved.by_kind(BufferKind::Vertex).iova;
    bindings.index_iova = result.resolved.by_kind(BufferKind::Index).iova;
    bindings.marker_iova = result.resolved.by_kind(BufferKind::Marker).iova;
    bindings.vs_code_iova = result.resolved.by_kind(BufferKind::VsCode).iova;
    bindings.fs_code_iova = result.resolved.by_kind(BufferKind::FsCode).iova;
    v31::DecodedStream decoded{};
    CHECK(v31::decode_triangle_with_bindings(result.relocated, bindings, decoded) ==
          Status::Ok);
    CHECK(decoded.target_iova == bindings.target_iova);
    CHECK(decoded.vfd_fetch_base[0] == bindings.vertex_iova);
    CHECK(decoded.vfd_fetch_base[1] == bindings.vertex_iova + 8u);
    CHECK(decoded.vs_object_iova == bindings.vs_code_iova);
    CHECK(decoded.fs_object_iova == bindings.fs_code_iova);
    CHECK(decoded.draw_index_iova == bindings.index_iova);
    CHECK(decoded.fence_address == bindings.marker_iova);
    CHECK(decoded.packet_count == 88u && decoded.register_count == 174u);

    RelocationPlan plan{};
    CHECK(build_relocation_plan(template_words, table, &plan) == Status::Ok);
    result.only_permitted = only_permitted_changed(
        template_words, result.relocated, plan, result.changed,
        &result.changed_count);
    CHECK(result.only_permitted);
    result.code_unchanged =
        same_prefix(template_words, result.relocated, 169u, 201u) &&
        same_prefix(template_words, result.relocated, 205u, 237u);
    CHECK(result.code_unchanged);

    CHECK(v31::execute_decoded_triangle_with_vertex_base(
        decoded, bindings.vertex_iova, result.decoded_frame) == Status::Ok);
    CHECK(v31::cpu_reference_triangle(result.reference_frame) == Status::Ok);
    CHECK(result.decoded_frame.size == v31::kFrameBytes);
    CHECK(std::memcmp(result.decoded_frame.bytes.data(),
                      result.reference_frame.bytes.data(),
                      v31::kFrameBytes) == 0);
    CHECK(v31::tail_sentinels_intact(result.decoded_frame));
    CHECK(v31::tail_sentinels_intact(result.reference_frame));
    const auto pixel30 = read_rgba(result.decoded_frame, 30u, 17u);
    const std::array<uint8_t, 4> expected30 = {93u, 100u, 117u, 255u};
    CHECK(pixel30 == expected30);

    // Fence completion is modeled independently from pixels.
    v31::Framebuffer sentinel{};
    CHECK(v31::init_sentinel(sentinel) == Status::Ok);
    const auto sentinel_bytes = sentinel.bytes;
    CompletionModel completion{};
    FenceRecord *fence = nullptr;
    CHECK(completion.register_fence(
        v31::kV31FenceSequence, v31::kV31FenceSequence, true,
        0u, kStreamDwords, &fence) == Status::Ok);
    CHECK(completion.inject_irq(v31::kV31FenceSequence) == CompletionEvent::IrqObserved);
    CHECK(completion.inject_rptr(kStreamDwords) == CompletionEvent::RptrObserved);
    result.fence_pending = fence->status == FenceState::Pending;
    CHECK(result.fence_pending && sentinel.bytes == sentinel_bytes);
    CHECK(completion.inject_writeback(v31::kV31FenceSequence,
                                      v31::kV31FenceSequence) ==
          CompletionEvent::WritebackCompleted);
    result.fence_completed = fence->status == FenceState::Completed;
    result.fence_no_fill = sentinel.bytes == sentinel_bytes;
    CHECK(result.fence_completed && result.fence_no_fill);

    RingV31 ring(400u, 400u);
    CHECK(enqueue_triangle(ring, template_words, table,
                           &result.ring_reservation, nullptr) == Status::Ok);
    uint32_t nop_header = 0u;
    CHECK(AdrenoPM4Type7(0x10u, 111u, &nop_header) == AdrenoPM4Success);
    result.ring_wptr = ring.wptr();
    result.ring_pad_header = ring.storage()[400];
    result.ring_last_untouched = ring.storage()[511] == kRingFill;
    result.ring_wrapped = result.ring_reservation.wrapped;
    CHECK(result.ring_wrapped && result.ring_reservation.start == 0u &&
          result.ring_wptr == kStreamDwords &&
          result.ring_reservation.pad_header_index == 400u &&
          result.ring_reservation.pad_skip_dwords == 111u &&
          result.ring_pad_header == nop_header && result.ring_last_untouched);

    // A full ring refuses the second 344-dword stream atomically.
    const auto full_storage = ring.storage();
    V31CommandBuffer ignored{};
    CHECK(enqueue_triangle(ring, template_words, table, nullptr, &ignored) ==
          Status::RingFull);
    CHECK(ring.wptr() == kStreamDwords && ring.storage() == full_storage);

    if (!dir.empty()) {
        write_file(dir, name + ".decoded.bin",
                   result.decoded_frame.bytes.data(), v31::kFrameBytes);
        write_file(dir, name + ".reference.bin",
                   result.reference_frame.bytes.data(), v31::kFrameBytes);
    }
    if (name == "layout_b")
        result.carry_observed =
            result.resolved.by_kind(BufferKind::VsCode).iova ==
            0x000000A100000000ULL;
    return result;
}

int main(int argc, char **argv)
{
    const std::string dir = argc > 1 ? argv[1] : "";
    V31CommandBuffer template_words{};
    CHECK(v31::encode_triangle(v31::kV31FenceSequence, template_words) == Status::Ok);
    CHECK(template_words.count == kStreamDwords);

    const BufferTable table_a = layout_a();
    const BufferTable table_b = layout_b();
    const LayoutCheck check_a = check_layout(template_words, table_a, "layout_a", dir);
    const LayoutCheck check_b = check_layout(template_words, table_b, "layout_b", dir);
    CHECK(check_a.changed_count == 14u);
    CHECK(check_b.carry_observed && check_b.changed_count == 13u);

    RelocationPlan plan{};
    CHECK(build_relocation_plan(template_words, table_a, &plan) == Status::Ok);

    BufferTable missing = table_a;
    missing.buffers[5].kind = BufferKind::Count;
    V31CommandBuffer ignored{};
    RelocationPlan ignored_plan{};
    const bool missing_buffer_rejected =
        relocate_triangle(template_words, missing, &ignored) != Status::Ok;

    BufferTable duplicate_kind = table_a;
    duplicate_kind.buffers[2].kind = BufferKind::Vertex;
    const bool duplicate_kind_rejected =
        validate_layout(duplicate_kind) != Status::Ok;

    BufferTable duplicate_handle = table_a;
    duplicate_handle.buffers[2].handle = duplicate_handle.buffers[0].handle;
    const bool duplicate_handle_rejected =
        validate_layout(duplicate_handle) != Status::Ok;

    BufferTable misaligned = table_a;
    misaligned.buffers[0].mapping_iova += 1u;
    const bool misaligned_rejected =
        validate_layout(misaligned) != Status::Ok;

    BufferTable guard_alias = table_a;
    guard_alias.buffers[2].mapping_iova = guard_alias.buffers[0].mapping_iova;
    guard_alias.buffers[2].mapping_size = guard_alias.buffers[0].mapping_size;
    const bool guard_alias_rejected =
        validate_layout(guard_alias) != Status::Ok;

    BufferTable wrong_owner = table_a;
    wrong_owner.buffers[0].owner_id = 2u;
    const bool wrong_owner_rejected =
        validate_layout(wrong_owner) != Status::Ok;

    BufferTable readonly_target = table_a;
    readonly_target.buffers[0].writable = false;
    const bool readonly_target_rejected =
        build_relocation_plan(template_words, readonly_target, &ignored_plan) ==
        Status::IovaReadOnly;

    BufferTable truncated_valid = table_a;
    truncated_valid.buffers[2].valid_length = 5u;
    const bool truncated_valid_rejected =
        relocate_triangle(template_words, truncated_valid, &ignored) != Status::Ok;

    BufferTable overflow = table_a;
    overflow.buffers[4].mapping_iova = 0xFFFFFFFFFFFFF000ULL;
    overflow.buffers[4].mapping_size = 0x2000ULL;
    overflow.buffers[4].data_offset = 0x1000ULL;
    const bool overflow_rejected =
        validate_layout(overflow) != Status::Ok;

    RelocationPlan missing_reloc = plan;
    missing_reloc.relocations[6].site = RelocSite::Count;
    const bool missing_reloc_rejected =
        validate_relocation_plan(template_words, table_a, missing_reloc) != Status::Ok;

    RelocationPlan duplicate_reloc = plan;
    duplicate_reloc.relocations[6] = duplicate_reloc.relocations[5];
    const bool duplicate_reloc_rejected =
        validate_relocation_plan(template_words, table_a, duplicate_reloc) != Status::Ok;

    RelocationPlan misplaced = plan;
    misplaced.relocations[0].word_index = 101u;
    const bool misplaced_rejected =
        validate_relocation_plan(template_words, table_a, misplaced) != Status::Ok;

    RelocationPlan stale = plan;
    stale.relocations[5].generation += 1u;
    const bool stale_rejected =
        validate_relocation_plan(template_words, table_a, stale) ==
        Status::IovaStaleGeneration;

    RelocationPlan inline_shader = plan;
    inline_shader.relocations[3].word_index = 169u;
    const bool inline_shader_rejected =
        validate_relocation_plan(template_words, table_a, inline_shader) != Status::Ok;

    V31CommandBuffer truncated_template = template_words;
    truncated_template.count = kStreamDwords - 1u;
    const bool truncated_template_rejected =
        relocate_triangle(truncated_template, table_a, &ignored) != Status::Ok;

    V31CommandBuffer atomic_output = template_words;
    atomic_output.words[0] = 0xDEADBEEFU;
    const V31CommandBuffer before_atomic = atomic_output;
    const bool atomic_output_unchanged =
        apply_relocation_plan(template_words, readonly_target, plan,
                              &atomic_output) != Status::Ok &&
        atomic_output.words == before_atomic.words &&
        atomic_output.count == before_atomic.count;

    RingV31 ring_atomic(400u, 400u);
    const auto ring_before = ring_atomic.storage();
    const bool ring_atomic_unchanged =
        enqueue_triangle(ring_atomic, template_words, readonly_target) != Status::Ok &&
        ring_atomic.wptr() == 400u && ring_atomic.rptr() == 400u &&
        ring_atomic.storage() == ring_before;

    std::printf("{\"v33\":{");
    std::printf("\"layouts\":{");
    auto print_layout = [&](const char *name, const LayoutCheck &check,
                            const BufferTable &table) {
        std::printf("\"%s\":{\"command_words\":", name);
        print_words(check.relocated);
        std::printf(",\"changed_dword_indices\":[");
        for (size_t i = 0u; i < check.changed_count; ++i)
            std::printf("%s%u", i ? "," : "", check.changed[i]);
        std::printf("],\"resolved_iova\":{\"target\":%llu,\"vertex\":%llu,"
                    "\"index\":%llu,\"marker\":%llu,\"vs_code\":%llu,"
                    "\"fs_code\":%llu}",
                    static_cast<unsigned long long>(check.resolved.by_kind(BufferKind::Target).iova),
                    static_cast<unsigned long long>(check.resolved.by_kind(BufferKind::Vertex).iova),
                    static_cast<unsigned long long>(check.resolved.by_kind(BufferKind::Index).iova),
                    static_cast<unsigned long long>(check.resolved.by_kind(BufferKind::Marker).iova),
                    static_cast<unsigned long long>(check.resolved.by_kind(BufferKind::VsCode).iova),
                    static_cast<unsigned long long>(check.resolved.by_kind(BufferKind::FsCode).iova));
        const auto p30 = read_rgba(check.decoded_frame, 30u, 17u);
        const size_t off30 = 17u * v31::kPitch + 30u * 4u;
        std::printf(",\"only_permitted_dwords_changed\":%s,"
                    "\"inline_shader_code_unchanged\":%s,"
                    "\"decoded_addresses_match_layout\":true,"
                    "\"decoded_matches_reference\":%s,"
                    "\"row_tail_sentinels_intact\":%s,"
                    "\"pixel_30_17_rgba\":[%u,%u,%u,%u],"
                    "\"pixel_30_17_bgra_bytes\":[%u,%u,%u,%u]",
                    check.only_permitted ? "true" : "false",
                    check.code_unchanged ? "true" : "false",
                    std::memcmp(check.decoded_frame.bytes.data(),
                                check.reference_frame.bytes.data(),
                                v31::kFrameBytes) == 0 ? "true" : "false",
                    v31::tail_sentinels_intact(check.decoded_frame) ? "true" : "false",
                    p30[0], p30[1], p30[2], p30[3],
                    check.decoded_frame.bytes[off30 + 0u],
                    check.decoded_frame.bytes[off30 + 1u],
                    check.decoded_frame.bytes[off30 + 2u],
                    check.decoded_frame.bytes[off30 + 3u]);
        std::printf(",\"ring\":{\"wrapped\":%s,\"start\":%u,\"next_wptr\":%u,"
                    "\"pad_index\":400,\"pad_skip\":111,\"pad_header\":%u,"
                    "\"last_word_untouched\":%s}",
                    check.ring_wrapped ? "true" : "false",
                    check.ring_reservation.start, check.ring_wptr,
                    check.ring_pad_header,
                    check.ring_last_untouched ? "true" : "false");
        std::printf(",\"fence\":{\"irq_rptr_alone_pending\":%s,"
                    "\"writeback_completed\":%s,\"fence_did_not_fill_pixels\":%s},"
                    "\"carry_observed\":%s}",
                    check.fence_pending ? "true" : "false",
                    check.fence_completed ? "true" : "false",
                    check.fence_no_fill ? "true" : "false",
                    check.carry_observed ? "true" : "false");
        (void)table;
    };
    print_layout("layout_a", check_a, table_a);
    std::printf(",");
    print_layout("layout_b", check_b, table_b);
    std::printf("},\"negative_tests\":{");
    std::printf("\"missing_buffer_rejected\":%s,"
                "\"duplicate_buffer_kind_rejected\":%s,"
                "\"duplicate_handle_rejected\":%s,"
                "\"misaligned_mapping_rejected\":%s,"
                "\"guard_alias_rejected\":%s,"
                "\"wrong_owner_rejected\":%s,"
                "\"read_only_target_rejected\":%s,"
                "\"truncated_valid_length_rejected\":%s,"
                "\"sixty_four_bit_overflow_rejected\":%s,"
                "\"missing_relocation_rejected\":%s,"
                "\"duplicate_relocation_rejected\":%s,"
                "\"misplaced_relocation_rejected\":%s,"
                "\"stale_generation_rejected\":%s,"
                "\"inline_shader_relocation_rejected\":%s,"
                "\"truncated_template_rejected\":%s,"
                "\"atomic_output_unchanged\":%s,"
                "\"ring_atomic_unchanged\":%s}",
                missing_buffer_rejected ? "true" : "false",
                duplicate_kind_rejected ? "true" : "false",
                duplicate_handle_rejected ? "true" : "false",
                misaligned_rejected ? "true" : "false",
                guard_alias_rejected ? "true" : "false",
                wrong_owner_rejected ? "true" : "false",
                readonly_target_rejected ? "true" : "false",
                truncated_valid_rejected ? "true" : "false",
                overflow_rejected ? "true" : "false",
                missing_reloc_rejected ? "true" : "false",
                duplicate_reloc_rejected ? "true" : "false",
                misplaced_rejected ? "true" : "false",
                stale_rejected ? "true" : "false",
                inline_shader_rejected ? "true" : "false",
                truncated_template_rejected ? "true" : "false",
                atomic_output_unchanged ? "true" : "false",
                ring_atomic_unchanged ? "true" : "false");
    std::printf("}}\n");
    std::puts("PASS: fixed-buffer A5xx V3.3 controlled relocation core");
    return 0;
}
