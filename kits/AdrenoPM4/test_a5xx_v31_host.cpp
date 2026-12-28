// SPDX-License-Identifier: MIT
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "AdrenoA5xxV31.h"

using namespace adreno_a5xx_host::v31;
using ::AdrenoPM4Success;
using ::AdrenoPM4Type4;
using ::AdrenoPM4Type7;
using adreno_a5xx_host::CompletionEvent;
using adreno_a5xx_host::CompletionModel;
using adreno_a5xx_host::FenceRecord;
using adreno_a5xx_host::FenceState;
using adreno_a5xx_host::RingReservation;
using adreno_a5xx_host::RingV31;
using adreno_a5xx_host::Status;
using adreno_a5xx_host::V31CommandBuffer;
using adreno_a5xx_host::kRingFill;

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

static std::array<uint8_t, 4> read_rgba(const Framebuffer &frame,
                                        uint32_t x, uint32_t y)
{
    const size_t off = static_cast<size_t>(y) * kPitch + x * 4u;
    return {frame.bytes[off + 2u], frame.bytes[off + 1u],
            frame.bytes[off + 0u], frame.bytes[off + 3u]};
}

static bool find_packet_header(const V31CommandBuffer &words,
                               uint32_t reg, uint32_t count,
                               size_t *index)
{
    uint32_t header = 0u;
    if (AdrenoPM4Type4(reg, count, &header) != AdrenoPM4Success)
        return false;
    for (size_t i = 0u; i + 1u < words.count; ++i) {
        if (words.words[i] == header) {
            *index = i;
            return true;
        }
    }
    return false;
}

static std::array<uint32_t, kStreamDwords> make_reordered_event_before_draw(
    const V31CommandBuffer &words)
{
    std::array<uint32_t, kStreamDwords> reordered{};
    CHECK(words.count == kStreamDwords);
    CHECK(words.words[330] != 0u);  // WAIT_FOR_IDLE is one dword at 330.
    std::memcpy(reordered.data(), words.words.data(), 331u * sizeof(uint32_t));
    std::memcpy(reordered.data() + 331u, words.words.data() + 339u,
                5u * sizeof(uint32_t));
    std::memcpy(reordered.data() + 336u, words.words.data() + 331u,
                8u * sizeof(uint32_t));
    return reordered;
}

int main(int argc, char **argv)
{
    const std::string dir = argc > 1 ? argv[1] : "";
    const ResourceLayout layout = case_layout();
    CHECK(validate_resource_layout(layout) == Status::Ok);

    V31CommandBuffer words{};
    CHECK(encode_triangle(kV31FenceSequence, words) == Status::Ok);
    CHECK(words.count == kStreamDwords);

    DecodedStream decoded{};
    CHECK(decode_triangle(words, decoded) == Status::Ok);
    CHECK(decoded.target_iova == kTargetIova);
    CHECK(decoded.target_size == kFrameBytes);
    CHECK(decoded.pitch == kPitch && decoded.width == kWidth &&
          decoded.height == kHeight && decoded.bgra8);
    CHECK(decoded.vs_object_iova == kVsCodeIova &&
          decoded.fs_object_iova == kFsCodeIova);
    CHECK(decoded.vs_load_packet_index == 56u &&
          decoded.fs_load_packet_index == 57u);
    CHECK(decoded.draw_packet_index == 86u && decoded.fence_packet_index == 87u);
    CHECK(decoded.draw_index_iova == kIndexIova);
    CHECK(decoded.fence_address == kMarkerIova);
    CHECK(decoded.fence_value == kV31FenceSequence);
    CHECK(decoded.fence_flags == 0x80000004u);
    CHECK(decoded.packet_count == 88u && decoded.register_count == 174u);

    // The reported 6-dword SP_*_OBJ_START packet gap: low/high and private
    // memory words must all be checked.  The packets are words 151 and 158.
    size_t vs_obj = 0u, fs_obj = 0u;
    CHECK(find_packet_header(words, 0xE5ACu, 6u, &vs_obj) && vs_obj == 151u);
    CHECK(find_packet_header(words, 0xE5C3u, 6u, &fs_obj) && fs_obj == 158u);
    bool vs_high_rejected = false, fs_high_rejected = false;
    bool private_mem_rejected = false;
    {
        V31CommandBuffer bad = words;
        bad.words[vs_obj + 2u] ^= 1u;
        DecodedStream ignored{};
        vs_high_rejected = decode_triangle(bad, ignored) != Status::Ok;
        bad = words;
        bad.words[fs_obj + 2u] ^= 1u;
        fs_high_rejected = decode_triangle(bad, ignored) != Status::Ok;
        bad = words;
        bad.words[vs_obj + 5u] ^= 1u;
        private_mem_rejected = decode_triangle(bad, ignored) != Status::Ok;
    }
    CHECK(vs_high_rejected && fs_high_rejected && private_mem_rejected);

    // Resource ownership, size, alignment, alias and guard negatives.
    ResourceLayout alias = layout;
    alias.spaces[static_cast<size_t>(ResourceKind::FsCode)].address =
        layout.spaces[static_cast<size_t>(ResourceKind::VsCode)].address;
    alias.spaces[static_cast<size_t>(ResourceKind::FsCode)].block_first =
        layout.spaces[static_cast<size_t>(ResourceKind::VsCode)].block_first;
    alias.spaces[static_cast<size_t>(ResourceKind::FsCode)].block_last =
        layout.spaces[static_cast<size_t>(ResourceKind::VsCode)].block_last;
    CHECK(validate_resource_layout(alias) == Status::IovaOverlap);
    ResourceLayout bad_owner = layout;
    bad_owner.spaces[0].owner_id = 99u;
    CHECK(validate_resource_layout(bad_owner) == Status::InvalidArgument);
    ResourceLayout bad_size = layout;
    bad_size.spaces[static_cast<size_t>(ResourceKind::VsCode)].size -= 1u;
    CHECK(validate_resource_layout(bad_size) == Status::InvalidArgument);
    ResourceLayout bad_align = layout;
    bad_align.spaces[static_cast<size_t>(ResourceKind::FsCode)].alignment = 64u;
    CHECK(validate_resource_layout(bad_align) == Status::InvalidArgument);
    ResourceLayout bad_block = layout;
    bad_block.spaces[static_cast<size_t>(ResourceKind::Vertex)].block_first =
        bad_block.spaces[static_cast<size_t>(ResourceKind::Vertex)].address + 1u;
    CHECK(validate_resource_layout(bad_block) == Status::IovaRange);
    ResourceLayout expanded_guard = layout;
    expanded_guard.spaces[static_cast<size_t>(ResourceKind::Vertex)].block_first -= 1u;
    CHECK(validate_resource_layout(expanded_guard) == Status::InvalidArgument);

    ResourceLedger ledger{};
    uint32_t generation = 0u;
    CHECK(ledger.acquire(layout, &generation) == Status::Ok);
    CHECK(generation != 0u && ledger.active());
    CHECK(ledger.validate(ResourceKind::Target, kTargetIova, kFrameBytes, true,
                          &generation) == Status::Ok);
    CHECK(ledger.validate(ResourceKind::Vertex, kVertexIova, kVertexBytes, false,
                          &generation) == Status::Ok);
    CHECK(ledger.validate(ResourceKind::Vertex, kVertexIova, kVertexBytes, true,
                          &generation) == Status::IovaReadOnly);
    CHECK(ledger.validate(ResourceKind::Target, kTargetIova - 1u, 4u, true,
                          &generation) == Status::IovaNoMapping);
    CHECK(ledger.validate(ResourceKind::VsCode, kVsCodeIova,
                          kVsBinaryWords.size() * 4u, false,
                          &generation) == Status::Ok);

    // Fixed-slot ring: fresh fit, wrap NOP, exact capacity and atomic refusal.
    RingV31 fresh{};
    RingReservation fresh_res{};
    CHECK(fresh.allocate(words.words.data(), words.count, &fresh_res) == Status::Ok);
    CHECK(fresh_res.start == 0u && fresh_res.dwords == kStreamDwords &&
          fresh_res.next_wptr == kStreamDwords && !fresh_res.wrapped);
    CHECK(fresh.wptr() == kStreamDwords);
    CHECK(fresh.storage()[511] == kRingFill);
    for (size_t i = 0u; i < words.count; ++i)
        CHECK(fresh.storage()[i] == words.words[i]);

    RingV31 wrap(400u, 400u);
    RingReservation wrap_res{};
    CHECK(wrap.allocate(words.words.data(), words.count, &wrap_res) == Status::Ok);
    uint32_t nop_header = 0u;
    CHECK(AdrenoPM4Type7(0x10u, 111u, &nop_header) == AdrenoPM4Success);
    CHECK(wrap_res.wrapped && wrap_res.start == 0u &&
          wrap_res.pad_header_index == 400u &&
          wrap_res.pad_skip_dwords == 111u && wrap.wptr() == kStreamDwords);
    CHECK(wrap.storage()[400] == nop_header && wrap.storage()[511] == kRingFill);

    RingV31 full{};
    CHECK(full.allocate(words.words.data(), words.count) == Status::Ok);
    const auto full_before = full.storage();
    CHECK(full.allocate(words.words.data(), words.count) == Status::RingFull);
    CHECK(full.wptr() == kStreamDwords && full.storage() == full_before);

    // Command-buffer capacity is checked before any copy; insufficient
    // capacity leaves the destination untouched.
    std::array<uint32_t, kStreamDwords - 1u> too_small{};
    too_small.fill(0xDEADBEEFu);
    const auto small_before = too_small;
    CHECK(encode_triangle_bounded(kV31FenceSequence, too_small.data(),
                                  too_small.size()) == Status::Capacity);
    CHECK(too_small == small_before);

    // Capacity refusal in the fixed PM4 buffer itself is atomic and leaves
    // its current count and storage intact.
    const auto words_before = words;
    CHECK(words.appendWaitForIdle() == Status::Capacity);
    CHECK(words.count == words_before.count && words.words == words_before.words);

    // Wrong stride and partial mask negatives.
    size_t fetch0 = 0u, sp_vs_out = 0u;
    CHECK(find_packet_header(words, 0xE40Au, 4u, &fetch0));
    CHECK(find_packet_header(words, 0xE593u, 1u, &sp_vs_out));
    bool wrong_stride_rejected = false, wrong_mask_rejected = false;
    {
        V31CommandBuffer bad = words;
        bad.words[fetch0 + 4u] = 16u;
        DecodedStream ignored{};
        wrong_stride_rejected = decode_triangle(bad, ignored) != Status::Ok;
        bad = words;
        bad.words[sp_vs_out + 1u] = 0x0F000704u;
        wrong_mask_rejected = decode_triangle(bad, ignored) != Status::Ok;
    }
    CHECK(wrong_stride_rejected && wrong_mask_rejected);

    // Channel-swap negative: change MRT swap WXYZ -> WZYX (BGRA8 -> RGBA8).
    size_t mrt_info = 0u;
    CHECK(find_packet_header(words, 0xE152u, 5u, &mrt_info));
    V31CommandBuffer swapped = words;
    swapped.words[mrt_info + 1u] = 0x00000030u;
    DecodedStream swapped_out{};
    CHECK(decode_triangle(swapped, swapped_out) != Status::Ok);

    // Draw must precede the completion event.
    const auto reordered = make_reordered_event_before_draw(words);
    V31CommandBuffer reordered_buffer{};
    reordered_buffer.count = reordered.size();
    std::memcpy(reordered_buffer.words.data(), reordered.data(),
                reordered.size() * sizeof(uint32_t));
    DecodedStream reordered_out{};
    CHECK(decode_triangle(reordered_buffer, reordered_out) != Status::Ok);

    // Completion is independent from pixels and from resource ownership.
    Framebuffer target{};
    CHECK(init_sentinel(target) == Status::Ok);
    const auto sentinel_bytes = target.bytes;
    CompletionModel completion{};
    FenceRecord *timed_out = nullptr;
    CHECK(completion.register_fence(kV31FenceSequence, kV31FenceSequence, true, 0u,
                                    kStreamDwords, &timed_out) == Status::Ok);
    CHECK(completion.inject_irq(kV31FenceSequence) == CompletionEvent::IrqObserved);
    CHECK(completion.inject_rptr(kStreamDwords) == CompletionEvent::RptrObserved);
    CHECK(timed_out->status == FenceState::Pending);
    CHECK(target.bytes == sentinel_bytes);
    CHECK(completion.timeout(kV31FenceSequence) == CompletionEvent::Quarantined);
    CHECK(timed_out->status == FenceState::Quarantined);
    CHECK(completion.inject_writeback(kV31FenceSequence, kV31FenceSequence) ==
          CompletionEvent::WritebackQuarantined);
    CHECK(ledger.validate(ResourceKind::Target, kTargetIova, kFrameBytes, true,
                          &generation) == Status::Ok);
    CHECK(target.bytes == sentinel_bytes);

    const uint32_t second_sequence = kV31FenceSequence + 1u;
    FenceRecord *second = nullptr;
    CHECK(completion.register_fence(second_sequence, second_sequence, true, 0u,
                                    kStreamDwords, &second) == Status::Ok);
    CHECK(completion.inject_writeback(second_sequence, second_sequence) ==
          CompletionEvent::WritebackCompleted);
    CHECK(second->status == FenceState::Completed);
    CHECK(completion.released_range_count() == 1u &&
          completion.quarantined_range_count() == 1u);
    CHECK(completion.released_ranges()[0].start == 0u &&
          completion.released_ranges()[0].end == kStreamDwords);
    CHECK(completion.quarantined_ranges()[0].start == 0u &&
          completion.quarantined_ranges()[0].end == kStreamDwords);

    // Explicit decoded execution is the only operation that writes pixels.
    Framebuffer decoded_frame{};
    CHECK(execute_decoded_triangle(decoded, ledger, decoded_frame) == Status::Ok);
    Framebuffer reference{};
    CHECK(cpu_reference_triangle(reference) == Status::Ok);
    CHECK(decoded_frame.size == kFrameBytes);
    CHECK(std::memcmp(decoded_frame.bytes.data(), reference.bytes.data(),
                      kFrameBytes) == 0);
    CHECK(tail_sentinels_intact(decoded_frame));
    CHECK(tail_sentinels_intact(reference));
    const auto pixel30 = read_rgba(decoded_frame, 30u, 17u);
    const auto pixel31 = read_rgba(decoded_frame, 31u, 18u);
    const std::array<uint8_t, 4> expected30 = {93u, 100u, 117u, 255u};
    const std::array<uint8_t, 4> expected31 = {84u, 102u, 126u, 255u};
    CHECK(pixel30 == expected30);
    CHECK(pixel31 == expected31);
    const size_t pixel30_off = 17u * kPitch + 30u * 4u;
    CHECK(decoded_frame.bytes[pixel30_off + 0u] == 117u &&
          decoded_frame.bytes[pixel30_off + 1u] == 100u &&
          decoded_frame.bytes[pixel30_off + 2u] == 93u &&
          decoded_frame.bytes[pixel30_off + 3u] == 255u);

    CHECK(ledger.release() == Status::Ok);
    CHECK(ledger.validate(ResourceKind::Target, kTargetIova, kFrameBytes, true,
                          &generation) == Status::IovaNoMapping);
    uint32_t new_generation = 0u;
    CHECK(ledger.acquire(layout, &new_generation) == Status::Ok);
    CHECK(new_generation != generation);
    CHECK(ledger.validate(ResourceKind::Target, kTargetIova, kFrameBytes, true,
                          &generation) == Status::IovaStaleGeneration);

    if (!dir.empty()) {
        write_file(dir, "v31.decoded.bin", decoded_frame.bytes.data(), kFrameBytes);
        write_file(dir, "v31.reference.bin", reference.bytes.data(), kFrameBytes);
    }

    std::printf("{\"v31\":{");
    std::printf("\"command_words\":"); print_words(words);
    std::printf(",\"stream_dwords\":%zu", words.count);
    std::printf(",\"program\":{\"vs_binary_dwords\":%zu,\"fs_binary_dwords\":%zu,"
                "\"vs_binary_sha256\":\"%s\",\"fs_binary_sha256\":\"%s\","
                "\"vs_instrlen\":%u,\"fs_instrlen\":%u,"
                "\"vs_constlen\":%u,\"fs_constlen\":%u}",
                kVsBinaryWords.size(), kFsBinaryWords.size(),
                kVsBinarySha256, kFsBinarySha256,
                kVsInstrlenGroups, kFsInstrlenGroups,
                kVsConstlenVec4, kFsConstlenVec4);
    std::printf(",\"decoded\":{\"target_iova\":%llu,\"target_size\":%llu,"
                "\"pitch\":%u,\"width\":%u,\"height\":%u,\"bgra8\":%s,"
                "\"vs_object_iova\":%llu,\"fs_object_iova\":%llu,"
                "\"vs_load_packet_index\":%llu,\"fs_load_packet_index\":%llu,"
                "\"draw_packet_index\":%llu,\"fence_packet_index\":%llu,"
                "\"draw_index_iova\":%llu,\"fence_address\":%llu,"
                "\"fence_value\":%u,\"fence_flags\":%u,"
                "\"draw_count\":%u,\"packet_count\":%u,\"register_count\":%u}",
                static_cast<unsigned long long>(decoded.target_iova),
                static_cast<unsigned long long>(decoded.target_size),
                decoded.pitch, decoded.width, decoded.height,
                decoded.bgra8 ? "true" : "false",
                static_cast<unsigned long long>(decoded.vs_object_iova),
                static_cast<unsigned long long>(decoded.fs_object_iova),
                static_cast<unsigned long long>(decoded.vs_load_packet_index),
                static_cast<unsigned long long>(decoded.fs_load_packet_index),
                static_cast<unsigned long long>(decoded.draw_packet_index),
                static_cast<unsigned long long>(decoded.fence_packet_index),
                static_cast<unsigned long long>(decoded.draw_index_iova),
                static_cast<unsigned long long>(decoded.fence_address),
                decoded.fence_value, decoded.fence_flags, decoded.draw_count,
                decoded.packet_count, decoded.register_count);
    std::printf(",\"shader_object_negative\":{\"vs_high_rejected\":%s,"
                "\"fs_high_rejected\":%s,\"private_mem_rejected\":%s,"
                "\"vs_header_index\":151,\"fs_header_index\":158}",
                vs_high_rejected ? "true" : "false",
                fs_high_rejected ? "true" : "false",
                private_mem_rejected ? "true" : "false");
    std::printf(",\"resource_negative\":{\"alias_rejected\":true,"
                "\"owner_rejected\":true,\"size_rejected\":true,"
                "\"alignment_rejected\":true,\"guard_rejected\":true,"
                "\"mapping_write_to_readonly_rejected\":true,"
                "\"mapping_outside_rejected\":true}");
    std::printf(",\"stream_negative\":{\"wrong_stride_rejected\":%s,"
                "\"wrong_mask_rejected\":%s,\"channel_swap_rejected\":true,"
                "\"event_before_draw_rejected\":true}",
                wrong_stride_rejected ? "true" : "false",
                wrong_mask_rejected ? "true" : "false");
    std::printf(",\"ring\":{\"fresh_start\":0,\"fresh_wptr\":%u,"
                "\"wrap_start\":0,\"wrap_wptr\":%u,\"wrap_pad_index\":400,"
                "\"wrap_pad_skip\":111,\"wrap_pad_header\":%u,"
                "\"last_word\":%u,\"second_fit_rejected\":true,"
                "\"capacity_343_rejected\":true,\"capacity_343_untouched\":true,"
                "\"full_append_rejected\":true,\"full_storage_unchanged\":true}",
                fresh.wptr(), wrap.wptr(), nop_header, kRingFill);
    std::printf(",\"completion\":{\"irq_rptr_alone_pending\":true,"
                "\"timeout_quarantined\":true,\"late_writeback_quarantined\":true,"
                "\"resource_retained_after_timeout\":true,"
                "\"next_fence_completed\":true,\"released_range_count\":%zu,"
                "\"quarantined_range_count\":%zu,\"resource_released\":true,"
                "\"old_generation_stale\":true,\"fence_did_not_fill_pixels\":true}",
                completion.released_range_count(),
                completion.quarantined_range_count());
    std::printf(",\"frame\":{\"size_bytes\":%u,\"pitch\":%u,"
                "\"active_row_bytes\":%u,\"row_tail_bytes\":%u,"
                "\"decoded_matches_cpu_reference\":true,"
                "\"row_tail_sentinels_intact\":true,"
                "\"pixel_30_17_rgba\":[%u,%u,%u,%u],"
                "\"pixel_30_17_bgra_bytes\":[%u,%u,%u,%u],"
                "\"pixel_31_18_rgba\":[%u,%u,%u,%u]}",
                kFrameBytes, kPitch, kActiveRowBytes, kRowTailBytes,
                pixel30[0], pixel30[1], pixel30[2], pixel30[3],
                decoded_frame.bytes[pixel30_off + 0u],
                decoded_frame.bytes[pixel30_off + 1u],
                decoded_frame.bytes[pixel30_off + 2u],
                decoded_frame.bytes[pixel30_off + 3u],
                pixel31[0], pixel31[1], pixel31[2], pixel31[3]);
    std::printf("}}\n");
    std::puts("PASS: fixed-buffer A5xx V3.1 triangle host core");
    return 0;
}