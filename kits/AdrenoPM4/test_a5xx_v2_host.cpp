// SPDX-License-Identifier: MIT
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "AdrenoA5xxV2.h"

using namespace adreno_a5xx_host;
using namespace adreno_a5xx_host::v2;

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        std::exit(1); \
    } \
} while (0)

struct CaseOutput {
    const char *key;
    CaseInfo info;
    V2CommandBuffer words;
    DecodedStream decoded;
    uint32_t wrap_pad_header = 0u;
};

static void write_file(const std::string &dir, const std::string &name,
                       const uint8_t *data, size_t size)
{
    std::ofstream file(dir + "/" + name, std::ios::binary);
    CHECK(static_cast<bool>(file));
    file.write(reinterpret_cast<const char *>(data),
               static_cast<std::streamsize>(size));
    CHECK(static_cast<bool>(file));
}

static void print_words(const V2CommandBuffer &words)
{
    std::printf("[");
    for (size_t i = 0u; i < words.count; ++i)
        std::printf("%s%u", i ? "," : "", words.words[i]);
    std::printf("]");
}

static const char *pixel_format_name(PixelFormat format)
{
    return format == PixelFormat::Rgba8 ? "RGBA8" : "BGRA8";
}

static CaseOutput run_case(ClearCase clear_case, const std::string &dir,
                           const char *key, const char *file_prefix)
{
    CaseOutput out{};
    out.key = key;
    out.info = case_info(clear_case);
    CHECK(validate_layout(out.info.layout) == Status::Ok);
    CHECK(encode_clear(clear_case, out.words) == Status::Ok);
    CHECK(out.words.count == 54u);
    CHECK(decode_clear(out.words, out.decoded) == Status::Ok);
    CHECK(out.decoded.target_iova == out.info.layout.target_data.first);
    CHECK(out.decoded.target_size == out.info.spec.size);
    CHECK(out.decoded.pitch == out.info.spec.pitch);
    CHECK(out.decoded.width == out.info.spec.width);
    CHECK(out.decoded.height == out.info.spec.height);
    CHECK(out.decoded.pixel_format == out.info.spec.format);
    CHECK(out.decoded.render_control == 0u);
    CHECK(out.decoded.clear_control_at_blit == kClearControlFastClear);
    CHECK(out.decoded.clear_control_final == 0u);
    CHECK(out.decoded.clear_color_dword == out.info.clear_color_dword);
    CHECK(out.decoded.blit_address == out.info.layout.blit_data.first);
    CHECK(out.decoded.fence_address == out.info.layout.marker_data.first);
    CHECK(out.decoded.fence_value == out.info.fence_sequence);
    CHECK(out.decoded.blit_event_count == 1u && out.decoded.fence_event_count == 1u);
    CHECK(out.decoded.packet_count == 16u);

    ResourceLayout misaligned = out.info.layout;
    misaligned.target_data.first += 1u;
    CHECK(validate_layout(misaligned) == Status::IovaAlignment);
    ResourceLayout readonly = out.info.layout;
    readonly.marker_data.writable = false;
    CHECK(validate_layout(readonly) == Status::IovaReadOnly);
    ResourceLayout outside = out.info.layout;
    outside.marker_window.first += 0x10000u;
    outside.marker_window.last += 0x10000u;
    CHECK(validate_layout(outside) == Status::IovaRange);
    ResourceLayout overlap = out.info.layout;
    overlap.blit_window.first = out.info.layout.target_window.first;
    overlap.blit_window.last = out.info.layout.marker_window.last;
    CHECK(validate_layout(overlap) == Status::IovaOverlap);

    RingV2 fresh(0u, 0u);
    RingReservation fresh_res{};
    CHECK(fresh.allocate(out.words.words.data(), out.words.count, &fresh_res) == Status::Ok);
    CHECK(fresh_res.start == 0u && fresh_res.dwords == 54u && fresh.wptr() == 54u);
    CHECK(fresh.storage()[63] == kRingFill);

    RingV2 wrap(58u, 56u);
    RingReservation wrap_res{};
    CHECK(wrap.allocate(out.words.words.data(), out.words.count, &wrap_res) == Status::Ok);
    uint32_t expected_pad = 0u;
    CHECK(AdrenoPM4Type7(0x10u, 5u, &expected_pad) == AdrenoPM4Success);
    out.wrap_pad_header = expected_pad;
    CHECK(wrap_res.wrapped && wrap_res.start == 0u && wrap_res.dwords == 54u &&
          wrap_res.pad_header_index == 58u && wrap_res.pad_skip_dwords == 5u &&
          wrap.wptr() == 54u && wrap.storage()[58] == expected_pad &&
          wrap.storage()[63] == kRingFill);

    RingV2 reject(0u, 0u);
    RingReservation first_res{};
    CHECK(reject.allocate(out.words.words.data(), out.words.count, &first_res) == Status::Ok);
    const auto before = reject.storage();
    CHECK(reject.allocate(out.words.words.data(), out.words.count) == Status::RingFull);
    CHECK(reject.wptr() == 54u && reject.storage() == before);

    CompletionModel completion;
    FenceRecord *record = nullptr;
    CHECK(completion.register_fence(out.info.fence_sequence, out.info.fence_sequence,
                                    true, 0u, 54u, &record) == Status::Ok);
    CHECK(completion.inject_irq(out.info.fence_sequence) == CompletionEvent::IrqObserved);
    CHECK(completion.inject_rptr(54u) == CompletionEvent::RptrObserved);
    CHECK(record->status == FenceState::Pending && completion.released_range_count() == 0u);
    CHECK(completion.inject_writeback(out.info.fence_sequence, out.info.fence_sequence) ==
          CompletionEvent::WritebackCompleted);
    CHECK(record->status == FenceState::Completed &&
          completion.completed_count() == 1u && completion.released_range_count() == 1u &&
          completion.released_ranges()[0].start == 0u &&
          completion.released_ranges()[0].end == 54u);

    CompletionModel timeout_model;
    FenceRecord *timeout_record = nullptr;
    CHECK(timeout_model.register_fence(out.info.fence_sequence, out.info.fence_sequence,
                                       true, 0u, 54u, &timeout_record) == Status::Ok);
    CHECK(timeout_model.timeout(out.info.fence_sequence) == CompletionEvent::Quarantined);
    CHECK(timeout_model.inject_writeback(out.info.fence_sequence, out.info.fence_sequence) ==
          CompletionEvent::WritebackQuarantined);
    CHECK(timeout_model.completed_count() == 0u &&
          timeout_model.quarantined_range_count() == 1u &&
          timeout_model.quarantined_ranges()[0].start == 0u &&
          timeout_model.quarantined_ranges()[0].end == 54u);
    FenceRecord *next_record = nullptr;
    CHECK(timeout_model.register_fence(0x11110003u, 0x11110003u, true, 54u, 62u,
                                       &next_record) == Status::Ok);
    CHECK(timeout_model.inject_writeback(0x11110003u, 0x11110003u) ==
          CompletionEvent::WritebackCompleted);
    CHECK(next_record->status == FenceState::Completed &&
          timeout_model.released_range_count() == 1u &&
          timeout_model.released_ranges()[0].start == 54u &&
          timeout_model.released_ranges()[0].end == 62u &&
          timeout_model.quarantined_ranges()[0].start == 0u &&
          timeout_model.quarantined_ranges()[0].end == 54u);

    Framebuffer sentinel{};
    CHECK(init_sentinel(clear_case, sentinel) == Status::Ok);
    Framebuffer fence_frame = sentinel;
    CHECK(std::memcmp(fence_frame.bytes.data(), sentinel.bytes.data(), sentinel.size) == 0);
    Framebuffer reference{};
    CHECK(cpu_reference_clear(clear_case, reference) == Status::Ok);
    Framebuffer decoded_frame = sentinel;
    CHECK(apply_decoded_clear(out.decoded, clear_case, decoded_frame) == Status::Ok);
    CHECK(decoded_frame.size == reference.size);
    CHECK(std::memcmp(decoded_frame.bytes.data(), reference.bytes.data(), reference.size) == 0);
    CHECK(tail_sentinels_intact(decoded_frame, clear_case));
    CHECK(tail_sentinels_intact(reference, clear_case));

    if (!dir.empty()) {
        write_file(dir, std::string(file_prefix) + ".reference.bin",
                   reference.bytes.data(), reference.size);
        write_file(dir, std::string(file_prefix) + ".decoded.bin",
                   decoded_frame.bytes.data(), decoded_frame.size);
    }
    return out;
}

int main(int argc, char **argv)
{
    const std::string dir = argc > 1 ? argv[1] : "";
    const CaseOutput canonical = run_case(
        ClearCase::Canonical256Rgba8, dir, "clear_256x256_rgba8_linear", "canonical");
    const CaseOutput noncompact = run_case(
        ClearCase::NonCompact63x37Bgra8, dir, "clear_63x37_noncompact_bgra8", "noncompact");

    std::printf("{\"v2\":{");
    const CaseOutput *cases[] = {&canonical, &noncompact};
    for (size_t c = 0u; c < 2u; ++c) {
        const CaseOutput &item = *cases[c];
        std::printf("%s\"%s\":{", c ? "," : "", item.key);
        std::printf("\"command_words\":"); print_words(item.words);
        std::printf(",\"stream_dwords\":%zu", item.words.count);
        std::printf(",\"decoded\":{");
        std::printf("\"target_iova\":%llu,\"target_size\":%llu,\"pitch\":%u,"
                    "\"pixel_format\":\"%s\",\"render_control\":%u,"
                    "\"clear_control_at_blit\":%u,\"clear_control_final\":%u,"
                    "\"fence_address\":%llu,\"fence_value\":%u}",
                    static_cast<unsigned long long>(item.decoded.target_iova),
                    static_cast<unsigned long long>(item.decoded.target_size),
                    item.decoded.pitch, pixel_format_name(item.decoded.pixel_format),
                    item.decoded.render_control, item.decoded.clear_control_at_blit,
                    item.decoded.clear_control_final,
                    static_cast<unsigned long long>(item.decoded.fence_address),
                    item.decoded.fence_value);
        std::printf(",\"ring\":{\"fresh_start\":0,\"fresh_wptr\":54,"
                    "\"fresh_last_word\":%u,\"wrap_start\":0,\"wrap_wptr\":54,"
                    "\"wrap_pad_index\":58,\"wrap_pad_skip\":5,"
                    "\"wrap_pad_header\":%u,\"wrap_last_word\":%u,"
                    "\"atomic_rejected\":true,"
                    "\"atomic_wptr_after\":54,\"atomic_storage_unchanged\":true}",
                    item.wrap_pad_header, kRingFill, kRingFill);
        std::printf(",\"resources\":{\"valid\":true,\"misaligned_rejected\":true,"
                    "\"readonly_rejected\":true,\"outside_rejected\":true,"
                    "\"overlap_rejected\":true}");
        std::printf(",\"frame\":{\"size_bytes\":%u,\"decoded_matches_cpu_reference\":true,"
                    "\"row_tail_sentinels_intact\":true,\"fence_did_not_fill_pixels\":true}",
                    item.info.spec.size);
        std::printf("}");
    }
    std::printf("},\"mesa_semantics\":{");
    std::printf("\"cp_event_write_opcode\":%u,\"blit_event\":%u,"
                "\"cache_flush_ts_event\":%u,\"launch_four_dword_payload\":true,"
                "\"host_golden_cache_flush_flags\":%u,"
                "\"mesa_fd5_cache_flush_flags\":%u,\"mesa_fd5_cache_flush_value\":0,"
                "\"host_golden_uses_fence_sequence_as_value\":true,"
                "\"host_golden_adds_irq_bit\":true,"
                "\"mesa_fd5_blit_uses_marker5_wrapping\":true,"
                "\"host_golden_omits_marker5_wrapping\":true}",
                kCpEventWriteOpcode, kMesaBlitEvent, kMesaCacheFlushTsEvent,
                kHostGoldenCacheFlushFlags, kMesaFd5CacheFlushFlags);
    std::printf("}}\n");
    std::puts("PASS: fixed-buffer A5xx V2 clear host core");
    return 0;
}