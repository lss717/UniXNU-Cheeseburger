// SPDX-License-Identifier: MIT
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "AdrenoA5xxV34.h"

namespace v31 = adreno_a5xx_host::v31;
namespace v33 = adreno_a5xx_host::v33;

using namespace adreno_a5xx_host::v34;
using adreno_a5xx_host::RingReservation;
using adreno_a5xx_host::RingV34;
using adreno_a5xx_host::Status;
using adreno_a5xx_host::V34CommandBuffer;
using adreno_a5xx_host::kRingFill;

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        std::exit(1); \
    } \
} while (0)

namespace {
constexpr uint32_t kSequence = 0x22220001u;
constexpr uint32_t kExpectedWords = 549u;

void write_file(const std::string &dir, const std::string &name,
                const uint8_t *data, size_t size)
{
    if (dir.empty()) return;
    std::ofstream file(dir + "/" + name, std::ios::binary);
    CHECK(static_cast<bool>(file));
    file.write(reinterpret_cast<const char *>(data),
               static_cast<std::streamsize>(size));
    CHECK(static_cast<bool>(file));
}

void print_words(const V34CommandBuffer &words)
{
    std::printf("[");
    for (size_t i = 0u; i < words.count; ++i)
        std::printf("%s%u", i ? "," : "", words.words[i]);
    std::printf("]");
}

void print_u32_list(const uint32_t *values, size_t count)
{
    std::printf("[");
    for (size_t i = 0u; i < count; ++i)
        std::printf("%s%u", i ? "," : "", values[i]);
    std::printf("]");
}

std::array<uint8_t, 4> read_rgba(const v31::Framebuffer &frame,
                                 uint32_t x, uint32_t y)
{
    const size_t off = static_cast<size_t>(y) * v31::kPitch + x * 4u;
    return {frame.bytes[off + 2u], frame.bytes[off + 1u],
            frame.bytes[off + 0u], frame.bytes[off + 3u]};
}

v33::ControlledBuffer *find_table_buffer(v33::BufferTable &table, BufferKind kind)
{
    for (v33::ControlledBuffer &buffer : table.buffers)
        if (buffer.kind == kind) return &buffer;
    return nullptr;
}

const char *stage_name(Stage stage)
{
    switch (stage) {
    case Stage::PriorPollution: return "prior_pollution";
    case Stage::Restore: return "restore";
    case Stage::SysmemPrep: return "sysmem_prep";
    case Stage::DrawState: return "draw_state";
    case Stage::ProgramVfd: return "program_vfd";
    case Stage::Draw: return "draw";
    case Stage::SysmemFini: return "sysmem_fini";
    case Stage::Fence: return "fence";
    default: return "unknown";
    }
}

bool critical_recovered(const V34Decoded &clean, const V34Decoded &polluted)
{
    const uint32_t critical[] = {
        0xE0AAu, 0xE0ABu, 0xE0CAu, 0xE0CBu, 0xE0EAu, 0xE0EBu,
        0xE010u, 0xE011u, 0xE012u, 0xE013u, 0xE014u, 0xE015u,
        0xE152u, 0xE153u, 0xE154u, 0xE155u, 0xE156u,
        0xE147u, 0xE1B1u, 0xE5C9u, 0xE1A9u, 0xE141u, 0xE0A0u,
    };
    for (uint32_t reg : critical) {
        uint32_t a = 0u, b = 0u;
        if (!clean.registers.get(reg, &a) || !polluted.registers.get(reg, &b) ||
            a != b)
            return false;
    }
    return true;
}

bool packet_plan(const V34CommandBuffer &words,
                 std::array<AdrenoPM4Packet, kMaxPackets> *packets,
                 size_t *count)
{
    return AdrenoPM4Plan(words.words.data(), words.count, packets->data(),
                         packets->size(), count) == AdrenoPM4Success;
}
}  // namespace

int main(int argc, char **argv)
{
    const std::string dir = argc > 1 ? argv[1] : "";
    V34Template base{};
    CHECK(build_v34_template(kSequence, base) == Status::Ok);
    CHECK(base.words.count == kExpectedWords);
    CHECK(base.slot_count == 9u);
    CHECK(base.code_span_count == 2u);
    V34Decoded base_decoded{};
    CHECK(validate_v34_template(base, &base_decoded) == Status::Ok);
    CHECK(base_decoded.observed_count == 9u);
    CHECK(base_decoded.code_span_count == 2u);

    const v33::BufferTable table_a = v33::layout_a();
    const v33::BufferTable table_b = v33::layout_b();

    struct LayoutRun {
        V34CommandBuffer words{};
        V34Decoded decoded{};
        V34Plan plan{};
        v31::Framebuffer frame{};
        v31::Framebuffer reference{};
        uint32_t changed[64]{};
        size_t changed_count = 0u;
    };
    auto run_layout = [&](const v33::BufferTable &table,
                          const char *name) {
        LayoutRun run{};
        CHECK(apply_v34_template(base, table, nullptr, &run.words,
                                 &run.decoded, &run.plan) == Status::Ok);
        CHECK(run.words.count == kExpectedWords);
        CHECK(run.plan.count == 9u);
        CHECK(run.decoded.observed_count == 9u);
        CHECK(execute_v34_decoded(run.decoded, table, &run.frame) == Status::Ok);
        CHECK(v31::cpu_reference_triangle(run.reference) == Status::Ok);
        CHECK(run.frame.size == v31::kFrameBytes);
        CHECK(std::memcmp(run.frame.bytes.data(), run.reference.bytes.data(),
                          v31::kFrameBytes) == 0);
        CHECK(v31::tail_sentinels_intact(run.frame));
        CHECK(v31::tail_sentinels_intact(run.reference));
        for (size_t i = 0u; i < base.words.count; ++i) {
            if (base.words.words[i] == run.words.words[i]) continue;
            CHECK(run.changed_count < 64u);
            run.changed[run.changed_count++] = static_cast<uint32_t>(i);
        }
        CHECK(run.changed_count == 18u || run.changed_count == 17u);
        if (!dir.empty()) {
            write_file(dir, std::string(name) + ".decoded.bin",
                       run.frame.bytes.data(), v31::kFrameBytes);
            write_file(dir, std::string(name) + ".reference.bin",
                       run.reference.bytes.data(), v31::kFrameBytes);
        }
        return run;
    };
    const LayoutRun run_a = run_layout(table_a, "layout_a");
    const LayoutRun run_b = run_layout(table_b, "layout_b");
    CHECK(run_a.changed_count == 18u);
    CHECK(run_b.changed_count == 17u);

    struct PrefixRun {
        uint32_t nop = 0u;
        V34CommandBuffer words{};
        uint32_t slot_indices[9]{};
        uint32_t changed[64]{};
        size_t changed_count = 0u;
        bool frame_ok = false;
    };
    std::array<PrefixRun, 2u> prefixes{};
    const uint32_t nop_values[2u] = {1u, 5u};
    for (size_t p = 0u; p < prefixes.size(); ++p) {
        PrefixRun &run = prefixes[p];
        run.nop = nop_values[p];
        V34Template templ{};
        CHECK(build_v34_template(kSequence, templ, run.nop, false) == Status::Ok);
        V34Decoded decoded{};
        V34Plan plan{};
        CHECK(apply_v34_template(templ, table_b, nullptr, &run.words,
                                 &decoded, &plan) == Status::Ok);
        CHECK(run.words.count == kExpectedWords + 1u + run.nop);
        for (size_t i = 0u; i < templ.slot_count; ++i)
            run.slot_indices[i] = templ.slots[i].word_index;
        for (size_t i = 0u; i < templ.words.count; ++i)
            if (templ.words.words[i] != run.words.words[i])
                run.changed[run.changed_count++] = static_cast<uint32_t>(i);
        v31::Framebuffer frame{}, reference{};
        CHECK(execute_v34_decoded(decoded, table_b, &frame) == Status::Ok);
        CHECK(v31::cpu_reference_triangle(reference) == Status::Ok);
        CHECK(std::memcmp(frame.bytes.data(), reference.bytes.data(),
                          v31::kFrameBytes) == 0);
        run.frame_ok = true;
    }

    V34Template polluted_templ{};
    CHECK(build_v34_template(kSequence, polluted_templ, 0u, true) == Status::Ok);
    V34Decoded polluted_decoded{};
    V34CommandBuffer polluted_words{};
    CHECK(apply_v34_template(polluted_templ, table_a, nullptr, &polluted_words,
                             &polluted_decoded, nullptr) == Status::Ok);
    v31::Framebuffer polluted_frame{}, reference{};
    CHECK(v31::cpu_reference_triangle(reference) == Status::Ok);
    CHECK(execute_v34_decoded(polluted_decoded, table_a, &polluted_frame) == Status::Ok);
    const bool pollution_critical =
        critical_recovered(run_a.decoded, polluted_decoded);
    const bool pollution_frame =
        std::memcmp(polluted_frame.bytes.data(), reference.bytes.data(),
                    v31::kFrameBytes) == 0;

    v33::BufferTable readonly_target = table_a;
    v33::ControlledBuffer *target = find_table_buffer(readonly_target, BufferKind::Target);
    CHECK(target != nullptr);
    target->writable = false;
    V34CommandBuffer atomic_out = base.words;
    atomic_out.words[0] = 0xDEADBEEFu;
    const V34CommandBuffer atomic_before = atomic_out;
    const bool read_only_rejected =
        apply_v34_template(base, readonly_target, nullptr, &atomic_out,
                           nullptr, nullptr) == Status::IovaReadOnly;
    const bool atomic_output_unchanged =
        atomic_out.count == atomic_before.count &&
        atomic_out.words == atomic_before.words;

    V34Template stale_slot = base;
    stale_slot.slots[0].word_index += 1u;
    const bool stale_slot_rejected =
        validate_v34_template(stale_slot, nullptr) != Status::Ok;
    V34Template inline_slot = base;
    inline_slot.slots[0].word_index = base.code_spans[0].first;
    const bool inline_shader_slot_rejected =
        validate_v34_template(inline_slot, nullptr) != Status::Ok;

    V34Template missing_state = base;
    std::array<AdrenoPM4Packet, kMaxPackets> pkts{};
    size_t packet_count = 0u;
    CHECK(packet_plan(base.words, &pkts, &packet_count));
    size_t hlsq_packet = packet_count;
    for (size_t i = 0u; i < packet_count; ++i)
        if (pkts[i].type == 4u && pkts[i].identifier == 0xE78Au) {
            hlsq_packet = i;
            break;
        }
    CHECK(hlsq_packet < packet_count);
    {
        const size_t header = pkts[hlsq_packet].header_word;
        const size_t total = 1u + pkts[hlsq_packet].payload_words;
        std::memmove(missing_state.words.words.data() + header,
                     missing_state.words.words.data() + header + total,
                     (missing_state.words.count - header - total) * sizeof(uint32_t));
        missing_state.words.count -= total;
    }
    const bool missing_state_rejected =
        validate_v34_template(missing_state, nullptr) != Status::Ok;

    V34Template reordered = base;
    CHECK(packet_count >= 2u &&
          pkts[0].payload_words == 5u && pkts[1].payload_words == 5u);
    for (size_t i = 0u; i < 6u; ++i) {
        const uint32_t tmp = reordered.words.words[i];
        reordered.words.words[i] = reordered.words.words[6u + i];
        reordered.words.words[6u + i] = tmp;
    }
    const bool reordered_state_rejected =
        validate_v34_template(reordered, nullptr) != Status::Ok;

    V34Template prefix_five{};
    CHECK(build_v34_template(kSequence, prefix_five, 5u, false) == Status::Ok);
    V34CommandBuffer stale_plan_out = base.words;
    const V34CommandBuffer stale_plan_before = stale_plan_out;
    const bool stale_plan_rejected =
        apply_v34_template(prefix_five, table_b, &run_a.plan,
                           &stale_plan_out, nullptr, nullptr) != Status::Ok;
    const bool stale_plan_atomic =
        stale_plan_out.words == stale_plan_before.words;

    RingV34 wrap(900u, 800u);
    RingReservation wrap_res{};
    V34CommandBuffer wrap_out{};
    CHECK(enqueue_v34_triangle(wrap, base, table_a, &wrap_res, &wrap_out) ==
          Status::Ok);
    uint32_t nop_header = 0u;
    CHECK(AdrenoPM4Type7(0x10u, 123u, &nop_header) == AdrenoPM4Success);
    const bool ring_wrap_ok =
        wrap_res.wrapped && wrap_res.start == 0u &&
        wrap_res.next_wptr == kExpectedWords &&
        wrap_res.pad_header_index == 900u &&
        wrap_res.pad_skip_dwords == 123u &&
        wrap.storage()[900] == nop_header &&
        wrap.storage()[1023] == kRingFill;
    RingV34 full{};
    CHECK(enqueue_v34_triangle(full, base, table_a) == Status::Ok);
    const auto full_before = full.storage();
    V34CommandBuffer full_out{};
    const bool ring_full_rejected =
        enqueue_v34_triangle(full, base, table_a, nullptr, &full_out) ==
        Status::RingFull;
    const bool ring_full_atomic = full.storage() == full_before;
    RingV34 invalid_ring(900u, 800u);
    const auto invalid_before = invalid_ring.storage();
    const bool ring_invalid_atomic =
        enqueue_v34_triangle(invalid_ring, base, readonly_target) != Status::Ok &&
        invalid_ring.storage() == invalid_before &&
        invalid_ring.wptr() == 900u;


    const auto pixel30 = read_rgba(run_a.frame, 30u, 17u);
    const size_t off30 = 17u * v31::kPitch + 30u * 4u;
    std::printf("{\"v34\":{");
    std::printf("\"template\":{\"word_count\":%zu,\"slot_sites\":[",
                base.words.count);
    for (size_t i = 0u; i < base.slot_count; ++i)
        std::printf("%s%u", i ? "," : "",
                    static_cast<unsigned>(base.slots[i].site));
    std::printf("],\"slot_word_indices\":[");
    for (size_t i = 0u; i < base.slot_count; ++i)
        std::printf("%s%u", i ? "," : "", base.slots[i].word_index);
    std::printf("],\"code_spans\":[[%u,%u],[%u,%u]],\"state_spans\":[",
                base.code_spans[0].first, base.code_spans[0].second,
                base.code_spans[1].first, base.code_spans[1].second);
    for (size_t i = 0u; i < base.state_span_count; ++i)
        std::printf("%s{\"stage\":\"%s\",\"first\":%u,\"end\":%u}",
                    i ? "," : "", stage_name(base.state_spans[i].stage),
                    base.state_spans[i].first_word,
                    base.state_spans[i].end_word);
    std::printf("]},\"layouts\":{");
    auto print_layout = [&](const char *name, const LayoutRun &run) {
        std::printf("\"%s\":{\"command_words\":", name);
        print_words(run.words);
        std::printf(",\"changed_dword_indices\":");
        print_u32_list(run.changed, run.changed_count);
        std::printf(",\"slot_word_indices\":[");
        for (size_t i = 0u; i < base.slot_count; ++i)
            std::printf("%s%u", i ? "," : "", run.plan.relocations[i].slot.word_index);
        std::printf("],\"frame\":{\"size_bytes\":%u,"
                    "\"decoded_matches_reference\":%s,"
                    "\"row_tail_sentinels_intact\":%s,"
                    "\"pixel_30_17_rgba\":[%u,%u,%u,%u],"
                    "\"pixel_30_17_bgra\":[%u,%u,%u,%u]}}",
                    v31::kFrameBytes,
                    (std::memcmp(run.frame.bytes.data(), run.reference.bytes.data(),
                                 v31::kFrameBytes) == 0) ? "true" : "false",
                    v31::tail_sentinels_intact(run.frame) ? "true" : "false",
                    pixel30[0], pixel30[1], pixel30[2], pixel30[3],
                    run.frame.bytes[off30 + 0u], run.frame.bytes[off30 + 1u],
                    run.frame.bytes[off30 + 2u], run.frame.bytes[off30 + 3u]);
    };
    print_layout("layout_a", run_a);
    std::printf(",");
    print_layout("layout_b", run_b);
    std::printf("},\"prefix_tests\":{");
    for (size_t p = 0u; p < prefixes.size(); ++p) {
        const PrefixRun &run = prefixes[p];
        std::printf("%s\"%u\":{\"word_count\":%zu,\"command_words\":",
                    p ? "," : "", run.nop, run.words.count);
        print_words(run.words);
        std::printf(",\"slot_word_indices\":");
        print_u32_list(run.slot_indices, 9u);
        std::printf(",\"changed_dword_indices\":");
        print_u32_list(run.changed, run.changed_count);
        std::printf(",\"frame_ok\":%s}", run.frame_ok ? "true" : "false");
    }
    std::printf("},\"pollution\":{\"word_count\":%zu,\"command_words\":",
                polluted_words.count);
    print_words(polluted_words);
    std::printf(",\"slot_word_indices\":[");
    for (size_t i = 0u; i < polluted_templ.slot_count; ++i)
        std::printf("%s%u", i ? "," : "", polluted_templ.slots[i].word_index);
    std::printf("],\"critical_recovered\":%s,\"frame_matches_reference\":%s},",
                pollution_critical ? "true" : "false",
                pollution_frame ? "true" : "false");
    std::printf("\"negative_tests\":{\"read_only_rejected\":%s,"
                "\"atomic_output_unchanged\":%s,\"stale_slot_rejected\":%s,"
                "\"inline_shader_slot_rejected\":%s,\"missing_state_rejected\":%s,"
                "\"reordered_state_rejected\":%s,\"stale_plan_rejected\":%s,"
                "\"stale_plan_atomic\":%s,\"ring_wrap_ok\":%s,"
                "\"ring_full_rejected\":%s,\"ring_full_atomic\":%s,"
                "\"ring_invalid_atomic\":%s},",
                read_only_rejected ? "true" : "false",
                atomic_output_unchanged ? "true" : "false",
                stale_slot_rejected ? "true" : "false",
                inline_shader_slot_rejected ? "true" : "false",
                missing_state_rejected ? "true" : "false",
                reordered_state_rejected ? "true" : "false",
                stale_plan_rejected ? "true" : "false",
                stale_plan_atomic ? "true" : "false",
                ring_wrap_ok ? "true" : "false",
                ring_full_rejected ? "true" : "false",
                ring_full_atomic ? "true" : "false",
                ring_invalid_atomic ? "true" : "false");
    std::printf("\"hardware\":false,\"pixels\":false,\"device_access\":false}}\n");
    std::puts("PASS: fixed-buffer A5xx V3.4 sysmem-style triangle core");
    return 0;
}
