// SPDX-License-Identifier: MIT
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

#include "AdrenoA5xxV35.h"

namespace v31 = adreno_a5xx_host::v31;
namespace v33 = adreno_a5xx_host::v33;

using namespace adreno_a5xx_host::v35;
using adreno_a5xx_host::RingReservation;
using adreno_a5xx_host::Status;
using adreno_a5xx_host::kRingFill;

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        std::exit(1); \
    } \
} while (0)

namespace {
constexpr uint32_t kSequence = 0x22220001u;
constexpr uint32_t kExpectedWords = 631u;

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

template <size_t Capacity>
void print_words(const adreno_a5xx_host::FixedPm4BufferT<Capacity> &words)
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

bool critical_recovered(const V35Decoded &clean, const V35Decoded &polluted)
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

bool packet_plan(const V35CommandBuffer &words,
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
    V35Template base{};
    CHECK(build_v35_template(kSequence, base) == Status::Ok);
    CHECK(base.words.count == kExpectedWords);
    CHECK(base.slot_count == 9u);
    CHECK(base.code_span_count == 2u);
    V35Decoded base_decoded{};
    CHECK(validate_v35_template(base, &base_decoded) == Status::Ok);
    CHECK(base_decoded.observed_count == 9u);
    CHECK(base_decoded.code_span_count == 2u);

    const v33::BufferTable table_a = v33::layout_a();
    const v33::BufferTable table_b = v33::layout_b();

    struct LayoutRun {
        V35CommandBuffer words{};
        V35Decoded decoded{};
        V35Plan plan{};
        v31::Framebuffer frame{};
        v31::Framebuffer reference{};
        uint32_t changed[64]{};
        size_t changed_count = 0u;
    };
    auto run_layout = [&](const v33::BufferTable &table,
                          const char *name) {
        LayoutRun run{};
        CHECK(apply_v35_template(base, table, nullptr, &run.words,
                                 &run.decoded, &run.plan) == Status::Ok);
        CHECK(run.words.count == kExpectedWords);
        CHECK(run.plan.count == 9u);
        CHECK(run.decoded.observed_count == 9u);
        CHECK(execute_v35_decoded(run.decoded, table, &run.frame) == Status::Ok);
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
        V35CommandBuffer words{};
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
        V35Template templ{};
        CHECK(build_v35_template(kSequence, templ, run.nop, false) == Status::Ok);
        V35Decoded decoded{};
        V35Plan plan{};
        CHECK(apply_v35_template(templ, table_b, nullptr, &run.words,
                                 &decoded, &plan) == Status::Ok);
        CHECK(run.words.count == kExpectedWords + 1u + run.nop);
        for (size_t i = 0u; i < templ.slot_count; ++i)
            run.slot_indices[i] = templ.slots[i].word_index;
        for (size_t i = 0u; i < templ.words.count; ++i)
            if (templ.words.words[i] != run.words.words[i])
                run.changed[run.changed_count++] = static_cast<uint32_t>(i);
        v31::Framebuffer frame{}, reference{};
        CHECK(execute_v35_decoded(decoded, table_b, &frame) == Status::Ok);
        CHECK(v31::cpu_reference_triangle(reference) == Status::Ok);
        CHECK(std::memcmp(frame.bytes.data(), reference.bytes.data(),
                          v31::kFrameBytes) == 0);
        run.frame_ok = true;
    }

    V35Template polluted_templ{};
    CHECK(build_v35_template(kSequence, polluted_templ, 0u, true) == Status::Ok);
    V35Decoded polluted_decoded{};
    V35CommandBuffer polluted_words{};
    CHECK(apply_v35_template(polluted_templ, table_a, nullptr, &polluted_words,
                             &polluted_decoded, nullptr) == Status::Ok);
    v31::Framebuffer polluted_frame{}, reference{};
    CHECK(v31::cpu_reference_triangle(reference) == Status::Ok);
    CHECK(execute_v35_decoded(polluted_decoded, table_a, &polluted_frame) == Status::Ok);
    const bool pollution_critical =
        critical_recovered(run_a.decoded, polluted_decoded);
    const bool pollution_frame =
        std::memcmp(polluted_frame.bytes.data(), reference.bytes.data(),
                    v31::kFrameBytes) == 0;

    v33::BufferTable readonly_target = table_a;
    v33::ControlledBuffer *target = find_table_buffer(readonly_target, BufferKind::Target);
    CHECK(target != nullptr);
    target->writable = false;
    V35CommandBuffer atomic_out = base.words;
    atomic_out.words[0] = 0xDEADBEEFu;
    const V35CommandBuffer atomic_before = atomic_out;
    const bool read_only_rejected =
        apply_v35_template(base, readonly_target, nullptr, &atomic_out,
                           nullptr, nullptr) == Status::IovaReadOnly;
    const bool atomic_output_unchanged =
        atomic_out.count == atomic_before.count &&
        atomic_out.words == atomic_before.words;

    V35Template stale_slot = base;
    stale_slot.slots[0].word_index += 1u;
    const bool stale_slot_rejected =
        validate_v35_template(stale_slot, nullptr) != Status::Ok;
    V35Template inline_slot = base;
    inline_slot.slots[0].word_index = base.code_spans[0].first;
    const bool inline_shader_slot_rejected =
        validate_v35_template(inline_slot, nullptr) != Status::Ok;

    V35Template missing_state = base;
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
        validate_v35_template(missing_state, nullptr) != Status::Ok;

    V35Template reordered = base;
    CHECK(packet_count >= 2u &&
          pkts[0].payload_words == 5u && pkts[1].payload_words == 5u);
    for (size_t i = 0u; i < 6u; ++i) {
        const uint32_t tmp = reordered.words.words[i];
        reordered.words.words[i] = reordered.words.words[6u + i];
        reordered.words.words[6u + i] = tmp;
    }
    const bool reordered_state_rejected =
        validate_v35_template(reordered, nullptr) != Status::Ok;

    V35Template prefix_five{};
    CHECK(build_v35_template(kSequence, prefix_five, 5u, false) == Status::Ok);
    V35CommandBuffer stale_plan_out = base.words;
    const V35CommandBuffer stale_plan_before = stale_plan_out;
    const bool stale_plan_rejected =
        apply_v35_template(prefix_five, table_b, &run_a.plan,
                           &stale_plan_out, nullptr, nullptr) != Status::Ok;
    const bool stale_plan_atomic =
        stale_plan_out.words == stale_plan_before.words;

    RingV35 wrap(900u, 800u);
    RingReservation wrap_res{};
    V35CommandBuffer wrap_out{};
    CHECK(enqueue_v35_triangle(wrap, base, table_a, &wrap_res, &wrap_out) ==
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
    RingV35 full{};
    CHECK(enqueue_v35_triangle(full, base, table_a) == Status::Ok);
    const auto full_before = full.storage();
    V35CommandBuffer full_out{};
    const bool ring_full_rejected =
        enqueue_v35_triangle(full, base, table_a, nullptr, &full_out) ==
        Status::RingFull;
    const bool ring_full_atomic = full.storage() == full_before;
    RingV35 invalid_ring(900u, 800u);
    const auto invalid_before = invalid_ring.storage();
    const bool ring_invalid_atomic =
        enqueue_v35_triangle(invalid_ring, base, readonly_target) != Status::Ok &&
        invalid_ring.storage() == invalid_before &&
        invalid_ring.wptr() == 900u;



    // V3.5 kernel-ring wrapper and V1 completion model.  The user IB remains
    // a separate controlled buffer; only the 21-dword wrapper goes in this
    // kernel ring model.
    constexpr uint32_t kSeq2 = 0x22220002u;
    V35Template second{};
    CHECK(build_v35_template(kSeq2, second) == Status::Ok);
    V35CommandBuffer user2_words{};
    V35Decoded user2_decoded{};
    CHECK(apply_v35_template(second, table_a, nullptr, &user2_words,
                             &user2_decoded, nullptr) == Status::Ok);
    CHECK(user2_words.count == kExpectedWords);
    const KernelResources kr = kernel_layout_a();
    CHECK(validate_kernel_resources(kr, kExpectedWords * 4u) == Status::Ok);
    KernelCommandBuffer kw1{}, kw2{}, kw3{};
    const uint32_t ks1 = 0x101u, ks2 = 0x102u;
    const uint32_t ctx1 = 0x70000001u, ctx2 = 0x70000002u;
    const uint32_t rb1 = 0x90000001u, rb2 = 0x90000002u;
    CHECK(build_kernel_submission(run_a.words.words.data(), run_a.words.count,
                                  ks1, ctx1, rb1, kr, &kw1) == Status::Ok);
    CHECK(build_kernel_submission(user2_words.words.data(), user2_words.count,
                                  ks2, ctx2, rb2, kr, &kw2) == Status::Ok);
    CHECK(kw1.count == 21u && kw2.count == 21u);
    KernelDecoded kd1{}, kd2{};
    CHECK(decode_kernel_submission(kw1.words.data(), kw1.count, kr,
                                   run_a.words.count, &kd1) == Status::Ok);
    CHECK(decode_kernel_submission(kw2.words.data(), kw2.count, kr,
                                   user2_words.count, &kd2) == Status::Ok);
    CHECK(kd1.kernel_irq_requested() && kd1.context_eop.value == ctx1 &&
          kd1.ref_wait_ts.value == ks1 && kd1.rb_eop.value == rb1);

    // Independent raw packet construction (not build_kernel_submission).
    std::array<uint32_t, 21u> raw_ref{};
    size_t raw_pos = 0u;
    auto raw7 = [&](uint32_t opcode, std::initializer_list<uint32_t> payload) {
        uint32_t hdr = 0u;
        CHECK(AdrenoPM4Type7(opcode, static_cast<uint32_t>(payload.size()),
                             &hdr) == AdrenoPM4Success);
        raw_ref[raw_pos++] = hdr;
        for (uint32_t v : payload) raw_ref[raw_pos++] = v;
    };
    const uint64_t r_lo = static_cast<uint32_t>(kr.user_ib_iova);
    const uint64_t r_hi = static_cast<uint32_t>(kr.user_ib_iova >> 32);
    const uint64_t r_ref = kr.memstore_iova + kKernelRefWaitOffset;
    const uint64_t r_ctx = kr.memstore_iova + kKernelContextEopOffset;
    const uint64_t r_rb = kr.memstore_iova + kKernelRbEopOffset;
    raw7(0x10u, {kKgslStartOfIbIdentifier});
    raw7(kCpIndirectBufferPfe, {static_cast<uint32_t>(r_lo),
                                static_cast<uint32_t>(r_hi),
                                static_cast<uint32_t>(run_a.words.count)});
    raw7(0x10u, {kKgslEndOfIbIdentifier});
    raw7(kCpMemWrite, {static_cast<uint32_t>(r_ref),
                       static_cast<uint32_t>(r_ref >> 32), ks1});
    raw7(0x46u, {4u | 0x80000000u,
                         static_cast<uint32_t>(r_ctx),
                         static_cast<uint32_t>(r_ctx >> 32), ctx1});
    raw7(kCpMemWrite, {static_cast<uint32_t>(r_rb),
                       static_cast<uint32_t>(r_rb >> 32), rb1});
    bool reference_equal = raw_pos == kw1.count;
    for (size_t i = 0u; reference_equal && i < kw1.count; ++i)
        reference_equal = raw_ref[i] == kw1.words[i];

    using KernelRing = adreno_a5xx_host::FixedRing<64u>;
    KernelRing kring{};
    RingReservation kr1{}, kr2{}, kr3{};
    CHECK(kring.allocate(kw1.words.data(), kw1.count, &kr1) == Status::Ok);
    CHECK(kring.allocate(kw2.words.data(), kw2.count, &kr2) == Status::Ok);
    CHECK(build_kernel_submission(run_a.words.words.data(), run_a.words.count,
                                  ks1 + 2u, ctx1 + 2u, rb1 + 2u, kr, &kw3) ==
          Status::Ok);
    const bool third_before =
        kring.allocate(kw3.words.data(), kw3.count) == Status::RingFull;
    KernelCompletion completion;
    CHECK(completion.register_decoded(kd1, true, kr1.start,
                                      kr1.start + kr1.dwords) == Status::Ok);
    CHECK(completion.register_decoded(kd2, true, kr2.start,
                                      kr2.start + kr2.dwords) == Status::Ok);
    const auto irq1 = completion.inject_irq(kd1);
    CHECK(irq1 == CompletionEvent::IrqObserved);
    const bool irq_does_not_complete = completion.completed_count() == 0u;
    const auto rptr1 = completion.inject_rptr(kr1.next_wptr);
    CHECK(rptr1 == CompletionEvent::RptrObserved);
    const bool rptr_does_not_complete = completion.completed_count() == 0u;
    KernelEventWrite wrong_addr = kd1.context_eop;
    wrong_addr.address += 4u;
    const auto wrong_result = completion.inject_context_write(wrong_addr);
    const bool wrong_address_pending =
        completion.model().find(kd1.context_eop.value)->status ==
        adreno_a5xx_host::FenceState::Pending;
    const auto write1 = completion.inject_decoded_write(kd1);
    const auto duplicate1 = completion.inject_decoded_write(kd1);
    const auto irq_late = completion.inject_irq(kd1);
    CHECK(kring.set_rptr(kr1.next_wptr) == Status::Ok);
    const bool third_after_one =
        kring.allocate(kw3.words.data(), kw3.count) == Status::RingFull;
    const auto write2 = completion.inject_decoded_write(kd2);
    const auto irq2_late = completion.inject_irq(kd2);
    CHECK(kring.set_rptr(kr2.next_wptr) == Status::Ok);
    CHECK(kring.allocate(kw3.words.data(), kw3.count, &kr3) == Status::Ok);
    uint32_t pad_header = 0u;
    CHECK(AdrenoPM4Type7(0x10u, 21u, &pad_header) == AdrenoPM4Success);
    const bool ring_ok = kr1.start == 0u && kr2.start == 21u &&
        kr3.wrapped && kr3.start == 0u && kr3.pad_header_index == 42u &&
        kr3.pad_skip_dwords == 21u && kring.storage()[42] == pad_header &&
        kring.storage()[63] == kRingFill;

    KernelCompletion timeout_completion;
    CHECK(timeout_completion.register_decoded(kd1, true, 0u, 21u) == Status::Ok);
    const auto timeout_irq = timeout_completion.inject_irq(kd1);
    const auto timeout_result = timeout_completion.timeout(ctx1);
    const auto timeout_write = timeout_completion.inject_decoded_write(kd1);
    const bool timeout_ok = timeout_result == CompletionEvent::Quarantined &&
        timeout_write == CompletionEvent::WritebackQuarantined &&
        timeout_completion.completed_count() == 0u;

    KernelCompletion reopen_completion;
    CHECK(reopen_completion.register_decoded(kd1, true, 0u, 21u) == Status::Ok);
    const uint32_t old_gen = reopen_completion.generation();
    const uint32_t new_gen = reopen_completion.reopen();
    CHECK(reopen_completion.register_decoded(kd1, true, 0u, 21u) == Status::Ok);
    const auto old_irq = reopen_completion.inject_irq(kd1, &old_gen);
    const auto old_write = reopen_completion.inject_decoded_write(kd1, &old_gen);
    const bool new_still_pending =
        reopen_completion.model().find(kd1.context_eop.value)->status ==
        adreno_a5xx_host::FenceState::Pending;
    const auto new_write = reopen_completion.inject_decoded_write(kd1, &new_gen);
    const bool reopen_ok = old_irq == CompletionEvent::IrqIgnored &&
        old_write == CompletionEvent::WritebackIgnored && new_still_pending &&
        new_write == CompletionEvent::WritebackCompleted &&
        reopen_completion.completed_count() == 1u;

    KernelCommandBuffer no_irq = kw1;
    no_irq.words[kd1.context_eop.packet_offset + 1u] &= ~0x80000000u;
    KernelCommandBuffer wrong_ctx = kw1;
    wrong_ctx.words[kd1.context_eop.packet_offset + 2u] ^= 4u;
    KernelDecoded scratch_decoded{};
    const bool wrapper_negative =
        decode_kernel_submission(no_irq.words.data(), no_irq.count, kr,
                                 run_a.words.count, &scratch_decoded) != Status::Ok &&
        decode_kernel_submission(wrong_ctx.words.data(), wrong_ctx.count, kr,
                                 run_a.words.count, &scratch_decoded) != Status::Ok &&
        decode_kernel_submission(kw1.words.data(), kw1.count - 1u, kr,
                                 run_a.words.count, &scratch_decoded) != Status::Ok &&
        decode_kernel_submission(kw1.words.data(), kw1.count, kr,
                                 run_a.words.count + 1u,
                                 &scratch_decoded) != Status::Ok;

    const auto pixel30 = read_rgba(run_a.frame, 30u, 17u);
    const size_t off30 = 17u * v31::kPitch + 30u * 4u;
    std::printf("{\"v35\":{");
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
    std::printf("\"kernel\":{\"wrapper_words\":");
    print_words(kw1);
    std::printf(",\"wrapper_dwords\":%zu,\"independent_reference_equal\":%s,"
                "\"irq_requested\":%s,\"ref_wait_value\":%u,"
                "\"context_value\":%u,\"rb_value\":%u,"
                "\"completion\":{\"irq_does_not_complete\":%s,"
                "\"rptr_does_not_complete\":%s,"
                "\"wrong_address_mismatch\":%s,"
                "\"wrong_address_pending\":%s,"
                "\"write1_completed\":%s,\"duplicate_ignored\":%s,"
                "\"late_irq_after_completion\":%s,"
                "\"write2_completed\":%s,\"late_irq_without_prior_irq\":%s,"
                "\"released_range_count\":%zu,\"completed_count\":%u},"
                "\"ring\":{\"third_rejected_before\":%s,"
                "\"third_rejected_after_one\":%s,"
                "\"third_wrapped\":%s,\"third_start\":%u,"
                "\"pad_index\":%u,\"pad_skip\":%u,\"ring_ok\":%s},"
                "\"timeout\":{\"irq\":\"%s\",\"timeout\":\"%s\","
                "\"late_write\":\"%s\",\"ok\":%s},"
                "\"reopen\":{\"old_irq\":\"%s\",\"old_write\":\"%s\","
                "\"new_write\":\"%s\",\"ok\":%s},"
                "\"wrapper_negative\":%s},",
                kw1.count, reference_equal ? "true" : "false",
                kd1.kernel_irq_requested() ? "true" : "false",
                kd1.ref_wait_ts.value, kd1.context_eop.value, kd1.rb_eop.value,
                irq_does_not_complete ? "true" : "false",
                rptr_does_not_complete ? "true" : "false",
                wrong_result == CompletionEvent::WritebackAddressMismatch ? "true" : "false",
                wrong_address_pending ? "true" : "false",
                write1 == CompletionEvent::WritebackCompleted ? "true" : "false",
                duplicate1 == CompletionEvent::WritebackDuplicate ? "true" : "false",
                irq_late == CompletionEvent::IrqDuplicate ? "true" : "false",
                write2 == CompletionEvent::WritebackCompleted ? "true" : "false",
                irq2_late == CompletionEvent::IrqLateAfterCompletion ? "true" : "false",
                completion.model().released_range_count(),
                completion.completed_count(),
                third_before ? "true" : "false",
                third_after_one ? "true" : "false",
                kr3.wrapped ? "true" : "false", kr3.start,
                kr3.pad_header_index, kr3.pad_skip_dwords,
                ring_ok ? "true" : "false",
                adreno_a5xx_host::completion_event_name(timeout_irq),
                adreno_a5xx_host::completion_event_name(timeout_result),
                adreno_a5xx_host::completion_event_name(timeout_write),
                timeout_ok ? "true" : "false",
                adreno_a5xx_host::completion_event_name(old_irq),
                adreno_a5xx_host::completion_event_name(old_write),
                adreno_a5xx_host::completion_event_name(new_write),
                reopen_ok ? "true" : "false",
                wrapper_negative ? "true" : "false");
    std::printf("\"hardware\":false,\"pixels\":false,\"device_access\":false}}\n");
    std::puts("PASS: fixed-buffer A5xx V3.5 sysmem-style triangle core");
    return 0;
}


