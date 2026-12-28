// SPDX-License-Identifier: MIT
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "AdrenoA5xxHost.h"
#include "AdrenoPM4.h"

using namespace adreno_a5xx_host;

#define CHECK(condition) do { \
    if (!(condition)) { \
        std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        std::exit(1); \
    } \
} while (0)

static void print_words(const FixedPm4Buffer &buffer)
{
    std::printf("[");
    for (size_t index = 0u; index < buffer.count; ++index)
        std::printf("%s%u", index ? "," : "", buffer.words[index]);
    std::printf("]");
}

static void print_packets(const uint32_t *words, size_t count, size_t capacity = 8u)
{
    AdrenoPM4Packet packets[8] = {};
    size_t packet_count = 0u;
    CHECK(capacity <= 8u);
    CHECK(AdrenoPM4Plan(words, count, packets, capacity, &packet_count) == AdrenoPM4Success);
    std::printf("[");
    for (size_t index = 0u; index < packet_count; ++index) {
        std::printf("%s{\"packet_type\":%u,\"identifier\":%u,\"payload_words\":%u}",
                    index ? "," : "", packets[index].type, packets[index].identifier,
                    packets[index].payload_words);
    }
    std::printf("]");
}

static bool range_contains(const IndexRange *ranges, size_t count,
                           uint32_t start, uint32_t end)
{
    for (size_t index = 0u; index < count; ++index)
        if (ranges[index].start == start && ranges[index].end == end) return true;
    return false;
}

int main()
{
    FixedPm4Buffer v0;
    CHECK(encode_fixed_v0(v0) == Status::Ok);
    const uint32_t expected_v0[] = {
        0x40123401u, 0x01020304u, 0x70108000u, 0x70460004u,
        0x80000004u, 0x00001000u, 0x00000002u, 0x11223344u};
    CHECK(v0.count == sizeof(expected_v0) / sizeof(expected_v0[0]));
    CHECK(std::memcmp(v0.words.data(), expected_v0, sizeof(expected_v0)) == 0);

    const uint32_t nop = 0x70108000u;
    const uint32_t nops[14] = {nop, nop, nop, nop, nop, nop, nop, nop, nop, nop, nop, nop, nop, nop};

    Ring16 ring_one(2u, 10u);
    const auto one_before = ring_one.storage();
    CHECK(ring_one.allocate(nops, 8u) == Status::RingFull);
    CHECK(ring_one.wptr() == 2u && ring_one.storage() == one_before);
    const uint32_t seven_nops[7] = {nop, nop, nop, nop, nop, nop, nop};
    RingReservation one_reservation{};
    CHECK(ring_one.allocate(seven_nops, 7u, &one_reservation) == Status::Ok);
    CHECK(one_reservation.start == 2u && ring_one.wptr() == 9u);
    CHECK(ring_one.allocate(&nop, 1u) == Status::RingFull);
    CHECK(ring_one.storage()[15] == kRingFill);

    Ring16 ring_tail(14u, 6u);
    RingReservation tail_reservation{};
    CHECK(ring_tail.allocate(&nop, 1u, &tail_reservation) == Status::Ok);
    CHECK(tail_reservation.wrapped && tail_reservation.start == 0u &&
          ring_tail.wptr() == 1u && tail_reservation.pad_header_index == 14u &&
          tail_reservation.pad_skip_dwords == 1u &&
          ring_tail.storage()[14] == 0x70100001u && ring_tail.storage()[15] == kRingFill);

    Ring16 ring_fill(0u, 0u);
    RingReservation fill_reservation{};
    CHECK(ring_fill.allocate(nops, 14u, &fill_reservation) == Status::Ok);
    CHECK(fill_reservation.start == 0u && ring_fill.wptr() == 14u);
    CHECK(ring_fill.allocate(&nop, 1u) == Status::RingFull);
    CHECK(ring_fill.storage()[15] == kRingFill);

    Ring16 ring_atomic(12u, 5u);
    const auto atomic_before = ring_atomic.storage();
    const uint32_t five_nops[5] = {nop, nop, nop, nop, nop};
    CHECK(ring_atomic.allocate(five_nops, 5u) == Status::RingFull);
    CHECK(ring_atomic.wptr() == 12u && ring_atomic.storage() == atomic_before);

    FixedIovaModel low(IovaWindowKind::Low);
    IovaMapping low_mapping{};
    CHECK(low.allocate(0x10000u, 1u, 0x1000u, 0x1000u, 0x1000u,
                       true, true, &low_mapping) == Status::Ok);
    CHECK(low_mapping.address == 0x0000000100001000ULL &&
          low_mapping.last == 0x0000000100010FFFULL);
    const uint64_t rejected_boundaries[] = {
        low_mapping.address - 1u,
        low_mapping.address + low_mapping.size,
        low_mapping.address + low_mapping.size + 1u,
        low.base() + low.size(),
    };
    for (uint64_t boundary : rejected_boundaries)
        CHECK(low.validate(boundary, 1u, false) != Status::Ok);
    CHECK(low.validate(low_mapping.address, low_mapping.size, true) == Status::Ok);

    FixedIovaModel top(IovaWindowKind::Top);
    IovaMapping top_mapping{};
    CHECK(top.allocate(0xE000u, 2u, 0x1000u, 0x1000u, 0x1000u,
                       true, true, &top_mapping) == Status::Ok);
    CHECK(top_mapping.address == 0xFFFFFFFFFFFF1000ULL &&
          top_mapping.last == 0xFFFFFFFFFFFFEFFFULL);
    CHECK(top.allocate(0xE001u, 3u, 0x1000u, 0x1000u, 0x1000u,
                       false, false) != Status::Ok);

    Ring16 v1_ring(0u, 0u);
    FixedPm4Buffer v1;
    RingReservation v1_reservation{};
    CHECK(encode_fixed_v1(v1_ring, v1, &v1_reservation) == Status::Ok);
    const uint32_t expected_v1[] = {
        0x70108000u, 0x70460004u, 0x80000004u,
        0x00001000u, 0x00000002u, 0x12345678u};
    CHECK(v1.count == sizeof(expected_v1) / sizeof(expected_v1[0]));
    CHECK(std::memcmp(v1.words.data(), expected_v1, sizeof(expected_v1)) == 0);
    CHECK(v1_reservation.start == 0u && v1_reservation.dwords == 6u &&
          v1_reservation.next_wptr == 6u && v1_ring.wptr() == 6u);

    AdrenoPM4Packet v1_packets[2] = {};
    size_t v1_packet_count = 0u;
    CHECK(AdrenoPM4Plan(v1.words.data(), v1.count, v1_packets, 2u, &v1_packet_count) ==
          AdrenoPM4Success);
    CHECK(v1_packet_count == 2u && v1_packets[0].type == 7u &&
          v1_packets[0].identifier == 0x10u && v1_packets[0].payload_words == 0u &&
          v1_packets[1].type == 7u && v1_packets[1].identifier == 0x46u &&
          v1_packets[1].payload_words == 4u);

    CompletionModel completion;
    FenceRecord *v1_record = nullptr;
    CHECK(completion.register_fence(kFenceSequence, kFenceSequence, true, 0u,
                                    static_cast<uint32_t>(v1.count), &v1_record) == Status::Ok);
    const CompletionEvent step1 = completion.inject_irq(kFenceSequence);
    const FenceState step1_state = v1_record->status;
    const CompletionEvent step2 = completion.inject_rptr(static_cast<uint32_t>(v1_ring.wptr()));
    const FenceState step2_state = v1_record->status;
    const CompletionEvent step3 = completion.inject_writeback(kFenceSequence, kFenceSequence);
    const FenceState step3_state = v1_record->status;
    const CompletionEvent step4 = completion.inject_irq(kFenceSequence);
    CHECK(step1 == CompletionEvent::IrqObserved && step1_state == FenceState::Pending);
    CHECK(step2 == CompletionEvent::RptrObserved && step2_state == FenceState::Pending);
    CHECK(step3 == CompletionEvent::WritebackCompleted && step3_state == FenceState::Completed);
    CHECK(step4 == CompletionEvent::IrqDuplicate && v1_record->duplicate_irq_count == 1u);
    CHECK(completion.completed_count() == 1u);

    CompletionModel timeout_model;
    FenceRecord *timeout_record = nullptr;
    CHECK(timeout_model.register_fence(3u, 3u, true, 8u, 16u, &timeout_record) == Status::Ok);
    const CompletionEvent timeout_event = timeout_model.timeout(3u);
    const CompletionEvent late_writeback = timeout_model.inject_writeback(3u, 3u);
    CHECK(timeout_event == CompletionEvent::Quarantined &&
          late_writeback == CompletionEvent::WritebackQuarantined &&
          timeout_record->status == FenceState::Quarantined &&
          timeout_model.completed_count() == 0u &&
          timeout_model.quarantined_range_count() == 1u &&
          range_contains(timeout_model.quarantined_ranges(), 1u, 8u, 16u));

    CompletionModel reopen_model;
    FenceRecord *old_record = nullptr;
    CHECK(reopen_model.register_fence(5u, 5u, true, 20u, 26u, &old_record) == Status::Ok);
    const uint32_t old_generation = reopen_model.generation();
    const uint32_t new_generation = reopen_model.reopen();
    FenceRecord *new_record = nullptr;
    CHECK(reopen_model.register_fence(5u, 5u, true, 20u, 26u, &new_record) == Status::Ok);
    const CompletionEvent stale = reopen_model.inject_writeback(5u, 5u, &old_generation);
    CHECK(stale == CompletionEvent::WritebackIgnored && new_record->status == FenceState::Pending);
    const CompletionEvent fresh = reopen_model.inject_writeback(5u, 5u, &new_generation);
    CHECK(fresh == CompletionEvent::WritebackCompleted &&
          new_record->status == FenceState::Completed &&
          reopen_model.stale_generation_events() == 1u);

    CompletionModel wrap_model;
    CHECK(wrap_model.register_fence(0xFFFFFFFFu, 0xFFFFFFFFu) == Status::Ok);
    CHECK(wrap_model.register_fence(0u, 0u) == Status::Ok);
    CHECK(wrap_model.inject_writeback(0xFFFFFFFFu, 0xFFFFFFFFu) == CompletionEvent::WritebackCompleted);
    CHECK(wrap_model.inject_writeback(0u, 0u) == CompletionEvent::WritebackCompleted);
    CHECK(wrap_model.completed_count() == 2u);

    CompletionModel mismatch_model;
    FenceRecord *mismatch_record = nullptr;
    CHECK(mismatch_model.register_fence(9u, 0xAAu, false, 0u, 0u, &mismatch_record) == Status::Ok);
    CHECK(mismatch_model.inject_writeback(9u, 0x55u) == CompletionEvent::WritebackMismatch);
    CHECK(mismatch_record->status == FenceState::Pending &&
          mismatch_model.inject_writeback(9u, 0xAAu) == CompletionEvent::WritebackCompleted);

    CompletionModel late_irq_model;
    FenceRecord *late_record = nullptr;
    CHECK(late_irq_model.register_fence(7u, 7u, false, 0u, 0u, &late_record) == Status::Ok);
    CHECK(late_irq_model.inject_writeback(7u, 7u) == CompletionEvent::WritebackCompleted);
    CHECK(late_irq_model.inject_irq(7u) == CompletionEvent::IrqLateAfterCompletion &&
          late_irq_model.inject_irq(7u) == CompletionEvent::IrqDuplicate);
    CHECK(late_irq_model.inject_writeback(7u, 7u) == CompletionEvent::WritebackDuplicate &&
          late_irq_model.completed_count() == 1u && late_record->duplicate_irq_count == 1u);

    std::printf("{");
    std::printf("\"v0\":{\"command_words\":"); print_words(v0);
    std::printf(",\"decoded_packets\":"); print_packets(v0.words.data(), v0.count, 8u);
    std::printf("},\"v0_ring_contract\":{");
    std::printf("\"one_slot_empty_full\":{\"equal_rptr_rejected\":true,\"accepted_start\":%u,\"accepted_wptr\":%u,\"one_slot_request_rejected\":true},",
                one_reservation.start, ring_one.wptr());
    std::printf("\"tail_one_dword_wrap\":{\"wrapped\":true,\"packet_start\":%u,\"new_wptr\":%u,\"pad_header_index\":%u,\"pad_skip_dwords\":%u,\"pad_header\":%u,\"fixed_last_word\":%u},",
                tail_reservation.start, ring_tail.wptr(), tail_reservation.pad_header_index,
                tail_reservation.pad_skip_dwords, ring_tail.storage()[14], ring_tail.storage()[15]);
    std::printf("\"exact_fill_and_atomic_refusal\":{\"accepted_dwords\":14,\"wptr\":%u,\"next_request_rejected\":true,\"fixed_last_word\":%u},",
                ring_fill.wptr(), ring_fill.storage()[15]);
    std::printf("\"atomic_insufficient_space\":{\"rejected\":true,\"wptr_after\":%u,\"storage_unchanged\":true}",
                ring_atomic.wptr());
    std::printf("},\"iova\":{");
    std::printf("\"mapping\":{\"address\":%llu,\"size\":%llu,\"guard_before\":%llu,\"guard_after\":%llu,\"generation\":%u,\"low32\":%u,\"high32\":%u},",
                static_cast<unsigned long long>(low_mapping.address),
                static_cast<unsigned long long>(low_mapping.size),
                static_cast<unsigned long long>(low_mapping.guard_before),
                static_cast<unsigned long long>(low_mapping.guard_after),
                low_mapping.generation, static_cast<uint32_t>(low_mapping.address & 0xFFFFFFFFu),
                static_cast<uint32_t>(low_mapping.address >> 32));
    std::printf("\"rejected_boundaries\":[%llu,%llu,%llu,%llu],",
                static_cast<unsigned long long>(rejected_boundaries[0]),
                static_cast<unsigned long long>(rejected_boundaries[1]),
                static_cast<unsigned long long>(rejected_boundaries[2]),
                static_cast<unsigned long long>(rejected_boundaries[3]));
    std::printf("\"top_window\":{\"base\":%llu,\"size\":%llu,\"address\":%llu,\"end\":%llu,\"overflow_request_rejected\":true}",
                static_cast<unsigned long long>(top.base()),
                static_cast<unsigned long long>(top.size()),
                static_cast<unsigned long long>(top_mapping.address),
                static_cast<unsigned long long>(top_mapping.last + 1u));
    std::printf("},\"v1\":{\"command_words\":"); print_words(v1);
    std::printf(",\"wptr_after\":%u,\"decoded_packets\":", v1_ring.wptr());
    print_packets(v1.words.data(), v1.count, 8u);
    std::printf(",\"completion\":{\"steps\":[");
    std::printf("{\"event\":\"irq\",\"result\":\"%s\",\"status\":\"%s\"},",
                completion_event_name(step1), fence_state_name(step1_state));
    std::printf("{\"event\":\"rptr\",\"result\":\"%s\",\"status\":\"%s\"},",
                completion_event_name(step2), fence_state_name(step2_state));
    std::printf("{\"event\":\"writeback\",\"result\":\"%s\",\"status\":\"%s\"},",
                completion_event_name(step3), fence_state_name(step3_state));
    std::printf("{\"event\":\"duplicate_irq\",\"result\":\"%s\",\"status\":\"%s\"}",
                completion_event_name(step4), fence_state_name(v1_record->status));
    std::printf("],\"final_status\":\"%s\",\"completed_count\":%u}},",
                fence_state_name(v1_record->status), completion.completed_count());
    std::printf("\"completion_contract\":{");
    std::printf("\"timeout_quarantine\":{\"timeout\":\"%s\",\"late_writeback\":\"%s\",\"status\":\"%s\",\"completed_count\":%u,\"quarantined_ranges\":[[%u,%u]]},",
                completion_event_name(timeout_event), completion_event_name(late_writeback),
                fence_state_name(timeout_record->status), timeout_model.completed_count(),
                timeout_model.quarantined_ranges()[0].start,
                timeout_model.quarantined_ranges()[0].end);
    std::printf("\"reopen_stale_generation\":{\"old_generation\":%u,\"new_generation\":%u,\"stale_writeback\":\"%s\",\"new_writeback\":\"%s\",\"new_status\":\"%s\",\"stale_generation_events\":%u},",
                old_generation, new_generation, completion_event_name(stale),
                completion_event_name(fresh), fence_state_name(new_record->status),
                reopen_model.stale_generation_events());
    std::printf("\"sequence_wrap_completed\":%u,\"mismatch_then_complete\":true,"
                "\"late_irq_and_duplicate_writeback\":true}",
                wrap_model.completed_count());
    std::printf("}\n");
    std::puts("PASS: reusable A5xx PM4/ring/IOVA/fence host core");
    return 0;
}