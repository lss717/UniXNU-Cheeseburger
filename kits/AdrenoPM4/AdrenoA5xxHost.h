// SPDX-License-Identifier: MIT
#ifndef ADRENO_A5XX_HOST_H
#define ADRENO_A5XX_HOST_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "AdrenoPM4.h"

namespace adreno_a5xx_host {

inline constexpr uint32_t kRingDwords = 16u;
inline constexpr uint32_t kRingFill = 0xA5A5A5A5u;
inline constexpr uint64_t kMarkerIova = 0x0000000200001000ULL;
inline constexpr uint32_t kFenceSequence = 0x12345678u;
inline constexpr uint32_t kPageSize = 4096u;
inline constexpr uint64_t kLowIovaBase = 0x0000000100000000ULL;
inline constexpr uint64_t kLowIovaSize = 0x00022000ULL;
inline constexpr uint64_t kTopIovaBase = 0xFFFFFFFFFFFF0000ULL;
inline constexpr uint64_t kTopIovaSize = 0x00010000ULL;

enum class Status : uint8_t {
    Ok = 0,
    InvalidArgument,
    Capacity,
    RingFull,
    IovaRange,
    IovaOverflow,
    IovaNoSpace,
    IovaNoMapping,
    IovaStaleGeneration,
    IovaReadOnly,
    IovaInaccessible,
    IovaAlignment,
    IovaOverlap,
    FenceDuplicate,
    FenceTableFull,
};

template <size_t Capacity>
struct FixedPm4BufferT {
    static_assert(Capacity >= 8u && Capacity % 4u == 0u, "fixed PM4 capacity must be multiple-of-four sized");
    static constexpr size_t kCapacity = Capacity;
    std::array<uint32_t, Capacity> words{};
    size_t count = 0u;

    void clear();
    Status appendRegisterWrite(uint32_t reg, const uint32_t *values, size_t value_count);
    Status appendType7(uint32_t opcode, const uint32_t *payload, size_t value_count);
    Status appendEventWrite(uint64_t address, uint32_t flags, uint32_t value);
    Status appendNop();
    Status appendWaitForIdle();
    Status appendFixedMarkerCacheFlush(uint32_t value, bool irq);
};

using FixedPm4Buffer = FixedPm4BufferT<32>;
using V2CommandBuffer = FixedPm4BufferT<64>;
using V31CommandBuffer = FixedPm4BufferT<344>;
using V34CommandBuffer = FixedPm4BufferT<1024>;

struct RingReservation {
    static constexpr uint32_t kNoPad = 0xFFFFFFFFu;
    uint32_t start = 0u;
    uint32_t dwords = 0u;
    uint32_t next_wptr = 0u;
    uint32_t pad_header_index = kNoPad;
    uint32_t pad_skip_dwords = kNoPad;
    bool wrapped = false;
};

template <uint32_t Capacity>
class FixedRing {
    static_assert(Capacity >= 8u && (Capacity & (Capacity - 1u)) == 0u,
                  "fixed ring capacity must be a power of two");

public:
    explicit FixedRing(uint32_t wptr = 0u, uint32_t rptr = 0u);
    Status reset(uint32_t wptr, uint32_t rptr);
    Status set_rptr(uint32_t rptr);

    Status allocate(const uint32_t *words, size_t count, RingReservation *reservation = nullptr);

    uint32_t wptr() const { return wptr_; }
    uint32_t rptr() const { return rptr_; }
    uint32_t write_count() const { return write_count_; }
    uint32_t wrap_count() const { return wrap_count_; }
    const std::array<uint32_t, Capacity> &storage() const { return storage_; }
    static constexpr uint32_t capacity() { return Capacity; }

private:
    struct Plan {
        uint32_t start;
        bool wrapped;
        uint32_t pad_index;
        uint32_t pad_skip;
    };

    Status plan(uint32_t dwords, Plan &out) const;
    Status write_word(uint32_t index, uint32_t value);

    std::array<uint32_t, Capacity> storage_{};
    uint32_t wptr_ = 0u;
    uint32_t rptr_ = 0u;
    uint32_t write_count_ = 0u;
    uint32_t wrap_count_ = 0u;
};

using Ring16 = FixedRing<16>;
using RingV2 = FixedRing<64>;
using RingV31 = FixedRing<512>;
using RingV34 = FixedRing<1024>;

enum class IovaWindowKind : uint8_t {
    Low = 0,
    Top = 1,
};

struct IovaMapping {
    uint64_t address = 0u;
    uint64_t size = 0u;
    uint64_t last = 0u;
    uint64_t guard_before = 0u;
    uint64_t guard_after = 0u;
    uint64_t block_start = 0u;
    uint64_t block_last = 0u;
    uint32_t owner = 0u;
    uint32_t generation = 0u;
    bool readable = false;
    bool writable = false;
    bool active = false;
};

class FixedIovaModel {
public:
    static constexpr size_t kMaxMappings = 8u;

    explicit FixedIovaModel(IovaWindowKind kind, uint32_t page_size = kPageSize);

    Status allocate(uint64_t size, uint32_t owner, uint64_t alignment,
                    uint64_t guard_before, uint64_t guard_after,
                    bool readable, bool writable, IovaMapping *mapping = nullptr);
    Status find(uint32_t generation, IovaMapping *mapping = nullptr) const;
    Status validate(uint64_t address, uint64_t size, bool write,
                    const uint32_t *generation = nullptr,
                    IovaMapping *mapping = nullptr) const;
    Status release(uint32_t generation);

    uint64_t base() const { return base_; }
    uint64_t size() const { return size_; }
    uint64_t last() const { return last_; }

private:
    uint64_t base_ = 0u;
    uint64_t size_ = 0u;
    uint64_t last_ = 0u;
    uint32_t page_size_ = 0u;
    uint32_t next_generation_ = 1u;
    std::array<IovaMapping, kMaxMappings> mappings_{};
    size_t mapping_count_ = 0u;
};

enum class FenceState : uint8_t {
    Pending = 0,
    Completed,
    Quarantined,
};

struct FenceRecord {
    uint32_t sequence = 0u;
    uint32_t generation = 0u;
    uint32_t expected_value = 0u;
    uint32_t writeback_value = 0u;
    bool has_writeback = false;
    bool has_ring_range = false;
    uint32_t ring_start = 0u;
    uint32_t ring_end = 0u;
    FenceState status = FenceState::Pending;
    uint32_t irq_count = 0u;
    uint32_t duplicate_irq_count = 0u;
    uint32_t rptr_observations = 0u;
    uint32_t duplicate_writeback_count = 0u;
    uint32_t late_event_count = 0u;
    uint32_t mismatch_count = 0u;
};

struct IndexRange {
    uint32_t start = 0u;
    uint32_t end = 0u;
};

enum class CompletionEvent : uint8_t {
    None = 0,
    IrqObserved,
    IrqIgnored,
    IrqQuarantined,
    IrqDuplicate,
    IrqLateAfterCompletion,
    RptrObserved,
    RptrStaleGeneration,
    WritebackCompleted,
    WritebackIgnored,
    WritebackAddressMismatch,
    WritebackQuarantined,
    WritebackDuplicate,
    WritebackMismatch,
    TimeoutIgnored,
    TimeoutAfterCompletion,
    Quarantined,
    AlreadyQuarantined,
    Reopened,
};

class CompletionModel {
public:
    static constexpr size_t kMaxTasks = 16u;
    static constexpr size_t kMaxRanges = 8u;

    uint32_t generation() const { return generation_; }
    uint32_t completed_count() const { return completed_count_; }
    uint32_t stale_generation_events() const { return stale_generation_events_; }
    size_t released_range_count() const { return released_range_count_; }
    size_t quarantined_range_count() const { return quarantined_range_count_; }

    Status register_fence(uint32_t sequence, uint32_t expected_value,
                          bool has_range = false, uint32_t ring_start = 0u,
                          uint32_t ring_end = 0u, FenceRecord **record = nullptr);
    const FenceRecord *find(uint32_t sequence) const;
    FenceRecord *find(uint32_t sequence);

    CompletionEvent inject_irq(uint32_t sequence, const uint32_t *generation = nullptr);
    CompletionEvent inject_rptr(uint32_t rptr, const uint32_t *generation = nullptr);
    CompletionEvent inject_writeback(uint32_t sequence, uint32_t value,
                                     const uint32_t *generation = nullptr);
    CompletionEvent timeout(uint32_t sequence);
    uint32_t reopen();

    const IndexRange *released_ranges() const { return released_ranges_.data(); }
    const IndexRange *quarantined_ranges() const { return quarantined_ranges_.data(); }
    CompletionEvent last_event() const { return last_event_; }

private:
    FenceRecord *current(uint32_t sequence, const uint32_t *generation);
    void record_range(std::array<IndexRange, kMaxRanges> &array, size_t &count,
                      uint32_t start, uint32_t end);

    uint32_t generation_ = 0u;
    std::array<FenceRecord, kMaxTasks> tasks_{};
    size_t task_count_ = 0u;
    std::array<IndexRange, kMaxRanges> released_ranges_{};
    size_t released_range_count_ = 0u;
    std::array<IndexRange, kMaxRanges> quarantined_ranges_{};
    size_t quarantined_range_count_ = 0u;
    uint32_t completed_count_ = 0u;
    uint32_t stale_generation_events_ = 0u;
    uint32_t last_rptr_ = 0u;
    bool has_last_rptr_ = false;
    size_t history_count_ = 0u;
    CompletionEvent last_event_ = CompletionEvent::None;
};

const char *completion_event_name(CompletionEvent event);
const char *fence_state_name(FenceState state);

Status encode_fixed_v0(FixedPm4Buffer &out);
Status encode_fixed_v1(Ring16 &ring, FixedPm4Buffer &out, RingReservation *reservation = nullptr);

}  // namespace adreno_a5xx_host

#endif