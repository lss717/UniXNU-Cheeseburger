// SPDX-License-Identifier: MIT
#include "AdrenoA5xxHost.h"

#include <cstring>

namespace adreno_a5xx_host {
namespace {

constexpr uint32_t kCpNop = 0x10u;
constexpr uint32_t kCpWaitForIdle = 0x26u;
constexpr uint32_t kCpEventWrite = 0x46u;
constexpr uint32_t kCacheFlushTs = 4u;
constexpr uint32_t kEventWriteIrq = 0x80000000u;

bool power_of_two(uint64_t value)
{
    return value != 0u && (value & (value - 1u)) == 0u;
}

bool add_checked(uint64_t left, uint64_t right, uint64_t *out)
{
    if (right > UINT64_MAX - left) return false;
    *out = left + right;
    return true;
}

bool range_last(uint64_t address, uint64_t size, uint64_t *last)
{
    if (size == 0u || size - 1u > UINT64_MAX - address) return false;
    *last = address + size - 1u;
    return true;
}

bool align_up_checked(uint64_t value, uint64_t alignment, uint64_t *out)
{
    if (!power_of_two(alignment)) return false;
    const uint64_t mask = alignment - 1u;
    if ((value & mask) == 0u) {
        *out = value;
        return true;
    }
    const uint64_t delta = alignment - (value & mask);
    return add_checked(value, delta, out);
}

}  // namespace

template <size_t Capacity>
void FixedPm4BufferT<Capacity>::clear()
{
    words.fill(0u);
    count = 0u;
}

template <size_t Capacity>
Status FixedPm4BufferT<Capacity>::appendRegisterWrite(uint32_t reg,
                                           const uint32_t *values,
                                           size_t value_count)
{
    if (reg == 0u || reg > 0x3FFFFu || value_count == 0u || value_count >= 127u ||
        values == nullptr || count > kCapacity)
        return Status::InvalidArgument;
    if (value_count + 1u > kCapacity - count)
        return Status::Capacity;
    uint32_t header = 0u;
    if (AdrenoPM4Type4(reg, static_cast<uint32_t>(value_count), &header) != AdrenoPM4Success)
        return Status::InvalidArgument;
    words[count++] = header;
    for (size_t index = 0u; index < value_count; ++index)
        words[count++] = values[index];
    return Status::Ok;
}

template <size_t Capacity>
Status FixedPm4BufferT<Capacity>::appendType7(uint32_t opcode,
                                              const uint32_t *payload,
                                              size_t value_count)
{
    if (value_count > 0x3FFFu || (value_count != 0u && payload == nullptr) ||
        count > kCapacity)
        return Status::InvalidArgument;
    if (value_count + 1u > kCapacity - count)
        return Status::Capacity;
    uint32_t header = 0u;
    if (AdrenoPM4Type7(opcode, static_cast<uint32_t>(value_count), &header) != AdrenoPM4Success)
        return Status::InvalidArgument;
    words[count++] = header;
    for (size_t index = 0u; index < value_count; ++index)
        words[count++] = payload[index];
    return Status::Ok;
}

template <size_t Capacity>
Status FixedPm4BufferT<Capacity>::appendEventWrite(uint64_t address,
                                                    uint32_t flags,
                                                    uint32_t value)
{
    const uint32_t payload[4] = {
        flags,
        static_cast<uint32_t>(address),
        static_cast<uint32_t>(address >> 32),
        value,
    };
    return appendType7(kCpEventWrite, payload, 4u);
}

template <size_t Capacity>
Status FixedPm4BufferT<Capacity>::appendNop()
{
    return appendType7(kCpNop, nullptr, 0u);
}

template <size_t Capacity>
Status FixedPm4BufferT<Capacity>::appendWaitForIdle()
{
    return appendType7(kCpWaitForIdle, nullptr, 0u);
}

template <size_t Capacity>
Status FixedPm4BufferT<Capacity>::appendFixedMarkerCacheFlush(uint32_t value, bool irq)
{
    return appendEventWrite(kMarkerIova, kCacheFlushTs | (irq ? kEventWriteIrq : 0u), value);
}

template <uint32_t Capacity>
FixedRing<Capacity>::FixedRing(uint32_t wptr, uint32_t rptr)
{
    storage_.fill(kRingFill);
    (void)reset(wptr, rptr);
}

template <uint32_t Capacity>
Status FixedRing<Capacity>::reset(uint32_t wptr, uint32_t rptr)
{
    if (wptr >= Capacity - 1u || rptr >= Capacity)
        return Status::InvalidArgument;
    storage_.fill(kRingFill);
    wptr_ = wptr;
    rptr_ = rptr;
    write_count_ = 0u;
    wrap_count_ = 0u;
    return Status::Ok;
}

template <uint32_t Capacity>
Status FixedRing<Capacity>::set_rptr(uint32_t rptr)
{
    if (rptr >= Capacity) return Status::InvalidArgument;
    rptr_ = rptr;
    return Status::Ok;
}

template <uint32_t Capacity>
Status FixedRing<Capacity>::plan(uint32_t dwords, Plan &out) const
{
    if (dwords == 0u || dwords > Capacity - 2u)
        return Status::RingFull;
    if (rptr_ <= wptr_) {
        if (wptr_ + dwords <= Capacity - 2u) {
            out = {wptr_, false, RingReservation::kNoPad, RingReservation::kNoPad};
            return Status::Ok;
        }
        if (dwords < rptr_) {
            if (wptr_ >= Capacity - 1u) return Status::RingFull;
            out = {0u, true, wptr_, Capacity - wptr_ - 1u};
            return Status::Ok;
        }
        return Status::RingFull;
    }
    if (wptr_ + dwords < rptr_) {
        out = {wptr_, false, RingReservation::kNoPad, RingReservation::kNoPad};
        return Status::Ok;
    }
    return Status::RingFull;
}

template <uint32_t Capacity>
Status FixedRing<Capacity>::write_word(uint32_t index, uint32_t value)
{
    if (index >= Capacity - 1u) return Status::InvalidArgument;
    storage_[index] = value;
    ++write_count_;
    return Status::Ok;
}

template <uint32_t Capacity>
Status FixedRing<Capacity>::allocate(const uint32_t *words, size_t count,
                        RingReservation *reservation)
{
    if (count == 0u || words == nullptr || count > Capacity - 2u)
        return Status::RingFull;
    Plan selected{};
    const Status plan_status = plan(static_cast<uint32_t>(count), selected);
    if (plan_status != Status::Ok) return plan_status;
    if (selected.wrapped) {
        uint32_t pad_header = 0u;
        if (AdrenoPM4Type7(kCpNop, selected.pad_skip, &pad_header) != AdrenoPM4Success)
            return Status::InvalidArgument;
        const Status pad_status = write_word(selected.pad_index, pad_header);
        if (pad_status != Status::Ok) return pad_status;
        ++wrap_count_;
    }
    for (size_t index = 0u; index < count; ++index) {
        const Status write_status = write_word(selected.start + static_cast<uint32_t>(index),
                                               words[index]);
        if (write_status != Status::Ok) return write_status;
    }
    wptr_ = (selected.start + static_cast<uint32_t>(count)) % Capacity;
    if (reservation != nullptr) {
        reservation->start = selected.start;
        reservation->dwords = static_cast<uint32_t>(count);
        reservation->next_wptr = wptr_;
        reservation->wrapped = selected.wrapped;
        reservation->pad_header_index = selected.pad_index;
        reservation->pad_skip_dwords = selected.pad_skip;
    }
    return Status::Ok;
}

FixedIovaModel::FixedIovaModel(IovaWindowKind kind, uint32_t page_size)
    : page_size_(page_size)
{
    if (!power_of_two(page_size)) page_size_ = kPageSize;
    if (kind == IovaWindowKind::Low) {
        base_ = kLowIovaBase;
        size_ = kLowIovaSize;
    } else {
        base_ = kTopIovaBase;
        size_ = kTopIovaSize;
    }
    last_ = base_ + size_ - 1u;
    for (IovaMapping &mapping : mappings_) mapping = IovaMapping{};
}

Status FixedIovaModel::allocate(uint64_t size, uint32_t owner, uint64_t alignment,
                                uint64_t guard_before, uint64_t guard_after,
                                bool readable, bool writable, IovaMapping *mapping)
{
    if (size == 0u || size > UINT64_MAX || owner == 0u || !power_of_two(alignment) ||
        guard_before % page_size_ != 0u || guard_after % page_size_ != 0u ||
        mapping_count_ >= kMaxMappings)
        return Status::InvalidArgument;
    uint64_t cursor = base_;
    for (size_t guard = 0u; guard < kMaxMappings + 2u; ++guard) {
        if (cursor > last_) return Status::IovaNoSpace;
        uint64_t unaligned = 0u;
        if (!add_checked(cursor, guard_before, &unaligned)) return Status::IovaNoSpace;
        uint64_t address = 0u;
        if (!align_up_checked(unaligned, alignment, &address)) return Status::IovaNoSpace;
        if (address < guard_before) return Status::IovaNoSpace;
        const uint64_t block_start = address - guard_before;
        if (block_start < base_) {
            uint64_t next = 0u;
            if (!add_checked(cursor, 1u, &next) ||
                !align_up_checked(next, alignment, &next))
                return Status::IovaNoSpace;
            cursor = next;
            continue;
        }
        uint64_t data_last = 0u;
        if (!range_last(address, size, &data_last)) return Status::IovaRange;
        uint64_t block_last = 0u;
        if (!add_checked(data_last, guard_after, &block_last) || block_last > last_)
            return Status::IovaRange;

        uint64_t next_cursor = 0u;
        bool overlap = false;
        for (size_t index = 0u; index < mapping_count_; ++index) {
            const IovaMapping &candidate = mappings_[index];
            if (!candidate.active) continue;
            if (block_start <= candidate.block_last && candidate.block_start <= block_last) {
                overlap = true;
                if (candidate.block_last > next_cursor) next_cursor = candidate.block_last;
            }
        }
        if (!overlap) {
            IovaMapping created{};
            created.address = address;
            created.size = size;
            created.last = data_last;
            created.guard_before = guard_before;
            created.guard_after = guard_after;
            created.block_start = block_start;
            created.block_last = block_last;
            created.owner = owner;
            created.generation = next_generation_++;
            if (created.generation == 0u) created.generation = next_generation_++;
            created.readable = readable;
            created.writable = writable;
            created.active = true;
            mappings_[mapping_count_++] = created;
            if (mapping != nullptr) *mapping = created;
            return Status::Ok;
        }
        if (next_cursor == UINT64_MAX) return Status::IovaNoSpace;
        cursor = next_cursor + 1u;
    }
    return Status::IovaNoSpace;
}

Status FixedIovaModel::find(uint32_t generation, IovaMapping *mapping) const
{
    for (size_t index = 0u; index < mapping_count_; ++index) {
        if (mappings_[index].generation == generation) {
            if (mapping != nullptr) *mapping = mappings_[index];
            return Status::Ok;
        }
    }
    return Status::IovaNoMapping;
}

Status FixedIovaModel::validate(uint64_t address, uint64_t size, bool write,
                                const uint32_t *generation,
                                IovaMapping *mapping) const
{
    if (size == 0u) return Status::InvalidArgument;
    uint64_t last = 0u;
    if (!range_last(address, size, &last)) return Status::IovaOverflow;
    if (address < base_ || last > last_) return Status::IovaRange;
    for (size_t index = 0u; index < mapping_count_; ++index) {
        const IovaMapping &candidate = mappings_[index];
        if (!candidate.active) continue;
        if (candidate.address <= address && last <= candidate.last) {
            if (generation != nullptr && candidate.generation != *generation)
                return Status::IovaStaleGeneration;
            if (write && !candidate.writable) return Status::IovaReadOnly;
            if (!candidate.readable && !candidate.writable) return Status::IovaInaccessible;
            if (mapping != nullptr) *mapping = candidate;
            return Status::Ok;
        }
    }
    return Status::IovaNoMapping;
}

Status FixedIovaModel::release(uint32_t generation)
{
    for (size_t index = 0u; index < mapping_count_; ++index) {
        if (mappings_[index].generation == generation && mappings_[index].active) {
            mappings_[index].active = false;
            return Status::Ok;
        }
    }
    return Status::IovaNoMapping;
}

Status CompletionModel::register_fence(uint32_t sequence, uint32_t expected_value,
                                       bool has_range, uint32_t ring_start,
                                       uint32_t ring_end, FenceRecord **record)
{
    if (find(sequence) != nullptr) return Status::FenceDuplicate;
    if (task_count_ >= kMaxTasks) return Status::FenceTableFull;
    FenceRecord &created = tasks_[task_count_++];
    created = FenceRecord{};
    created.sequence = sequence;
    created.generation = generation_;
    created.expected_value = expected_value;
    created.has_ring_range = has_range;
    created.ring_start = ring_start;
    created.ring_end = ring_end;
    created.status = FenceState::Pending;
    if (record != nullptr) *record = &created;
    return Status::Ok;
}

const FenceRecord *CompletionModel::find(uint32_t sequence) const
{
    for (size_t index = 0u; index < task_count_; ++index)
        if (tasks_[index].sequence == sequence) return &tasks_[index];
    return nullptr;
}

FenceRecord *CompletionModel::find(uint32_t sequence)
{
    for (size_t index = 0u; index < task_count_; ++index)
        if (tasks_[index].sequence == sequence) return &tasks_[index];
    return nullptr;
}

FenceRecord *CompletionModel::current(uint32_t sequence, const uint32_t *generation)
{
    if (generation != nullptr && *generation != generation_) {
        ++stale_generation_events_;
        return nullptr;
    }
    return find(sequence);
}

CompletionEvent CompletionModel::inject_irq(uint32_t sequence, const uint32_t *generation)
{
    FenceRecord *record = current(sequence, generation);
    if (record == nullptr) return last_event_ = CompletionEvent::IrqIgnored;
    if (record->status == FenceState::Quarantined) {
        ++record->late_event_count;
        return last_event_ = CompletionEvent::IrqQuarantined;
    }
    if (record->status == FenceState::Completed) {
        if (record->irq_count != 0u) {
            ++record->duplicate_irq_count;
            return last_event_ = CompletionEvent::IrqDuplicate;
        }
        record->irq_count = 1u;
        return last_event_ = CompletionEvent::IrqLateAfterCompletion;
    }
    if (record->irq_count != 0u) {
        ++record->duplicate_irq_count;
        return last_event_ = CompletionEvent::IrqDuplicate;
    }
    record->irq_count = 1u;
    return last_event_ = CompletionEvent::IrqObserved;
}

CompletionEvent CompletionModel::inject_rptr(uint32_t rptr, const uint32_t *generation)
{
    if (generation != nullptr && *generation != generation_) {
        ++stale_generation_events_;
        return last_event_ = CompletionEvent::RptrStaleGeneration;
    }
    last_rptr_ = rptr;
    has_last_rptr_ = true;
    for (size_t index = 0u; index < task_count_; ++index)
        if (tasks_[index].status == FenceState::Pending)
            ++tasks_[index].rptr_observations;
    return last_event_ = CompletionEvent::RptrObserved;
}

CompletionEvent CompletionModel::inject_writeback(uint32_t sequence, uint32_t value,
                                                   const uint32_t *generation)
{
    FenceRecord *record = current(sequence, generation);
    if (record == nullptr) return last_event_ = CompletionEvent::WritebackIgnored;
    if (record->status == FenceState::Quarantined) {
        ++record->late_event_count;
        return last_event_ = CompletionEvent::WritebackQuarantined;
    }
    if (record->status == FenceState::Completed) {
        ++record->duplicate_writeback_count;
        return last_event_ = CompletionEvent::WritebackDuplicate;
    }
    if (value != record->expected_value) {
        ++record->mismatch_count;
        return last_event_ = CompletionEvent::WritebackMismatch;
    }
    record->writeback_value = value;
    record->has_writeback = true;
    record->status = FenceState::Completed;
    ++completed_count_;
    if (record->has_ring_range)
        record_range(released_ranges_, released_range_count_,
                     record->ring_start, record->ring_end);
    return last_event_ = CompletionEvent::WritebackCompleted;
}

CompletionEvent CompletionModel::timeout(uint32_t sequence)
{
    FenceRecord *record = find(sequence);
    if (record == nullptr) return last_event_ = CompletionEvent::TimeoutIgnored;
    if (record->status == FenceState::Completed)
        return last_event_ = CompletionEvent::TimeoutAfterCompletion;
    if (record->status == FenceState::Pending) {
        record->status = FenceState::Quarantined;
        if (record->has_ring_range)
            record_range(quarantined_ranges_, quarantined_range_count_,
                         record->ring_start, record->ring_end);
        return last_event_ = CompletionEvent::Quarantined;
    }
    return last_event_ = CompletionEvent::AlreadyQuarantined;
}

uint32_t CompletionModel::reopen()
{
    history_count_ += task_count_;
    for (size_t index = 0u; index < task_count_; ++index) tasks_[index] = FenceRecord{};
    task_count_ = 0u;
    generation_ = (generation_ + 1u) & 0xFFFFFFFFu;
    has_last_rptr_ = false;
    last_event_ = CompletionEvent::Reopened;
    return generation_;
}

void CompletionModel::record_range(std::array<IndexRange, kMaxRanges> &array,
                                   size_t &count, uint32_t start, uint32_t end)
{
    if (count >= kMaxRanges) return;
    array[count++] = {start, end};
}

const char *completion_event_name(CompletionEvent event)
{
    switch (event) {
    case CompletionEvent::None: return "none";
    case CompletionEvent::IrqObserved: return "irq_observed";
    case CompletionEvent::IrqIgnored: return "irq_ignored";
    case CompletionEvent::IrqQuarantined: return "irq_quarantined";
    case CompletionEvent::IrqDuplicate: return "irq_duplicate";
    case CompletionEvent::IrqLateAfterCompletion: return "irq_late_after_completion";
    case CompletionEvent::RptrObserved: return "rptr_observed";
    case CompletionEvent::RptrStaleGeneration: return "rptr_stale_generation";
    case CompletionEvent::WritebackCompleted: return "completed";
    case CompletionEvent::WritebackIgnored: return "writeback_ignored";
    case CompletionEvent::WritebackAddressMismatch: return "writeback_address_mismatch";
    case CompletionEvent::WritebackQuarantined: return "writeback_quarantined";
    case CompletionEvent::WritebackDuplicate: return "writeback_duplicate";
    case CompletionEvent::WritebackMismatch: return "writeback_mismatch";
    case CompletionEvent::TimeoutIgnored: return "timeout_ignored";
    case CompletionEvent::TimeoutAfterCompletion: return "timeout_after_completion";
    case CompletionEvent::Quarantined: return "quarantined";
    case CompletionEvent::AlreadyQuarantined: return "already_quarantined";
    case CompletionEvent::Reopened: return "reopened";
    default: return "invalid";
    }
}

const char *fence_state_name(FenceState state)
{
    switch (state) {
    case FenceState::Pending: return "pending";
    case FenceState::Completed: return "completed";
    case FenceState::Quarantined: return "quarantined";
    default: return "invalid";
    }
}

Status encode_fixed_v0(FixedPm4Buffer &out)
{
    out.clear();
    const uint32_t register_payload[1] = {0x01020304u};
    Status status = out.appendRegisterWrite(0x1234u, register_payload, 1u);
    if (status != Status::Ok) return status;
    status = out.appendNop();
    if (status != Status::Ok) return status;
    return out.appendFixedMarkerCacheFlush(0x11223344u, true);
}

Status encode_fixed_v1(Ring16 &ring, FixedPm4Buffer &out,
                       RingReservation *reservation)
{
    out.clear();
    Status status = out.appendNop();
    if (status != Status::Ok) return status;
    status = out.appendFixedMarkerCacheFlush(kFenceSequence, true);
    if (status != Status::Ok) return status;
    return ring.allocate(out.words.data(), out.count, reservation);
}

template struct FixedPm4BufferT<32>;
template struct FixedPm4BufferT<64>;
template struct FixedPm4BufferT<344>;
template struct FixedPm4BufferT<1024>;
template class FixedRing<16>;
template class FixedRing<64>;
template class FixedRing<512>;
template class FixedRing<1024>;

}  // namespace adreno_a5xx_host