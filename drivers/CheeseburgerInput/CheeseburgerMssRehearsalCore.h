// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bounded ordinary-memory rehearsal of the audited MSS 200908 load plan.
// This core never maps or writes the physical modem region.  It validates
// gaps, target offsets, file/tail bytes and clear-zero segments while writing
// only into one caller-owned ordinary buffer sized for the largest segment.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerMssPlanCore.h"

namespace cheeseburger_mss_rehearsal {

using cheeseburger_mss_plan::LoadPlan;
using cheeseburger_mss_plan::PlanAction;
using cheeseburger_mss_plan::PlanEntry;

constexpr uint32_t maxManifestMemSize()
{
    uint32_t maximum = 0U;
    for (uint32_t i = 0U; i < cheeseburger_ufs_modem_manifest::kFileCount; ++i) {
        if (cheeseburger_ufs_modem_manifest::kFiles[i].mem_size > maximum)
            maximum = cheeseburger_ufs_modem_manifest::kFiles[i].mem_size;
    }
    return maximum;
}

constexpr uint32_t kWindowBytes = maxManifestMemSize();
constexpr uint32_t kGuardBytes = 64U;
constexpr uint32_t kAllocationBytes = kWindowBytes + kGuardBytes;
constexpr uint8_t kGuardByte = 0xa5U;

static_assert(kWindowBytes == 31154176U,
              "rehearsal window must cover the largest audited segment");
static_assert(kAllocationBytes < 0x02000000U,
              "rehearsal allocation must remain below 32 MiB and far below 112 MiB");

enum class RehearsalError : uint8_t {
    Ok = 0,
    Null,
    WindowBounds,
    PlanSummary,
    NotInitialized,
    SegmentOrder,
    SegmentKind,
    TargetBounds,
    GapMismatch,
    SegmentOverlap,
    ManifestMismatch,
    SourceNull,
    SourceShort,
    SourceLong,
    TailZero,
    ZeroBytes,
    GuardCorrupt,
    DigestMismatch,
    AlreadyActive,
    NotActive,
    Incomplete,
    Complete,
};

inline const char *rehearsalErrorName(RehearsalError error)
{
    switch (error) {
    case RehearsalError::Ok: return "ok";
    case RehearsalError::Null: return "null";
    case RehearsalError::WindowBounds: return "window-bounds";
    case RehearsalError::PlanSummary: return "plan-summary";
    case RehearsalError::NotInitialized: return "not-initialized";
    case RehearsalError::SegmentOrder: return "segment-order";
    case RehearsalError::SegmentKind: return "segment-kind";
    case RehearsalError::TargetBounds: return "target-bounds";
    case RehearsalError::GapMismatch: return "gap-mismatch";
    case RehearsalError::SegmentOverlap: return "segment-overlap";
    case RehearsalError::ManifestMismatch: return "manifest-mismatch";
    case RehearsalError::SourceNull: return "source-null";
    case RehearsalError::SourceShort: return "source-short";
    case RehearsalError::SourceLong: return "source-long";
    case RehearsalError::TailZero: return "tail-zero";
    case RehearsalError::ZeroBytes: return "zero-bytes";
    case RehearsalError::GuardCorrupt: return "guard-corrupt";
    case RehearsalError::DigestMismatch: return "digest-mismatch";
    case RehearsalError::AlreadyActive: return "already-active";
    case RehearsalError::NotActive: return "not-active";
    case RehearsalError::Incomplete: return "incomplete";
    case RehearsalError::Complete: return "complete";
    default: return "unknown";
    }
}

struct RehearsalSummary {
    uint32_t segments;
    uint32_t fileSegments;
    uint32_t zeroSegments;
    uint64_t fileBytes;
    uint64_t memBytes;
    uint64_t tailZeroBytes;
    uint64_t gapBytes;
    uint64_t spanBytes;
    uint64_t assignedBytes;
    bool complete;
};

inline bool bytesEqual(const uint8_t *a, const uint8_t *b, size_t count)
{
    if (a == nullptr || b == nullptr) return false;
    uint8_t difference = 0U;
    for (size_t i = 0U; i < count; ++i) difference |= static_cast<uint8_t>(a[i] ^ b[i]);
    return difference == 0U;
}

inline bool textEqual(const char *a, const char *b)
{
    if (a == nullptr || b == nullptr) return false;
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

class LoadRehearsal {
public:
    LoadRehearsal() = default;

    RehearsalError init(const LoadPlan &plan, uint8_t *window, size_t windowBytes)
    {
        reset();
        if (window == nullptr) return RehearsalError::Null;
        if (windowBytes < kAllocationBytes) return RehearsalError::WindowBounds;
        if (!summaryMatchesPlan(plan)) return RehearsalError::PlanSummary;

        plan_ = &plan;
        window_ = window;
        windowBytes_ = windowBytes;
        memset(window_ + kWindowBytes, kGuardByte, kGuardBytes);
        nextIndex_ = 2U;
        initialized_ = true;
        return RehearsalError::Ok;
    }

    RehearsalError beginSegment()
    {
        if (!initialized_) return RehearsalError::NotInitialized;
        if (active_) return RehearsalError::AlreadyActive;
        if (complete_) return RehearsalError::Complete;
        if (nextIndex_ >= cheeseburger_mss_plan::kProgramHeaders)
            return RehearsalError::SegmentOrder;

        const uint32_t index = nextIndex_;
        const PlanEntry &entry = plan_->entries[index];
        if (!entry.loadable || (entry.action != PlanAction::Copy &&
                                entry.action != PlanAction::Zero))
            return RehearsalError::SegmentKind;

        const uint64_t paddr = entry.header.paddr;
        const uint64_t memsz = entry.header.memsz;
        const uint64_t filesz = entry.header.filesz;
        if (memsz == 0ULL || paddr < cheeseburger_mss_plan::kTargetBase ||
            paddr + memsz < paddr ||
            paddr + memsz > cheeseburger_mss_plan::kTargetEnd ||
            filesz > memsz)
            return RehearsalError::TargetBounds;

        uint64_t gap = 0ULL;
        if (!havePrevious_) {
            if (paddr != cheeseburger_mss_plan::kTargetBase)
                return RehearsalError::GapMismatch;
        } else {
            if (paddr < previousEnd_) return RehearsalError::SegmentOverlap;
            gap = paddr - previousEnd_;
        }
        if (gap != entry.gapBefore) return RehearsalError::GapMismatch;
        if (entry.tailZero != memsz - filesz) return RehearsalError::TailZero;

        if (entry.action == PlanAction::Copy) {
            if (filesz == 0ULL || entry.file == nullptr || entry.manifestIndex < 0 ||
                static_cast<uint32_t>(entry.manifestIndex) >=
                    cheeseburger_ufs_modem_manifest::kFileCount)
                return RehearsalError::ManifestMismatch;
            const auto &requirement = cheeseburger_ufs_modem_manifest::kFiles[entry.manifestIndex];
            if (requirement.program_header_index != index ||
                requirement.size != filesz || requirement.mem_size != memsz ||
                !textEqual(requirement.name, entry.file))
                return RehearsalError::ManifestMismatch;
        } else {
            if (filesz != 0ULL || entry.tailZero != memsz ||
                entry.manifestIndex != -1 || entry.file != nullptr)
                return RehearsalError::SegmentKind;
        }

        active_ = true;
        activeIndex_ = index;
        activeAction_ = entry.action;
        activePaddr_ = paddr;
        activeFilesz_ = static_cast<uint32_t>(filesz);
        activeMemsz_ = static_cast<uint32_t>(memsz);
        activeGap_ = gap;
        written_ = 0U;
        tailFilled_ = false;
        return RehearsalError::Ok;
    }

    RehearsalError writeSourceChunk(const uint8_t *source, uint32_t bytes)
    {
        if (!initialized_) return RehearsalError::NotInitialized;
        if (!active_) return RehearsalError::NotActive;
        if (activeAction_ != PlanAction::Copy) return RehearsalError::SegmentKind;
        if (bytes == 0U) return RehearsalError::Ok;
        if (source == nullptr) return RehearsalError::SourceNull;
        if (bytes > activeFilesz_ - written_) return RehearsalError::SourceLong;
        memcpy(window_ + written_, source, bytes);
        written_ += bytes;
        assignedBytes_ += bytes;
        return checkGuard();
    }

    RehearsalError zeroTail()
    {
        if (!initialized_) return RehearsalError::NotInitialized;
        if (!active_) return RehearsalError::NotActive;
        if (activeAction_ == PlanAction::Copy) {
            if (written_ != activeFilesz_) return RehearsalError::SourceShort;
            memset(window_ + activeFilesz_, 0, activeMemsz_ - activeFilesz_);
            assignedBytes_ += activeMemsz_ - activeFilesz_;
        } else {
            memset(window_, 0, activeMemsz_);
            assignedBytes_ += activeMemsz_;
        }
        tailFilled_ = true;
        return checkGuard();
    }

    RehearsalError finishCopy(const uint8_t *sourceDigest,
                              const uint8_t *destinationDigest,
                              const uint8_t *expectedDigest)
    {
        if (!initialized_) return RehearsalError::NotInitialized;
        if (!active_) return RehearsalError::NotActive;
        if (activeAction_ != PlanAction::Copy) return RehearsalError::SegmentKind;
        if (written_ != activeFilesz_) return RehearsalError::SourceShort;
        if (!tailFilled_) return RehearsalError::TailZero;
        if (!allZero(window_ + activeFilesz_, activeMemsz_ - activeFilesz_))
            return RehearsalError::TailZero;
        if (sourceDigest == nullptr || destinationDigest == nullptr ||
            expectedDigest == nullptr ||
            !bytesEqual(sourceDigest, expectedDigest, 32U) ||
            !bytesEqual(destinationDigest, expectedDigest, 32U))
            return RehearsalError::DigestMismatch;
        return completeSegment(0U, 1U, 0U);
    }

    RehearsalError finishZero()
    {
        if (!initialized_) return RehearsalError::NotInitialized;
        if (!active_) return RehearsalError::NotActive;
        if (activeAction_ != PlanAction::Zero) return RehearsalError::SegmentKind;
        if (!tailFilled_ || !allZero(window_, activeMemsz_))
            return RehearsalError::ZeroBytes;
        return completeSegment(1U, 0U, activeMemsz_);
    }

    RehearsalError finish()
    {
        if (!initialized_) return RehearsalError::NotInitialized;
        if (active_) return RehearsalError::AlreadyActive;
        if (nextIndex_ != cheeseburger_mss_plan::kProgramHeaders)
            return RehearsalError::Incomplete;
        const RehearsalError guard = checkGuard();
        if (guard != RehearsalError::Ok) return guard;
        if (segments_ != plan_->summary.loadableSegments ||
            fileSegments_ != plan_->summary.fileSegments ||
            zeroSegments_ != plan_->summary.zeroSegments ||
            fileBytes_ != plan_->summary.fileBytes ||
            memBytes_ != plan_->summary.memBytes ||
            tailZeroBytes_ != plan_->summary.tailZeroBytes ||
            gapBytes_ != plan_->summary.gapBytes ||
            previousEnd_ != cheeseburger_mss_plan::kTargetEnd ||
            fileBytes_ + tailZeroBytes_ + gapBytes_ != plan_->summary.spanBytes)
            return RehearsalError::PlanSummary;
        if (assignedBytes_ != plan_->summary.memBytes)
            return RehearsalError::PlanSummary;
        complete_ = true;
        return RehearsalError::Ok;
    }

    RehearsalSummary summary() const
    {
        return {segments_, fileSegments_, zeroSegments_, fileBytes_, memBytes_,
                tailZeroBytes_, gapBytes_, plan_ != nullptr ? plan_->summary.spanBytes : 0ULL,
                assignedBytes_, complete_};
    }

    uint32_t nextIndex() const { return nextIndex_; }
    uint32_t activeIndex() const { return active_ ? activeIndex_ : 0U; }
    bool active() const { return active_; }
    bool complete() const { return complete_; }

private:
    void reset()
    {
        plan_ = nullptr;
        window_ = nullptr;
        windowBytes_ = 0U;
        initialized_ = false;
        active_ = false;
        complete_ = false;
        havePrevious_ = false;
        tailFilled_ = false;
        nextIndex_ = 0U;
        activeIndex_ = 0U;
        activeAction_ = PlanAction::Invalid;
        activePaddr_ = 0ULL;
        activeFilesz_ = 0U;
        activeMemsz_ = 0U;
        activeGap_ = 0ULL;
        written_ = 0U;
        previousEnd_ = 0ULL;
        segments_ = 0U;
        fileSegments_ = 0U;
        zeroSegments_ = 0U;
        fileBytes_ = 0ULL;
        memBytes_ = 0ULL;
        tailZeroBytes_ = 0ULL;
        gapBytes_ = 0ULL;
        assignedBytes_ = 0ULL;
    }

    static bool summaryMatchesPlan(const LoadPlan &plan)
    {
        const auto &s = plan.summary;
        if (s.programHeaders != cheeseburger_mss_plan::kProgramHeaders ||
            s.loadableSegments != cheeseburger_mss_plan::kLoadableSegments ||
            s.fileSegments != cheeseburger_mss_plan::kFileSegments ||
            s.zeroSegments != cheeseburger_mss_plan::kZeroSegments ||
            s.metadataHeaders != cheeseburger_mss_plan::kMetadataHeaders ||
            s.relocatableSegments != cheeseburger_mss_plan::kLoadableSegments ||
            s.spanBytes != cheeseburger_mss_plan::kTargetBytes ||
            s.fileBytes != 56674141ULL || s.memBytes != 116483561ULL ||
            s.tailZeroBytes != 59809420ULL || s.gapBytes != 956951ULL)
            return false;
        return s.fileBytes + s.tailZeroBytes + s.gapBytes == s.spanBytes;
    }

    static bool allZero(const uint8_t *data, size_t bytes)
    {
        uint8_t value = 0U;
        for (size_t i = 0U; i < bytes; ++i) value |= data[i];
        return value == 0U;
    }

    RehearsalError checkGuard() const
    {
        if (window_ == nullptr || windowBytes_ < kAllocationBytes)
            return RehearsalError::WindowBounds;
        for (uint32_t i = 0U; i < kGuardBytes; ++i) {
            if (window_[kWindowBytes + i] != kGuardByte)
                return RehearsalError::GuardCorrupt;
        }
        return RehearsalError::Ok;
    }

    RehearsalError completeSegment(uint32_t isZero, uint32_t isFile, uint64_t zeroBytes)
    {
        const RehearsalError guard = checkGuard();
        if (guard != RehearsalError::Ok) return guard;
        const uint64_t end = activePaddr_ + activeMemsz_;
        if (activeGap_ > UINT64_MAX - gapBytes_) return RehearsalError::PlanSummary;
        gapBytes_ += activeGap_;
        memBytes_ += activeMemsz_;
        tailZeroBytes_ += zeroBytes;
        if (isFile) {
            if (fileBytes_ > UINT64_MAX - activeFilesz_)
                return RehearsalError::PlanSummary;
            fileBytes_ += activeFilesz_;
            ++fileSegments_;
        }
        if (isZero) ++zeroSegments_;
        ++segments_;
        previousEnd_ = end;
        havePrevious_ = true;
        active_ = false;
        ++nextIndex_;
        return RehearsalError::Ok;
    }

    const LoadPlan *plan_ = nullptr;
    uint8_t *window_ = nullptr;
    size_t windowBytes_ = 0U;
    bool initialized_ = false;
    bool active_ = false;
    bool complete_ = false;
    bool havePrevious_ = false;
    bool tailFilled_ = false;
    uint32_t nextIndex_ = 0U;
    uint32_t activeIndex_ = 0U;
    PlanAction activeAction_ = PlanAction::Invalid;
    uint64_t activePaddr_ = 0ULL;
    uint32_t activeFilesz_ = 0U;
    uint32_t activeMemsz_ = 0U;
    uint64_t activeGap_ = 0ULL;
    uint32_t written_ = 0U;
    uint64_t previousEnd_ = 0ULL;
    uint32_t segments_ = 0U;
    uint32_t fileSegments_ = 0U;
    uint32_t zeroSegments_ = 0U;
    uint64_t fileBytes_ = 0ULL;
    uint64_t memBytes_ = 0ULL;
    uint64_t tailZeroBytes_ = 0ULL;
    uint64_t gapBytes_ = 0ULL;
    uint64_t assignedBytes_ = 0ULL;
};

} // namespace cheeseburger_mss_rehearsal
