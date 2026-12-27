// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure, read-only MSS modem load-plan validation.  This header never maps,
// writes or shares the 112 MiB modem window; it only proves that an audited
// 200908 MDT/segment manifest can be described safely against actual boot
// memory evidence.
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "CheeseburgerMssAuthCore.h"
#include "../CheeseburgerUfs/CheeseburgerModemManifest.h"

namespace cheeseburger_mss_plan {

constexpr uint64_t kTargetBase = 0x8d000000ULL;
constexpr uint64_t kTargetBytes = 0x07000000ULL;
constexpr uint64_t kTargetEnd = kTargetBase + kTargetBytes;
constexpr uint64_t kPageBytes = 0x1000ULL;
constexpr uint32_t kTargetPages = static_cast<uint32_t>(kTargetBytes / kPageBytes);
constexpr uint32_t kProgramHeaders = 30U;
constexpr uint32_t kLoadableSegments = 28U;
constexpr uint32_t kFileSegments = 25U;
constexpr uint32_t kZeroSegments = 3U;
constexpr uint32_t kMetadataHeaders = 2U;
constexpr uint32_t kMaxTableSlots = 64U;
constexpr uint32_t kMaxPayloads = 8U;

static_assert(kTargetPages == 28672U, "112 MiB target page count changed");

struct Range {
    uint64_t base;
    uint64_t size;
};

struct Phdr {
    uint32_t type;
    uint32_t offset;
    uint32_t vaddr;
    uint32_t paddr;
    uint32_t filesz;
    uint32_t memsz;
    uint32_t flags;
    uint32_t align;
};

enum class PlanAction : uint8_t {
    Invalid = 0,
    Metadata,
    Copy,
    Zero,
};

struct PlanEntry {
    Phdr header;
    PlanAction action;
    bool loadable;
    uint32_t tailZero;
    uint32_t gapBefore;
    int32_t manifestIndex;
    const char *file;
};

struct LoadSummary {
    uint32_t programHeaders;
    uint32_t loadableSegments;
    uint32_t fileSegments;
    uint32_t zeroSegments;
    uint32_t metadataHeaders;
    uint32_t relocatableSegments;
    uint64_t fileBytes;
    uint64_t memBytes;
    uint64_t tailZeroBytes;
    uint64_t gapBytes;
    uint64_t spanBytes;
};

struct LoadPlan {
    PlanEntry entries[kProgramHeaders];
    LoadSummary summary;
};

struct BoardReservedRange {
    uint64_t base;
    uint64_t size;
    bool modem;
    const char *name;
};

// Fixed /reserved-memory ranges from the audited PVT1 appended DTB.  The
// modem range is the only entry that may intersect the load target; all other
// fixed reservations are checked explicitly so an overlap is never hidden by
// the address range alone.
inline constexpr BoardReservedRange kBoardReserved[] = {
    {0x85800000ULL, 0x03700000ULL, false, "removed_regions"},
    {0x8ab00000ULL, 0x00700000ULL, false, "spss_region"},
    {0x8b200000ULL, 0x01e00000ULL, false, "pil_adsp_region"},
    {0x8d000000ULL, 0x07000000ULL, true,  "modem_region"},
    {0x94000000ULL, 0x00500000ULL, false, "pil_video_region"},
    {0x94500000ULL, 0x00200000ULL, false, "pil_mba_region"},
    {0x94700000ULL, 0x00f00000ULL, false, "pil_slpi_region"},
    {0x95600000ULL, 0x00100000ULL, false, "pil_ipa_gpu_region"},
    {0x9d600000ULL, 0x02400000ULL, false, "splash_region"},
    {0xac000000ULL, 0x00200000ULL, false, "ramoops_mem"},
};

enum class PlanError : uint8_t {
    Ok = 0,
    Null,
    Profile,
    MdtLayout,
    PhdrMetadata,
    ManifestCount,
    ManifestMissing,
    ManifestDuplicate,
    ManifestMismatch,
    SegmentAlign,
    SegmentBounds,
    SegmentOverlap,
    SegmentOverflow,
    TailZero,
    Totals,
    DramBounds,
    XnuSpan,
    XnuOverlap,
    TopKernelRange,
    TopKernelOverlap,
    AdtRange,
    AdtOverlap,
    BootArgsRange,
    BootArgsOverlap,
    VideoRange,
    VideoOverlap,
    PayloadMissing,
    PayloadMalformed,
    PayloadOverlap,
    ExcludedMissing,
    ExcludedMalformed,
    OutsideMissing,
    OutsideMalformed,
    OutsideFull,
    OutsideOverlap,
    ReservedMissing,
    ReservedOverlap,
    PmapPageCount,
    PmapValidPages,
};

inline const char *planErrorName(PlanError error)
{
    switch (error) {
    case PlanError::Ok: return "ok";
    case PlanError::Null: return "null";
    case PlanError::Profile: return "profile";
    case PlanError::MdtLayout: return "mdt-layout";
    case PlanError::PhdrMetadata: return "phdr-metadata";
    case PlanError::ManifestCount: return "manifest-count";
    case PlanError::ManifestMissing: return "manifest-missing";
    case PlanError::ManifestDuplicate: return "manifest-duplicate";
    case PlanError::ManifestMismatch: return "manifest-mismatch";
    case PlanError::SegmentAlign: return "segment-align";
    case PlanError::SegmentBounds: return "segment-bounds";
    case PlanError::SegmentOverlap: return "segment-overlap";
    case PlanError::SegmentOverflow: return "segment-overflow";
    case PlanError::TailZero: return "tail-zero";
    case PlanError::Totals: return "totals";
    case PlanError::DramBounds: return "dram-bounds";
    case PlanError::XnuSpan: return "xnu-span";
    case PlanError::XnuOverlap: return "xnu-overlap";
    case PlanError::TopKernelRange: return "top-kernel-range";
    case PlanError::TopKernelOverlap: return "top-kernel-overlap";
    case PlanError::AdtRange: return "adt-range";
    case PlanError::AdtOverlap: return "adt-overlap";
    case PlanError::BootArgsRange: return "bootargs-range";
    case PlanError::BootArgsOverlap: return "bootargs-overlap";
    case PlanError::VideoRange: return "video-range";
    case PlanError::VideoOverlap: return "video-overlap";
    case PlanError::PayloadMissing: return "payload-missing";
    case PlanError::PayloadMalformed: return "payload-malformed";
    case PlanError::PayloadOverlap: return "payload-overlap";
    case PlanError::ExcludedMissing: return "excluded-missing";
    case PlanError::ExcludedMalformed: return "excluded-malformed";
    case PlanError::OutsideMissing: return "outside-missing";
    case PlanError::OutsideMalformed: return "outside-malformed";
    case PlanError::OutsideFull: return "outside-full";
    case PlanError::OutsideOverlap: return "outside-overlap";
    case PlanError::ReservedMissing: return "reserved-missing";
    case PlanError::ReservedOverlap: return "reserved-overlap";
    case PlanError::PmapPageCount: return "pmap-page-count";
    case PlanError::PmapValidPages: return "pmap-valid-pages";
    default: return "unknown";
    }
}

inline bool rangeOverlaps(uint64_t aBase, uint64_t aSize,
                          uint64_t bBase, uint64_t bSize)
{
    if (aSize == 0ULL || bSize == 0ULL) return false;
    const uint64_t kMax = ~uint64_t{0};
    if (aBase > kMax - aSize || bBase > kMax - bSize) return true;
    return aBase < bBase + bSize && bBase < aBase + aSize;
}

inline bool rangeOverflows(uint64_t base, uint64_t size)
{
    return size != 0ULL && base > (~uint64_t{0}) - size;
}

inline bool rangeInside(uint64_t base, uint64_t size,
                        uint64_t outerBase, uint64_t outerSize)
{
    if (size == 0ULL || rangeOverflows(base, size) ||
        rangeOverflows(outerBase, outerSize)) return false;
    return base >= outerBase && base + size <= outerBase + outerSize;
}

inline const cheeseburger_ufs_modem_manifest::FileRequirement *
findManifestByProgramHeader(uint32_t index)
{
    const auto *files = cheeseburger_ufs_modem_manifest::kFiles;
    for (uint32_t i = 0; i < cheeseburger_ufs_modem_manifest::kFileCount; ++i) {
        if (files[i].program_header_index == index) return &files[i];
    }
    return nullptr;
}

inline PlanError compileLoadPlan(const uint8_t *mdt, size_t length,
                                 const cheeseburger_mss_auth::ProfileSpec &profile,
                                 LoadPlan *out)
{
    if (mdt == nullptr || out == nullptr) return PlanError::Null;
    *out = LoadPlan{};
    if (profile.tag != cheeseburger_mss_auth::kFirmware200908Profile.tag)
        return PlanError::Profile;
    if (cheeseburger_ufs_modem_manifest::kFileCount != kFileSegments)
        return PlanError::ManifestCount;

    const auto layoutError = cheeseburger_mss_auth::validateMdtLayout(mdt, length, profile);
    if (layoutError == cheeseburger_mss_auth::LayoutError::Metadata)
        return PlanError::PhdrMetadata;
    if (layoutError != cheeseburger_mss_auth::LayoutError::Ok)
        return PlanError::MdtLayout;

    bool seen[cheeseburger_ufs_modem_manifest::kFileCount] = {};
    bool seenHeader[kProgramHeaders] = {};
    uint32_t metadata = 0U;
    uint32_t loadable = 0U;
    uint32_t files = 0U;
    uint32_t zero = 0U;
    uint64_t fileBytes = 0ULL;
    uint64_t memBytes = 0ULL;
    uint64_t tailZero = 0ULL;
    uint64_t gapBytes = 0ULL;
    uint32_t previousEnd = 0U;
    bool havePrevious = false;

    for (uint32_t index = 0; index < kProgramHeaders; ++index) {
        const uint32_t at = 52U + index * 32U;
        const uint32_t type = cheeseburger_mss_auth::readLe32(mdt, at);
        const uint32_t offset = cheeseburger_mss_auth::readLe32(mdt, at + 4U);
        const uint32_t vaddr = cheeseburger_mss_auth::readLe32(mdt, at + 8U);
        const uint32_t paddr = cheeseburger_mss_auth::readLe32(mdt, at + 12U);
        const uint32_t filesz = cheeseburger_mss_auth::readLe32(mdt, at + 16U);
        const uint32_t memsz = cheeseburger_mss_auth::readLe32(mdt, at + 20U);
        const uint32_t flags = cheeseburger_mss_auth::readLe32(mdt, at + 24U);
        const uint32_t align = cheeseburger_mss_auth::readLe32(mdt, at + 28U);
        PlanEntry &entry = out->entries[index];
        entry.header = {type, offset, vaddr, paddr, filesz, memsz, flags, align};
        entry.manifestIndex = -1;
        entry.file = nullptr;

        if (index < kMetadataHeaders) {
            entry.action = PlanAction::Metadata;
            entry.loadable = false;
            entry.tailZero = 0U;
            entry.gapBefore = 0U;
            ++metadata;
            continue;
        }

        const bool loadableHeader = type == 1U &&
            (flags & 0x07000000U) != 0x02000000U && memsz != 0U;
        if (!loadableHeader) return PlanError::MdtLayout;
        if (index != 2U + loadable) return PlanError::MdtLayout;
        const uint32_t expectedAlign = index == 2U ? profile.align : 0x1000U;
        if (align != expectedAlign || (paddr & (expectedAlign - 1U)) != 0U)
            return PlanError::SegmentAlign;
        if (paddr > 0xffffffffU - memsz) return PlanError::SegmentOverflow;
        const uint32_t end = paddr + memsz;
        if (paddr < kTargetBase || end > kTargetEnd) return PlanError::SegmentBounds;
        if (!havePrevious) {
            if (paddr != kTargetBase) return PlanError::SegmentBounds;
        } else {
            if (paddr < previousEnd) return PlanError::SegmentOverlap;
            const uint32_t gap = paddr - previousEnd;
            entry.gapBefore = gap;
            gapBytes += gap;
        }
        if (filesz > memsz) return PlanError::TailZero;
        entry.loadable = true;
        entry.tailZero = memsz - filesz;
        tailZero += entry.tailZero;

        if (filesz == 0U) {
            entry.action = PlanAction::Zero;
            ++zero;
        } else {
            if (seenHeader[index]) return PlanError::ManifestDuplicate;
            const cheeseburger_ufs_modem_manifest::FileRequirement *requirement = nullptr;
            int32_t requirementIndex = -1;
            uint32_t matches = 0U;
            for (uint32_t i = 0; i < cheeseburger_ufs_modem_manifest::kFileCount; ++i) {
                if (cheeseburger_ufs_modem_manifest::kFiles[i].program_header_index == index) {
                    ++matches;
                    requirement = &cheeseburger_ufs_modem_manifest::kFiles[i];
                    requirementIndex = static_cast<int32_t>(i);
                }
            }
            if (matches == 0U) return PlanError::ManifestMissing;
            if (matches > 1U) return PlanError::ManifestDuplicate;
            if (requirement->size != filesz || requirement->mem_size != memsz)
                return PlanError::ManifestMismatch;
            seen[requirementIndex] = true;
            seenHeader[index] = true;
            entry.action = PlanAction::Copy;
            entry.file = requirement->name;
            entry.manifestIndex = requirementIndex;
            ++files;
        }
        ++loadable;
        fileBytes += filesz;
        memBytes += memsz;
        previousEnd = end;
        havePrevious = true;
    }

    for (uint32_t i = 0; i < cheeseburger_ufs_modem_manifest::kFileCount; ++i) {
        const uint32_t index = cheeseburger_ufs_modem_manifest::kFiles[i].program_header_index;
        if (index < 2U || index >= kProgramHeaders || !seen[i])
            return PlanError::ManifestMissing;
    }
    if (metadata != kMetadataHeaders || loadable != kLoadableSegments ||
        files != kFileSegments || zero != kZeroSegments)
        return PlanError::ManifestCount;
    if (!havePrevious || previousEnd != profile.spanEnd) return PlanError::SegmentBounds;
    if (fileBytes != profile.sumFilesz || memBytes != profile.sumMemsz ||
        tailZero != profile.sumZeroFill || gapBytes != profile.gapTotal)
        return PlanError::Totals;
    if (fileBytes + tailZero + gapBytes != kTargetBytes)
        return PlanError::Totals;

    out->summary = {
        kProgramHeaders, loadable, files, zero, metadata, loadable,
        fileBytes, memBytes, tailZero, gapBytes, kTargetBytes,
    };
    return PlanError::Ok;
}

struct MemoryEvidence {
    uint64_t dramBase;
    uint64_t dramSize;
    uint64_t vmFirst;
    uint64_t vmLast;
    uint64_t xnuBase;
    uint64_t xnuSize;
    uint64_t xnuUsable;
    uint64_t topOfKernelData;
    uint64_t adtBase;
    uint64_t adtSize;
    uint64_t bootArgsBase;
    uint64_t bootArgsSize;
    uint64_t videoBase;
    uint64_t videoSize;
    Range payloads[kMaxPayloads];
    uint32_t payloadCount;
    Range excluded[kMaxTableSlots];
    uint32_t excludedSlots;
    Range outside[kMaxTableSlots];
    uint32_t outsideSlots;
    uint32_t pmapPageCount;
    uint32_t pmapValidPages;
    uint32_t pmapExcludedPages;
};

struct MemorySummary {
    uint32_t excludedSlots;
    uint32_t excludedNonzero;
    uint32_t outsideSlots;
    uint32_t outsideNonzero;
    uint32_t payloads;
    uint32_t pmapPageCount;
    uint32_t pmapValidPages;
    uint32_t pmapExcludedPages;
};

inline PlanError validateMemoryEvidence(const MemoryEvidence &evidence,
                                        MemorySummary *out)
{
    if (out == nullptr) return PlanError::Null;
    *out = MemorySummary{};

    if (evidence.dramSize == 0ULL || rangeOverflows(evidence.dramBase, evidence.dramSize))
        return PlanError::DramBounds;
    const uint64_t dramEnd = evidence.dramBase + evidence.dramSize;
    if (kTargetBase < evidence.dramBase || kTargetEnd > dramEnd)
        return PlanError::DramBounds;
    if (evidence.xnuSize == 0ULL || rangeOverflows(evidence.xnuBase, evidence.xnuSize))
        return PlanError::XnuSpan;
    const uint64_t xnuEnd = evidence.xnuBase + evidence.xnuSize;
    if (evidence.vmFirst != evidence.xnuBase || evidence.vmLast != xnuEnd)
        return PlanError::XnuSpan;
    if (rangeOverlaps(kTargetBase, kTargetBytes, evidence.xnuBase, evidence.xnuSize))
        return PlanError::XnuOverlap;
    if (evidence.topOfKernelData < evidence.xnuBase || evidence.topOfKernelData > xnuEnd)
        return PlanError::TopKernelRange;
    if (rangeOverlaps(kTargetBase, kTargetBytes, evidence.xnuBase,
                      evidence.topOfKernelData - evidence.xnuBase))
        return PlanError::TopKernelOverlap;

    if (evidence.adtSize == 0ULL || rangeOverflows(evidence.adtBase, evidence.adtSize) ||
        !rangeInside(evidence.adtBase, evidence.adtSize, evidence.xnuBase, evidence.xnuSize))
        return PlanError::AdtRange;
    if (rangeOverlaps(kTargetBase, kTargetBytes, evidence.adtBase, evidence.adtSize))
        return PlanError::AdtOverlap;
    if (evidence.bootArgsSize == 0ULL || rangeOverflows(evidence.bootArgsBase, evidence.bootArgsSize) ||
        !rangeInside(evidence.bootArgsBase, evidence.bootArgsSize, evidence.xnuBase, evidence.xnuSize))
        return PlanError::BootArgsRange;
    if (rangeOverlaps(kTargetBase, kTargetBytes, evidence.bootArgsBase, evidence.bootArgsSize))
        return PlanError::BootArgsOverlap;

    if (evidence.videoSize != 0ULL) {
        if (rangeOverflows(evidence.videoBase, evidence.videoSize))
            return PlanError::VideoRange;
        if (rangeOverlaps(kTargetBase, kTargetBytes, evidence.videoBase, evidence.videoSize))
            return PlanError::VideoOverlap;
    }

    if (evidence.payloadCount == 0U || evidence.payloadCount > kMaxPayloads)
        return PlanError::PayloadMissing;
    uint32_t payloads = 0U;
    for (uint32_t i = 0; i < evidence.payloadCount; ++i) {
        const Range range = evidence.payloads[i];
        if (range.size == 0ULL) continue;
        ++payloads;
        if (rangeOverflows(range.base, range.size) ||
            !rangeInside(range.base, range.size, evidence.dramBase, evidence.dramSize))
            return PlanError::PayloadMalformed;
        if (rangeOverlaps(kTargetBase, kTargetBytes, range.base, range.size))
            return PlanError::PayloadOverlap;
    }
    if (payloads == 0U) return PlanError::PayloadMissing;

    if (evidence.excludedSlots == 0U || evidence.excludedSlots > kMaxTableSlots)
        return PlanError::ExcludedMissing;
    uint32_t excludedNonzero = 0U;
    for (uint32_t i = 0; i < evidence.excludedSlots; ++i) {
        const Range range = evidence.excluded[i];
        if (range.size == 0ULL) continue;
        ++excludedNonzero;
        if ((range.base & (kPageBytes - 1ULL)) != 0ULL ||
            (range.size & (kPageBytes - 1ULL)) != 0ULL ||
            rangeOverflows(range.base, range.size) ||
            !rangeInside(range.base, range.size, evidence.xnuBase, evidence.xnuSize))
            return PlanError::ExcludedMalformed;
        if (rangeOverlaps(kTargetBase, kTargetBytes, range.base, range.size))
            return PlanError::ExcludedMalformed;
    }

    if (evidence.outsideSlots == 0U || evidence.outsideSlots > kMaxTableSlots)
        return PlanError::OutsideMissing;
    uint32_t outsideNonzero = 0U;
    uint64_t lastEnd = 0ULL;
    bool haveLast = false;
    for (uint32_t i = 0; i < evidence.outsideSlots; ++i) {
        const Range range = evidence.outside[i];
        if (range.size == 0ULL) continue;
        ++outsideNonzero;
        if ((range.base & (kPageBytes - 1ULL)) != 0ULL ||
            (range.size & (kPageBytes - 1ULL)) != 0ULL ||
            rangeOverflows(range.base, range.size) ||
            !rangeInside(range.base, range.size, evidence.dramBase, evidence.dramSize))
            return PlanError::OutsideMalformed;
        const uint64_t end = range.base + range.size;
        if (haveLast && range.base < lastEnd) return PlanError::OutsideMalformed;
        lastEnd = end;
        haveLast = true;
        if (rangeOverlaps(kTargetBase, kTargetBytes, range.base, range.size))
            return PlanError::OutsideOverlap;
    }
    if (outsideNonzero == 0U) return PlanError::OutsideMissing;
    // A full table may be truncated by DarwinBoot.  Only a non-full table is
    // evidence that the target was absent from every free run outside XNU.
    if (outsideNonzero >= evidence.outsideSlots) return PlanError::OutsideFull;

    bool foundModem = false;
    for (const BoardReservedRange &range : kBoardReserved) {
        if (!rangeOverlaps(kTargetBase, kTargetBytes, range.base, range.size))
            continue;
        if (!range.modem) return PlanError::ReservedOverlap;
        if (range.base != kTargetBase || range.size != kTargetBytes)
            return PlanError::ReservedMissing;
        foundModem = true;
    }
    if (!foundModem) return PlanError::ReservedMissing;

    if (evidence.pmapPageCount != kTargetPages) return PlanError::PmapPageCount;
    if (evidence.pmapValidPages != 0U) return PlanError::PmapValidPages;

    out->excludedSlots = evidence.excludedSlots;
    out->excludedNonzero = excludedNonzero;
    out->outsideSlots = evidence.outsideSlots;
    out->outsideNonzero = outsideNonzero;
    out->payloads = payloads;
    out->pmapPageCount = evidence.pmapPageCount;
    out->pmapValidPages = evidence.pmapValidPages;
    out->pmapExcludedPages = evidence.pmapExcludedPages;
    return PlanError::Ok;
}

} // namespace cheeseburger_mss_plan