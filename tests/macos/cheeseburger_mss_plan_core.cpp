// Host regression for the read-only MSS load-plan preflight.
#include <cassert>
#include <cstdio>
#include <cstring>
#include "CheeseburgerMssPlanCore.h"

using namespace cheeseburger_mss_plan;
using cheeseburger_mss_auth::kFirmware200908Profile;
using cheeseburger_mss_auth::kLegacy201203Profile;
using cheeseburger_mss_auth::readLe32;

namespace {

void put16(uint8_t *data, size_t at, uint16_t value)
{
    data[at] = static_cast<uint8_t>(value);
    data[at + 1] = static_cast<uint8_t>(value >> 8);
}

void put32(uint8_t *data, size_t at, uint32_t value)
{
    data[at] = static_cast<uint8_t>(value);
    data[at + 1] = static_cast<uint8_t>(value >> 8);
    data[at + 2] = static_cast<uint8_t>(value >> 16);
    data[at + 3] = static_cast<uint8_t>(value >> 24);
}

void writeHeader(uint8_t *mdt, const cheeseburger_mss_auth::ProfileSpec &profile)
{
    std::memset(mdt, 0, profile.mdtBytes);
    mdt[0] = 0x7f; mdt[1] = 'E'; mdt[2] = 'L'; mdt[3] = 'F';
    mdt[4] = 1; mdt[5] = 1; mdt[6] = 1;
    put16(mdt, 16, 2);
    put16(mdt, 18, 164);
    put32(mdt, 20, 1);
    put32(mdt, 24, profile.entry);
    put32(mdt, 28, 52);
    put16(mdt, 40, 52);
    put16(mdt, 42, 32);
    put16(mdt, 44, static_cast<uint16_t>(profile.phdrCount));
}

void writeMetadata(uint8_t *mdt)
{
    const uint32_t ph0 = 52U;
    put32(mdt, ph0 + 0U, 0U);
    put32(mdt, ph0 + 16U, 1012U);
    put32(mdt, ph0 + 24U, 0x07000000U);

    const uint32_t ph1 = 52U + 32U;
    put32(mdt, ph1 + 0U, 0U);
    put32(mdt, ph1 + 4U, 0x1000U);
    put32(mdt, ph1 + 8U, 0x94000000U);
    put32(mdt, ph1 + 12U, 0x94000000U);
    put32(mdt, ph1 + 16U, 7400U);
    put32(mdt, ph1 + 20U, 8192U);
    put32(mdt, ph1 + 24U, 0x02200000U);
    put32(mdt, ph1 + 28U, 0x1000U);
}

const cheeseburger_ufs_modem_manifest::FileRequirement *manifestFor(uint32_t index)
{
    for (uint32_t i = 0; i < cheeseburger_ufs_modem_manifest::kFileCount; ++i) {
        if (cheeseburger_ufs_modem_manifest::kFiles[i].program_header_index == index)
            return &cheeseburger_ufs_modem_manifest::kFiles[i];
    }
    return nullptr;
}

void syntheticMdt(uint8_t *mdt, const cheeseburger_mss_auth::ProfileSpec &profile)
{
    writeHeader(mdt, profile);
    writeMetadata(mdt);
    static const uint32_t zeroBytes[kProgramHeaders] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        4096U, 0, 0, 0, 30199808U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 14057472U,
    };
    static const uint32_t paddrs[kLoadableSegments] = {
        0x8d000000U, 0x8d003000U, 0x8d010000U, 0x8d046000U,
        0x8d092000U, 0x8d09f000U, 0x8d0c0000U, 0x8d120000U,
        0x8d38f000U, 0x8d390000U, 0x8d49c000U, 0x8e6c0000U,
        0x8e707000U, 0x8e708000U, 0x8e740000U, 0x8e7c0000U,
        0x90576000U, 0x907f8000U, 0x924c5000U, 0x92500000U,
        0x925b0000U, 0x93040000U, 0x93061000U, 0x93200000U,
        0x93214000U, 0x9321e000U, 0x9322f000U, 0x93298000U,
    };
    for (uint32_t index = 2U; index < kProgramHeaders; ++index) {
        uint32_t filesz = 0U;
        uint32_t memsz = zeroBytes[index];
        if (memsz == 0U) {
            const auto *file = manifestFor(index);
            assert(file != nullptr);
            filesz = file->size;
            memsz = file->mem_size;
        }
        const uint32_t at = 52U + index * 32U;
        put32(mdt, at + 0U, 1U);
        put32(mdt, at + 12U, paddrs[index - 2U]);
        put32(mdt, at + 16U, filesz);
        put32(mdt, at + 20U, memsz);
        put32(mdt, at + 24U, 0x08000004U);
        put32(mdt, at + 28U, index == 2U ? profile.align : 0x1000U);
    }
}

MemoryEvidence positiveMemory()
{
    MemoryEvidence e = {};
    e.dramBase = 0x80000000ULL;
    e.dramSize = 0x1fccc0000ULL;
    e.xnuBase = 0x17ccc0000ULL;
    e.xnuSize = 0x100000000ULL;
    e.vmFirst = e.xnuBase;
    e.vmLast = e.xnuBase + e.xnuSize;
    e.xnuUsable = e.xnuSize - 0x400000ULL;
    e.topOfKernelData = e.xnuBase + 0x20000000ULL;
    e.adtBase = e.xnuBase + 0x10000000ULL;
    e.adtSize = 0x20000ULL;
    e.bootArgsBase = e.xnuBase + 0x0ff00000ULL;
    e.bootArgsSize = 0x480ULL;
    e.videoBase = 0x9d600000ULL;
    e.videoSize = 0x02400000ULL;
    e.payloads[0] = {e.xnuBase + 0x00100000ULL, 0x04000000ULL};
    e.payloads[1] = {e.xnuBase + 0x05000000ULL, 0x00020000ULL};
    e.payloads[2] = {e.xnuBase + 0x06000000ULL, 0x00100000ULL};
    e.payloadCount = 3U;
    e.excluded[0] = {e.xnuBase + 0x07000000ULL, 0x00100000ULL};
    e.excludedSlots = kMaxTableSlots;
    e.outside[0] = {0x80000000ULL, 0x05800000ULL};
    e.outside[1] = {0x9fa00000ULL, 0x01000000ULL};
    e.outsideSlots = kMaxTableSlots;
    e.pmapPageCount = kTargetPages;
    return e;
}

void testLoadPlan()
{
    uint8_t mdt[8412];
    LoadPlan plan = {};
    syntheticMdt(mdt, kFirmware200908Profile);

    assert(compileLoadPlan(mdt, sizeof(mdt), kFirmware200908Profile, &plan) ==
           PlanError::Ok);
    assert(plan.summary.programHeaders == 30U);
    assert(plan.summary.loadableSegments == 28U);
    assert(plan.summary.fileSegments == 25U);
    assert(plan.summary.zeroSegments == 3U);
    assert(plan.summary.metadataHeaders == 2U);
    assert(plan.summary.fileBytes == 56674141ULL);
    assert(plan.summary.memBytes == 116483561ULL);
    assert(plan.summary.tailZeroBytes == 59809420ULL);
    assert(plan.summary.gapBytes == 956951ULL);
    assert(plan.summary.spanBytes == 117440512ULL);
    assert(plan.entries[0].action == PlanAction::Metadata);
    assert(plan.entries[1].action == PlanAction::Metadata);
    assert(plan.entries[2].action == PlanAction::Copy);
    assert(plan.entries[2].file != nullptr);
    assert(std::strcmp(plan.entries[2].file, "MODEM.B02") == 0);
    assert(plan.entries[15].action == PlanAction::Zero);
    assert(plan.entries[15].file == nullptr);
    assert(plan.entries[15].tailZero == 4096U);
    assert(plan.entries[17].file != nullptr);
    assert(std::strcmp(plan.entries[17].file, "MODEM.B17") == 0);
    assert(plan.entries[29].action == PlanAction::Zero);
    assert(plan.entries[29].tailZero == 14057472U);

    assert(compileLoadPlan(mdt, sizeof(mdt), kLegacy201203Profile, &plan) ==
           PlanError::Profile);
    assert(compileLoadPlan(nullptr, sizeof(mdt), kFirmware200908Profile, &plan) ==
           PlanError::Null);

    syntheticMdt(mdt, kFirmware200908Profile);
    put32(mdt, 52U + 16U, 1011U);
    assert(compileLoadPlan(mdt, sizeof(mdt), kFirmware200908Profile, &plan) ==
           PlanError::PhdrMetadata);

    syntheticMdt(mdt, kFirmware200908Profile);
    const uint32_t ph2 = 52U + 2U * 32U;
    const uint32_t ph3 = 52U + 3U * 32U;
    put32(mdt, ph3 + 28U, 0U);
    assert(compileLoadPlan(mdt, sizeof(mdt), kFirmware200908Profile, &plan) ==
           PlanError::SegmentAlign);

    syntheticMdt(mdt, kFirmware200908Profile);
    const uint32_t size2 = readLe32(mdt, ph2 + 16U);
    const uint32_t size3 = readLe32(mdt, ph3 + 16U);
    put32(mdt, ph2 + 16U, size3);
    put32(mdt, ph3 + 16U, size2);
    assert(compileLoadPlan(mdt, sizeof(mdt), kFirmware200908Profile, &plan) ==
           PlanError::ManifestMismatch);
}

void testMemoryEvidence()
{
    MemoryEvidence good = positiveMemory();
    MemorySummary summary = {};
    assert(validateMemoryEvidence(good, &summary) == PlanError::Ok);
    assert(summary.payloads == 3U);
    assert(summary.excludedNonzero == 1U);
    assert(summary.outsideNonzero == 2U);
    assert(summary.pmapValidPages == 0U);
    assert(summary.pmapPageCount == kTargetPages);

    MemoryEvidence bad = good;
    bad.excludedSlots = 0U;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::ExcludedMissing);

    bad = good;
    bad.excluded[0].base += 1ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::ExcludedMalformed);

    bad = good;
    bad.outsideSlots = 0U;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::OutsideMissing);

    bad = good;
    bad.outside[0].base += 1ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::OutsideMalformed);

    bad = good;
    bad.outside[0] = {kTargetBase, 0x1000ULL};
    assert(validateMemoryEvidence(bad, &summary) == PlanError::OutsideOverlap);

    bad = good;
    bad.outsideSlots = 1U;
    bad.outside[0] = {0x80000000ULL, 0x100000ULL};
    assert(validateMemoryEvidence(bad, &summary) == PlanError::OutsideFull);

    bad = good;
    bad.xnuBase = kTargetBase;
    bad.xnuSize = 0x08000000ULL;
    bad.vmFirst = bad.xnuBase;
    bad.vmLast = bad.xnuBase + bad.xnuSize;
    bad.topOfKernelData = bad.xnuBase + 0x04000000ULL;
    bad.adtBase = bad.xnuBase + 0x01000000ULL;
    bad.bootArgsBase = bad.xnuBase + 0x00f00000ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::XnuOverlap);

    bad = good;
    bad.vmFirst += 0x1000ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::XnuSpan);

    bad = good;
    bad.dramSize = 0x01000000ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::DramBounds);

    bad = good;
    bad.payloads[0] = {kTargetBase, 0x1000ULL};
    assert(validateMemoryEvidence(bad, &summary) == PlanError::PayloadOverlap);

    bad = good;
    bad.videoBase = kTargetBase;
    bad.videoSize = 0x1000ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::VideoOverlap);

    bad = good;
    bad.videoBase = ~uint64_t{0} - 0x10ULL;
    bad.videoSize = 0x100ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::VideoRange);

    bad = good;
    bad.adtBase = 0ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::AdtRange);

    bad = good;
    bad.bootArgsBase = 0ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::BootArgsRange);

    bad = good;
    bad.topOfKernelData = bad.xnuBase - 1ULL;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::TopKernelRange);

    bad = good;
    bad.pmapPageCount = kTargetPages - 1U;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::PmapPageCount);

    bad = good;
    bad.pmapValidPages = 1U;
    assert(validateMemoryEvidence(bad, &summary) == PlanError::PmapValidPages);

    bool foundModem = false;
    for (const BoardReservedRange &range : kBoardReserved) {
        if (rangeOverlaps(kTargetBase, kTargetBytes, range.base, range.size)) {
            assert(range.modem);
            assert(range.base == kTargetBase && range.size == kTargetBytes);
            foundModem = true;
        }
    }
    assert(foundModem);
}

} // namespace

int main()
{
    testLoadPlan();
    testMemoryEvidence();
    std::printf("PASS: MSS read-only load plan, 30 headers, manifest mapping and live-memory negatives\n");
    return 0;
}