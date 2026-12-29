// Host regression for bounded ordinary-memory MSS load-plan rehearsal.
#include <cassert>
#include <cstdio>
#include <cstring>
#include "CheeseburgerMssRehearsalCore.h"

using namespace cheeseburger_mss_rehearsal;
using cheeseburger_mss_auth::kFirmware200908Profile;
using cheeseburger_mss_auth::kLegacy201203Profile;
using cheeseburger_mss_plan::LoadPlan;
using cheeseburger_mss_plan::PlanAction;
using cheeseburger_mss_plan::PlanError;
using cheeseburger_mss_plan::compileLoadPlan;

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
    static const uint32_t zeroBytes[cheeseburger_mss_plan::kProgramHeaders] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        4096U, 0, 0, 0, 30199808U, 0, 0, 0, 0, 0, 0, 0, 0, 0, 14057472U,
    };
    static const uint32_t paddrs[cheeseburger_mss_plan::kLoadableSegments] = {
        0x8d000000U, 0x8d003000U, 0x8d010000U, 0x8d046000U,
        0x8d092000U, 0x8d09f000U, 0x8d0c0000U, 0x8d120000U,
        0x8d38f000U, 0x8d390000U, 0x8d49c000U, 0x8e6c0000U,
        0x8e707000U, 0x8e708000U, 0x8e740000U, 0x8e7c0000U,
        0x90576000U, 0x907f8000U, 0x924c5000U, 0x92500000U,
        0x925b0000U, 0x93040000U, 0x93061000U, 0x93200000U,
        0x93214000U, 0x9321e000U, 0x9322f000U, 0x93298000U,
    };
    for (uint32_t index = 2U; index < cheeseburger_mss_plan::kProgramHeaders; ++index) {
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

void makePlan(LoadPlan *plan)
{
    uint8_t mdt[8412];
    syntheticMdt(mdt, kFirmware200908Profile);
    assert(compileLoadPlan(mdt, sizeof(mdt), kFirmware200908Profile, plan) == PlanError::Ok);
}

void makeDigest(uint32_t index, uint8_t digest[32])
{
    for (uint32_t i = 0U; i < 32U; ++i)
        digest[i] = static_cast<uint8_t>((index * 17U + i * 3U) & 0xffU);
}

void writePattern(LoadRehearsal *rehearsal, uint32_t bytes, uint8_t value)
{
    uint8_t chunk[4096];
    std::memset(chunk, value, sizeof(chunk));
    while (bytes != 0U) {
        const uint32_t take = bytes > sizeof(chunk) ? sizeof(chunk) : bytes;
        assert(rehearsal->writeSourceChunk(chunk, take) == RehearsalError::Ok);
        bytes -= take;
    }
}

void testPositiveAndBounds()
{
    LoadPlan plan = {};
    makePlan(&plan);
    uint8_t *window = new uint8_t[kAllocationBytes];
    LoadRehearsal rehearsal;

    assert(rehearsal.init(plan, nullptr, kAllocationBytes) == RehearsalError::Null);
    assert(rehearsal.init(plan, window, kAllocationBytes - 1U) == RehearsalError::WindowBounds);
    assert(rehearsal.init(plan, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.finish() == RehearsalError::Incomplete);

    for (uint32_t index = 2U; index < cheeseburger_mss_plan::kProgramHeaders; ++index) {
        assert(rehearsal.beginSegment() == RehearsalError::Ok);
        uint8_t digest[32];
        makeDigest(index, digest);
        const auto &entry = plan.entries[index];
        if (entry.action == PlanAction::Copy) {
            writePattern(&rehearsal, entry.header.filesz, static_cast<uint8_t>(index));
            assert(rehearsal.zeroTail() == RehearsalError::Ok);
            assert(rehearsal.finishCopy(digest, digest, digest) == RehearsalError::Ok);
        } else {
            assert(entry.action == PlanAction::Zero);
            assert(rehearsal.zeroTail() == RehearsalError::Ok);
            assert(rehearsal.finishZero() == RehearsalError::Ok);
        }
    }
    assert(rehearsal.finish() == RehearsalError::Ok);
    const RehearsalSummary s = rehearsal.summary();
    assert(s.segments == 28U && s.fileSegments == 25U && s.zeroSegments == 3U);
    assert(s.fileBytes == 56674141ULL && s.memBytes == 116483561ULL);
    assert(s.tailZeroBytes == 59809420ULL && s.gapBytes == 956951ULL);
    assert(s.spanBytes == 117440512ULL && s.assignedBytes == 116483561ULL);
    assert(s.complete && rehearsal.complete());
    assert(rehearsal.beginSegment() == RehearsalError::Complete);
    delete[] window;
}

void testFailures()
{
    LoadPlan plan = {};
    makePlan(&plan);
    uint8_t *window = new uint8_t[kAllocationBytes];
    LoadRehearsal rehearsal;

    // Source short and too long.
    assert(rehearsal.init(plan, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::Ok);
    assert(rehearsal.zeroTail() == RehearsalError::SourceShort);
    uint8_t chunk[9000];
    std::memset(chunk, 0x5a, sizeof(chunk));
    assert(rehearsal.writeSourceChunk(chunk, plan.entries[2].header.filesz + 1U) ==
           RehearsalError::SourceLong);

    // Tail tamper and digest mismatch.
    assert(rehearsal.init(plan, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::Ok);
    writePattern(&rehearsal, plan.entries[2].header.filesz, 0x33);
    assert(rehearsal.zeroTail() == RehearsalError::Ok);
    window[plan.entries[2].header.filesz] ^= 1U;
    uint8_t digest[32];
    makeDigest(2U, digest);
    assert(rehearsal.finishCopy(digest, digest, digest) == RehearsalError::TailZero);

    assert(rehearsal.init(plan, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::Ok);
    writePattern(&rehearsal, plan.entries[2].header.filesz, 0x44);
    assert(rehearsal.zeroTail() == RehearsalError::Ok);
    uint8_t wrong[32];
    std::memcpy(wrong, digest, sizeof(wrong));
    wrong[0] ^= 1U;
    assert(rehearsal.finishCopy(digest, digest, wrong) == RehearsalError::DigestMismatch);

    // Guard detects a bounded-window overwrite around the active segment.
    assert(rehearsal.init(plan, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::Ok);
    window[kWindowBytes] ^= 1U;
    assert(rehearsal.writeSourceChunk(chunk, 1U) == RehearsalError::GuardCorrupt);

    // Overlap and mismatched gap are rejected before any write.
    LoadPlan bad = plan;
    bad.entries[3].header.paddr = bad.entries[2].header.paddr;
    assert(rehearsal.init(bad, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::Ok);
    writePattern(&rehearsal, bad.entries[2].header.filesz, 0x55);
    assert(rehearsal.zeroTail() == RehearsalError::Ok);
    makeDigest(2U, digest);
    assert(rehearsal.finishCopy(digest, digest, digest) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::SegmentOverlap);

    bad = plan;
    bad.entries[3].header.paddr += 4U;
    assert(rehearsal.init(bad, window, kAllocationBytes) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::Ok);
    writePattern(&rehearsal, bad.entries[2].header.filesz, 0x66);
    assert(rehearsal.zeroTail() == RehearsalError::Ok);
    assert(rehearsal.finishCopy(digest, digest, digest) == RehearsalError::Ok);
    assert(rehearsal.beginSegment() == RehearsalError::GapMismatch);

    // Reaching a zero-only segment and corrupting its output is detected.
    assert(rehearsal.init(plan, window, kAllocationBytes) == RehearsalError::Ok);
    for (uint32_t index = 2U; index <= 15U; ++index) {
        assert(rehearsal.beginSegment() == RehearsalError::Ok);
        if (index == 15U) {
            assert(rehearsal.zeroTail() == RehearsalError::Ok);
            window[0] = 1U;
            assert(rehearsal.finishZero() == RehearsalError::ZeroBytes);
            break;
        }
        writePattern(&rehearsal, plan.entries[index].header.filesz,
                     static_cast<uint8_t>(index));
        assert(rehearsal.zeroTail() == RehearsalError::Ok);
        makeDigest(index, digest);
        assert(rehearsal.finishCopy(digest, digest, digest) == RehearsalError::Ok);
    }

    // Legacy profile cannot be compiled as the 200908 load plan.
    LoadPlan rejected = {};
    uint8_t currentMdt[8412];
    syntheticMdt(currentMdt, kFirmware200908Profile);
    assert(compileLoadPlan(currentMdt, sizeof(currentMdt), kLegacy201203Profile,
                           &rejected) == PlanError::Profile);
    uint8_t wrongLayout[8412];
    std::memcpy(wrongLayout, currentMdt, sizeof(wrongLayout));
    const uint32_t ph14 = 52U + 14U * 32U;
    put32(wrongLayout, ph14 + 16U, 1196U);
    put32(wrongLayout, ph14 + 20U, 1196U);
    assert(compileLoadPlan(wrongLayout, sizeof(wrongLayout), kFirmware200908Profile,
                           &rejected) == PlanError::MdtLayout);
    delete[] window;
}

} // namespace

int main()
{
    testPositiveAndBounds();
    testFailures();
    std::printf("PASS: MSS bounded rehearsal, 28 segments, 25 files, 3 zero segments, gaps/tails and error negatives\n");
    return 0;
}
