// Host regression for same-version MSS authentication profile metadata.
#include <cassert>
#include <cstdio>
#include <cstring>
#include "CheeseburgerMssAuthCore.h"

using namespace cheeseburger_mss_auth;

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

void writeHeader(uint8_t *mdt, const ProfileSpec &profile)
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

void syntheticMdt(uint8_t *mdt, const ProfileSpec &profile)
{
    writeHeader(mdt, profile);
    uint32_t sizes[32] = {};
    uint32_t mems[32] = {};
    uint32_t baseFiles = 23U + profile.b14Filesz + profile.b17Filesz;
    uint32_t baseMems = 3U + 23U + profile.b14Memsz + profile.b17Memsz;
    assert(profile.sumFilesz >= baseFiles);
    assert(profile.sumMemsz >= baseMems);
    for (uint32_t index = 2; index < 30; ++index) {
        if (index == 15U || index == 19U || index == 29U) {
            sizes[index] = 0U;
            mems[index] = 1U;
        } else if (index == 14U) {
            sizes[index] = profile.b14Filesz;
            mems[index] = profile.b14Memsz;
        } else if (index == 17U) {
            sizes[index] = profile.b17Filesz;
            mems[index] = profile.b17Memsz;
        } else {
            sizes[index] = 1U;
            mems[index] = 1U;
        }
    }
    sizes[2] += profile.sumFilesz - baseFiles;
    mems[2] += profile.sumMemsz - baseMems;

    // The two non-loadable ELF metadata headers describe B00 and B01.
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

    uint32_t cursor = profile.spanStart;
    for (uint32_t index = 2; index < 30; ++index) {
        if (index == 29U) cursor += profile.gapTotal;
        const uint32_t at = 52U + index * 32U;
        put32(mdt, at + 0U, 1U);
        put32(mdt, at + 12U, cursor);
        put32(mdt, at + 16U, sizes[index]);
        put32(mdt, at + 20U, mems[index]);
        put32(mdt, at + 24U, 0x08000004U);
        put32(mdt, at + 28U, index == 2U ? profile.align : 0x1000U);
        cursor += mems[index];
    }
    assert(cursor == profile.spanEnd);
}

void testProfilesAndPairClassification()
{
    assert(kLegacy201203Profile.tag == 201203U);
    assert(kFirmware200908Profile.tag == 200908U);
    assert(kLegacy201203Profile.mbaBytes == 230056U);
    assert(kFirmware200908Profile.mbaBytes == 230056U);
    assert(kLegacy201203Profile.mdtBytes == 8412U);
    assert(kFirmware200908Profile.mdtBytes == 8412U);
    assert(kLegacy201203Profile.sumMemsz == 116479473U);
    assert(kFirmware200908Profile.sumMemsz == 116483561U);
    assert(kFirmware200908Profile.b14Filesz == 1188U);
    assert(kFirmware200908Profile.b17Filesz == 15683641U);
    assert(kMdtStagingBase == 0x94600000U && kMdtTransferBytes == 0x3000U);

    assert(classifyPair(kLegacy201203Profile.mbaSha256.b,
                        kLegacy201203Profile.mdtSha256.b) ==
           PairStatus::Legacy201203);
    assert(classifyPair(kFirmware200908Profile.mbaSha256.b,
                        kFirmware200908Profile.mdtSha256.b) ==
           PairStatus::Firmware200908);
    assert(classifyPair(kLegacy201203Profile.mbaSha256.b,
                        kFirmware200908Profile.mdtSha256.b) == PairStatus::Mixed);
    assert(classifyPair(kFirmware200908Profile.mbaSha256.b,
                        kLegacy201203Profile.mdtSha256.b) == PairStatus::Mixed);
    uint8_t zero[32] = {};
    assert(classifyPair(zero, zero) == PairStatus::Unknown);
    assert(!digestEqual(zero, kFirmware200908Profile.mbaSha256));
}

void testMdtLayoutContract()
{
    uint8_t mdt[8412];
    LayoutSummary summary = {};
    syntheticMdt(mdt, kFirmware200908Profile);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile, &summary) ==
           LayoutError::Ok);
    assert(summary.programHeaders == 30U);
    assert(summary.loadableSegments == 28U);
    assert(summary.fileSegments == 25U);
    assert(summary.relocatableSegments == 28U);
    assert(summary.sumFilesz == 56674141U);
    assert(summary.sumMemsz == 116483561U);
    assert(summary.gapTotal == 956951U);
    assert(summary.spanStart == 0x8d000000U && summary.spanEnd == 0x94000000U);

    assert(validateMdtLayout(nullptr, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Null);
    assert(validateMdtLayout(mdt, sizeof(mdt) - 1U, kFirmware200908Profile) ==
           LayoutError::Length);

    syntheticMdt(mdt, kFirmware200908Profile);
    mdt[1] = 'X';
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::ElfHeader);

    syntheticMdt(mdt, kFirmware200908Profile);
    put16(mdt, 44, 29);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::ElfHeader);

    syntheticMdt(mdt, kFirmware200908Profile);
    put32(mdt, 52U + 16U, 1011U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Metadata);

    syntheticMdt(mdt, kFirmware200908Profile);
    put32(mdt, 52U + 32U + 12U, 0x94001000U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Metadata);

    syntheticMdt(mdt, kFirmware200908Profile);
    const uint32_t pos2 = 52U + 2U * 32U;
    put32(mdt, pos2 + 24U, 0x00000004U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Relocatable);

    syntheticMdt(mdt, kFirmware200908Profile);
    put32(mdt, pos2 + 28U, 0x1000U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Alignment);

    syntheticMdt(mdt, kFirmware200908Profile);
    const uint32_t pos3 = 52U + 3U * 32U;
    put32(mdt, pos3 + 12U, kFirmware200908Profile.spanStart);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Overlap);

    syntheticMdt(mdt, kFirmware200908Profile);
    put32(mdt, pos3 + 28U, 0U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Alignment);

    syntheticMdt(mdt, kFirmware200908Profile);
    put32(mdt, pos3 + 12U, readLe32(mdt, pos3 + 12U) + 0x800U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::Alignment);

    syntheticMdt(mdt, kFirmware200908Profile);
    const uint32_t pos14 = 52U + 14U * 32U;
    put32(mdt, pos14 + 16U, kFirmware200908Profile.b14Filesz - 8U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) ==
           LayoutError::FileShape);

    syntheticMdt(mdt, kFirmware200908Profile);
    const uint32_t pos29 = 52U + 29U * 32U;
    const uint32_t oldPaddr = readLe32(mdt, pos29 + 12U);
    put32(mdt, pos29 + 12U, oldPaddr + 4U);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) !=
           LayoutError::Ok);

    syntheticMdt(mdt, kLegacy201203Profile);
    assert(validateMdtLayout(mdt, sizeof(mdt), kLegacy201203Profile) ==
           LayoutError::Ok);
    assert(validateMdtLayout(mdt, sizeof(mdt), kFirmware200908Profile) !=
           LayoutError::Ok);
}

} // namespace

int main()
{
    testProfilesAndPairClassification();
    testMdtLayoutContract();
    std::printf("PASS: MSS auth profile metadata, mixed-pair rejection and 28-segment bounds\n");
    return 0;
}
