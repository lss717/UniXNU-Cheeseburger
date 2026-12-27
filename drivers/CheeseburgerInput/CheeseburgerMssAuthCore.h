// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure, host-testable metadata and structural checks for the Cheeseburger
// MSS authentication inputs. No firmware bytes are stored in this header.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace cheeseburger_mss_auth {

struct Digest {
    uint8_t b[32];
};

inline constexpr Digest kLegacy201203MbaSha{
    0x1e, 0xd9, 0xea, 0x23, 0xed, 0x10, 0x19, 0x57,
    0x63, 0xce, 0x55, 0x47, 0x68, 0x6d, 0x62, 0xd3,
    0x61, 0x94, 0x24, 0xe3, 0x79, 0x06, 0x78, 0x57,
    0x41, 0x41, 0x6e, 0xf0, 0x7e, 0xf0, 0xe6, 0x6e
};
inline constexpr Digest kLegacy201203MdtSha{
    0xf1, 0xc0, 0x5d, 0xbc, 0xbf, 0x98, 0x8d, 0x44,
    0x7d, 0xe3, 0x0a, 0xd7, 0xdc, 0xb6, 0x20, 0xf0,
    0x29, 0xbf, 0x13, 0xc0, 0x09, 0x40, 0xcf, 0x89,
    0x08, 0xae, 0x87, 0x01, 0x95, 0x00, 0xaa, 0xe1
};
inline constexpr Digest kLegacy201203B00Sha{
    0xe5, 0x16, 0x50, 0x00, 0x30, 0x06, 0x13, 0xd7,
    0x53, 0x55, 0xae, 0x15, 0x1f, 0x6e, 0x0a, 0x1f,
    0xfb, 0xe2, 0x77, 0xe6, 0x24, 0x13, 0xa1, 0xa2,
    0x8a, 0x95, 0x0a, 0xdf, 0xce, 0x58, 0xec, 0x4c
};
inline constexpr Digest kLegacy201203B01Sha{
    0x66, 0x62, 0x75, 0x77, 0x8f, 0x97, 0x42, 0x42,
    0x4d, 0x4a, 0xaa, 0xf2, 0x9e, 0x70, 0x0d, 0xe4,
    0xd4, 0x73, 0x9c, 0x41, 0x97, 0xc1, 0x66, 0xa1,
    0x54, 0x6e, 0x59, 0x54, 0x7a, 0x8a, 0x4f, 0x52
};
inline constexpr Digest kFirmware200908MbaSha{
    0x1a, 0xeb, 0x6a, 0xad, 0x7e, 0x5f, 0x08, 0xd4,
    0x8c, 0xe5, 0xd5, 0xfc, 0xef, 0x8e, 0xfd, 0x86,
    0x69, 0x3a, 0x8e, 0xf9, 0xf7, 0x18, 0xbc, 0x68,
    0xf2, 0x8b, 0x81, 0xc0, 0x06, 0x32, 0x53, 0x09
};
inline constexpr Digest kFirmware200908MdtSha{
    0x1f, 0x11, 0x61, 0xb5, 0x35, 0xc3, 0x69, 0x7f,
    0x87, 0x63, 0x7b, 0x21, 0xf5, 0xb4, 0xf6, 0xd5,
    0xf1, 0x61, 0x60, 0x79, 0x09, 0xda, 0xd3, 0x57,
    0xd7, 0x52, 0xee, 0xa1, 0x8c, 0xc8, 0xac, 0x68
};
inline constexpr Digest kFirmware200908B00Sha{
    0x1c, 0xf9, 0xdf, 0x57, 0xe7, 0xb0, 0xe1, 0x07,
    0xb4, 0xdc, 0xc1, 0x4c, 0x66, 0xba, 0x76, 0x52,
    0xff, 0x51, 0xa9, 0xfa, 0x67, 0xff, 0xe2, 0xc1,
    0xe6, 0x15, 0xc9, 0xae, 0x19, 0xe0, 0x69, 0x17
};
inline constexpr Digest kFirmware200908B01Sha{
    0x73, 0x08, 0xdf, 0x54, 0xfd, 0xcc, 0x8d, 0x60,
    0x9e, 0x61, 0x70, 0x05, 0x6f, 0x4d, 0x0f, 0x98,
    0x23, 0x13, 0x2b, 0xd1, 0x92, 0x7e, 0x0a, 0x53,
    0xa7, 0x17, 0x04, 0xbd, 0x35, 0x19, 0x3b, 0x83
};

struct ProfileSpec {
    uint32_t tag;
    const char *name;
    uint32_t mbaBytes;
    Digest mbaSha256;
    uint32_t mdtBytes;
    Digest mdtSha256;
    uint32_t b00Bytes;
    Digest b00Sha256;
    uint32_t b01Bytes;
    Digest b01Sha256;
    uint32_t bxxFileCount;
    uint32_t bxxTotalBytes;
    uint32_t phdrCount;
    uint32_t loadableCount;
    uint32_t fileSegmentCount;
    uint32_t zeroOnlyIndices[3];
    uint32_t sumFilesz;
    uint32_t sumMemsz;
    uint32_t sumZeroFill;
    uint32_t gapTotal;
    uint32_t spanStart;
    uint32_t spanEnd;
    uint32_t entry;
    uint32_t align;
    uint32_t b14Filesz;
    uint32_t b14Memsz;
    uint32_t b17Filesz;
    uint32_t b17Memsz;
};

inline constexpr ProfileSpec kLegacy201203Profile{
    201203u, "201203",
    230056u, kLegacy201203MbaSha,
    8412u, kLegacy201203MdtSha,
    1012u, kLegacy201203B00Sha,
    7400u, kLegacy201203B01Sha,
    27u, 56682497u,
    30u, 28u, 25u, {15u, 19u, 29u},
    56674085u, 116479473u, 59805388u, 961039u,
    0x8d000000u, 0x94000000u, 0x8d000000u, 0x00100000u,
    1196u, 1196u, 15683577u, 31150080u,
};

inline constexpr ProfileSpec kFirmware200908Profile{
    200908u, "200908",
    230056u, kFirmware200908MbaSha,
    8412u, kFirmware200908MdtSha,
    1012u, kFirmware200908B00Sha,
    7400u, kFirmware200908B01Sha,
    27u, 56682553u,
    30u, 28u, 25u, {15u, 19u, 29u},
    56674141u, 116483561u, 59809420u, 956951u,
    0x8d000000u, 0x94000000u, 0x8d000000u, 0x00100000u,
    1188u, 1188u, 15683641u, 31154176u,
};

inline constexpr uint32_t kMbaPoolBase = 0x94500000u;
inline constexpr uint32_t kMbaPoolBytes = 0x00200000u;
inline constexpr uint32_t kMbaAssignedBytes = 0x00100000u;
inline constexpr uint32_t kMdtStagingBase = 0x94600000u;
inline constexpr uint32_t kMdtTransferBytes = 0x00003000u;

enum class PairStatus : uint8_t {
    Unknown = 0,
    Legacy201203 = 1,
    Firmware200908 = 2,
    Mixed = 3,
};

enum class LayoutError : uint8_t {
    Ok = 0,
    Null,
    Length,
    ElfHeader,
    ProgramHeaderTable,
    LoadableCount,
    FileCount,
    ZeroOnly,
    Relocatable,
    SegmentBounds,
    Overlap,
    FileShape,
    Alignment,
    Summary,
    Metadata,
};

struct LayoutSummary {
    uint32_t programHeaders;
    uint32_t loadableSegments;
    uint32_t fileSegments;
    uint32_t relocatableSegments;
    uint32_t zeroOnlyMask;
    uint32_t sumFilesz;
    uint32_t sumMemsz;
    uint32_t sumZeroFill;
    uint32_t gapTotal;
    uint32_t spanStart;
    uint32_t spanEnd;
};

inline bool digestEqual(const uint8_t *value, const Digest &digest)
{
    if (value == nullptr) return false;
    uint8_t difference = 0;
    for (size_t i = 0; i < sizeof(digest.b); ++i)
        difference = static_cast<uint8_t>(difference | (value[i] ^ digest.b[i]));
    return difference == 0;
}

inline PairStatus classifyPair(const uint8_t *mbaSha256, const uint8_t *mdtSha256)
{
    const bool legacyMba = digestEqual(mbaSha256, kLegacy201203Profile.mbaSha256);
    const bool legacyMdt = digestEqual(mdtSha256, kLegacy201203Profile.mdtSha256);
    const bool currentMba = digestEqual(mbaSha256, kFirmware200908Profile.mbaSha256);
    const bool currentMdt = digestEqual(mdtSha256, kFirmware200908Profile.mdtSha256);
    if (legacyMba && legacyMdt) return PairStatus::Legacy201203;
    if (currentMba && currentMdt) return PairStatus::Firmware200908;
    if ((legacyMba || currentMba) && (legacyMdt || currentMdt))
        return PairStatus::Mixed;
    return PairStatus::Unknown;
}

inline uint16_t readLe16(const uint8_t *data, size_t offset)
{
    return static_cast<uint16_t>(static_cast<uint16_t>(data[offset]) |
        (static_cast<uint16_t>(data[offset + 1]) << 8));
}

inline uint32_t readLe32(const uint8_t *data, size_t offset)
{
    return static_cast<uint32_t>(data[offset]) |
        (static_cast<uint32_t>(data[offset + 1]) << 8) |
        (static_cast<uint32_t>(data[offset + 2]) << 16) |
        (static_cast<uint32_t>(data[offset + 3]) << 24);
}

inline LayoutError validateMdtLayout(const uint8_t *mdt, size_t length,
                                     const ProfileSpec &profile,
                                     LayoutSummary *summary = nullptr)
{
    if (mdt == nullptr) return LayoutError::Null;
    if (length != profile.mdtBytes || length < 52u) return LayoutError::Length;
    if (!(mdt[0] == 0x7fu && mdt[1] == 'E' && mdt[2] == 'L' && mdt[3] == 'F' &&
          mdt[4] == 1u && mdt[5] == 1u && mdt[6] == 1u))
        return LayoutError::ElfHeader;
    const uint32_t entry = readLe32(mdt, 24u);
    const uint32_t phoff = readLe32(mdt, 28u);
    if (readLe16(mdt, 16u) != 2u || readLe16(mdt, 18u) != 164u ||
        readLe32(mdt, 20u) != 1u || entry != profile.entry ||
        readLe16(mdt, 40u) != 52u || phoff != 52u ||
        readLe16(mdt, 42u) != 32u ||
        readLe16(mdt, 44u) != profile.phdrCount)
        return LayoutError::ElfHeader;
    if (phoff + profile.phdrCount * 32u > length)
        return LayoutError::ProgramHeaderTable;

    uint32_t loadable = 0u;
    uint32_t files = 0u;
    uint32_t relocatable = 0u;
    uint32_t zeroOnlyMask = 0u;
    uint32_t sumFilesz = 0u;
    uint32_t sumMemsz = 0u;
    uint32_t sumZeroFill = 0u;
    uint32_t gapTotal = 0u;
    uint32_t previousEnd = 0u;
    bool havePrevious = false;

    for (uint32_t index = 0u; index < profile.phdrCount; ++index) {
        const uint32_t at = phoff + index * 32u;
        const uint32_t type = readLe32(mdt, at);
        const uint32_t offset = readLe32(mdt, at + 4u);
        const uint32_t vaddr = readLe32(mdt, at + 8u);
        const uint32_t paddr = readLe32(mdt, at + 12u);
        const uint32_t filesz = readLe32(mdt, at + 16u);
        const uint32_t memsz = readLe32(mdt, at + 20u);
        const uint32_t flags = readLe32(mdt, at + 24u);
        const uint32_t align = readLe32(mdt, at + 28u);
        if (index == 0u) {
            if (type != 0u || offset != 0u || vaddr != 0u || paddr != 0u ||
                filesz != 1012u || memsz != 0u || flags != 0x07000000u ||
                align != 0u) return LayoutError::Metadata;
            continue;
        }
        if (index == 1u) {
            if (type != 0u || offset != 0x1000u || vaddr != 0x94000000u ||
                paddr != 0x94000000u || filesz != 7400u || memsz != 8192u ||
                flags != 0x02200000u || align != 0x1000u)
                return LayoutError::Metadata;
            continue;
        }
        const bool isLoadable = type == 1u &&
            (flags & 0x07000000u) != 0x02000000u && memsz != 0u;
        if (!isLoadable) continue;
        if (index != 2u + loadable) return LayoutError::LoadableCount;
        if ((flags & 0x08000000u) == 0u) return LayoutError::Relocatable;
        if (filesz > memsz) return LayoutError::FileShape;
        const uint32_t end = paddr + memsz;
        if (end < paddr || paddr < profile.spanStart || end > profile.spanEnd)
            return LayoutError::SegmentBounds;
        if (!havePrevious) {
            if (paddr != profile.spanStart) return LayoutError::SegmentBounds;
        } else {
            if (paddr < previousEnd) return LayoutError::Overlap;
            gapTotal += paddr - previousEnd;
        }
        if (index == 2u && align != profile.align) return LayoutError::Alignment;
        if (index == 14u &&
            (filesz != profile.b14Filesz || memsz != profile.b14Memsz))
            return LayoutError::FileShape;
        if (index == 17u &&
            (filesz != profile.b17Filesz || memsz != profile.b17Memsz))
            return LayoutError::FileShape;
        if (filesz == 0u) zeroOnlyMask |= (1u << index);
        else ++files;
        ++relocatable;
        if (sumFilesz > 0xffffffffu - filesz ||
            sumMemsz > 0xffffffffu - memsz)
            return LayoutError::Summary;
        sumFilesz += filesz;
        sumMemsz += memsz;
        sumZeroFill += memsz - filesz;
        previousEnd = end;
        havePrevious = true;
        ++loadable;
    }

    const uint32_t expectedZeroMask =
        (1u << profile.zeroOnlyIndices[0]) |
        (1u << profile.zeroOnlyIndices[1]) |
        (1u << profile.zeroOnlyIndices[2]);
    if (loadable != profile.loadableCount) return LayoutError::LoadableCount;
    if (files != profile.fileSegmentCount) return LayoutError::FileCount;
    if (zeroOnlyMask != expectedZeroMask) return LayoutError::ZeroOnly;
    if (relocatable != profile.loadableCount) return LayoutError::Relocatable;
    if (!havePrevious || previousEnd != profile.spanEnd)
        return LayoutError::SegmentBounds;
    if (sumFilesz != profile.sumFilesz || sumMemsz != profile.sumMemsz ||
        sumZeroFill != profile.sumZeroFill || gapTotal != profile.gapTotal)
        return LayoutError::Summary;
    if (static_cast<uint64_t>(sumFilesz) + sumZeroFill + gapTotal !=
        static_cast<uint64_t>(profile.spanEnd) - profile.spanStart)
        return LayoutError::Summary;
    if (summary != nullptr) {
        summary->programHeaders = profile.phdrCount;
        summary->loadableSegments = loadable;
        summary->fileSegments = files;
        summary->relocatableSegments = relocatable;
        summary->zeroOnlyMask = zeroOnlyMask;
        summary->sumFilesz = sumFilesz;
        summary->sumMemsz = sumMemsz;
        summary->sumZeroFill = sumZeroFill;
        summary->gapTotal = gapTotal;
        summary->spanStart = profile.spanStart;
        summary->spanEnd = profile.spanEnd;
    }
    return LayoutError::Ok;
}

} // namespace cheeseburger_mss_auth
