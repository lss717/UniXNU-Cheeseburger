// SPDX-License-Identifier: MIT
// Project-authored AIR shader binaries compiled by the pinned A540 probe.
#ifndef ADRENO_A5XX_V31_PROGRAM_H
#define ADRENO_A5XX_V31_PROGRAM_H

#include <array>
#include <cstdint>

namespace adreno_a5xx_host::v31 {

inline constexpr uint32_t kProgramAlignmentBytes = 128u;
inline constexpr uint32_t kProgramInstructionGroupBytes = 128u;
inline constexpr uint32_t kVsInstrlenGroups = 1u;
inline constexpr uint32_t kFsInstrlenGroups = 1u;
inline constexpr uint32_t kVsConstlenVec4 = 0u;
inline constexpr uint32_t kFsConstlenVec4 = 0u;
inline constexpr uint32_t kVsIn0Regid = 0u;
inline constexpr uint32_t kVsIn0CompMask = 3u;
inline constexpr uint32_t kVsIn1Regid = 4u;
inline constexpr uint32_t kVsIn1CompMask = 15u;
inline constexpr uint32_t kVsPositionRegid = 0u;
inline constexpr uint32_t kVsColorRegid = 4u;
inline constexpr uint32_t kLinkedColorSlot = 32u;
inline constexpr uint32_t kLinkedColorRegid = 4u;
inline constexpr uint32_t kLinkedColorCompMask = 15u;
inline constexpr uint32_t kLinkedColorLoc = 0u;
inline constexpr uint32_t kLinkedPrePositionMaxLoc = 4u;
inline constexpr uint32_t kLinkedFinalMaxLoc = 8u;
inline constexpr uint32_t kLinkedFinalCount = 2u;
inline constexpr uint32_t kFsTotalIn = 4u;
inline constexpr uint32_t kFsOutputRegid = 2u;

inline constexpr const char *kVsBinarySha256 =
    "6cd39280f9596b305c0e80311c1b4dc73a05e210a6382c285debb22eeeec9ece";
inline constexpr const char *kFsBinarySha256 =
    "026c60df5accb7a7a02331adf1f069816608de99d49cf1ac8fc3b63b2c73b040";

inline constexpr std::array<uint32_t, 32> kVsBinaryWords = {
    0x00000000u, 0x204cc002u, 0x3f800000u, 0x204cc003u, 0x00000000u, 0x03000000u, 0x00000000u, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
};

inline constexpr std::array<uint32_t, 32> kFsBinaryWords = {
    0x00002000u, 0x47300002u, 0x00002001u, 0x47300003u, 0x00002002u, 0x47300004u, 0x00002003u, 0x47308005u,
    0x00000000u, 0x03000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
};

static_assert(kVsBinaryWords.size() == kVsInstrlenGroups * 32u);
static_assert(kFsBinaryWords.size() == kFsInstrlenGroups * 32u);

}  // namespace adreno_a5xx_host::v31

#endif
