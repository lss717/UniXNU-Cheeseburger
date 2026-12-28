// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.26: RPM handoff evidence capture/replay core.
//
// This file is deliberately passive.  It parses a same-boot observation made
// before UEFI ExitBootServices and records exactly what the UEFI memory map
// said about the RPM message-RAM aperture.  A memory-map descriptor is not an
// owner record: parsing and replay alone never set either of the two global
// handoff gates.
#pragma once

#include <stdint.h>

namespace cheeseburger_gpu_a2b26 {

constexpr uint64_t kRpmMessageRamBase = 0x00778000ull;
constexpr uint64_t kRpmMessageRamSize = 0x00007000ull;
constexpr uint32_t kObservationVersion = 1u;
constexpr uint32_t kObservationSize = 184u;
constexpr uint32_t kMaxMatches = 4u;
constexpr uint32_t kMatchOverlap = 1u << 0;
constexpr uint32_t kMatchCovers = 1u << 1;
constexpr uint32_t kMatchExact = 1u << 2;
constexpr uint32_t kMatchFlagMask =
    kMatchOverlap | kMatchCovers | kMatchExact;

// PVT1 and Lineage glink_smem_native_xprt agree on the active AP-side RPM
// message-RAM window.  XBL reserves 0x8000 in its static UEFI map, but the
// actual msgram resource ends at 0x7000 and its 256-byte TOC sits at 0x6f00.
constexpr uint32_t kRpmTocOffset = 0x6f00u;
constexpr uint32_t kRpmTocId = 0x67727430u;
constexpr uint32_t kRpmTxFifoId = 0x61703272u;
constexpr uint32_t kRpmRxFifoId = 0x72326170u;
constexpr uint32_t kRpmTxDescOffset = 0x200u;
constexpr uint32_t kRpmTxDataOffset = 0x208u;
constexpr uint32_t kRpmTxBytes = 0x6f8u;
constexpr uint32_t kRpmRxDescOffset = 0x900u;
constexpr uint32_t kRpmRxDataOffset = 0x908u;
constexpr uint32_t kRpmRxBytes = 0x6f8u;

struct RpmRingLayout {
    uint32_t tx;
    uint32_t txBytes;
    uint32_t rx;
    uint32_t rxBytes;
};

static inline bool matchesPvt1RpmRingLayout(const RpmRingLayout &layout)
{
    return layout.tx == kRpmTxDescOffset &&
           layout.txBytes == kRpmTxBytes &&
           layout.rx == kRpmRxDescOffset &&
           layout.rxBytes == kRpmRxBytes;
}

enum class ObservationStatus : uint32_t {
    Captured = 0,
    MapQueryFailed = 1,
    BufferAllocationFailed = 2,
    DescriptorStrideInvalid = 3,
};

enum class ParseResult : uint8_t {
    Ok = 0,
    Missing,
    Truncated,
    BadMagic,
    BadVersion,
    BadSize,
    BadCrc,
    BadCounts,
    BadStatus,
    BadTarget,
};

struct MemoryMapMatch {
    uint64_t base;
    uint64_t size;
    uint64_t attributes;
    uint32_t type;
    uint32_t flags;
};

struct Observation {
    ObservationStatus status;
    uint32_t capture_stage;
    uint32_t map_version;
    uint32_t descriptor_size;
    uint32_t descriptor_count;
    uint32_t match_count;
    uint32_t overflow;
    uint64_t target_base;
    uint64_t target_size;
    MemoryMapMatch matches[kMaxMatches];
};

enum class FirmwareClientState : uint8_t {
    Unknown = 0,
    ReferenceOnly,
    QuiescentByOwner,
    ActiveConflict,
    ExcludedByProtocol,
};

enum Blocker : uint32_t {
    kBlockerNone = 0u,
    kBlockerNotSameBoot = 1u << 0,
    kBlockerUefiObservationMissing = 1u << 1,
    kBlockerUefiObservationInvalid = 1u << 2,
    kBlockerUefiObservationOverflow = 1u << 3,
    kBlockerRpmRegionNotCovered = 1u << 4,
    kBlockerPredecessorReleaseAbsent = 1u << 5,
    kBlockerPredecessorQuiescenceAbsent = 1u << 6,
    kBlockerFirmwareEnumerationAbsent = 1u << 7,
    kBlockerSingleOwnerGrantAbsent = 1u << 8,
    kBlockerFirmwareClientUnresolved = 1u << 9,
    kBlockerCompetingFirmwareClient = 1u << 10,
    kBlockerSameFifoLayoutAbsent = 1u << 11,
};

struct HandoffInputs {
    bool same_boot;
    ParseResult parse_result;
    const Observation *observation;
    bool same_fifo_layout_observed;
    bool predecessor_release_observed;
    bool predecessor_quiescent_observed;
    bool firmware_enumeration_complete;
    bool single_owner_grant_observed;
    FirmwareClientState firmware_client_state;
};

struct HandoffAssessment {
    bool rpm_region_observed;
    bool exact_descriptor_observed;
    bool predecessor_handoff_proven;
    bool firmware_global_exclusion_proven;
    uint32_t blockers;
};

static inline uint16_t loadLe16(const uint8_t *p)
{
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(p[1] << 8);
}

static inline uint32_t loadLe32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline uint64_t loadLe64(const uint8_t *p)
{
    return static_cast<uint64_t>(loadLe32(p)) |
           (static_cast<uint64_t>(loadLe32(p + 4)) << 32);
}

static inline void storeLe16(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

static inline void storeLe32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

static inline void storeLe64(uint8_t *p, uint64_t v)
{
    storeLe32(p, static_cast<uint32_t>(v));
    storeLe32(p + 4, static_cast<uint32_t>(v >> 32));
}

static inline uint32_t crc32(const uint8_t *data, uint32_t length)
{
    uint32_t crc = 0xffffffffu;
    for (uint32_t i = 0u; i < length; ++i) {
        crc ^= data[i];
        for (uint32_t bit = 0u; bit < 8u; ++bit)
            crc = (crc >> 1) ^ ((0u - (crc & 1u)) & 0xedb88320u);
    }
    return crc ^ 0xffffffffu;
}

// Wire layout is explicit little-endian so the UEFI C writer and this parser
// do not share a compiler ABI or padding rules.  Total length is 184 bytes:
//   0 magic "URPM"                 4 version u16, 6 size u16
//   8 status, 12 capture_stage, 16 map_version, 20 descriptor_size
//   24 descriptor_count, 28 match_count, 32 overflow
//   36 target_base u64, 44 target_size u64
//   52 four 32-byte match records
//   180 crc32 over bytes [0, 180)
static inline uint32_t encodeObservation(const Observation &in, uint8_t *out,
                                         uint32_t capacity)
{
    if (out == nullptr || capacity < kObservationSize ||
        in.match_count > kMaxMatches || in.overflow > 1u ||
        static_cast<uint32_t>(in.status) >
            static_cast<uint32_t>(ObservationStatus::DescriptorStrideInvalid) ||
        (in.status != ObservationStatus::Captured &&
         (in.match_count != 0u || in.overflow != 0u)))
        return 0u;
    for (uint32_t i = 0u; i < kObservationSize; ++i) out[i] = 0u;
    out[0] = 'U'; out[1] = 'R'; out[2] = 'P'; out[3] = 'M';
    storeLe16(out + 4, static_cast<uint16_t>(kObservationVersion));
    storeLe16(out + 6, static_cast<uint16_t>(kObservationSize));
    storeLe32(out + 8, static_cast<uint32_t>(in.status));
    storeLe32(out + 12, in.capture_stage);
    storeLe32(out + 16, in.map_version);
    storeLe32(out + 20, in.descriptor_size);
    storeLe32(out + 24, in.descriptor_count);
    storeLe32(out + 28, in.match_count);
    storeLe32(out + 32, in.overflow);
    storeLe64(out + 36, in.target_base);
    storeLe64(out + 44, in.target_size);
    for (uint32_t i = 0u; i < in.match_count; ++i) {
        uint8_t *m = out + 52u + i * 32u;
        storeLe64(m + 0, in.matches[i].base);
        storeLe64(m + 8, in.matches[i].size);
        storeLe64(m + 16, in.matches[i].attributes);
        storeLe32(m + 24, in.matches[i].type);
        storeLe32(m + 28, in.matches[i].flags);
    }
    storeLe32(out + 180, crc32(out, 180u));
    return kObservationSize;
}

static inline ParseResult parseObservation(const uint8_t *in, uint32_t length,
                                           Observation &out)
{
    out = Observation{};
    if (in == nullptr || length == 0u) return ParseResult::Missing;
    if (length < 8u) return ParseResult::Truncated;
    if (in[0] != 'U' || in[1] != 'R' || in[2] != 'P' || in[3] != 'M')
        return ParseResult::BadMagic;
    const uint16_t version = loadLe16(in + 4);
    if (version != kObservationVersion) return ParseResult::BadVersion;
    const uint16_t size = loadLe16(in + 6);
    if (size != kObservationSize) return ParseResult::BadSize;
    if (length < kObservationSize) return ParseResult::Truncated;
    if (length != kObservationSize) return ParseResult::BadSize;
    if (crc32(in, 180u) != loadLe32(in + 180)) return ParseResult::BadCrc;

    const uint32_t status = loadLe32(in + 8);
    if (status > static_cast<uint32_t>(ObservationStatus::DescriptorStrideInvalid))
        return ParseResult::BadStatus;
    out.status = static_cast<ObservationStatus>(status);
    out.capture_stage = loadLe32(in + 12);
    out.map_version = loadLe32(in + 16);
    out.descriptor_size = loadLe32(in + 20);
    out.descriptor_count = loadLe32(in + 24);
    out.match_count = loadLe32(in + 28);
    out.overflow = loadLe32(in + 32);
    out.target_base = loadLe64(in + 36);
    out.target_size = loadLe64(in + 44);
    if (out.match_count > kMaxMatches || out.overflow > 1u)
        return ParseResult::BadCounts;
    if (out.target_base != kRpmMessageRamBase ||
        out.target_size != kRpmMessageRamSize)
        return ParseResult::BadTarget;
    if (out.status == ObservationStatus::Captured &&
        (out.descriptor_size == 0u || out.descriptor_count == 0u))
        return ParseResult::BadCounts;
    if (out.status != ObservationStatus::Captured &&
        (out.match_count != 0u || out.overflow != 0u))
        return ParseResult::BadCounts;
    for (uint32_t i = 0u; i < out.match_count; ++i) {
        const uint8_t *m = in + 52u + i * 32u;
        MemoryMapMatch &dst = out.matches[i];
        dst.base = loadLe64(m + 0);
        dst.size = loadLe64(m + 8);
        dst.attributes = loadLe64(m + 16);
        dst.type = loadLe32(m + 24);
        dst.flags = loadLe32(m + 28);
        if ((dst.flags & ~kMatchFlagMask) != 0u ||
            (dst.flags & kMatchOverlap) == 0u)
            return ParseResult::BadCounts;
    }
    return ParseResult::Ok;
}

static inline uint32_t matchFlags(uint64_t base, uint64_t size,
                                  uint64_t target_base, uint64_t target_size)
{
    if (size == 0u || base > UINT64_MAX - size) return 0u;
    const uint64_t end = base + size;
    if (target_base > UINT64_MAX - target_size) return 0u;
    const uint64_t target_end = target_base + target_size;
    if (base >= target_end || end <= target_base) return 0u;
    uint32_t flags = kMatchOverlap;
    if (base <= target_base && end >= target_end) flags |= kMatchCovers;
    if (base == target_base && size == target_size) flags |= kMatchExact;
    return flags;
}

static inline HandoffAssessment assessHandoff(const HandoffInputs &in)
{
    HandoffAssessment out = {};
    if (in.same_boot == false) out.blockers |= kBlockerNotSameBoot;
    if (in.observation == nullptr) {
        out.blockers |= kBlockerUefiObservationMissing;
    } else if (in.parse_result != ParseResult::Ok) {
        out.blockers |= kBlockerUefiObservationInvalid;
    } else if (in.observation->status == ObservationStatus::Captured) {
        if (in.observation->overflow != 0u)
            out.blockers |= kBlockerUefiObservationOverflow;
        bool covers = false;
        for (uint32_t i = 0u; i < in.observation->match_count; ++i) {
            if ((in.observation->matches[i].flags & kMatchCovers) != 0u)
                covers = true;
            if ((in.observation->matches[i].flags & kMatchExact) != 0u)
                out.exact_descriptor_observed = true;
        }
        if (covers && in.observation->overflow == 0u)
            out.rpm_region_observed = true;
        else
            out.blockers |= kBlockerRpmRegionNotCovered;
    } else {
        out.blockers |= kBlockerUefiObservationInvalid;
    }

    if (!in.same_fifo_layout_observed)
        out.blockers |= kBlockerSameFifoLayoutAbsent;
    if (!in.predecessor_release_observed)
        out.blockers |= kBlockerPredecessorReleaseAbsent;
    if (!in.predecessor_quiescent_observed)
        out.blockers |= kBlockerPredecessorQuiescenceAbsent;
    if (!in.firmware_enumeration_complete)
        out.blockers |= kBlockerFirmwareEnumerationAbsent;
    if (!in.single_owner_grant_observed)
        out.blockers |= kBlockerSingleOwnerGrantAbsent;
    if (in.firmware_client_state == FirmwareClientState::ActiveConflict)
        out.blockers |= kBlockerCompetingFirmwareClient;
    else if (in.firmware_client_state == FirmwareClientState::Unknown ||
             in.firmware_client_state == FirmwareClientState::ReferenceOnly)
        out.blockers |= kBlockerFirmwareClientUnresolved;

    out.predecessor_handoff_proven =
        in.same_boot && out.rpm_region_observed &&
        in.same_fifo_layout_observed &&
        in.predecessor_release_observed &&
        in.predecessor_quiescent_observed &&
        (out.blockers & kBlockerCompetingFirmwareClient) == 0u;
    const bool client_settled =
        in.firmware_client_state == FirmwareClientState::QuiescentByOwner ||
        in.firmware_client_state == FirmwareClientState::ExcludedByProtocol;
    out.firmware_global_exclusion_proven =
        in.same_boot && out.rpm_region_observed &&
        in.same_fifo_layout_observed &&
        in.firmware_enumeration_complete &&
        in.single_owner_grant_observed && client_settled &&
        (out.blockers & kBlockerCompetingFirmwareClient) == 0u;
    return out;
}

static inline const char *parseResultName(ParseResult result)
{
    switch (result) {
    case ParseResult::Ok: return "ok";
    case ParseResult::Missing: return "missing";
    case ParseResult::Truncated: return "truncated";
    case ParseResult::BadMagic: return "bad-magic";
    case ParseResult::BadVersion: return "bad-version";
    case ParseResult::BadSize: return "bad-size";
    case ParseResult::BadCrc: return "bad-crc";
    case ParseResult::BadCounts: return "bad-counts";
    case ParseResult::BadStatus: return "bad-status";
    case ParseResult::BadTarget: return "bad-target";
    default: return "invalid";
    }
}

static inline const char *firmwareClientStateName(FirmwareClientState state)
{
    switch (state) {
    case FirmwareClientState::Unknown: return "unknown";
    case FirmwareClientState::ReferenceOnly: return "reference-only";
    case FirmwareClientState::QuiescentByOwner: return "quiescent-by-owner";
    case FirmwareClientState::ActiveConflict: return "active-conflict";
    case FirmwareClientState::ExcludedByProtocol: return "excluded-by-protocol";
    default: return "invalid";
    }
}

static inline const char *observationStatusName(ObservationStatus status)
{
    switch (status) {
    case ObservationStatus::Captured: return "captured";
    case ObservationStatus::MapQueryFailed: return "map-query-failed";
    case ObservationStatus::BufferAllocationFailed: return "buffer-allocation-failed";
    case ObservationStatus::DescriptorStrideInvalid: return "descriptor-stride-invalid";
    default: return "invalid";
    }
}

enum class RuntimeGateDecision : uint8_t {
    Disabled = 0,
    InvalidValue,
    W1Missing,
    W1NonZero,
    ProbeConflict,
    Run,
};

struct RuntimeGateInputs {
    bool requested_present;
    uint32_t requested_value;
    bool w1_present;
    uint32_t w1_value;
    bool other_probe_present;
};

static inline RuntimeGateDecision evaluateRuntimeGate(const RuntimeGateInputs &in)
{
    if (!in.requested_present) return RuntimeGateDecision::Disabled;
    if (in.requested_value != 1u) return RuntimeGateDecision::InvalidValue;
    if (!in.w1_present) return RuntimeGateDecision::W1Missing;
    if (in.w1_value != 0u) return RuntimeGateDecision::W1NonZero;
    if (in.other_probe_present) return RuntimeGateDecision::ProbeConflict;
    return RuntimeGateDecision::Run;
}

static inline const char *runtimeGateDecisionName(RuntimeGateDecision decision)
{
    switch (decision) {
    case RuntimeGateDecision::Disabled: return "disabled";
    case RuntimeGateDecision::InvalidValue: return "invalid-value";
    case RuntimeGateDecision::W1Missing: return "w1-missing";
    case RuntimeGateDecision::W1NonZero: return "w1-nonzero";
    case RuntimeGateDecision::ProbeConflict: return "probe-conflict";
    case RuntimeGateDecision::Run: return "run";
    default: return "invalid";
    }
}

static inline const char *firstBlockerName(uint32_t blockers)
{
    if (blockers == 0u) return "none";
    if (blockers & kBlockerNotSameBoot) return "not-same-boot";
    if (blockers & kBlockerUefiObservationMissing) return "uefi-observation-missing";
    if (blockers & kBlockerUefiObservationInvalid) return "uefi-observation-invalid";
    if (blockers & kBlockerUefiObservationOverflow) return "uefi-observation-overflow";
    if (blockers & kBlockerRpmRegionNotCovered) return "rpm-region-not-covered";
    if (blockers & kBlockerSameFifoLayoutAbsent) return "same-fifo-layout-absent";
    if (blockers & kBlockerPredecessorReleaseAbsent) return "predecessor-release-absent";
    if (blockers & kBlockerPredecessorQuiescenceAbsent) return "predecessor-quiescence-absent";
    if (blockers & kBlockerFirmwareEnumerationAbsent) return "firmware-enumeration-absent";
    if (blockers & kBlockerSingleOwnerGrantAbsent) return "single-owner-grant-absent";
    if (blockers & kBlockerFirmwareClientUnresolved) return "firmware-client-unresolved";
    if (blockers & kBlockerCompetingFirmwareClient) return "competing-firmware-client";
    return "unknown";
}

}  // namespace cheeseburger_gpu_a2b26
