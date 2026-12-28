// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.3: pure PM8005 S1 SPMI v3 mapping/ownership gate and optional
// QPNP TYPE/SUBTYPE identification model.  No MMIO, IORegistry, PMIC or RPM
// operation is performed by this header; the kernel adapter supplies only
// read snapshots collected under the existing PMIC lock.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace cheeseburger_gpu_a2b3 {

// PVT1 FDT #3 /soc/qcom,spmi@800f000:
//   qcom,channel = 0, qcom,ee = 0, qcom,reserved-chan = 511
//   qcom,pm8005@5 + regulator@1400 -> PPID = (sid << 8) | (addr >> 8)
constexpr uint32_t kSpmiMaxChannels = 512U;
constexpr uint32_t kSpmiReservedApid = 0x1ffU;
constexpr uint32_t kSpmiApidMapOffset = 0x0800U;
constexpr uint32_t kSpmiOwnershipOffset = 0x0700U;
constexpr uint32_t kSpmiOwnerMask = 0x7U;
constexpr uint32_t kPm8005Sid = 5U;
constexpr uint32_t kPm8005S1Base = 0x1400U;
constexpr uint32_t kPm8005S1Ppid = 0x514U;
constexpr uint32_t kSpmiExpectedEe = 0U;
constexpr uint32_t kQpnpTypeRegister = 0x04U;
constexpr uint32_t kQpnpSubtypeRegister = 0x05U;
constexpr uint32_t kSpmiV3ObserverBase = 0x09400000ULL;
constexpr uint32_t kSpmiV3ChannelBytes = 0x1000U;
constexpr uint32_t kSpmiV3ObserverApidStride = 0x8000U;
constexpr uint32_t kSpmiV3ObserverEeStride = 0x1000U;

static_assert(((kPm8005Sid << 8U) | ((kPm8005S1Base >> 8U) & 0xffU)) ==
                  kPm8005S1Ppid,
              "PM8005 S1 PPID must match spmi-pmic-arb v2/v3 address rule");

// qcom_spmi-regulator.c and qpnp-regulator.c both define the common
// identification registers as DIG_MAJOR_REV=0x01, TYPE=0x04, SUBTYPE=0x05.
// qpnp_regulator_match() reads this small identification block during probe;
// this probe reads only TYPE/SUBTYPE and never writes either peripheral byte.
enum class QpnpType : uint8_t {
    Buck = 0x03,
    Ldo = 0x04,
    Vs = 0x05,
    Boost = 0x1b,
    Fts = 0x1c,
    BoostByp = 0x1f,
    UltLdo = 0x21,
    UltBuck = 0x22,
};

static inline const char *qpnpTypeName(uint8_t type)
{
    switch (type) {
    case static_cast<uint8_t>(QpnpType::Buck): return "buck";
    case static_cast<uint8_t>(QpnpType::Ldo): return "ldo";
    case static_cast<uint8_t>(QpnpType::Vs): return "vs";
    case static_cast<uint8_t>(QpnpType::Boost): return "boost";
    case static_cast<uint8_t>(QpnpType::Fts): return "fts";
    case static_cast<uint8_t>(QpnpType::BoostByp): return "boost-byp";
    case static_cast<uint8_t>(QpnpType::UltLdo): return "ult-ldo";
    case static_cast<uint8_t>(QpnpType::UltBuck): return "ult-buck";
    default: return "unknown";
    }
}

static inline bool spmiArbIsV3(uint32_t version)
{
    return version >= 0x30000000U && version < 0x40000000U;
}

static inline uint32_t spmiDecodePpid(uint32_t channel_map_word)
{
    return (channel_map_word >> 8U) & 0xfffU;
}

static inline uint64_t spmiV3ObserverAddress(uint32_t apid, uint32_t ee)
{
    return static_cast<uint64_t>(kSpmiV3ObserverBase) +
           static_cast<uint64_t>(apid) * kSpmiV3ObserverApidStride +
           static_cast<uint64_t>(ee) * kSpmiV3ObserverEeStride;
}

struct ApidMapRecord {
    uint32_t apid;
    uint32_t map_word;
    uint32_t owner_raw;
};

enum class MappingStatus : uint8_t {
    Ok = 0,
    ArbVersion,
    NoMapping,
    DuplicateMapping,
    ReservedApid,
    InvalidApid,
    InvalidMap,
    OwnerInvalid,
    ForeignOwner,
};

static inline const char *mappingStatusName(MappingStatus status)
{
    switch (status) {
    case MappingStatus::Ok: return "ok";
    case MappingStatus::ArbVersion: return "arb-version";
    case MappingStatus::NoMapping: return "no-mapping";
    case MappingStatus::DuplicateMapping: return "duplicate-apid";
    case MappingStatus::ReservedApid: return "reserved-apid";
    case MappingStatus::InvalidApid: return "invalid-apid";
    case MappingStatus::InvalidMap: return "invalid-map";
    case MappingStatus::OwnerInvalid: return "owner-invalid";
    case MappingStatus::ForeignOwner: return "foreign-owner";
    default: return "invalid";
    }
}

struct MappingResult {
    MappingStatus status;
    uint32_t arb_v3;
    uint32_t match_count;
    uint32_t reserved_nonzero;
    uint32_t invalid_maps;
    uint32_t matched_apid;
    uint32_t matched_map;
    uint32_t owner_raw;
    uint32_t owner;
};

static inline MappingResult analyzePm8005Mapping(const ApidMapRecord *records,
                                                  uint32_t record_count,
                                                  uint32_t arb_version)
{
    MappingResult result = {};
    result.status = MappingStatus::NoMapping;
    result.arb_v3 = spmiArbIsV3(arb_version) ? 1U : 0U;
    result.matched_apid = 0xffffffffU;
    result.owner = 0xffffffffU;
    if (!result.arb_v3) {
        result.status = MappingStatus::ArbVersion;
        return result;
    }
    if (records == nullptr || record_count == 0U) return result;

    bool invalid_apid = false;
    for (uint32_t i = 0U; i < record_count; ++i) {
        const ApidMapRecord &record = records[i];
        if (record.apid >= kSpmiMaxChannels) {
            invalid_apid = true;
            continue;
        }
        if (record.apid == kSpmiReservedApid && record.map_word != 0U) {
            result.reserved_nonzero = 1U;
            continue;
        }
        if (record.map_word == 0U) continue;
        const uint32_t ppid = spmiDecodePpid(record.map_word);
        if (ppid == 0U || ppid == 0xfffU) {
            ++result.invalid_maps;
            continue;
        }
        if (ppid != kPm8005S1Ppid) continue;
        ++result.match_count;
        if (result.match_count == 1U) {
            result.matched_apid = record.apid;
            result.matched_map = record.map_word;
            result.owner_raw = record.owner_raw;
        }
    }

    if (invalid_apid) {
        result.status = MappingStatus::InvalidApid;
        return result;
    }
    if (result.reserved_nonzero != 0U) {
        result.status = MappingStatus::ReservedApid;
        return result;
    }
    if (result.invalid_maps != 0U) {
        result.status = MappingStatus::InvalidMap;
        return result;
    }
    if (result.match_count == 0U) {
        result.status = MappingStatus::NoMapping;
        return result;
    }
    if (result.match_count > 1U) {
        result.status = MappingStatus::DuplicateMapping;
        return result;
    }
    result.owner = result.owner_raw & kSpmiOwnerMask;
    if ((result.owner_raw & ~kSpmiOwnerMask) != 0U) {
        result.status = MappingStatus::OwnerInvalid;
        return result;
    }
    if (result.owner != kSpmiExpectedEe) {
        result.status = MappingStatus::ForeignOwner;
        return result;
    }
    result.status = MappingStatus::Ok;
    return result;
}

enum class GateDecision : uint8_t {
    Disabled = 0,
    Enabled,
    ConflictW1,
    ConflictA1,
    ConflictA2A,
    ConflictA2A1,
    ConflictA2A2,
    ConflictA2A3,
    ConflictA2B,
};

struct GateInputs {
    bool requested_present;
    uint32_t requested_value;
    bool w1_present;
    uint32_t w1_value;
    bool a1_present;
    uint32_t a1_value;
    bool a2a_present;
    uint32_t a2a_value;
    bool a2a1_present;
    uint32_t a2a1_value;
    bool a2a2_present;
    uint32_t a2a2_value;
    bool a2a3_present;
    uint32_t a2a3_value;
    bool a2b_present;
    uint32_t a2b_value;
};

static inline GateDecision a2b3Gate(const GateInputs &inputs)
{
    if (!inputs.requested_present || inputs.requested_value != 1U)
        return GateDecision::Disabled;
    if (inputs.w1_present && inputs.w1_value != 0U)
        return GateDecision::ConflictW1;
    if (inputs.a1_present && inputs.a1_value == 1U)
        return GateDecision::ConflictA1;
    if (inputs.a2a_present && inputs.a2a_value == 1U)
        return GateDecision::ConflictA2A;
    if (inputs.a2a1_present && inputs.a2a1_value == 1U)
        return GateDecision::ConflictA2A1;
    if (inputs.a2a2_present && inputs.a2a2_value == 1U)
        return GateDecision::ConflictA2A2;
    if (inputs.a2a3_present && inputs.a2a3_value == 1U)
        return GateDecision::ConflictA2A3;
    if (inputs.a2b_present && inputs.a2b_value == 1U)
        return GateDecision::ConflictA2B;
    return GateDecision::Enabled;
}

static inline const char *gateDecisionReason(GateDecision gate)
{
    switch (gate) {
    case GateDecision::Disabled: return "disabled";
    case GateDecision::Enabled: return "enabled";
    case GateDecision::ConflictW1: return "w1-conflict";
    case GateDecision::ConflictA1: return "a1-conflict";
    case GateDecision::ConflictA2A: return "a2a-conflict";
    case GateDecision::ConflictA2A1: return "a2a1-conflict";
    case GateDecision::ConflictA2A2: return "a2a2-conflict";
    case GateDecision::ConflictA2A3: return "a2a3-conflict";
    case GateDecision::ConflictA2B: return "a2b-conflict";
    default: return "invalid";
    }
}

static inline const char *precheckReason(GateDecision gate, bool log_enabled,
                                         bool board_ok, uint32_t arb_version)
{
    if (gate == GateDecision::Disabled) return "disabled";
    if (gate != GateDecision::Enabled) return gateDecisionReason(gate);
    if (!log_enabled) return "log-policy";
    if (!board_ok) return "wrong-board";
    if (!spmiArbIsV3(arb_version)) return "arb-version";
    return "ok";
}

enum class ReadOutcome : uint8_t {
    NotAttempted = 0,
    Ok,
    Timeout,
    Failed,
};

static inline const char *readOutcomeName(ReadOutcome outcome)
{
    switch (outcome) {
    case ReadOutcome::NotAttempted: return "not-attempted";
    case ReadOutcome::Ok: return "ok";
    case ReadOutcome::Timeout: return "timeout";
    case ReadOutcome::Failed: return "failed";
    default: return "invalid";
    }
}

enum class IdentityStatus : uint8_t {
    NotRun = 0,
    Ok,
    TypeTimeout,
    TypeFailed,
    SubtypeTimeout,
    SubtypeFailed,
};

static inline IdentityStatus identityStatus(ReadOutcome type_read,
                                             ReadOutcome subtype_read)
{
    if (type_read == ReadOutcome::NotAttempted) return IdentityStatus::NotRun;
    if (type_read == ReadOutcome::Timeout) return IdentityStatus::TypeTimeout;
    if (type_read != ReadOutcome::Ok) return IdentityStatus::TypeFailed;
    if (subtype_read == ReadOutcome::Timeout) return IdentityStatus::SubtypeTimeout;
    if (subtype_read != ReadOutcome::Ok) return IdentityStatus::SubtypeFailed;
    return IdentityStatus::Ok;
}

static inline const char *identityStatusName(IdentityStatus status)
{
    switch (status) {
    case IdentityStatus::NotRun: return "not-run";
    case IdentityStatus::Ok: return "ok";
    case IdentityStatus::TypeTimeout: return "type-timeout";
    case IdentityStatus::TypeFailed: return "type-failed";
    case IdentityStatus::SubtypeTimeout: return "subtype-timeout";
    case IdentityStatus::SubtypeFailed: return "subtype-failed";
    default: return "invalid";
    }
}

struct IdentityObservation {
    ReadOutcome type_read;
    uint8_t type_value;
    ReadOutcome subtype_read;
    uint8_t subtype_value;
};

static inline uint32_t observerCommandWrites(const IdentityObservation &identity)
{
    uint32_t writes = 0U;
    if (identity.type_read != ReadOutcome::NotAttempted) ++writes;
    if (identity.subtype_read != ReadOutcome::NotAttempted) ++writes;
    return writes;
}

// The observer command is an MMIO write by the AP to the PMIC arbiter; it is
// not a PMIC peripheral write.  This probe has no PMIC write path at all.
static inline uint32_t pmicPeripheralWrites(const IdentityObservation &)
{
    return 0U;
}

}  // namespace cheeseburger_gpu_a2b3
