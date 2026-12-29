// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure QCPE MEM_PROT_ASSIGN request construction and MSS ownership state
// machine.  This header has no IOKit or firmware dependencies so the exact
// wire layout and every transition can be host-tested before a device run.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace cheeseburger_mss {

constexpr uint32_t kVmidHlos = 0x03u;
constexpr uint32_t kVmidMssMsa = 0x0fu;
constexpr uint32_t kPermExec = 0x01u;
constexpr uint32_t kPermWrite = 0x02u;
constexpr uint32_t kPermRead = 0x04u;
constexpr uint32_t kPermReadWrite = kPermRead | kPermWrite;
constexpr uint32_t kPermReadWriteExec = kPermRead | kPermWrite | kPermExec;

// arm64 SCM SIP call: SCM_SIP_FNID(SCM_SVC_MP, MEM_PROT_ASSIGN_ID), before
// the caller ORs in the probed SMC64 mask.
constexpr uint32_t kScmMemProtAssignFunctionBase = 0x02000c16u;
constexpr uint64_t kScmMemProtAssignArgInfo = 0x1117u;
constexpr uint32_t kScmSmc64Mask = 0x40000000u;

// QCPE arranges the seven MEM_PROT_ASSIGN arguments as four register args
// plus an extra u64 buffer pointed to by x5:
//   x2 = batch range table physical address
//   x3 = batch range table byte length
//   x4 = source VM list physical address
//   x5 = extra buffer physical address
// The extra buffer contains {source_list_bytes, destination_list_phys,
// destination_list_bytes, 0}.  Keeping the legacy page offsets below makes
// the multi-VM form byte-compatible with the already qualified single-target
// helper while allowing two sources and two destinations.
constexpr uint32_t kScmRangeOffset = 0u;
constexpr uint32_t kScmSourceOffset = 64u;
constexpr uint32_t kScmDestinationOffset = 128u;
constexpr uint32_t kScmExtraOffset = 256u;
constexpr uint32_t kScmMaxRanges = 4u;
constexpr uint32_t kScmMaxSources = 16u;
constexpr uint32_t kScmMaxDestinations = 5u;
constexpr uint32_t kScmMemProtRangeBytes = 16u;
constexpr uint32_t kScmMemProtDestinationBytes = 24u;
constexpr uint32_t kScmMemProtExtraBytes = 32u;
constexpr uint32_t kScmMemProtUsedBytes = 288u;
constexpr uint32_t kScmMemProtClearBytes = 320u;
constexpr uint64_t kScmArgumentPageAlignment = 0x1000ULL;

struct ScmMemProtRange {
    uint64_t address;
    uint64_t size;
};
static_assert(sizeof(ScmMemProtRange) == kScmMemProtRangeBytes,
              "unexpected QCPE range entry size");

struct ScmDestinationPermission {
    uint32_t vm;
    uint32_t permissions;
    uint64_t context;
    uint32_t contextSize;
    uint32_t reserved;
};
static_assert(sizeof(ScmDestinationPermission) == kScmMemProtDestinationBytes,
              "unexpected QCPE destination entry size");

static_assert(kScmRangeOffset + kScmMaxRanges * sizeof(ScmMemProtRange) <= kScmSourceOffset,
              "range table overlaps source VM list");
static_assert(kScmSourceOffset + kScmMaxSources * sizeof(uint32_t) <= kScmDestinationOffset,
              "source VM list overlaps destination list");
static_assert(kScmDestinationOffset + kScmMaxDestinations * sizeof(ScmDestinationPermission) <= kScmExtraOffset,
              "destination list overlaps extra argument buffer");
static_assert(kScmExtraOffset + kScmMemProtExtraBytes <= kScmMemProtUsedBytes,
              "extra argument buffer exceeds used page bytes");
static_assert(kScmMemProtUsedBytes <= kScmMemProtClearBytes,
              "clear length must cover every used byte");

struct ScmMemProtSpec {
    ScmMemProtRange ranges[kScmMaxRanges];
    uint32_t rangeCount;
    uint32_t sources[kScmMaxSources];
    uint32_t sourceCount;
    ScmDestinationPermission destinations[kScmMaxDestinations];
    uint32_t destinationCount;
};

struct ScmMemProtRequest {
    uint32_t functionIdBase;
    uint64_t argumentInfo;
    uint64_t registerArgs[4];
    uint32_t batchBytes;
    uint32_t sourceBytes;
    uint32_t destinationBytes;
    uint32_t usedBytes;
    uint64_t extra[4];
};

enum class ScmLayoutError : int {
    Ok = 0,
    NullArgument = -1,
    PhysicalPageNotAligned = -2,
    BufferNotAligned = -3,
    PhysicalOverflow = -4,
    InvalidRangeCount = -5,
    InvalidSourceCount = -6,
    InvalidDestinationCount = -7,
    InvalidRange = -8,
    OverlappingRanges = -9,
    DuplicateSource = -10,
    DuplicateDestination = -11,
    InvalidDestination = -12,
    InvalidSource = -13,
};

// Materialize one QCPE MEM_PROT_ASSIGN request in a caller-owned 4 KiB page.
// Only the first 320 bytes are touched; bytes 288..319 are cleared to match
// the previously qualified single-target request.
static inline ScmLayoutError layoutScmMemProtRequest(
    uint8_t *page, uint64_t pagePhys, const ScmMemProtSpec &spec,
    ScmMemProtRequest *out)
{
    if ((page == nullptr) || (out == nullptr)) return ScmLayoutError::NullArgument;
    *out = ScmMemProtRequest{};
    if ((pagePhys & (kScmArgumentPageAlignment - 1ULL)) != 0ULL) {
        return ScmLayoutError::PhysicalPageNotAligned;
    }
    if ((reinterpret_cast<uintptr_t>(page) & 7U) != 0U) {
        return ScmLayoutError::BufferNotAligned;
    }
    if ((spec.rangeCount == 0U) || (spec.rangeCount > kScmMaxRanges)) {
        return ScmLayoutError::InvalidRangeCount;
    }
    if ((spec.sourceCount == 0U) || (spec.sourceCount > kScmMaxSources)) {
        return ScmLayoutError::InvalidSourceCount;
    }
    if ((spec.destinationCount == 0U) ||
        (spec.destinationCount > kScmMaxDestinations)) {
        return ScmLayoutError::InvalidDestinationCount;
    }

    constexpr uint64_t kUint64Max = ~uint64_t{0};
    if (pagePhys > (kUint64Max - kScmMemProtClearBytes)) {
        return ScmLayoutError::PhysicalOverflow;
    }
    for (uint32_t i = 0; i < spec.rangeCount; ++i) {
        const ScmMemProtRange &range = spec.ranges[i];
        if ((range.size == 0ULL) ||
            ((range.address & (kScmArgumentPageAlignment - 1ULL)) != 0ULL) ||
            ((range.size & (kScmArgumentPageAlignment - 1ULL)) != 0ULL) ||
            (range.address > (kUint64Max - range.size))) {
            return ScmLayoutError::InvalidRange;
        }
    }
    for (uint32_t i = 0; i < spec.rangeCount; ++i) {
        const ScmMemProtRange &range = spec.ranges[i];
        for (uint32_t j = i + 1U; j < spec.rangeCount; ++j) {
            const ScmMemProtRange &other = spec.ranges[j];
            if ((range.address < (other.address + other.size)) &&
                (other.address < (range.address + range.size))) {
                return ScmLayoutError::OverlappingRanges;
            }
        }
    }
    for (uint32_t i = 0; i < spec.sourceCount; ++i) {
        if (spec.sources[i] == 0U) return ScmLayoutError::InvalidSource;
        for (uint32_t j = i + 1U; j < spec.sourceCount; ++j) {
            if (spec.sources[i] == spec.sources[j]) {
                return ScmLayoutError::DuplicateSource;
            }
        }
    }
    for (uint32_t i = 0; i < spec.destinationCount; ++i) {
        const ScmDestinationPermission &dest = spec.destinations[i];
        if ((dest.vm == 0U) || (dest.permissions == 0U) ||
            ((dest.permissions & ~kPermReadWriteExec) != 0U) ||
            (dest.context != 0ULL) || (dest.contextSize != 0U) ||
            (dest.reserved != 0U)) {
            return ScmLayoutError::InvalidDestination;
        }
        for (uint32_t j = i + 1U; j < spec.destinationCount; ++j) {
            if (dest.vm == spec.destinations[j].vm) {
                return ScmLayoutError::DuplicateDestination;
            }
        }
    }

    for (uint32_t i = 0; i < kScmMemProtClearBytes; ++i) page[i] = 0U;

    ScmMemProtRange *ranges = reinterpret_cast<ScmMemProtRange *>(page + kScmRangeOffset);
    for (uint32_t i = 0; i < spec.rangeCount; ++i) ranges[i] = spec.ranges[i];
    uint32_t *sources = reinterpret_cast<uint32_t *>(page + kScmSourceOffset);
    for (uint32_t i = 0; i < spec.sourceCount; ++i) sources[i] = spec.sources[i];
    ScmDestinationPermission *destinations = reinterpret_cast<ScmDestinationPermission *>(
        page + kScmDestinationOffset);
    for (uint32_t i = 0; i < spec.destinationCount; ++i) destinations[i] = spec.destinations[i];

    const uint32_t batchBytes = spec.rangeCount * kScmMemProtRangeBytes;
    const uint32_t sourceBytes = spec.sourceCount * static_cast<uint32_t>(sizeof(uint32_t));
    const uint32_t destinationBytes =
        spec.destinationCount * kScmMemProtDestinationBytes;
    const uint64_t sourcePhys = pagePhys + kScmSourceOffset;
    const uint64_t destinationPhys = pagePhys + kScmDestinationOffset;
    const uint64_t extraPhys = pagePhys + kScmExtraOffset;
    uint64_t *extra = reinterpret_cast<uint64_t *>(page + kScmExtraOffset);
    extra[0] = sourceBytes;
    extra[1] = destinationPhys;
    extra[2] = destinationBytes;
    extra[3] = 0ULL;

    out->functionIdBase = kScmMemProtAssignFunctionBase;
    out->argumentInfo = kScmMemProtAssignArgInfo;
    out->registerArgs[0] = pagePhys + kScmRangeOffset;
    out->registerArgs[1] = batchBytes;
    out->registerArgs[2] = sourcePhys;
    out->registerArgs[3] = extraPhys;
    out->batchBytes = batchBytes;
    out->sourceBytes = sourceBytes;
    out->destinationBytes = destinationBytes;
    out->usedBytes = kScmMemProtUsedBytes;
    for (uint32_t i = 0; i < 4U; ++i) out->extra[i] = extra[i];
    return ScmLayoutError::Ok;
}

static inline uint32_t scmMemProtFunctionId(const ScmMemProtRequest &request,
                                            bool smc64)
{
    return request.functionIdBase | (smc64 ? kScmSmc64Mask : 0U);
}

enum class ScmFlowAction : uint8_t {
    None = 0,
    AssignHlosToMss,
    ShareHlosAndMss,
    HandoffSharedToMss,
    ReturnSharedToHlos,
    ReturnMssToHlos,
};

static inline void clearScmMemProtSpec(ScmMemProtSpec *spec)
{
    if (spec != nullptr) *spec = ScmMemProtSpec{};
}

static inline bool scmSpecForAction(ScmFlowAction action, ScmMemProtRange range,
                                    ScmMemProtSpec *out)
{
    if (out == nullptr) return false;
    clearScmMemProtSpec(out);
    out->ranges[0] = range;
    out->rangeCount = 1U;
    switch (action) {
    case ScmFlowAction::AssignHlosToMss:
        out->sources[0] = kVmidHlos;
        out->sourceCount = 1U;
        out->destinations[0] = {kVmidMssMsa, kPermReadWrite, 0ULL, 0U, 0U};
        out->destinationCount = 1U;
        return true;
    case ScmFlowAction::ShareHlosAndMss:
        out->sources[0] = kVmidHlos;
        out->sourceCount = 1U;
        out->destinations[0] = {kVmidHlos, kPermReadWrite, 0ULL, 0U, 0U};
        out->destinations[1] = {kVmidMssMsa, kPermReadWrite, 0ULL, 0U, 0U};
        out->destinationCount = 2U;
        return true;
    case ScmFlowAction::HandoffSharedToMss:
        out->sources[0] = kVmidHlos;
        out->sources[1] = kVmidMssMsa;
        out->sourceCount = 2U;
        out->destinations[0] = {kVmidMssMsa, kPermReadWrite, 0ULL, 0U, 0U};
        out->destinationCount = 1U;
        return true;
    case ScmFlowAction::ReturnSharedToHlos:
        out->sources[0] = kVmidHlos;
        out->sources[1] = kVmidMssMsa;
        out->sourceCount = 2U;
        out->destinations[0] = {kVmidHlos, kPermReadWriteExec, 0ULL, 0U, 0U};
        out->destinationCount = 1U;
        return true;
    case ScmFlowAction::ReturnMssToHlos:
        out->sources[0] = kVmidMssMsa;
        out->sourceCount = 1U;
        out->destinations[0] = {kVmidHlos, kPermReadWriteExec, 0ULL, 0U, 0U};
        out->destinationCount = 1U;
        return true;
    case ScmFlowAction::None:
    default:
        clearScmMemProtSpec(out);
        return false;
    }
}

enum class ScmCallResult : uint8_t {
    Success = 0,
    Failure = 1,
    Unknown = 2,
};

enum class ScmOwnership : uint8_t {
    HlosOnly = 0,
    SharedHlosMss = 1,
    MssOnly = 2,
    Unknown = 3,
};

struct MssBufferOwnership {
    ScmOwnership modem;
    ScmOwnership mba;
    ScmOwnership mdt;
};

constexpr uint32_t kOwnershipComponentModem = 1U << 0;
constexpr uint32_t kOwnershipComponentMba = 1U << 1;
constexpr uint32_t kOwnershipComponentMdt = 1U << 2;
constexpr uint32_t kOwnershipComponentAll =
    kOwnershipComponentModem | kOwnershipComponentMba | kOwnershipComponentMdt;

constexpr uint32_t kOwnershipSourceBootHandoff = 1U << 0;
constexpr uint32_t kOwnershipSourceScmQuery = 1U << 1;
constexpr uint32_t kOwnershipSourceRuntimeScm = 1U << 2;
constexpr uint32_t kOwnershipSourceVendorTrace = 1U << 3;
constexpr uint32_t kOwnershipSourceKnownMask =
    kOwnershipSourceBootHandoff | kOwnershipSourceScmQuery |
    kOwnershipSourceRuntimeScm | kOwnershipSourceVendorTrace;

// All ownership decisions share this one explicit evidence gate.  A caller
// cannot turn address validity, DRAM membership, a reservation node, pmap
// absence or a previous boot into ownership evidence.
struct OwnershipEvidence {
    ScmMemProtRange modem;
    ScmMemProtRange mba;
    ScmMemProtRange mdt;
    MssBufferOwnership owners;
    uint32_t coveredComponents;
    uint32_t sources;
    uint32_t conflictCount;
    uint64_t bootSessionId;
    uint64_t observedTick;
    uint64_t maxAgeTicks;
};

enum class OwnershipEvidenceError : uint8_t {
    Ok = 0,
    InvalidRange,
    RangeMismatch,
    MissingSource,
    PartialCoverage,
    Conflict,
    DifferentBoot,
    Stale,
    OwnershipMismatch,
};

static inline const char *ownershipEvidenceErrorName(OwnershipEvidenceError error)
{
    switch (error) {
    case OwnershipEvidenceError::Ok: return "ok";
    case OwnershipEvidenceError::InvalidRange: return "invalid-range";
    case OwnershipEvidenceError::RangeMismatch: return "range-mismatch";
    case OwnershipEvidenceError::MissingSource: return "missing-source";
    case OwnershipEvidenceError::PartialCoverage: return "partial-coverage";
    case OwnershipEvidenceError::Conflict: return "ownership-conflict";
    case OwnershipEvidenceError::DifferentBoot: return "different-boot";
    case OwnershipEvidenceError::Stale: return "stale-evidence";
    case OwnershipEvidenceError::OwnershipMismatch: return "ownership-mismatch";
    default: return "unknown";
    }
}

static inline bool scmRangeIs(ScmMemProtRange actual, ScmMemProtRange expected)
{
    return actual.address == expected.address && actual.size == expected.size;
}

static inline bool scmRangesOverlap(ScmMemProtRange a, ScmMemProtRange b);
static inline bool scmRangeIsValid(ScmMemProtRange range);

static inline OwnershipEvidenceError validateOwnershipEvidence(
    const OwnershipEvidence &evidence,
    ScmMemProtRange expectedModem, ScmMemProtRange expectedMba,
    ScmMemProtRange expectedMdt, uint32_t requiredComponents,
    MssBufferOwnership expectedOwners, uint64_t nowTick,
    uint64_t expectedBootSessionId)
{
    if (requiredComponents == 0U ||
        (requiredComponents & ~kOwnershipComponentAll) != 0U)
        return OwnershipEvidenceError::InvalidRange;

    if ((requiredComponents & kOwnershipComponentModem) != 0U) {
        if (!scmRangeIsValid(expectedModem)) return OwnershipEvidenceError::InvalidRange;
        if (!scmRangeIs(evidence.modem, expectedModem))
            return OwnershipEvidenceError::RangeMismatch;
    }
    if ((requiredComponents & kOwnershipComponentMba) != 0U) {
        if (!scmRangeIsValid(expectedMba)) return OwnershipEvidenceError::InvalidRange;
        if (!scmRangeIs(evidence.mba, expectedMba))
            return OwnershipEvidenceError::RangeMismatch;
    }
    if ((requiredComponents & kOwnershipComponentMdt) != 0U) {
        if (!scmRangeIsValid(expectedMdt)) return OwnershipEvidenceError::InvalidRange;
        if (!scmRangeIs(evidence.mdt, expectedMdt))
            return OwnershipEvidenceError::RangeMismatch;
    }

    if ((requiredComponents & kOwnershipComponentModem) != 0U &&
        (requiredComponents & kOwnershipComponentMba) != 0U &&
        scmRangesOverlap(expectedModem, expectedMba))
        return OwnershipEvidenceError::InvalidRange;
    if ((requiredComponents & kOwnershipComponentModem) != 0U &&
        (requiredComponents & kOwnershipComponentMdt) != 0U &&
        scmRangesOverlap(expectedModem, expectedMdt))
        return OwnershipEvidenceError::InvalidRange;
    if ((requiredComponents & kOwnershipComponentMba) != 0U &&
        (requiredComponents & kOwnershipComponentMdt) != 0U &&
        scmRangesOverlap(expectedMba, expectedMdt))
        return OwnershipEvidenceError::InvalidRange;

    if ((evidence.sources & kOwnershipSourceKnownMask) == 0U)
        return OwnershipEvidenceError::MissingSource;
    if ((evidence.coveredComponents & requiredComponents) != requiredComponents)
        return OwnershipEvidenceError::PartialCoverage;
    if (evidence.conflictCount != 0U)
        return OwnershipEvidenceError::Conflict;
    if (evidence.bootSessionId == 0ULL ||
        evidence.bootSessionId != expectedBootSessionId)
        return OwnershipEvidenceError::DifferentBoot;
    if (evidence.maxAgeTicks == 0ULL || nowTick < evidence.observedTick ||
        nowTick - evidence.observedTick > evidence.maxAgeTicks)
        return OwnershipEvidenceError::Stale;

    if ((requiredComponents & kOwnershipComponentModem) != 0U &&
        evidence.owners.modem != expectedOwners.modem)
        return OwnershipEvidenceError::OwnershipMismatch;
    if ((requiredComponents & kOwnershipComponentMba) != 0U &&
        evidence.owners.mba != expectedOwners.mba)
        return OwnershipEvidenceError::OwnershipMismatch;
    if ((requiredComponents & kOwnershipComponentMdt) != 0U &&
        evidence.owners.mdt != expectedOwners.mdt)
        return OwnershipEvidenceError::OwnershipMismatch;
    return OwnershipEvidenceError::Ok;
}

struct ScmActionRequest {
    ScmFlowAction action;
    ScmMemProtRange range;
};

enum class MssLoadPhase : uint8_t {
    Invalid = 0,
    SharePending,
    SharedAwaitSegments,
    SharedRollbackPending,
    MssHandoffPending,
    AwaitAuth,
    MbaReturnPending,
    ModemReturnPending,
    CompleteMssOwned,
    CompleteRolledBack,
    CompleteAuthFailedReturned,
    ShareFailed,
    Isolated,
};

static inline bool scmRangesOverlap(ScmMemProtRange a, ScmMemProtRange b)
{
    return (a.address < (b.address + b.size)) &&
           (b.address < (a.address + a.size));
}

static inline bool scmRangeIsValid(ScmMemProtRange range)
{
    constexpr uint64_t kUint64Max = ~uint64_t{0};
    return (range.size != 0ULL) &&
           ((range.address & (kScmArgumentPageAlignment - 1ULL)) == 0ULL) &&
           ((range.size & (kScmArgumentPageAlignment - 1ULL)) == 0ULL) &&
           (range.address <= (kUint64Max - range.size));
}

// Full vendor ordering after AL's MDT authentication.  The caller performs
// the SCM call described by nextAction() and reports its observed result.
// The machine never retries an action and stops issuing actions immediately
// after an ambiguous or failed ownership transfer.  Initial ownership comes
// only from complete, fresh, same-boot evidence; ranges alone never imply it.
constexpr ScmMemProtRange kMssModemWindow = {0x8d000000ULL, 0x07000000ULL};
constexpr ScmMemProtRange kMssMbaWindow = {0x94500000ULL, 0x00100000ULL};
constexpr ScmMemProtRange kMssMdtWindow = {0x94600000ULL, 0x00003000ULL};

class MssLoadFlow {
public:
    MssLoadFlow() = default;

    bool init(const OwnershipEvidence &evidence, uint64_t nowTick,
              uint64_t expectedBootSessionId)
    {
        phase_ = MssLoadPhase::Invalid;
        owners_ = {ScmOwnership::Unknown, ScmOwnership::Unknown,
                   ScmOwnership::Unknown};
        evidenceError_ = OwnershipEvidenceError::Ok;
        const MssBufferOwnership baseline = {
            ScmOwnership::HlosOnly, ScmOwnership::MssOnly,
            ScmOwnership::HlosOnly};
        evidenceError_ = validateOwnershipEvidence(
            evidence, kMssModemWindow, kMssMbaWindow, kMssMdtWindow,
            kOwnershipComponentAll, baseline, nowTick, expectedBootSessionId);
        if (evidenceError_ != OwnershipEvidenceError::Ok) return false;
        modem_ = kMssModemWindow;
        mba_ = kMssMbaWindow;
        mdt_ = kMssMdtWindow;
        owners_ = baseline;
        authSucceeded_ = false;
        phase_ = MssLoadPhase::SharePending;
        return true;
    }

    MssLoadPhase phase() const { return phase_; }
    OwnershipEvidenceError evidenceError() const { return evidenceError_; }
    const MssBufferOwnership &ownership() const { return owners_; }
    ScmMemProtRange modemRange() const { return modem_; }
    ScmMemProtRange mbaRange() const { return mba_; }
    ScmMemProtRange mdtRange() const { return mdt_; }

    ScmActionRequest nextAction() const
    {
        switch (phase_) {
        case MssLoadPhase::SharePending:
            return {ScmFlowAction::ShareHlosAndMss, modem_};
        case MssLoadPhase::SharedRollbackPending:
            return {ScmFlowAction::ReturnSharedToHlos, modem_};
        case MssLoadPhase::MssHandoffPending:
            return {ScmFlowAction::HandoffSharedToMss, modem_};
        case MssLoadPhase::MbaReturnPending:
            return {ScmFlowAction::ReturnMssToHlos, mba_};
        case MssLoadPhase::ModemReturnPending:
            return {ScmFlowAction::ReturnMssToHlos, modem_};
        default:
            return {ScmFlowAction::None, {0ULL, 0ULL}};
        }
    }

    bool buildNextSpec(ScmMemProtSpec *out) const
    {
        const ScmActionRequest request = nextAction();
        if (request.action == ScmFlowAction::None) {
            clearScmMemProtSpec(out);
            return false;
        }
        return scmSpecForAction(request.action, request.range, out);
    }

    bool onShareResult(ScmCallResult result)
    {
        if (phase_ != MssLoadPhase::SharePending) return false;
        if (result == ScmCallResult::Success) {
            owners_.modem = ScmOwnership::SharedHlosMss;
            phase_ = MssLoadPhase::SharedAwaitSegments;
        } else if (result == ScmCallResult::Failure) {
            phase_ = MssLoadPhase::ShareFailed;
        } else {
            owners_.modem = ScmOwnership::Unknown;
            phase_ = MssLoadPhase::Isolated;
        }
        return true;
    }

    bool onSegmentsResult(bool loaded)
    {
        if (phase_ != MssLoadPhase::SharedAwaitSegments) return false;
        phase_ = loaded ? MssLoadPhase::MssHandoffPending
                        : MssLoadPhase::SharedRollbackPending;
        return true;
    }

    bool onSharedRollbackResult(ScmCallResult result)
    {
        if (phase_ != MssLoadPhase::SharedRollbackPending) return false;
        if (result == ScmCallResult::Success) {
            owners_.modem = ScmOwnership::HlosOnly;
            phase_ = MssLoadPhase::CompleteRolledBack;
        } else {
            owners_.modem = ScmOwnership::Unknown;
            phase_ = MssLoadPhase::Isolated;
        }
        return true;
    }

    bool onMssHandoffResult(ScmCallResult result)
    {
        if (phase_ != MssLoadPhase::MssHandoffPending) return false;
        if (result == ScmCallResult::Success) {
            owners_.modem = ScmOwnership::MssOnly;
            phase_ = MssLoadPhase::AwaitAuth;
        } else {
            owners_.modem = ScmOwnership::Unknown;
            phase_ = MssLoadPhase::Isolated;
        }
        return true;
    }

    bool onAuthStatus(int32_t status)
    {
        if (phase_ != MssLoadPhase::AwaitAuth) return false;
        if (status == 4) {
            authSucceeded_ = true;
            phase_ = MssLoadPhase::MbaReturnPending;
        } else if (status < 0) {
            authSucceeded_ = false;
            phase_ = MssLoadPhase::MbaReturnPending;
        }
        return true;
    }

    bool onAuthTimeout()
    {
        if (phase_ != MssLoadPhase::AwaitAuth) return false;
        authSucceeded_ = false;
        phase_ = MssLoadPhase::MbaReturnPending;
        return true;
    }

    bool onAuthAmbiguous()
    {
        if (phase_ != MssLoadPhase::AwaitAuth) return false;
        phase_ = MssLoadPhase::Isolated;
        return true;
    }

    bool onMbaReturnResult(ScmCallResult result)
    {
        if (phase_ != MssLoadPhase::MbaReturnPending) return false;
        if (result != ScmCallResult::Success) {
            owners_.mba = ScmOwnership::Unknown;
            phase_ = MssLoadPhase::Isolated;
            return true;
        }
        owners_.mba = ScmOwnership::HlosOnly;
        if (authSucceeded_) {
            phase_ = MssLoadPhase::CompleteMssOwned;
        } else {
            phase_ = MssLoadPhase::ModemReturnPending;
        }
        return true;
    }

    bool onModemReturnResult(ScmCallResult result)
    {
        if (phase_ != MssLoadPhase::ModemReturnPending) return false;
        if (result == ScmCallResult::Success) {
            owners_.modem = ScmOwnership::HlosOnly;
            phase_ = MssLoadPhase::CompleteAuthFailedReturned;
        } else {
            owners_.modem = ScmOwnership::Unknown;
            phase_ = MssLoadPhase::Isolated;
        }
        return true;
    }

private:
    ScmMemProtRange modem_ = {0ULL, 0ULL};
    ScmMemProtRange mba_ = {0ULL, 0ULL};
    ScmMemProtRange mdt_ = {0ULL, 0ULL};
    MssBufferOwnership owners_ = {
        ScmOwnership::Unknown, ScmOwnership::Unknown, ScmOwnership::Unknown};
    MssLoadPhase phase_ = MssLoadPhase::Invalid;
    OwnershipEvidenceError evidenceError_ = OwnershipEvidenceError::Ok;
    bool authSucceeded_ = false;
};

enum class ShareReclaimPhase : uint8_t {
    Invalid = 0,
    SharePending,
    SharedReturnPending,
    Complete,
    ShareFailed,
    Isolated,
};

// Independent AN diagnostic shape: share HLOS->{HLOS,MSS_MSA} once and then
// return the shared range {HLOS,MSS_MSA}->HLOS RWX.  No segment bytes, MBA
// register writes or load commands are involved.
class ShareReclaimFlow {
public:
    ShareReclaimFlow() = default;

    // Share and return use the same explicit evidence gate as MssLoadFlow.
    // Address validity, DRAM membership, XNU-window exclusion and a reserved
    // memory node are not ownership evidence.
    bool init(const OwnershipEvidence &evidence, ScmMemProtRange modem,
              uint64_t nowTick, uint64_t expectedBootSessionId)
    {
        phase_ = ShareReclaimPhase::Invalid;
        owner_ = ScmOwnership::Unknown;
        evidenceError_ = OwnershipEvidenceError::Ok;
        const MssBufferOwnership expected = {
            ScmOwnership::HlosOnly, ScmOwnership::Unknown,
            ScmOwnership::Unknown};
        evidenceError_ = validateOwnershipEvidence(
            evidence, modem, {0ULL, 0ULL}, {0ULL, 0ULL},
            kOwnershipComponentModem, expected, nowTick,
            expectedBootSessionId);
        if (evidenceError_ != OwnershipEvidenceError::Ok) return false;
        modem_ = modem;
        owner_ = ScmOwnership::HlosOnly;
        phase_ = ShareReclaimPhase::SharePending;
        return true;
    }

    ShareReclaimPhase phase() const { return phase_; }
    OwnershipEvidenceError evidenceError() const { return evidenceError_; }
    ScmOwnership ownership() const { return owner_; }
    ScmMemProtRange modemRange() const { return modem_; }

    ScmActionRequest nextAction() const
    {
        if (phase_ == ShareReclaimPhase::SharePending) {
            return {ScmFlowAction::ShareHlosAndMss, modem_};
        }
        if (phase_ == ShareReclaimPhase::SharedReturnPending) {
            return {ScmFlowAction::ReturnSharedToHlos, modem_};
        }
        return {ScmFlowAction::None, {0ULL, 0ULL}};
    }

    bool buildNextSpec(ScmMemProtSpec *out) const
    {
        const ScmActionRequest request = nextAction();
        if (request.action == ScmFlowAction::None) {
            clearScmMemProtSpec(out);
            return false;
        }
        return scmSpecForAction(request.action, request.range, out);
    }

    bool onShareResult(ScmCallResult result)
    {
        if (phase_ != ShareReclaimPhase::SharePending) return false;
        if (result == ScmCallResult::Success) {
            owner_ = ScmOwnership::SharedHlosMss;
            phase_ = ShareReclaimPhase::SharedReturnPending;
        } else if (result == ScmCallResult::Failure) {
            phase_ = ShareReclaimPhase::ShareFailed;
        } else {
            owner_ = ScmOwnership::Unknown;
            phase_ = ShareReclaimPhase::Isolated;
        }
        return true;
    }

    bool onReturnResult(ScmCallResult result)
    {
        if (phase_ != ShareReclaimPhase::SharedReturnPending) return false;
        if (result == ScmCallResult::Success) {
            owner_ = ScmOwnership::HlosOnly;
            phase_ = ShareReclaimPhase::Complete;
        } else {
            owner_ = ScmOwnership::Unknown;
            phase_ = ShareReclaimPhase::Isolated;
        }
        return true;
    }

private:
    ScmMemProtRange modem_ = {0ULL, 0ULL};
    ScmOwnership owner_ = ScmOwnership::Unknown;
    OwnershipEvidenceError evidenceError_ = OwnershipEvidenceError::Ok;
    ShareReclaimPhase phase_ = ShareReclaimPhase::Invalid;
};

}  // namespace cheeseburger_mss