// Host regression for the Cheeseburger MSS SCM request builder and ownership
// state machine.  Every scenario uses a deterministic mock result; no device
// or secure-world call is made.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>
#include "CheeseburgerMssLoadCore.h"

using namespace cheeseburger_mss;

namespace {

constexpr uint64_t kArgsPhys = 0x180c37000ULL;
constexpr ScmMemProtRange kModem = {0x8d000000ULL, 0x07000000ULL};
constexpr ScmMemProtRange kMba = {0x94500000ULL, 0x00100000ULL};
constexpr ScmMemProtRange kMdt = {0x94600000ULL, 0x00003000ULL};
constexpr uint64_t kNowTick = 10000ULL;
constexpr uint64_t kBootSession = 0x16149951ULL;

OwnershipEvidence validEvidence()
{
    OwnershipEvidence evidence = {};
    evidence.modem = kModem;
    evidence.mba = kMba;
    evidence.mdt = kMdt;
    evidence.owners = {ScmOwnership::HlosOnly, ScmOwnership::MssOnly,
                       ScmOwnership::HlosOnly};
    evidence.coveredComponents = kOwnershipComponentAll;
    evidence.sources = kOwnershipSourceBootHandoff | kOwnershipSourceScmQuery;
    evidence.conflictCount = 0U;
    evidence.bootSessionId = kBootSession;
    evidence.observedTick = kNowTick - 10ULL;
    evidence.maxAgeTicks = 100ULL;
    return evidence;
}

OwnershipEvidence shareEvidence()
{
    OwnershipEvidence evidence = validEvidence();
    evidence.owners = {ScmOwnership::HlosOnly, ScmOwnership::Unknown,
                       ScmOwnership::Unknown};
    evidence.coveredComponents = kOwnershipComponentModem;
    return evidence;
}

template <typename T>
T readAt(const uint8_t *page, size_t offset)
{
    T value;
    std::memcpy(&value, page + offset, sizeof(value));
    return value;
}

bool sameRange(ScmMemProtRange actual, ScmMemProtRange expected)
{
    return (actual.address == expected.address) && (actual.size == expected.size);
}

void expectAction(const ScmActionRequest &actual, ScmFlowAction action,
                  ScmMemProtRange range)
{
    assert(actual.action == action);
    assert(sameRange(actual.range, range));
}

void expectNoAction(const ScmActionRequest &actual)
{
    assert(actual.action == ScmFlowAction::None);
    assert(actual.range.address == 0ULL && actual.range.size == 0ULL);
}

void verifyProfile(ScmFlowAction action, ScmMemProtRange range,
                   uint32_t sourceCount, uint32_t source0, uint32_t source1,
                   uint32_t destinationCount,
                   uint32_t destinationVm0, uint32_t destinationPerm0,
                   uint32_t destinationVm1, uint32_t destinationPerm1)
{
    alignas(4096) uint8_t page[4096];
    std::memset(page, 0xa5, sizeof(page));
    ScmMemProtSpec spec = {};
    ScmMemProtRequest request = {};
    assert(scmSpecForAction(action, range, &spec));
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::Ok);

    assert(request.functionIdBase == kScmMemProtAssignFunctionBase);
    assert(request.argumentInfo == kScmMemProtAssignArgInfo);
    assert(request.batchBytes == 16U);
    assert(request.sourceBytes == sourceCount * 4U);
    assert(request.destinationBytes == destinationCount * 24U);
    assert(request.usedBytes == 288U);
    assert(request.registerArgs[0] == kArgsPhys + kScmRangeOffset);
    assert(request.registerArgs[1] == 16U);
    assert(request.registerArgs[2] == kArgsPhys + kScmSourceOffset);
    assert(request.registerArgs[3] == kArgsPhys + kScmExtraOffset);
    assert(scmMemProtFunctionId(request, false) == 0x02000c16U);
    assert(scmMemProtFunctionId(request, true) == 0x42000c16U);

    const ScmMemProtRange rangeEntry =
        readAt<ScmMemProtRange>(page, kScmRangeOffset);
    assert(rangeEntry.address == range.address && rangeEntry.size == range.size);
    assert(readAt<uint32_t>(page, kScmSourceOffset) == source0);
    if (sourceCount == 2U) {
        assert(readAt<uint32_t>(page, kScmSourceOffset + 4U) == source1);
    }
    const ScmDestinationPermission destination0 =
        readAt<ScmDestinationPermission>(page, kScmDestinationOffset);
    assert(destination0.vm == destinationVm0);
    assert(destination0.permissions == destinationPerm0);
    assert(destination0.context == 0ULL);
    assert(destination0.contextSize == 0U);
    assert(destination0.reserved == 0U);
    if (destinationCount == 2U) {
        const ScmDestinationPermission destination1 = readAt<ScmDestinationPermission>(
            page, kScmDestinationOffset + kScmMemProtDestinationBytes);
        assert(destination1.vm == destinationVm1);
        assert(destination1.permissions == destinationPerm1);
        assert(destination1.context == 0ULL);
        assert(destination1.contextSize == 0U);
        assert(destination1.reserved == 0U);
    }

    assert(readAt<uint64_t>(page, kScmExtraOffset) == sourceCount * 4U);
    assert(readAt<uint64_t>(page, kScmExtraOffset + 8U) ==
           kArgsPhys + kScmDestinationOffset);
    assert(readAt<uint64_t>(page, kScmExtraOffset + 16U) ==
           destinationCount * 24U);
    assert(readAt<uint64_t>(page, kScmExtraOffset + 24U) == 0ULL);
    for (uint32_t i = 0; i < 4U; ++i) {
        assert(request.extra[i] == readAt<uint64_t>(page, kScmExtraOffset + i * 8U));
    }
    for (uint32_t i = kScmMemProtUsedBytes; i < kScmMemProtClearBytes; ++i) {
        assert(page[i] == 0U);
    }
}

void testLayoutProfiles()
{
    verifyProfile(ScmFlowAction::AssignHlosToMss, kMdt,
                  1U, kVmidHlos, 0U,
                  1U, kVmidMssMsa, kPermReadWrite, 0U, 0U);
    verifyProfile(ScmFlowAction::ShareHlosAndMss, kModem,
                  1U, kVmidHlos, 0U,
                  2U, kVmidHlos, kPermReadWrite,
                  kVmidMssMsa, kPermReadWrite);
    verifyProfile(ScmFlowAction::HandoffSharedToMss, kModem,
                  2U, kVmidHlos, kVmidMssMsa,
                  1U, kVmidMssMsa, kPermReadWrite, 0U, 0U);
    verifyProfile(ScmFlowAction::ReturnSharedToHlos, kModem,
                  2U, kVmidHlos, kVmidMssMsa,
                  1U, kVmidHlos, kPermReadWriteExec, 0U, 0U);
    verifyProfile(ScmFlowAction::ReturnMssToHlos, kMba,
                  1U, kVmidMssMsa, 0U,
                  1U, kVmidHlos, kPermReadWriteExec, 0U, 0U);
}

ScmMemProtSpec shareSpec()
{
    ScmMemProtSpec spec = {};
    assert(scmSpecForAction(ScmFlowAction::ShareHlosAndMss, kModem, &spec));
    return spec;
}

void testLayoutValidation()
{
    alignas(4096) uint8_t page[4096];
    ScmMemProtRequest request = {};
    ScmMemProtSpec spec = shareSpec();

    assert(layoutScmMemProtRequest(nullptr, kArgsPhys, spec, &request) ==
           ScmLayoutError::NullArgument);
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, nullptr) ==
           ScmLayoutError::NullArgument);
    assert(layoutScmMemProtRequest(page, kArgsPhys + 0x800ULL, spec, &request) ==
           ScmLayoutError::PhysicalPageNotAligned);
    assert(layoutScmMemProtRequest(page + 1, kArgsPhys, spec, &request) ==
           ScmLayoutError::BufferNotAligned);

    spec = shareSpec();
    spec.rangeCount = 0U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidRangeCount);
    spec = shareSpec();
    spec.rangeCount = kScmMaxRanges + 1U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidRangeCount);
    spec = shareSpec();
    spec.sourceCount = 0U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidSourceCount);
    spec = shareSpec();
    spec.sourceCount = kScmMaxSources + 1U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidSourceCount);
    spec = shareSpec();
    spec.destinationCount = 0U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestinationCount);
    spec = shareSpec();
    spec.destinationCount = kScmMaxDestinations + 1U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestinationCount);

    spec = shareSpec();
    spec.ranges[0].size = 0ULL;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidRange);
    spec = shareSpec();
    spec.ranges[0].size = 0x1001ULL;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidRange);
    spec = shareSpec();
    spec.ranges[0].address = 0xfffffffffffff000ULL;
    spec.ranges[0].size = 0x2000ULL;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidRange);

    spec = shareSpec();
    spec.rangeCount = 2U;
    spec.ranges[1] = {0x8d001000ULL, 0x1000ULL};
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::OverlappingRanges);

    spec = shareSpec();
    spec.sources[1] = spec.sources[0];
    spec.sourceCount = 2U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::DuplicateSource);
    spec = shareSpec();
    spec.sources[0] = 0U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidSource);

    spec = shareSpec();
    spec.destinations[1] = spec.destinations[0];
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::DuplicateDestination);
    spec = shareSpec();
    spec.destinations[0].permissions = 0U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestination);
    spec = shareSpec();
    spec.destinations[0].permissions = 0x10U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestination);
    spec = shareSpec();
    spec.destinations[0].context = 1ULL;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestination);
    spec = shareSpec();
    spec.destinations[0].contextSize = 1U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestination);
    spec = shareSpec();
    spec.destinations[0].reserved = 1U;
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::InvalidDestination);

    spec = shareSpec();
    assert(!scmSpecForAction(ScmFlowAction::None, kModem, &spec));
    assert(spec.rangeCount == 0U && spec.sourceCount == 0U &&
           spec.destinationCount == 0U);
}

void advanceToAwaitAuth(MssLoadFlow *flow)
{
    assert(flow->init(validEvidence(), kNowTick, kBootSession));
    expectAction(flow->nextAction(), ScmFlowAction::ShareHlosAndMss, kModem);
    assert(flow->onShareResult(ScmCallResult::Success));
    assert(flow->phase() == MssLoadPhase::SharedAwaitSegments);
    expectNoAction(flow->nextAction());
    assert(flow->onSegmentsResult(true));
    assert(flow->phase() == MssLoadPhase::MssHandoffPending);
    expectAction(flow->nextAction(), ScmFlowAction::HandoffSharedToMss, kModem);
    assert(flow->onMssHandoffResult(ScmCallResult::Success));
    assert(flow->phase() == MssLoadPhase::AwaitAuth);
    expectNoAction(flow->nextAction());
}

void testNormalFlow()
{
    MssLoadFlow flow;
    assert(flow.init(validEvidence(), kNowTick, kBootSession));
    assert(flow.ownership().modem == ScmOwnership::HlosOnly);
    assert(flow.ownership().mba == ScmOwnership::MssOnly);
    assert(flow.ownership().mdt == ScmOwnership::HlosOnly);

    std::vector<ScmFlowAction> calls;
    ScmActionRequest action = flow.nextAction();
    expectAction(action, ScmFlowAction::ShareHlosAndMss, kModem);
    calls.push_back(action.action);
    ScmMemProtSpec spec = {};
    assert(flow.buildNextSpec(&spec));
    assert(spec.sourceCount == 1U && spec.destinationCount == 2U);
    alignas(4096) uint8_t page[4096];
    ScmMemProtRequest request = {};
    assert(layoutScmMemProtRequest(page, kArgsPhys, spec, &request) ==
           ScmLayoutError::Ok);
    assert(request.sourceBytes == 4U && request.destinationBytes == 48U);

    assert(flow.onShareResult(ScmCallResult::Success));
    assert(flow.phase() == MssLoadPhase::SharedAwaitSegments);
    assert(flow.ownership().modem == ScmOwnership::SharedHlosMss);
    expectNoAction(flow.nextAction());

    assert(flow.onSegmentsResult(true));
    action = flow.nextAction();
    expectAction(action, ScmFlowAction::HandoffSharedToMss, kModem);
    calls.push_back(action.action);
    assert(flow.onMssHandoffResult(ScmCallResult::Success));
    assert(flow.phase() == MssLoadPhase::AwaitAuth);
    assert(flow.ownership().modem == ScmOwnership::MssOnly);

    assert(flow.onAuthStatus(0));
    assert(flow.phase() == MssLoadPhase::AwaitAuth);
    assert(flow.onAuthStatus(4));
    assert(flow.phase() == MssLoadPhase::MbaReturnPending);
    action = flow.nextAction();
    expectAction(action, ScmFlowAction::ReturnMssToHlos, kMba);
    calls.push_back(action.action);

    assert(flow.onMbaReturnResult(ScmCallResult::Success));
    assert(flow.phase() == MssLoadPhase::CompleteMssOwned);
    assert(flow.ownership().modem == ScmOwnership::MssOnly);
    assert(flow.ownership().mba == ScmOwnership::HlosOnly);
    assert(flow.ownership().mdt == ScmOwnership::HlosOnly);
    expectNoAction(flow.nextAction());
    assert(calls.size() == 3U);
    assert(calls[0] == ScmFlowAction::ShareHlosAndMss);
    assert(calls[1] == ScmFlowAction::HandoffSharedToMss);
    assert(calls[2] == ScmFlowAction::ReturnMssToHlos);
}

void testShareFailureAndSharedRollback()
{
    MssLoadFlow rejected;
    assert(rejected.init(validEvidence(), kNowTick, kBootSession));
    assert(rejected.onShareResult(ScmCallResult::Failure));
    assert(rejected.phase() == MssLoadPhase::ShareFailed);
    assert(rejected.ownership().modem == ScmOwnership::HlosOnly);
    expectNoAction(rejected.nextAction());
    assert(!rejected.onShareResult(ScmCallResult::Success));
    assert(rejected.phase() == MssLoadPhase::ShareFailed);
    expectNoAction(rejected.nextAction());

    MssLoadFlow ambiguous;
    assert(ambiguous.init(validEvidence(), kNowTick, kBootSession));
    assert(ambiguous.onShareResult(ScmCallResult::Unknown));
    assert(ambiguous.phase() == MssLoadPhase::Isolated);
    assert(ambiguous.ownership().modem == ScmOwnership::Unknown);
    expectNoAction(ambiguous.nextAction());
    assert(!ambiguous.onSegmentsResult(true));
    expectNoAction(ambiguous.nextAction());

    MssLoadFlow rollback;
    assert(rollback.init(validEvidence(), kNowTick, kBootSession));
    assert(rollback.onShareResult(ScmCallResult::Success));
    assert(rollback.onSegmentsResult(false));
    assert(rollback.phase() == MssLoadPhase::SharedRollbackPending);
    expectAction(rollback.nextAction(), ScmFlowAction::ReturnSharedToHlos, kModem);
    assert(rollback.onSharedRollbackResult(ScmCallResult::Success));
    assert(rollback.phase() == MssLoadPhase::CompleteRolledBack);
    assert(rollback.ownership().modem == ScmOwnership::HlosOnly);
    assert(rollback.ownership().mba == ScmOwnership::MssOnly);
    assert(rollback.ownership().mdt == ScmOwnership::HlosOnly);
    expectNoAction(rollback.nextAction());

    const ScmCallResult failedResults[] = {
        ScmCallResult::Failure, ScmCallResult::Unknown};
    for (ScmCallResult result : failedResults) {
        MssLoadFlow broken;
        assert(broken.init(validEvidence(), kNowTick, kBootSession));
        assert(broken.onShareResult(ScmCallResult::Success));
        assert(broken.onSegmentsResult(false));
        expectAction(broken.nextAction(), ScmFlowAction::ReturnSharedToHlos, kModem);
        assert(broken.onSharedRollbackResult(result));
        assert(broken.phase() == MssLoadPhase::Isolated);
        assert(broken.ownership().modem == ScmOwnership::Unknown);
        expectNoAction(broken.nextAction());
        assert(!broken.onSharedRollbackResult(ScmCallResult::Success));
        expectNoAction(broken.nextAction());
    }
}

void testHandoffAndAuthFailure()
{
    const ScmCallResult failedResults[] = {
        ScmCallResult::Failure, ScmCallResult::Unknown};
    for (ScmCallResult result : failedResults) {
        MssLoadFlow flow;
        assert(flow.init(validEvidence(), kNowTick, kBootSession));
        assert(flow.onShareResult(ScmCallResult::Success));
        assert(flow.onSegmentsResult(true));
        expectAction(flow.nextAction(), ScmFlowAction::HandoffSharedToMss, kModem);
        assert(flow.onMssHandoffResult(result));
        assert(flow.phase() == MssLoadPhase::Isolated);
        assert(flow.ownership().modem == ScmOwnership::Unknown);
        assert(flow.ownership().mba == ScmOwnership::MssOnly);
        expectNoAction(flow.nextAction());
        assert(!flow.onMssHandoffResult(ScmCallResult::Success));
        expectNoAction(flow.nextAction());
    }

    MssLoadFlow authFailure;
    advanceToAwaitAuth(&authFailure);
    assert(authFailure.onAuthStatus(-5));
    assert(authFailure.phase() == MssLoadPhase::MbaReturnPending);
    expectAction(authFailure.nextAction(), ScmFlowAction::ReturnMssToHlos, kMba);
    assert(authFailure.onMbaReturnResult(ScmCallResult::Success));
    assert(authFailure.phase() == MssLoadPhase::ModemReturnPending);
    expectAction(authFailure.nextAction(), ScmFlowAction::ReturnMssToHlos, kModem);
    assert(authFailure.onModemReturnResult(ScmCallResult::Success));
    assert(authFailure.phase() == MssLoadPhase::CompleteAuthFailedReturned);
    assert(authFailure.ownership().modem == ScmOwnership::HlosOnly);
    assert(authFailure.ownership().mba == ScmOwnership::HlosOnly);
    assert(authFailure.ownership().mdt == ScmOwnership::HlosOnly);
    expectNoAction(authFailure.nextAction());

    MssLoadFlow authTimeout;
    advanceToAwaitAuth(&authTimeout);
    assert(authTimeout.onAuthTimeout());
    assert(authTimeout.phase() == MssLoadPhase::MbaReturnPending);
    expectAction(authTimeout.nextAction(), ScmFlowAction::ReturnMssToHlos, kMba);

    MssLoadFlow ambiguousAuth;
    advanceToAwaitAuth(&ambiguousAuth);
    assert(ambiguousAuth.onAuthAmbiguous());
    assert(ambiguousAuth.phase() == MssLoadPhase::Isolated);
    assert(ambiguousAuth.ownership().modem == ScmOwnership::MssOnly);
    assert(ambiguousAuth.ownership().mba == ScmOwnership::MssOnly);
    expectNoAction(ambiguousAuth.nextAction());

    MssLoadFlow baReturnFailure;
    advanceToAwaitAuth(&baReturnFailure);
    assert(baReturnFailure.onAuthStatus(4));
    expectAction(baReturnFailure.nextAction(), ScmFlowAction::ReturnMssToHlos, kMba);
    assert(baReturnFailure.onMbaReturnResult(ScmCallResult::Unknown));
    assert(baReturnFailure.phase() == MssLoadPhase::Isolated);
    assert(baReturnFailure.ownership().mba == ScmOwnership::Unknown);
    assert(baReturnFailure.ownership().modem == ScmOwnership::MssOnly);
    expectNoAction(baReturnFailure.nextAction());
    assert(!baReturnFailure.onModemReturnResult(ScmCallResult::Success));
    expectNoAction(baReturnFailure.nextAction());

    MssLoadFlow modemReturnFailure;
    advanceToAwaitAuth(&modemReturnFailure);
    assert(modemReturnFailure.onAuthStatus(-3));
    assert(modemReturnFailure.onMbaReturnResult(ScmCallResult::Success));
    expectAction(modemReturnFailure.nextAction(), ScmFlowAction::ReturnMssToHlos, kModem);
    assert(modemReturnFailure.onModemReturnResult(ScmCallResult::Failure));
    assert(modemReturnFailure.phase() == MssLoadPhase::Isolated);
    assert(modemReturnFailure.ownership().modem == ScmOwnership::Unknown);
    assert(modemReturnFailure.ownership().mba == ScmOwnership::HlosOnly);
    expectNoAction(modemReturnFailure.nextAction());
}

void testShareReclaimFlow()
{
    ShareReclaimFlow flow;
    assert(flow.init(shareEvidence(), kModem, kNowTick, kBootSession));
    expectAction(flow.nextAction(), ScmFlowAction::ShareHlosAndMss, kModem);
    assert(flow.onShareResult(ScmCallResult::Success));
    assert(flow.phase() == ShareReclaimPhase::SharedReturnPending);
    assert(flow.ownership() == ScmOwnership::SharedHlosMss);
    expectAction(flow.nextAction(), ScmFlowAction::ReturnSharedToHlos, kModem);
    assert(flow.onReturnResult(ScmCallResult::Success));
    assert(flow.phase() == ShareReclaimPhase::Complete);
    assert(flow.ownership() == ScmOwnership::HlosOnly);
    expectNoAction(flow.nextAction());

    ShareReclaimFlow rejected;
    assert(rejected.init(shareEvidence(), kModem, kNowTick, kBootSession));
    assert(rejected.onShareResult(ScmCallResult::Failure));
    assert(rejected.phase() == ShareReclaimPhase::ShareFailed);
    assert(rejected.ownership() == ScmOwnership::HlosOnly);
    expectNoAction(rejected.nextAction());
    assert(!rejected.onShareResult(ScmCallResult::Success));
    expectNoAction(rejected.nextAction());

    ShareReclaimFlow ambiguous;
    assert(ambiguous.init(shareEvidence(), kModem, kNowTick, kBootSession));
    assert(ambiguous.onShareResult(ScmCallResult::Unknown));
    assert(ambiguous.phase() == ShareReclaimPhase::Isolated);
    assert(ambiguous.ownership() == ScmOwnership::Unknown);
    expectNoAction(ambiguous.nextAction());

    const ScmCallResult failedResults[] = {
        ScmCallResult::Failure, ScmCallResult::Unknown};
    for (ScmCallResult result : failedResults) {
        ShareReclaimFlow broken;
        assert(broken.init(shareEvidence(), kModem, kNowTick, kBootSession));
        assert(broken.onShareResult(ScmCallResult::Success));
        expectAction(broken.nextAction(), ScmFlowAction::ReturnSharedToHlos, kModem);
        assert(broken.onReturnResult(result));
        assert(broken.phase() == ShareReclaimPhase::Isolated);
        assert(broken.ownership() == ScmOwnership::Unknown);
        expectNoAction(broken.nextAction());
        assert(!broken.onReturnResult(ScmCallResult::Success));
        expectNoAction(broken.nextAction());
    }
}

void testOwnershipEvidenceGate()
{
    MssLoadFlow flow;
    assert(flow.init(validEvidence(), kNowTick, kBootSession));
    assert(flow.evidenceError() == OwnershipEvidenceError::Ok);
    assert(flow.phase() == MssLoadPhase::SharePending);
    expectAction(flow.nextAction(), ScmFlowAction::ShareHlosAndMss, kModem);

    OwnershipEvidence evidence = validEvidence();
    evidence.sources = 0U;
    MssLoadFlow missingSource;
    assert(!missingSource.init(evidence, kNowTick, kBootSession));
    assert(missingSource.evidenceError() == OwnershipEvidenceError::MissingSource);
    assert(missingSource.phase() == MssLoadPhase::Invalid);
    expectNoAction(missingSource.nextAction());

    evidence = validEvidence();
    evidence.coveredComponents = kOwnershipComponentModem | kOwnershipComponentMba;
    MssLoadFlow partial;
    assert(!partial.init(evidence, kNowTick, kBootSession));
    assert(partial.evidenceError() == OwnershipEvidenceError::PartialCoverage);
    expectNoAction(partial.nextAction());

    evidence = validEvidence();
    evidence.conflictCount = 1U;
    MssLoadFlow conflict;
    assert(!conflict.init(evidence, kNowTick, kBootSession));
    assert(conflict.evidenceError() == OwnershipEvidenceError::Conflict);
    expectNoAction(conflict.nextAction());

    evidence = validEvidence();
    MssLoadFlow stale;
    assert(!stale.init(evidence, kNowTick + 101ULL, kBootSession));
    assert(stale.evidenceError() == OwnershipEvidenceError::Stale);
    expectNoAction(stale.nextAction());
    evidence.observedTick = kNowTick + 1ULL;
    MssLoadFlow future;
    assert(!future.init(evidence, kNowTick, kBootSession));
    assert(future.evidenceError() == OwnershipEvidenceError::Stale);
    expectNoAction(future.nextAction());

    evidence = validEvidence();
    evidence.bootSessionId = kBootSession + 1ULL;
    MssLoadFlow differentBoot;
    assert(!differentBoot.init(evidence, kNowTick, kBootSession));
    assert(differentBoot.evidenceError() == OwnershipEvidenceError::DifferentBoot);
    expectNoAction(differentBoot.nextAction());

    evidence = validEvidence();
    evidence.owners.modem = ScmOwnership::MssOnly;
    MssLoadFlow wrongOwner;
    assert(!wrongOwner.init(evidence, kNowTick, kBootSession));
    assert(wrongOwner.evidenceError() == OwnershipEvidenceError::OwnershipMismatch);
    expectNoAction(wrongOwner.nextAction());

    evidence = validEvidence();
    evidence.mba = {0x8d000000ULL, 0x1000ULL};
    MssLoadFlow wrongRange;
    assert(!wrongRange.init(evidence, kNowTick, kBootSession));
    assert(wrongRange.evidenceError() == OwnershipEvidenceError::RangeMismatch);
    expectNoAction(wrongRange.nextAction());

    const OwnershipEvidence good = validEvidence();
    assert(validateOwnershipEvidence(
               good, {0x8d000800ULL, 0x07000000ULL}, kMba, kMdt,
               kOwnershipComponentAll, good.owners, kNowTick, kBootSession) ==
           OwnershipEvidenceError::InvalidRange);

    MssLoadFlow incomplete;
    assert(!incomplete.init(shareEvidence(), kNowTick, kBootSession));
    assert(incomplete.evidenceError() == OwnershipEvidenceError::PartialCoverage);
    expectNoAction(incomplete.nextAction());

    ShareReclaimFlow share;
    assert(share.init(shareEvidence(), kModem, kNowTick, kBootSession));
    assert(share.evidenceError() == OwnershipEvidenceError::Ok);
    expectAction(share.nextAction(), ScmFlowAction::ShareHlosAndMss, kModem);

    ShareReclaimFlow sharePartial;
    evidence = shareEvidence();
    evidence.coveredComponents = 0U;
    assert(!sharePartial.init(evidence, kModem, kNowTick, kBootSession));
    assert(sharePartial.evidenceError() == OwnershipEvidenceError::PartialCoverage);
    expectNoAction(sharePartial.nextAction());

    ShareReclaimFlow shareWrongModem;
    assert(!shareWrongModem.init(shareEvidence(), {0x8d001000ULL, 0x07000000ULL},
                                 kNowTick, kBootSession));
    assert(shareWrongModem.evidenceError() == OwnershipEvidenceError::RangeMismatch);
    expectNoAction(shareWrongModem.nextAction());

    ShareReclaimFlow shareWrongOwner;
    evidence = shareEvidence();
    evidence.owners.modem = ScmOwnership::MssOnly;
    assert(!shareWrongOwner.init(evidence, kModem, kNowTick, kBootSession));
    assert(shareWrongOwner.evidenceError() == OwnershipEvidenceError::OwnershipMismatch);
    expectNoAction(shareWrongOwner.nextAction());
}
}  // namespace

int main()
{
    testLayoutProfiles();
    testLayoutValidation();
    testNormalFlow();
    testShareFailureAndSharedRollback();
    testHandoffAndAuthFailure();
    testShareReclaimFlow();
    testOwnershipEvidenceGate();
    std::puts("PASS: Cheeseburger MSS SCM layout and ownership state machine");
    return 0;
}