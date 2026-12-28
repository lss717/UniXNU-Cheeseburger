#include <cassert>
#include <cstdint>
#include <cstring>

#include "CheeseburgerGpuA2B30Core.h"
#include "RpmObservation.h"

namespace a26 = cheeseburger_gpu_a2b26;
namespace a30 = cheeseburger_gpu_a2b30;

static void seed_builder(RPM_OBSERVATION_BUILDER &builder)
{
    RpmObservationInit(&builder);
    RpmObservationAdd(&builder, 0x00778000ULL, 0x00007000ULL,
                      0x800000000000000cULL, 0u);
}

int main()
{
    assert(RpmObservationGate("cb-gpu-a2b26=1 w1=0"));
    assert(RpmCorrelationGate("cb-gpu-a2b30=1 w1=0"));
    assert(!RpmObservationGate("cb-gpu-a2b30=1 w1=0"));
    assert(!RpmCorrelationGate("cb-gpu-a2b26=1 w1=0"));
    assert(!RpmCorrelationGate("cb-gpu-a2b30=1"));
    assert(!RpmCorrelationGate("cb-gpu-a2b30=1 w1=0 cb-gpu-a2b14=1"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 w1=0 cb-gpu-a2b30=1"));

    RPM_OBSERVATION_BUILDER builder{};
    seed_builder(builder);
    uint8_t wire[RPM_OBSERVATION_SIZE] = {};
    const uint64_t tag = 0x1122334455667788ULL;
    assert(RpmObservationEncodeCorrelated(&builder, 0u,
                                          RPM_OBSERVATION_STAGE_FDT_PREP,
                                          1u, 48u, 97u, tag, 0u,
                                          wire) == RPM_OBSERVATION_SIZE);

    a30::CorrelatedObservation obs{};
    assert(a30::parseCorrelatedObservation(wire, sizeof(wire), obs) ==
           a30::CorrelatedParseResult::Ok);
    assert(obs.boot_tag == tag && obs.tag_flags == 0u &&
           obs.stored_crc32 == a26::loadLe32(wire + 180));
    assert(obs.observation.match_count == 1u);
    const a30::CaptureAssessment capture = a30::assessCapture(
        a30::CorrelatedParseResult::Ok, &obs);
    assert(capture.record_ok && capture.captured &&
           capture.exact_descriptor_observed &&
           capture.covers_descriptor_observed &&
           capture.blockers == 0u);

    a30::ReceiptLineInputs same{};
    same.replay_log_present = true;
    same.replay_log_tag = tag;
    same.replay_log_crc = obs.stored_crc32;
    same.replay_reported_ok = true;
    const a30::CorrelationAssessment received = a30::assessXnuReceipt(
        a30::CorrelatedParseResult::Ok, &obs, same);
    assert(received.xnu_receipt_verified);
    assert(!received.independent_capture_pairing);
    assert(!received.ownership_proven);
    assert((received.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::IndependentCapturePairingUnavailable)) != 0u);
    assert((received.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::OwnershipNotProven)) != 0u);

    a30::ReceiptLineInputs duplicate = same;
    duplicate.duplicate_replay_log = true;
    const a30::CorrelationAssessment doubled = a30::assessXnuReceipt(
        a30::CorrelatedParseResult::Ok, &obs, duplicate);
    assert(!doubled.xnu_receipt_verified);
    assert((doubled.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::DuplicateReceiptLine)) != 0u);

    a30::ReceiptLineInputs wrong_tag = same;
    wrong_tag.replay_log_tag = tag ^ 1u;
    const a30::CorrelationAssessment tag_mismatch = a30::assessXnuReceipt(
        a30::CorrelatedParseResult::Ok, &obs, wrong_tag);
    assert(!tag_mismatch.xnu_receipt_verified);
    assert((tag_mismatch.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::ReceiptTagMismatch)) != 0u);

    a30::ReceiptLineInputs missing = same;
    missing.replay_log_present = false;
    const a30::CorrelationAssessment missing_line = a30::assessXnuReceipt(
        a30::CorrelatedParseResult::Ok, &obs, missing);
    assert(!missing_line.xnu_receipt_verified);
    assert((missing_line.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::ReceiptLineAbsent)) != 0u);

    a30::ReceiptLineInputs conflict = same;
    conflict.replay_reported_ok = false;
    const a30::CorrelationAssessment conflicted = a30::assessXnuReceipt(
        a30::CorrelatedParseResult::Ok, &obs, conflict);
    assert(!conflicted.xnu_receipt_verified);
    assert((conflicted.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::StateConflict)) != 0u);

    // A changed map key after a failed ExitBootServices attempt recomputes
    // the staged record.  Only the final (second) record content exists.
    RPM_OBSERVATION_TIME time{};
    time.Year = 2026u; time.Month = 12u; time.Day = 28u;
    time.Hour = 20u; time.Minute = 0u; time.Second = 10u;
    const uint64_t tag_first = RpmObservationBootTag(
        &time, 0x1111222233334444ULL, 1u, 48u, 97u, 0x80000000ULL);
    const uint64_t tag_second = RpmObservationBootTag(
        &time, 0x5555666677778888ULL, 1u, 48u, 98u, 0x80000000ULL);
    assert(tag_first != 0u && tag_second != 0u && tag_first != tag_second);
    uint8_t staged[RPM_OBSERVATION_SIZE] = {};
    seed_builder(builder);
    assert(RpmObservationEncodeCorrelated(&builder, 0u,
                                          RPM_OBSERVATION_STAGE_FDT_PREP,
                                          1u, 48u, 97u, tag_first, 0u,
                                          staged) == RPM_OBSERVATION_SIZE);
    seed_builder(builder);
    assert(RpmObservationEncodeCorrelated(&builder, 0u,
                                          RPM_OBSERVATION_STAGE_FDT_PREP,
                                          1u, 48u, 98u, tag_second, 0u,
                                          staged) == RPM_OBSERVATION_SIZE);
    assert(a30::parseCorrelatedObservation(staged, sizeof(staged), obs) ==
           a30::CorrelatedParseResult::Ok);
    assert(obs.boot_tag == tag_second && obs.observation.descriptor_count == 98u);

    uint8_t bad[RPM_OBSERVATION_SIZE];
    std::memcpy(bad, wire, sizeof(bad));
    bad[180] ^= 1u;
    assert(a30::parseCorrelatedObservation(bad, sizeof(bad), obs) ==
           a30::CorrelatedParseResult::BadCrc);

    seed_builder(builder);
    assert(RpmObservationEncodeCorrelated(&builder, 0u,
                                          RPM_OBSERVATION_STAGE_FDT_PREP,
                                          1u, 48u, 97u, tag, 1u,
                                          bad) == RPM_OBSERVATION_SIZE);
    assert(a30::parseCorrelatedObservation(bad, sizeof(bad), obs) ==
           a30::CorrelatedParseResult::BadCorrelationTag);

    uint8_t plain[RPM_OBSERVATION_SIZE] = {};
    seed_builder(builder);
    assert(RpmObservationEncode(&builder, 0u, RPM_OBSERVATION_STAGE_FDT_PREP,
                                1u, 48u, 97u, plain) == RPM_OBSERVATION_SIZE);
    a26::Observation old{};
    assert(a26::parseObservation(plain, sizeof(plain), old) ==
           a26::ParseResult::Ok);
    assert(a30::parseCorrelatedObservation(plain, sizeof(plain), obs) ==
           a30::CorrelatedParseResult::BadVersion);
    assert(a30::parseCorrelatedObservation(wire, 0u, obs) ==
           a30::CorrelatedParseResult::Missing);
    return 0;
}

