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

    a30::LogCorrelationInputs same{};
    same.capture_log_present = true;
    same.replay_log_present = true;
    same.capture_log_tag = tag;
    same.replay_log_tag = tag;
    same.capture_log_crc = obs.stored_crc32;
    same.replay_log_crc = obs.stored_crc32;
    same.replay_reported_ok = true;
    const a30::CorrelationAssessment matched = a30::assessLogCorrelation(
        a30::CorrelatedParseResult::Ok, &obs, same);
    assert(matched.same_boot_log_matched);
    assert(!matched.ownership_proven);
    assert((matched.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::OwnershipNotProven)) != 0u);

    a30::LogCorrelationInputs cross = same;
    cross.replay_log_tag = tag ^ 1u;
    const a30::CorrelationAssessment crossed = a30::assessLogCorrelation(
        a30::CorrelatedParseResult::Ok, &obs, cross);
    assert(!crossed.same_boot_log_matched && !crossed.ownership_proven);
    assert((crossed.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::CrossBootTagMismatch)) != 0u);

    a30::LogCorrelationInputs missing = same;
    missing.capture_log_present = false;
    const a30::CorrelationAssessment missing_log = a30::assessLogCorrelation(
        a30::CorrelatedParseResult::Ok, &obs, missing);
    assert(!missing_log.same_boot_log_matched);
    assert((missing_log.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::CaptureLogAbsent)) != 0u);

    a30::LogCorrelationInputs conflict = same;
    conflict.replay_reported_ok = false;
    const a30::CorrelationAssessment conflicted = a30::assessLogCorrelation(
        a30::CorrelatedParseResult::Ok, &obs, conflict);
    assert(!conflicted.same_boot_log_matched);
    assert((conflicted.blockers & static_cast<uint32_t>(
                a30::CorrelationBlocker::StateConflict)) != 0u);

    uint8_t bad[RPM_OBSERVATION_SIZE];
    std::memcpy(bad, wire, sizeof(bad));
    bad[180] ^= 1u;
    assert(a30::parseCorrelatedObservation(bad, sizeof(bad), obs) ==
           a30::CorrelatedParseResult::BadCrc);

    seed_builder(builder);
    assert(RpmObservationEncodeCorrelated(&builder, 0u,
                                          RPM_OBSERVATION_STAGE_FDT_PREP,
                                          1u, 48u, 97u, 0u, 0u,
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

