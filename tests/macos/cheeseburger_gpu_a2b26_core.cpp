// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "CheeseburgerGpuA2B26Core.h"

using namespace cheeseburger_gpu_a2b26;

static Observation baseObservation()
{
    Observation obs = {};
    obs.status = ObservationStatus::Captured;
    obs.capture_stage = 1u;
    obs.map_version = 1u;
    obs.descriptor_size = 48u;
    obs.descriptor_count = 97u;
    obs.match_count = 1u;
    obs.overflow = 0u;
    obs.target_base = kRpmMessageRamBase;
    obs.target_size = kRpmMessageRamSize;
    obs.matches[0].base = kRpmMessageRamBase;
    obs.matches[0].size = kRpmMessageRamSize;
    obs.matches[0].attributes = 0x800000000000000cu;
    obs.matches[0].type = 11u;
    obs.matches[0].flags = kMatchOverlap | kMatchCovers | kMatchExact;
    return obs;
}

static void testWireFormatAndParser()
{
    const Observation obs = baseObservation();
    uint8_t wire[kObservationSize] = {};
    assert(encodeObservation(obs, wire, sizeof(wire)) == kObservationSize);
    assert(wire[0] == 'U' && wire[1] == 'R' && wire[2] == 'P' && wire[3] == 'M');
    assert(wire[4] == 1u && wire[5] == 0u && wire[6] == 184u && wire[7] == 0u);

    Observation out = {};
    assert(parseObservation(wire, sizeof(wire), out) == ParseResult::Ok);
    assert(out.status == ObservationStatus::Captured);
    assert(out.target_base == kRpmMessageRamBase &&
           out.target_size == kRpmMessageRamSize);
    assert(out.match_count == 1u);
    assert(out.matches[0].base == kRpmMessageRamBase);
    assert(out.matches[0].size == kRpmMessageRamSize);
    assert(out.matches[0].attributes == 0x800000000000000cu);
    assert(out.matches[0].type == 11u);
    assert(out.matches[0].flags == (kMatchOverlap | kMatchCovers | kMatchExact));

    assert(parseObservation(nullptr, 0u, out) == ParseResult::Missing);
    assert(parseObservation(wire, 7u, out) == ParseResult::Truncated);
    uint8_t bad[sizeof(wire)] = {};
    memcpy(bad, wire, sizeof(bad));
    bad[0] = 'X';
    assert(parseObservation(bad, sizeof(bad), out) == ParseResult::BadMagic);
    memcpy(bad, wire, sizeof(bad));
    bad[4] = 2u;
    assert(parseObservation(bad, sizeof(bad), out) == ParseResult::BadVersion);
    memcpy(bad, wire, sizeof(bad));
    bad[6] = 183u;
    assert(parseObservation(bad, sizeof(bad), out) == ParseResult::BadSize);
    memcpy(bad, wire, sizeof(bad));
    bad[180] ^= 0x80u;
    assert(parseObservation(bad, sizeof(bad), out) == ParseResult::BadCrc);
    memcpy(bad, wire, sizeof(bad));
    bad[28] = 5u;
    // Re-encode through the public helper is not possible for an invalid
    // count, so reproduce the exact CRC over the mutated prefix.
    const uint32_t crc = crc32(bad, 180u);
    storeLe32(bad + 180, crc);
    assert(parseObservation(bad, sizeof(bad), out) == ParseResult::BadCounts);

    Observation wrong_target = baseObservation();
    wrong_target.target_base += 0x1000u;
    assert(encodeObservation(wrong_target, wire, sizeof(wire)) == kObservationSize);
    assert(parseObservation(wire, sizeof(wire), out) == ParseResult::BadTarget);

    Observation failed = {};
    failed.status = ObservationStatus::MapQueryFailed;
    failed.target_base = kRpmMessageRamBase;
    failed.target_size = kRpmMessageRamSize;
    assert(encodeObservation(failed, wire, sizeof(wire)) == kObservationSize);
    assert(parseObservation(wire, sizeof(wire), out) == ParseResult::Ok);
    assert(out.status == ObservationStatus::MapQueryFailed);
    assert(out.match_count == 0u);

    failed.overflow = 1u;
    assert(encodeObservation(failed, wire, sizeof(wire)) == 0u);
}

static void testMatchFlags()
{
    assert(matchFlags(0x776000u, 0x2000u, kRpmMessageRamBase,
                      kRpmMessageRamSize) == 0u);
    const uint32_t partial = matchFlags(0x778000u, 0x1000u,
                                        kRpmMessageRamBase,
                                        kRpmMessageRamSize);
    assert(partial == kMatchOverlap);
    const uint32_t cover = matchFlags(0x770000u, 0x20000u,
                                      kRpmMessageRamBase,
                                      kRpmMessageRamSize);
    assert((cover & kMatchOverlap) != 0u && (cover & kMatchCovers) != 0u);
    assert((cover & kMatchExact) == 0u);
    const uint32_t exact = matchFlags(kRpmMessageRamBase, kRpmMessageRamSize,
                                      kRpmMessageRamBase,
                                      kRpmMessageRamSize);
    assert(exact == (kMatchOverlap | kMatchCovers | kMatchExact));
    assert(matchFlags(UINT64_MAX - 0x100u, 0x200u, kRpmMessageRamBase,
                      kRpmMessageRamSize) == 0u);
}

static HandoffInputs completeInputs(const Observation *obs)
{
    HandoffInputs in = {};
    in.same_boot = true;
    in.parse_result = ParseResult::Ok;
    in.observation = obs;
    in.same_fifo_layout_observed = true;
    in.predecessor_release_observed = true;
    in.predecessor_quiescent_observed = true;
    in.firmware_enumeration_complete = true;
    in.single_owner_grant_observed = true;
    in.firmware_client_state = FirmwareClientState::ExcludedByProtocol;
    return in;
}

static void testAssessment()
{
    Observation obs = baseObservation();
    const HandoffInputs complete = completeInputs(&obs);
    HandoffAssessment a = assessHandoff(complete);
    assert(a.rpm_region_observed);
    assert(a.exact_descriptor_observed);
    assert(a.predecessor_handoff_proven);
    assert(a.firmware_global_exclusion_proven);
    assert(a.blockers == kBlockerNone);

    RpmRingLayout ring = {kRpmTxDescOffset, kRpmTxBytes,
                          kRpmRxDescOffset, kRpmRxBytes};
    assert(matchesPvt1RpmRingLayout(ring));
    ring.rxBytes = 0x700u;
    assert(!matchesPvt1RpmRingLayout(ring));

    HandoffInputs no_fifo = complete;
    no_fifo.same_fifo_layout_observed = false;
    a = assessHandoff(no_fifo);
    assert(!a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerSameFifoLayoutAbsent) != 0u);

    HandoffInputs no_release = complete;
    no_release.predecessor_release_observed = false;
    a = assessHandoff(no_release);
    assert(!a.predecessor_handoff_proven);
    assert(a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerPredecessorReleaseAbsent) != 0u);

    HandoffInputs reference_only = complete;
    reference_only.firmware_client_state = FirmwareClientState::ReferenceOnly;
    a = assessHandoff(reference_only);
    assert(a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerFirmwareClientUnresolved) != 0u);

    HandoffInputs conflict = complete;
    conflict.firmware_client_state = FirmwareClientState::ActiveConflict;
    a = assessHandoff(conflict);
    assert(!a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerCompetingFirmwareClient) != 0u);

    HandoffInputs stale = complete;
    stale.same_boot = false;
    a = assessHandoff(stale);
    assert(!a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerNotSameBoot) != 0u);

    HandoffInputs partial = complete;
    obs.matches[0].flags = kMatchOverlap;
    partial.observation = &obs;
    a = assessHandoff(partial);
    assert(!a.rpm_region_observed);
    assert(!a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerRpmRegionNotCovered) != 0u);

    obs = baseObservation();
    obs.overflow = 1u;
    partial = complete;
    partial.observation = &obs;
    a = assessHandoff(partial);
    assert(!a.rpm_region_observed);
    assert((a.blockers & kBlockerUefiObservationOverflow) != 0u);

    HandoffInputs missing = complete;
    missing.observation = nullptr;
    missing.parse_result = ParseResult::Missing;
    a = assessHandoff(missing);
    assert(!a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerUefiObservationMissing) != 0u);
}

static void testRuntimeGate()
{
    RuntimeGateInputs in = {false, 0u, false, 0u, false};
    assert(evaluateRuntimeGate(in) == RuntimeGateDecision::Disabled);
    in.requested_present = true;
    in.requested_value = 2u;
    assert(evaluateRuntimeGate(in) == RuntimeGateDecision::InvalidValue);
    in.requested_value = 1u;
    assert(evaluateRuntimeGate(in) == RuntimeGateDecision::W1Missing);
    in.w1_present = true;
    in.w1_value = 18u;
    assert(evaluateRuntimeGate(in) == RuntimeGateDecision::W1NonZero);
    in.w1_value = 0u;
    assert(evaluateRuntimeGate(in) == RuntimeGateDecision::Run);
    in.other_probe_present = true;
    assert(evaluateRuntimeGate(in) == RuntimeGateDecision::ProbeConflict);
}

int main()
{
    testWireFormatAndParser();
    testMatchFlags();
    testAssessment();
    testRuntimeGate();
    std::puts("PASS: GPU-A2b.26 UEFI RPM-map observation and handoff replay regressions");
    return 0;
}
