// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <cassert>
#include <cstdint>
#include <cstdio>

#include "CheeseburgerGpuA2B26Core.h"
#include "RpmObservation.h"

using namespace cheeseburger_gpu_a2b26;

static void test_gate()
{
    assert(RpmObservationGate("cb-gpu-a2b26=1 w1=0"));
    assert(RpmObservationGate("foo=1\tcb-gpu-a2b26=1  w1=0 bar=2"));
    assert(!RpmObservationGate(nullptr));
    assert(!RpmObservationGate("cb-gpu-a2b26=1"));
    assert(!RpmObservationGate("w1=0"));
    assert(!RpmObservationGate("cb-gpu-a2b26=0 w1=0"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 w1=1"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 w1=0x0"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 cb-gpu-a2b26=1 w1=0"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 w1=0 w1=0"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 w1=0 cb-gpu-a2b24=1"));
    assert(!RpmObservationGate("cb-gpu-a2b26=1 w1=0 cb-gpu-a2a=1"));
    assert(!RpmObservationGate("cb-gpu-a2b26 w1=0"));
}

static void test_builder_and_xnu_parser()
{
    Observation parsed = {};
    uint8_t wire[RPM_OBSERVATION_SIZE] = {};
    RPM_OBSERVATION_BUILDER builder;

    RpmObservationInit(&builder);
    RpmObservationAdd(&builder, 0x00770000u, 0x2000u, 0x800000000000000cull, 11u);
    RpmObservationAdd(&builder, 0x00777000u, 0x2000u, 0x800000000000000cull, 11u);
    RpmObservationAdd(&builder, 0x00778000u, 0x7000u, 0x800000000000000cull, 11u);
    RpmObservationAdd(&builder, 0x00778000u, 0x1000u, 0x800000000000000cull, 11u);
    assert(builder.MatchCount == 3u);
    assert(builder.Matches[1].Flags == (RPM_OBSERVATION_MATCH_OVERLAP |
                                        RPM_OBSERVATION_MATCH_COVERS |
                                        RPM_OBSERVATION_MATCH_EXACT));
    assert(RpmObservationEncode(&builder, 0u, RPM_OBSERVATION_STAGE_FDT_PREP,
                                2u, 48u, 97u, wire) == RPM_OBSERVATION_SIZE);
    assert(parseObservation(wire, sizeof(wire), parsed) == ParseResult::Ok);
    assert(parsed.status == ObservationStatus::Captured);
    assert(parsed.target_base == kRpmMessageRamBase);
    assert(parsed.target_size == kRpmMessageRamSize);
    assert(parsed.target_size == 0x7000u);
    assert(parsed.descriptor_count == 97u);
    assert(parsed.match_count == 3u);
    assert(parsed.matches[1].base == 0x00778000u);
    assert(parsed.matches[1].size == 0x7000u);
    assert(parsed.matches[1].attributes == 0x800000000000000cull);
    assert(parsed.matches[1].type == 11u);
    assert(parsed.matches[1].flags == (kMatchOverlap | kMatchCovers | kMatchExact));

    RpmObservationInit(&builder);
    for (uint32_t i = 0; i < 5u; ++i)
        RpmObservationAdd(&builder, 0x00778000u, 0x100u, i, 11u);
    assert(builder.MatchCount == RPM_OBSERVATION_MAX_MATCHES);
    assert(builder.Overflow == 1u);
    assert(RpmObservationEncode(&builder, 0u, 1u, 2u, 48u, 5u, wire) ==
           RPM_OBSERVATION_SIZE);
    assert(parseObservation(wire, sizeof(wire), parsed) == ParseResult::Ok);
    assert(parsed.overflow == 1u);

    // A non-captured status cannot smuggle match rows into the record.
    assert(RpmObservationEncode(&builder, 1u, 1u, 2u, 48u, 5u, wire) == 0u);
}

static void test_handoff_assessment()
{
    Observation obs = {};
    uint8_t wire[RPM_OBSERVATION_SIZE] = {};
    RPM_OBSERVATION_BUILDER builder;
    RpmObservationInit(&builder);
    RpmObservationAdd(&builder, kRpmMessageRamBase, kRpmMessageRamSize,
                      0x800000000000000cull, 11u);
    assert(RpmObservationEncode(&builder, 0u, 1u, 1u, 48u, 97u, wire) ==
           RPM_OBSERVATION_SIZE);
    assert(parseObservation(wire, sizeof(wire), obs) == ParseResult::Ok);

    HandoffInputs in = {};
    in.same_boot = true;
    in.parse_result = ParseResult::Ok;
    in.observation = &obs;
    in.same_fifo_layout_observed = false;
    HandoffAssessment a = assessHandoff(in);
    assert(a.rpm_region_observed);
    assert(!a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerSameFifoLayoutAbsent) != 0u);

    in.same_fifo_layout_observed = true;
    in.predecessor_release_observed = true;
    in.predecessor_quiescent_observed = true;
    in.firmware_enumeration_complete = true;
    in.single_owner_grant_observed = true;
    in.firmware_client_state = FirmwareClientState::ExcludedByProtocol;
    a = assessHandoff(in);
    assert(a.predecessor_handoff_proven);
    assert(a.firmware_global_exclusion_proven);

    in.firmware_client_state = FirmwareClientState::ReferenceOnly;
    a = assessHandoff(in);
    assert(a.predecessor_handoff_proven);
    assert(!a.firmware_global_exclusion_proven);
    assert((a.blockers & kBlockerFirmwareClientUnresolved) != 0u);
}

int main()
{
    test_gate();
    test_builder_and_xnu_parser();
    test_handoff_assessment();
    std::puts("PASS: GPU-A2b.27 DarwinBoot RPM-map observation and XNU replay regressions");
    return 0;
}
