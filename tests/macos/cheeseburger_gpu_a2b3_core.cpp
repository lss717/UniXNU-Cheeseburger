// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "CheeseburgerGpuA2B3Core.h"
#include "CheeseburgerGpuA2Core.h"

#include <cassert>
#include <cstring>

using namespace cheeseburger_gpu_a2b3;

static ApidMapRecord targetRecord(uint32_t apid, uint32_t owner_raw)
{
    ApidMapRecord record = {};
    record.apid = apid;
    record.map_word = kPm8005S1Ppid << 8U;
    record.owner_raw = owner_raw;
    return record;
}

int main()
{
    static_assert(kPm8005S1Ppid == 0x514U, "PM8005 S1 PPID mismatch");
    static_assert(kPm8005Sid == 5U && kPm8005S1Base == 0x1400U,
                  "PM8005 S1 DT identity mismatch");
    assert(spmiV3ObserverAddress(42U, 0U) == 0x09550000ULL);
    assert(spmiV3ObserverAddress(42U, 2U) == 0x09552000ULL);
    assert(spmiArbIsV3(0x30000000U));
    assert(!spmiArbIsV3(0x40000000U));
    assert(kQpnpTypeRegister == 0x04U && kQpnpSubtypeRegister == 0x05U);
    assert(std::strcmp(qpnpTypeName(0x03U), "buck") == 0);
    assert(std::strcmp(qpnpTypeName(0x04U), "ldo") == 0);
    assert(std::strcmp(qpnpTypeName(0x7fU), "unknown") == 0);

    // Gate is default-off and rejects every concurrent GPU probe / active w1.
    GateInputs gate = {};
    assert(a2b3Gate(gate) == GateDecision::Disabled);
    gate.requested_present = true;
    gate.requested_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::Enabled);
    gate.w1_present = true;
    gate.w1_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictW1);
    gate.w1_value = 0U;
    assert(a2b3Gate(gate) == GateDecision::Enabled);
    gate.a1_present = true;
    gate.a1_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictA1);
    gate.a1_value = 0U;
    gate.a2a_present = true;
    gate.a2a_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictA2A);
    gate.a2a_value = 0U;
    gate.a2a1_present = true;
    gate.a2a1_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictA2A1);
    gate.a2a1_value = 0U;
    gate.a2a2_present = true;
    gate.a2a2_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictA2A2);
    gate.a2a2_value = 0U;
    gate.a2a3_present = true;
    gate.a2a3_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictA2A3);
    gate.a2a3_value = 0U;
    gate.a2b_present = true;
    gate.a2b_value = 1U;
    assert(a2b3Gate(gate) == GateDecision::ConflictA2B);
    gate.a2b_value = 0U;
    assert(a2b3Gate(gate) == GateDecision::Enabled);

    // Ordered prechecks: log policy, wrong board, then exact v3 observer set.
    const uint8_t board[] = "oneplus,cheeseburger";
    const uint8_t good_compat[] = "oneplus,cheeseburger\0qcom,msm8998\0";
    const uint8_t wrong_compat[] = "oneplus,cheeseburger\0qcom,msm8999\0";
    assert(cheeseburger_gpu_a2::boardIdentityMatches(
        board, sizeof(board) - 1U, good_compat, sizeof(good_compat) - 1U));
    assert(!cheeseburger_gpu_a2::boardIdentityMatches(
        board, sizeof(board) - 1U, wrong_compat, sizeof(wrong_compat) - 1U));
    assert(std::strcmp(precheckReason(GateDecision::Enabled, false, true,
                                      0x30000000U), "log-policy") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, false,
                                      0x30000000U), "wrong-board") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, true,
                                      0x40000000U), "arb-version") == 0);
    assert(std::strcmp(precheckReason(GateDecision::Enabled, true, true,
                                      0x30000000U), "ok") == 0);

    // Exact scan: one nonreserved APID, PPID 0x514, owner EE0.
    ApidMapRecord records[kSpmiMaxChannels] = {};
    records[4] = targetRecord(4U, 0U);
    MappingResult result = analyzePm8005Mapping(records, kSpmiMaxChannels,
                                                0x30000000U);
    assert(result.status == MappingStatus::Ok && result.arb_v3 == 1U &&
           result.match_count == 1U && result.matched_apid == 4U &&
           result.matched_map == 0x00051400U && result.owner_raw == 0U &&
           result.owner == 0U);

    // A second matching APID is ambiguous even if one is ours.
    ApidMapRecord duplicate[kSpmiMaxChannels] = {};
    duplicate[4] = targetRecord(4U, 0U);
    duplicate[7] = targetRecord(7U, 0U);
    result = analyzePm8005Mapping(duplicate, kSpmiMaxChannels, 0x30000000U);
    assert(result.status == MappingStatus::DuplicateMapping &&
           result.match_count == 2U);

    // Reserved APID 511 is never accepted as a target mapping.
    ApidMapRecord reserved[kSpmiMaxChannels] = {};
    reserved[kSpmiReservedApid] = targetRecord(kSpmiReservedApid, 0U);
    result = analyzePm8005Mapping(reserved, kSpmiMaxChannels, 0x30000000U);
    assert(result.status == MappingStatus::ReservedApid &&
           result.reserved_nonzero == 1U && result.match_count == 0U);

    // No mapping, foreign EE, and malformed ownership are distinct blockers.
    ApidMapRecord none[kSpmiMaxChannels] = {};
    result = analyzePm8005Mapping(none, kSpmiMaxChannels, 0x30000000U);
    assert(result.status == MappingStatus::NoMapping && result.match_count == 0U);
    ApidMapRecord foreign[kSpmiMaxChannels] = {};
    foreign[9] = targetRecord(9U, 1U);
    result = analyzePm8005Mapping(foreign, kSpmiMaxChannels, 0x30000000U);
    assert(result.status == MappingStatus::ForeignOwner && result.owner == 1U);
    ApidMapRecord bad_owner[kSpmiMaxChannels] = {};
    bad_owner[9] = targetRecord(9U, 0x10U);
    result = analyzePm8005Mapping(bad_owner, kSpmiMaxChannels, 0x30000000U);
    assert(result.status == MappingStatus::OwnerInvalid);
    ApidMapRecord bad_map[kSpmiMaxChannels] = {};
    bad_map[3] = targetRecord(3U, 0U);
    bad_map[8].apid = 8U;
    bad_map[8].map_word = 1U;  // nonzero but PPID zero
    result = analyzePm8005Mapping(bad_map, kSpmiMaxChannels, 0x30000000U);
    assert(result.status == MappingStatus::InvalidMap && result.invalid_maps == 1U);
    ApidMapRecord bad_apid[2] = {};
    bad_apid[0].apid = kSpmiMaxChannels;
    bad_apid[0].map_word = 1U;
    result = analyzePm8005Mapping(bad_apid, 2U, 0x30000000U);
    assert(result.status == MappingStatus::InvalidApid);
    result = analyzePm8005Mapping(records, kSpmiMaxChannels, 0x40000000U);
    assert(result.status == MappingStatus::ArbVersion);

    // TYPE/SUBTYPE read machine: two observer command MMIO writes on success,
    // and always zero PMIC peripheral writes.  Timeout at TYPE never attempts
    // SUBTYPE; timeout at SUBTYPE is distinct and never claims success.
    IdentityObservation identity = {};
    identity.type_read = ReadOutcome::Ok;
    identity.type_value = 0x03U;
    identity.subtype_read = ReadOutcome::Ok;
    identity.subtype_value = 0x08U;
    assert(identityStatus(identity.type_read, identity.subtype_read) ==
           IdentityStatus::Ok);
    assert(observerCommandWrites(identity) == 2U);
    assert(pmicPeripheralWrites(identity) == 0U);

    IdentityObservation type_timeout = {};
    type_timeout.type_read = ReadOutcome::Timeout;
    type_timeout.subtype_read = ReadOutcome::NotAttempted;
    assert(identityStatus(type_timeout.type_read, type_timeout.subtype_read) ==
           IdentityStatus::TypeTimeout);
    assert(observerCommandWrites(type_timeout) == 1U &&
           pmicPeripheralWrites(type_timeout) == 0U);

    IdentityObservation subtype_timeout = {};
    subtype_timeout.type_read = ReadOutcome::Ok;
    subtype_timeout.type_value = 0x04U;
    subtype_timeout.subtype_read = ReadOutcome::Timeout;
    assert(identityStatus(subtype_timeout.type_read, subtype_timeout.subtype_read) ==
           IdentityStatus::SubtypeTimeout);
    assert(observerCommandWrites(subtype_timeout) == 2U &&
           pmicPeripheralWrites(subtype_timeout) == 0U);

    IdentityObservation no_read = {};
    no_read.type_read = ReadOutcome::NotAttempted;
    no_read.subtype_read = ReadOutcome::NotAttempted;
    assert(identityStatus(no_read.type_read, no_read.subtype_read) ==
           IdentityStatus::NotRun);
    assert(observerCommandWrites(no_read) == 0U);

    return 0;
}
