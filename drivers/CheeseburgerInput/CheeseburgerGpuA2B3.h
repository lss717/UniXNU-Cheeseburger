// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.3: after the shared PMIC manager has initialized, validate the
// PM8005 S1 SPMI v3 mapping/ownership and, only after that proof, issue one
// TYPE/SUBTYPE read through a dedicated observer channel.
//
// This probe never writes a PMIC peripheral register.  The observer read does
// issue the arbiter-mandated command MMIO write in spmiReadAt(); those writes
// are counted as obswr and are distinct from PMIC voltage/enable writes.
// No RPM, GPUCC/GCC, CPR, fuse, reset, SMMU, firmware or command submission is
// touched, and the probe does not reuse input/battery/torch channel slots.
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2Core.h"
#include "CheeseburgerGpuA2B3Core.h"
#include "CheeseburgerMmio.h"
#include "CheeseburgerPmicCore.h"

namespace cheeseburger_gpu_a2b3_io {

using namespace cheeseburger_gpu_a2b3;

struct PropBytes {
    const uint8_t *bytes;
    size_t length;
};

static inline PropBytes readProperty(IORegistryEntry *entry, const char *key)
{
    PropBytes result = {nullptr, 0U};
    if (entry == nullptr || key == nullptr) return result;
    OSData *data = OSDynamicCast(OSData, entry->getProperty(key));
    if (data == nullptr) return result;
    result.bytes = static_cast<const uint8_t *>(data->getBytesNoCopy());
    result.length = data->getLength();
    if (result.bytes == nullptr) result.length = 0U;
    return result;
}

static inline void finishA2B3(const char *result, uint32_t observer_writes)
{
    IOLog("CB-GA2B3 stage=done result=%s obswr=%u pmicwr=0\n",
          result, observer_writes);
}

template <typename Pmic>
static inline void runGpuA2B3Once(Pmic &pmic)
{
    uint32_t requested = 0U, w1 = 0U, a1 = 0U, a2a = 0U, a2a1 = 0U;
    uint32_t a2a2 = 0U, a2a3 = 0U, a2b = 0U;
    GateInputs gate_inputs = {};
    gate_inputs.requested_present =
        PE_parse_boot_argn("cb-gpu-a2b3", &requested, sizeof(requested)) != 0;
    gate_inputs.requested_value = requested;
    gate_inputs.w1_present = PE_parse_boot_argn("w1", &w1, sizeof(w1)) != 0;
    gate_inputs.w1_value = w1;
    gate_inputs.a1_present = PE_parse_boot_argn("cb-gpu-a1", &a1, sizeof(a1)) != 0;
    gate_inputs.a1_value = a1;
    gate_inputs.a2a_present = PE_parse_boot_argn("cb-gpu-a2a", &a2a, sizeof(a2a)) != 0;
    gate_inputs.a2a_value = a2a;
    gate_inputs.a2a1_present = PE_parse_boot_argn("cb-gpu-a2a1", &a2a1, sizeof(a2a1)) != 0;
    gate_inputs.a2a1_value = a2a1;
    gate_inputs.a2a2_present = PE_parse_boot_argn("cb-gpu-a2a2", &a2a2, sizeof(a2a2)) != 0;
    gate_inputs.a2a2_value = a2a2;
    gate_inputs.a2a3_present = PE_parse_boot_argn("cb-gpu-a2a3", &a2a3, sizeof(a2a3)) != 0;
    gate_inputs.a2a3_value = a2a3;
    gate_inputs.a2b_present = PE_parse_boot_argn("cb-gpu-a2b", &a2b, sizeof(a2b)) != 0;
    gate_inputs.a2b_value = a2b;

    if (!gate_inputs.requested_present || gate_inputs.requested_value != 1U) return;

    static cheeseburger_gpu_a2::OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA2B3 stage=gate source=bootarg arg=1 mode=pm8005-map result=open\n");
    const cheeseburger_gpu_a2b3::GateDecision gate = a2b3Gate(gate_inputs);
    if (gate != cheeseburger_gpu_a2b3::GateDecision::Enabled) {
        const char *reason = gateDecisionReason(gate);
        IOLog("CB-GA2B3 stage=gate result=skip reason=%s\n", reason);
        IOLog("CB-GA2B3 stage=done result=skip reason=%s\n", reason);
        return;
    }

    IORegistryEntry *log_node = IORegistryEntry::fromPath(
        "/chosen/unixnu-log", gIODTPlane);
    const PropBytes debug = readProperty(log_node, "debug");
    const PropBytes sinks = readProperty(log_node, "sinks");
    const PropBytes serial = readProperty(log_node, "serial");
    const cheeseburger_gpu_a2::LogPolicy policy =
        cheeseburger_gpu_a2::parseExactDebugLogPolicy(
            log_node != nullptr, debug.bytes, debug.length,
            sinks.bytes, sinks.length, serial.bytes, serial.length);
    if (log_node != nullptr) log_node->release();
    if (policy.state != cheeseburger_gpu_a2::LogPolicyState::Enabled) {
        const char *reason = cheeseburger_gpu_a2::logPolicyReason(policy.state);
        IOLog("CB-GA2B3 stage=gate result=skip reason=%s\n", reason);
        IOLog("CB-GA2B3 stage=done result=skip reason=%s\n", reason);
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropBytes board_id = readProperty(root, "unixnu,board-id");
    const PropBytes compatible = readProperty(root, "compatible");
    const bool board_ok = cheeseburger_gpu_a2::boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    IOLog("CB-GA2B3 board ok=%u result=%s\n", board_ok ? 1U : 0U,
          board_ok ? "pass" : "skip");

    const char *precheck = precheckReason(gate, true, board_ok, pmic.version_);
    if (strcmp(precheck, "ok") != 0) {
        IOLog("CB-GA2B3 precheck result=skip reason=%s\n", precheck);
        IOLog("CB-GA2B3 stage=done result=skip reason=%s\n", precheck);
        return;
    }

    IOLog("CB-GA2B3 pmic arb=%08x feat=%x ee=%u sid=%u ppid=%03x\n",
          pmic.version_, pmic.features_, kSpmiExpectedEe,
          kPm8005Sid, kPm8005S1Ppid);

    if (pmic.core_ == 0U || pmic.cnfg_ == 0U || pmic.lock_ == nullptr) {
        IOLog("CB-GA2B3 map result=skip reason=pmic-unmapped\n");
        IOLog("CB-GA2B3 stage=done result=skip reason=pmic-unmapped\n");
        return;
    }

    ApidMapRecord records[cheeseburger_gpu_a2b3::kSpmiMaxChannels] = {};
    IOLockLock(pmic.lock_);
    for (uint32_t apid = 0U; apid < cheeseburger_gpu_a2b3::kSpmiMaxChannels; ++apid) {
        const uint32_t map_word = readMmio(
            pmic.core_, cheeseburger_gpu_a2b3::kSpmiApidMapOffset + 4U * apid);
        uint32_t owner_raw = 0U;
        if (map_word != 0U) {
            owner_raw = readMmio(pmic.cnfg_,
                                 cheeseburger_gpu_a2b3::kSpmiOwnershipOffset + 4U * apid);
        }
        records[apid].apid = apid;
        records[apid].map_word = map_word;
        records[apid].owner_raw = owner_raw;
    }
    IOLockUnlock(pmic.lock_);

    const MappingResult mapping = analyzePm8005Mapping(
        records, cheeseburger_gpu_a2b3::kSpmiMaxChannels, pmic.version_);
    IOLog("CB-GA2B3 map result=%s matches=%u apid=%u own=%u\n",
          mappingStatusName(mapping.status), mapping.match_count,
          mapping.matched_apid, mapping.owner);
    IOLog("CB-GA2B3 map raw=%08x ownraw=%08x reserved=%u invalid=%u\n",
          mapping.matched_map, mapping.owner_raw,
          mapping.reserved_nonzero, mapping.invalid_maps);
    if (mapping.status != MappingStatus::Ok) {
        IOLog("CB-GA2B3 id result=skip reason=%s\n",
              mappingStatusName(mapping.status));
        IOLog("CB-GA2B3 stage=done result=skip reason=%s\n",
              mappingStatusName(mapping.status));
        return;
    }

    const uint64_t observer_address = spmiV3ObserverAddress(
        mapping.matched_apid, kSpmiExpectedEe);
    IOMemoryMap *observer_map = mapPhysical(observer_address,
                                            kSpmiV3ChannelBytes);
    if (observer_map == nullptr || observer_map->getVirtualAddress() == 0U ||
        observer_map->getLength() < kSpmiV3ChannelBytes) {
        if (observer_map != nullptr) observer_map->release();
        IOLog("CB-GA2B3 id result=skip reason=observer-map addr=%llx\n",
              static_cast<unsigned long long>(observer_address));
        IOLog("CB-GA2B3 stage=done result=skip reason=observer-map\n");
        return;
    }

    IdentityObservation identity = {};
    identity.type_read = ReadOutcome::NotAttempted;
    identity.subtype_read = ReadOutcome::NotAttempted;
    cheeseburger_pmic::SpmiLane lane = {};
    const uintptr_t observer_base =
        static_cast<uintptr_t>(observer_map->getVirtualAddress());
    uint8_t value = 0U;
    if (pmic.spmiReadAt(observer_base, static_cast<uint8_t>(kQpnpTypeRegister),
                        &lane, &value)) {
        identity.type_read = ReadOutcome::Ok;
        identity.type_value = value;
    } else {
        identity.type_read = lane.poisoned ? ReadOutcome::Timeout
                                           : ReadOutcome::Failed;
    }
    if (identity.type_read == ReadOutcome::Ok) {
        value = 0U;
        if (pmic.spmiReadAt(observer_base,
                            static_cast<uint8_t>(kQpnpSubtypeRegister),
                            &lane, &value)) {
            identity.subtype_read = ReadOutcome::Ok;
            identity.subtype_value = value;
        } else {
            identity.subtype_read = lane.poisoned ? ReadOutcome::Timeout
                                                  : ReadOutcome::Failed;
        }
    }
    observer_map->release();

    const IdentityStatus id_status = identityStatus(
        identity.type_read, identity.subtype_read);
    const uint32_t obs_writes = observerCommandWrites(identity);
    IOLog("CB-GA2B3 id result=%s type=%02x subtype=%02x\n",
          identityStatusName(id_status), identity.type_value,
          identity.subtype_value);
    IOLog("CB-GA2B3 id detail cls=%s t=%s st=%s\n",
          qpnpTypeName(identity.type_value),
          readOutcomeName(identity.type_read),
          readOutcomeName(identity.subtype_read));
    IOLog("CB-GA2B3 id writes obswr=%u pmicwr=%u err=%x\n",
          obs_writes, pmicPeripheralWrites(identity), pmic.lastError_);
    finishA2B3(id_status == IdentityStatus::Ok ? "ok" : "incomplete",
               obs_writes);
}

}  // namespace cheeseburger_gpu_a2b3_io
