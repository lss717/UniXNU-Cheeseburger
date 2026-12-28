// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.4: default-off, read-only PM8005 S1 configuration snapshot through
// the existing shared SPMI PMIC manager and a dedicated observer lane.
//
// Only TYPE/SUBTYPE and the QPNP FTSMPS2 registers 0x40/41, 0x45, 0x46,
// 0x68/69 and optional 0x61 are read.  There is no PMIC peripheral write path,
// no RPM/GPUCC/CX/GX/CPR/fuse/mem-acc access and no hardware change on errors.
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
#include "CheeseburgerGpuA2B4Core.h"
#include "CheeseburgerMmio.h"
#include "CheeseburgerPmicCore.h"

namespace cheeseburger_gpu_a2b4_io {

using namespace cheeseburger_gpu_a2b4;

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

static inline void finishA2B4(const char *result, uint32_t observer_writes,
                              uint32_t pmic_error)
{
    IOLog("CB-GA2B4 stage=done result=%s obswr=%u pmicwr=0 err=%x\n",
          result, observer_writes, pmic_error);
}

template <typename Pmic>
static inline void runGpuA2B4Once(Pmic &pmic)
{
    uint32_t requested = 0U, w1 = 0U, a1 = 0U, a2a = 0U, a2a1 = 0U;
    uint32_t a2a2 = 0U, a2a3 = 0U, a2b = 0U, a2b3 = 0U;
    GateInputs gate_inputs = {};
    gate_inputs.requested_present =
        PE_parse_boot_argn("cb-gpu-a2b4", &requested, sizeof(requested)) != 0;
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
    gate_inputs.a2b3_present = PE_parse_boot_argn("cb-gpu-a2b3", &a2b3, sizeof(a2b3)) != 0;
    gate_inputs.a2b3_value = a2b3;

    if (!gate_inputs.requested_present || gate_inputs.requested_value != 1U) return;

    static cheeseburger_gpu_a2::OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA2B4 stage=gate source=bootarg arg=1 mode=pm8005-snapshot result=open\n");
    const GateDecision gate = a2b4Gate(gate_inputs);
    if (gate != GateDecision::Enabled) {
        const char *reason = gateDecisionReason(gate);
        IOLog("CB-GA2B4 stage=gate result=skip reason=%s\n", reason);
        finishA2B4("skip", 0U, pmic.lastError_);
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
        IOLog("CB-GA2B4 stage=gate result=skip reason=%s\n", reason);
        finishA2B4("skip", 0U, pmic.lastError_);
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropBytes board_id = readProperty(root, "unixnu,board-id");
    const PropBytes compatible = readProperty(root, "compatible");
    const bool board_ok = cheeseburger_gpu_a2::boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    IOLog("CB-GA2B4 board ok=%u result=%s\n", board_ok ? 1U : 0U,
          board_ok ? "pass" : "skip");

    const char *precheck = precheckReason(gate, true, board_ok, pmic.version_);
    if (strcmp(precheck, "ok") != 0) {
        IOLog("CB-GA2B4 precheck result=skip reason=%s\n", precheck);
        finishA2B4("skip", 0U, pmic.lastError_);
        return;
    }

    IOLog("CB-GA2B4 pmic arb=%08x feat=%x ee=%u sid=%u ppid=%03x\n",
          pmic.version_, pmic.features_, cheeseburger_gpu_a2b3::kSpmiExpectedEe,
          cheeseburger_gpu_a2b3::kPm8005Sid,
          cheeseburger_gpu_a2b3::kPm8005S1Ppid);

    if (pmic.core_ == 0U || pmic.cnfg_ == 0U || pmic.lock_ == nullptr) {
        IOLog("CB-GA2B4 map result=skip reason=pmic-unmapped\n");
        finishA2B4("skip", 0U, pmic.lastError_);
        return;
    }

    ApidMapRecord records[cheeseburger_gpu_a2b3::kSpmiMaxChannels] = {};
    IOLockLock(pmic.lock_);
    for (uint32_t apid = 0U; apid < cheeseburger_gpu_a2b3::kSpmiMaxChannels; ++apid) {
        const uint32_t map_word = readMmio(
            pmic.core_, cheeseburger_gpu_a2b3::kSpmiApidMapOffset + 4U * apid);
        uint32_t owner_raw = 0U;
        if (map_word != 0U) {
            owner_raw = readMmio(
                pmic.cnfg_,
                cheeseburger_gpu_a2b3::kSpmiOwnershipOffset + 4U * apid);
        }
        records[apid].apid = apid;
        records[apid].map_word = map_word;
        records[apid].owner_raw = owner_raw;
    }
    IOLockUnlock(pmic.lock_);

    const MappingResult mapping = cheeseburger_gpu_a2b3::analyzePm8005Mapping(
        records, cheeseburger_gpu_a2b3::kSpmiMaxChannels, pmic.version_);
    IOLog("CB-GA2B4 map result=%s matches=%u apid=%u own=%u raw=%08x\n",
          cheeseburger_gpu_a2b3::mappingStatusName(mapping.status),
          mapping.match_count, mapping.matched_apid, mapping.owner,
          mapping.matched_map);
    if (mapping.status != MappingStatus::Ok) {
        IOLog("CB-GA2B4 cfg result=skip reason=%s\n",
              cheeseburger_gpu_a2b3::mappingStatusName(mapping.status));
        finishA2B4("skip", 0U, pmic.lastError_);
        return;
    }

    const uint64_t observer_address = cheeseburger_gpu_a2b3::spmiV3ObserverAddress(
        mapping.matched_apid, cheeseburger_gpu_a2b3::kSpmiExpectedEe);
    IOMemoryMap *observer_map = mapPhysical(
        observer_address, cheeseburger_gpu_a2b3::kSpmiV3ChannelBytes);
    if (observer_map == nullptr || observer_map->getVirtualAddress() == 0U ||
        observer_map->getLength() < cheeseburger_gpu_a2b3::kSpmiV3ChannelBytes) {
        if (observer_map != nullptr) observer_map->release();
        IOLog("CB-GA2B4 cfg result=skip reason=observer-map addr=%llx\n",
              static_cast<unsigned long long>(observer_address));
        finishA2B4("skip", 0U, pmic.lastError_);
        return;
    }

    const uintptr_t observer_base =
        static_cast<uintptr_t>(observer_map->getVirtualAddress());
    cheeseburger_pmic::SpmiLane lane = {};
    IdentityObservation identity = {};
    Pm8005ConfigObservation config = {};
    identity.type_read = ReadOutcome::NotAttempted;
    identity.subtype_read = ReadOutcome::NotAttempted;

    uint8_t value = 0U;
    if (pmic.spmiReadAt(observer_base,
                        cheeseburger_gpu_a2b3::kQpnpTypeRegister,
                        &lane, &value)) {
        identity.type_read = ReadOutcome::Ok;
        identity.type_value = value;
    } else {
        identity.type_read = lane.poisoned ? ReadOutcome::Timeout
                                           : ReadOutcome::Failed;
    }

    // Stop on the first failure or a wrong TYPE.  Configuration reads are
    // permitted only after the exact FTS426/FTSMPS2 identity is established.
    if (identity.type_read == ReadOutcome::Ok &&
        identity.type_value == kFts426Type) {
        value = 0U;
        if (pmic.spmiReadAt(observer_base,
                            cheeseburger_gpu_a2b3::kQpnpSubtypeRegister,
                            &lane, &value)) {
            identity.subtype_read = ReadOutcome::Ok;
            identity.subtype_value = value;
        } else {
            identity.subtype_read = lane.poisoned ? ReadOutcome::Timeout
                                                  : ReadOutcome::Failed;
        }
    }

    const IdentityMatchStatus id_status = fts426IdentityStatus(identity);
    IOLog("CB-GA2B4 id result=%s type=%02x subtype=%02x\n",
          identityMatchStatusName(id_status), identity.type_value,
          identity.subtype_value);
    if (id_status != IdentityMatchStatus::Ok) {
        observer_map->release();
        const uint32_t writes = totalObserverCommandWrites(identity, config);
        IOLog("CB-GA2B4 writes obswr=%u pmicwr=0 err=%x\n",
              writes, pmic.lastError_);
        finishA2B4("identity", writes, pmic.lastError_);
        return;
    }

    // Only the exact whitelist below is read.  Each two-byte field uses one
    // EXT_READL transaction (byte-count=2) through spmiReadPairAt().
    do {
        uint8_t lo = 0U, hi = 0U;
        if (pmic.spmiReadPairAt(observer_base, kPm8005VoltageLsb, &lane,
                                &lo, &hi)) {
            config.voltage_read = ReadOutcome::Ok;
            config.voltage_lsb = lo;
            config.voltage_msb = hi;
        } else {
            config.voltage_read = lane.poisoned ? ReadOutcome::Timeout
                                                : ReadOutcome::Failed;
            break;
        }

        value = 0U;
        if (pmic.spmiReadAt(observer_base, kPm8005Mode, &lane, &value)) {
            config.mode_read = ReadOutcome::Ok;
            config.mode_raw = value;
        } else {
            config.mode_read = lane.poisoned ? ReadOutcome::Timeout
                                             : ReadOutcome::Failed;
            break;
        }

        value = 0U;
        if (pmic.spmiReadAt(observer_base, kPm8005Enable, &lane, &value)) {
            config.enable_read = ReadOutcome::Ok;
            config.enable_raw = value;
        } else {
            config.enable_read = lane.poisoned ? ReadOutcome::Timeout
                                               : ReadOutcome::Failed;
            break;
        }

        lo = 0U;
        hi = 0U;
        if (pmic.spmiReadPairAt(observer_base, kPm8005UpperLimitLsb, &lane,
                                &lo, &hi)) {
            config.upper_limit_read = ReadOutcome::Ok;
            config.upper_limit_lsb = lo;
            config.upper_limit_msb = hi;
        } else {
            config.upper_limit_read = lane.poisoned ? ReadOutcome::Timeout
                                                    : ReadOutcome::Failed;
            break;
        }

        // Optional last read; failure is reported but never retried or
        // followed by a write.
        value = 0U;
        if (pmic.spmiReadAt(observer_base, kPm8005StepCtrl, &lane, &value)) {
            config.step_read = ReadOutcome::Ok;
            config.step_raw = value;
        } else {
            config.step_read = lane.poisoned ? ReadOutcome::Timeout
                                             : ReadOutcome::Failed;
        }
    } while (0);

    observer_map->release();

    const Pm8005ConfigReport report = evaluatePm8005Config(config);
    const Pm8005VoltageDecode set_decode =
        decodePm8005Voltage(config.voltage_lsb, config.voltage_msb);
    const Pm8005ModeDecode mode_decode = decodePm8005Mode(config.mode_raw);
    const Pm8005EnableDecode enable_decode =
        decodePm8005Enable(config.enable_raw);
    const Pm8005VoltageDecode upper_decode =
        decodePm8005Voltage(config.upper_limit_lsb, config.upper_limit_msb);
    const Pm8005StepDecode step_decode = decodePm8005Step(config.step_raw);

    IOLog("CB-GA2B4 cfg set rd=%s raw=%04x uv=%u step=%u hw=%u board=%u\n",
          readOutcomeName(config.voltage_read), set_decode.raw,
          set_decode.uv, set_decode.step_aligned ? 1U : 0U,
          set_decode.hardware_range_ok ? 1U : 0U,
          set_decode.board_range_ok ? 1U : 0U);
    IOLog("CB-GA2B4 cfg mode rd=%s raw=%02x val=%s valid=%u\n",
          readOutcomeName(config.mode_read), mode_decode.raw, mode_decode.name,
          mode_decode.valid ? 1U : 0U);
    IOLog("CB-GA2B4 cfg en rd=%s raw=%02x sw=%u\n",
          readOutcomeName(config.enable_read), enable_decode.raw,
          enable_decode.software_enabled ? 1U : 0U);
    IOLog("CB-GA2B4 cfg uls rd=%s raw=%04x uv=%u step=%u hw=%u covers=%u\n",
          readOutcomeName(config.upper_limit_read), upper_decode.raw,
          upper_decode.uv, upper_decode.step_aligned ? 1U : 0U,
          upper_decode.hardware_range_ok ? 1U : 0U,
          report.uls_covers_board ? 1U : 0U);
    IOLog("CB-GA2B4 cfg step rd=%s raw=%02x dly=%u scale=%u slew=%u\n",
          readOutcomeName(config.step_read), step_decode.raw,
          step_decode.delay_code, step_decode.delay_scale,
          step_decode.slew_uv_per_us);
    IOLog("CB-GA2B4 cfg summary result=%s sw=%u setb=%u setle=%u ulsb=%u hw=%u compat=%u\n",
          configStatusName(report.status),
          report.software_enabled ? 1U : 0U,
          report.set_in_board ? 1U : 0U,
          report.set_le_uls ? 1U : 0U,
          report.uls_covers_board ? 1U : 0U,
          report.hardware_config_valid ? 1U : 0U,
          report.board_config_compatible ? 1U : 0U);

    const uint32_t observer_writes = totalObserverCommandWrites(identity, config);
    IOLog("CB-GA2B4 writes obswr=%u pmicwr=0 err=%x\n",
          observer_writes, pmic.lastError_);

    const char *result = "report";
    if (!report.mandatory_reads_ok) {
        result = "incomplete";
    } else if (config.step_read == ReadOutcome::Timeout ||
               config.step_read == ReadOutcome::Failed) {
        result = "partial";
    } else if (report.board_config_compatible) {
        result = report.software_enabled ? "ok" : "disabled";
    }
    finishA2B4(result, observer_writes, pmic.lastError_);
}

}  // namespace cheeseburger_gpu_a2b4_io