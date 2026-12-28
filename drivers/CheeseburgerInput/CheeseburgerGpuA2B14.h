// SPDX-License-Identifier: BSD-2-Clause-Patent
// GPU-A2b.14: default-off, explicit-once, read-only PM8005 S1 preflight.
// It reuses PmicButtons' shared lock and a dedicated observer lane, binds only
// the five provider capture read callbacks, and leaves every write callback
// null.  No RPM queue is opened or consumed and no W1 vote is sent.
#pragma once

#include <IOKit/IODeviceMemory.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSData.h>
#include <pexpert/pexpert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "CheeseburgerGpuA2Core.h"
#include "CheeseburgerGpuA2B3Core.h"
#include "CheeseburgerGpuA2B4Core.h"
#include "CheeseburgerGpuA2B14Core.h"
#include "CheeseburgerMmio.h"
#include "CheeseburgerPmicCore.h"
#include "CheeseburgerPmic8005ProviderCore.h"

namespace cheeseburger_gpu_a2b14_io {

using namespace cheeseburger_gpu_a2b14;
using namespace cheeseburger_pmic8005;
using cheeseburger_gpu_a2b3::ApidMapRecord;
using cheeseburger_gpu_a2b3::IdentityObservation;
using cheeseburger_gpu_a2b3::MappingResult;
using cheeseburger_gpu_a2b3::MappingStatus;
using cheeseburger_gpu_a2b3::ReadOutcome;
using cheeseburger_gpu_a2b3::readOutcomeName;
using cheeseburger_gpu_a2b3::analyzePm8005Mapping;
using cheeseburger_gpu_a2b3::spmiDecodePpid;
using cheeseburger_gpu_a2b4::ConfigStatus;
using cheeseburger_gpu_a2b4::kPm8005Enable;
using cheeseburger_gpu_a2b4::kPm8005Mode;
using cheeseburger_gpu_a2b4::kPm8005StepCtrl;
using cheeseburger_gpu_a2b4::kPm8005UpperLimitLsb;
using cheeseburger_gpu_a2b4::kPm8005VoltageLsb;
using cheeseburger_gpu_a2b4::IdentityMatchStatus;
using cheeseburger_gpu_a2b4::Pm8005ConfigObservation;
using cheeseburger_gpu_a2b4::Pm8005ConfigReport;
using cheeseburger_gpu_a2b4::decodePm8005Enable;
using cheeseburger_gpu_a2b4::decodePm8005Mode;
using cheeseburger_gpu_a2b4::decodePm8005Step;
using cheeseburger_gpu_a2b4::decodePm8005Voltage;
using cheeseburger_gpu_a2b4::evaluatePm8005Config;
using cheeseburger_gpu_a2b4::fts426IdentityStatus;
using cheeseburger_gpu_a2b4::identityMatchStatusName;
using cheeseburger_gpu_a2b4::configStatusName;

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

static inline void finishA2B14(const char *result, uint32_t observer_reads,
                               uint32_t observer_commands, uint32_t pmic_error,
                               uint32_t provider_writes = 0U)
{
    IOLog("CB-GA2B14 stage=done result=%s obsreads=%u obs_cmd=%u pmicwr=0 provider_wr=%u wr_cb=0 err=%x\n",
          result, observer_reads, observer_commands, provider_writes, pmic_error);
}

template <typename Pmic>
struct ReadOnlyContext {
    Pmic *pmic;
    uintptr_t observer_base;
    cheeseburger_pmic::SpmiLane *lane;
};

template <typename Pmic, uint8_t Offset>
static ReadOutcome readPairCallback(void *context, uint8_t *lsb, uint8_t *msb)
{
    auto *c = static_cast<ReadOnlyContext<Pmic> *>(context);
    if (c == nullptr || c->pmic == nullptr || c->lane == nullptr ||
        lsb == nullptr || msb == nullptr) return ReadOutcome::Failed;
    if (c->pmic->spmiReadPairAt(c->observer_base, Offset, c->lane, lsb, msb))
        return ReadOutcome::Ok;
    return c->lane->poisoned ? ReadOutcome::Timeout : ReadOutcome::Failed;
}

template <typename Pmic, uint8_t Offset>
static ReadOutcome readByteCallback(void *context, uint8_t *value)
{
    auto *c = static_cast<ReadOnlyContext<Pmic> *>(context);
    if (c == nullptr || c->pmic == nullptr || c->lane == nullptr || value == nullptr)
        return ReadOutcome::Failed;
    if (c->pmic->spmiReadAt(c->observer_base, Offset, c->lane, value))
        return ReadOutcome::Ok;
    return c->lane->poisoned ? ReadOutcome::Timeout : ReadOutcome::Failed;
}

template <typename Pmic>
static Pm8005ProviderIo makeReadOnlyIo(ReadOnlyContext<Pmic> *context)
{
    Pm8005ProviderIo io = {};
    io.context = context;
    io.read_voltage_pair = readPairCallback<Pmic, kPm8005VoltageLsb>;
    io.read_mode = readByteCallback<Pmic, kPm8005Mode>;
    io.read_enable = readByteCallback<Pmic, kPm8005Enable>;
    io.read_upper_limit_pair = readPairCallback<Pmic, kPm8005UpperLimitLsb>;
    io.read_step = readByteCallback<Pmic, kPm8005StepCtrl>;
    // Deliberately null: this probe can capture but cannot arm or write.
    io.write_voltage_pair = nullptr;
    io.write_enable = nullptr;
    io.wait_us = nullptr;
    return io;
}

template <typename Pmic>
static inline void runGpuA2B14Once(Pmic &pmic)
{
    uint32_t requested = 0U, w1 = 0U, a1 = 0U, a2a = 0U, a2a1 = 0U;
    uint32_t a2a2 = 0U, a2a3 = 0U, a2b = 0U, a2b3 = 0U, a2b4 = 0U, a2b7 = 0U;
    GateInputs gate_inputs = {};
    gate_inputs.requested_present =
        PE_parse_boot_argn("cb-gpu-a2b14", &requested, sizeof(requested)) != 0;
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
    gate_inputs.a2b4_present = PE_parse_boot_argn("cb-gpu-a2b4", &a2b4, sizeof(a2b4)) != 0;
    gate_inputs.a2b4_value = a2b4;
    gate_inputs.a2b7_present = PE_parse_boot_argn("cb-gpu-a2b7", &a2b7, sizeof(a2b7)) != 0;
    gate_inputs.a2b7_value = a2b7;

    if (!gate_inputs.requested_present || gate_inputs.requested_value != 1U) return;

    static cheeseburger_gpu_a2::OnceGate once = {false};
    if (!once.tryEnter()) return;

    IOLog("CB-GA2B14 stage=gate source=bootarg arg=1 mode=readonly-preflight result=open\n");
    const GateDecision gate = a2b14Gate(gate_inputs);
    if (gate != GateDecision::Enabled) {
        const char *reason = gateDecisionName(gate);
        IOLog("CB-GA2B14 stage=gate result=skip reason=%s\n", reason);
        finishA2B14("skip", 0U, 0U, pmic.lastError_);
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
        IOLog("CB-GA2B14 stage=gate result=skip reason=%s\n",
              cheeseburger_gpu_a2::logPolicyReason(policy.state));
        finishA2B14("skip", 0U, 0U, pmic.lastError_);
        return;
    }

    IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
    const PropBytes board_id = readProperty(root, "unixnu,board-id");
    const PropBytes compatible = readProperty(root, "compatible");
    const bool board_ok = cheeseburger_gpu_a2::boardIdentityMatches(
        board_id.bytes, board_id.length, compatible.bytes, compatible.length);
    if (root != nullptr) root->release();
    IOLog("CB-GA2B14 board ok=%u result=%s\n", board_ok ? 1U : 0U,
          board_ok ? "pass" : "skip");
    if (!board_ok) {
        finishA2B14("skip", 0U, 0U, pmic.lastError_);
        return;
    }

    if (!cheeseburger_gpu_a2b3::spmiArbIsV3(pmic.version_)) {
        IOLog("CB-GA2B14 precheck result=skip reason=arb-version arb=%08x\n",
              pmic.version_);
        finishA2B14("skip", 0U, 0U, pmic.lastError_);
        return;
    }
    if (pmic.core_ == 0U || pmic.cnfg_ == 0U || pmic.lock_ == nullptr) {
        IOLog("CB-GA2B14 precheck result=skip reason=pmic-unmapped\n");
        finishA2B14("skip", 0U, 0U, pmic.lastError_);
        return;
    }

    IOLog("CB-GA2B14 isolation w1=0 prior_gpu=0 new_rpm_reader=0 rpm_global=unknown\n");

    ApidMapRecord records[cheeseburger_gpu_a2b3::kSpmiMaxChannels] = {};
    int32_t known_apids[12] = {};
    uint32_t known_owners[12] = {};
    uint32_t known_count = 0U;
    cheeseburger_pmic::SpmiLane known_lanes[3] = {};
    IOLockLock(pmic.lock_);
    for (uint32_t apid = 0U; apid < cheeseburger_gpu_a2b3::kSpmiMaxChannels; ++apid) {
        const uint32_t map_word = readMmio(
            pmic.core_, cheeseburger_gpu_a2b3::kSpmiApidMapOffset + 4U * apid);
        uint32_t owner_raw = 0U;
        if (map_word != 0U) {
            owner_raw = readMmio(
                pmic.cnfg_, cheeseburger_gpu_a2b3::kSpmiOwnershipOffset + 4U * apid);
        }
        records[apid].apid = apid;
        records[apid].map_word = map_word;
        records[apid].owner_raw = owner_raw;
    }
    const uint32_t channel_count = static_cast<uint32_t>(
        sizeof(pmic.apid_) / sizeof(pmic.apid_[0]));
    for (uint32_t i = 0U; i < channel_count && known_count < 12U; ++i) {
        known_apids[known_count] = pmic.apid_[i];
        known_owners[known_count] = pmic.owner_[i];
        ++known_count;
    }
    if (known_count < 12U) {
        known_apids[known_count] = pmic.rradcApid_;
        known_owners[known_count] = pmic.rradcOwner_;
        ++known_count;
    }
    if (known_count < 12U) {
        known_apids[known_count] = pmic.otgApid_;
        known_owners[known_count] = pmic.otgOwner_;
        ++known_count;
    }
    known_lanes[0] = pmic.hapticLane_;
    known_lanes[1] = pmic.torchLane_;
    known_lanes[2] = pmic.chargerLane_;
    IOLockUnlock(pmic.lock_);

    const MappingResult mapping = analyzePm8005Mapping(
        records, cheeseburger_gpu_a2b3::kSpmiMaxChannels, pmic.version_);
    IOLog("CB-GA2B14 map result=%s matches=%u apid=%u own=%u raw=%08x\n",
          cheeseburger_gpu_a2b3::mappingStatusName(mapping.status),
          mapping.match_count, mapping.matched_apid, mapping.owner,
          mapping.matched_map);
    if (mapping.status != MappingStatus::Ok) {
        finishA2B14("mapping-failed", 0U, 0U, pmic.lastError_);
        return;
    }

    const uint32_t ppid = spmiDecodePpid(mapping.matched_map);
    const uint32_t sid = (ppid >> 8U) & 0xfU;
    const uint32_t peripheral = ppid & 0xffU;
    IOLog("CB-GA2B14 ownership apid=%u ppid=%03x sid=%u per=%02x own=%u raw=%08x wr_ee=%u irq_ee=%u read_owner=unknown\n",
          mapping.matched_apid, ppid, sid, peripheral, mapping.owner,
          mapping.owner_raw, mapping.owner, mapping.owner);

    uint32_t known_active = 0U;
    for (uint32_t i = 0U; i < known_count; ++i) {
        if (known_apids[i] >= 0) ++known_active;
    }
    IOLog("CB-GA2B14 consumer-apids a0=%d a1=%d a2=%d r=%d o=%d active=%u scan=%u\n",
          known_apids[0], known_apids[1], known_apids[2],
          known_apids[channel_count], known_apids[channel_count + 1U],
          known_active, known_count);
    IOLog("CB-GA2B14 consumer-owners a0=%u a1=%u a2=%u r=%u o=%u\n",
          known_owners[0], known_owners[1], known_owners[2],
          known_owners[channel_count], known_owners[channel_count + 1U]);
    IOLog("CB-GA2B14 consumer-lanes h=%u/%u/%u t=%u/%u/%u c=%u/%u/%u\n",
          known_lanes[0].generation, known_lanes[0].active ? 1U : 0U,
          known_lanes[0].poisoned ? 1U : 0U,
          known_lanes[1].generation, known_lanes[1].active ? 1U : 0U,
          known_lanes[1].poisoned ? 1U : 0U,
          known_lanes[2].generation, known_lanes[2].active ? 1U : 0U,
          known_lanes[2].poisoned ? 1U : 0U);

    bool known_collision = false;
    bool known_owner_bad = false;
    for (uint32_t i = 0U; i < known_count; ++i) {
        if (known_apids[i] < 0) continue;
        if (static_cast<uint32_t>(known_apids[i]) == mapping.matched_apid)
            known_collision = true;
        if ((known_owners[i] & 0x7U) != 0U || (known_owners[i] & ~0x7U) != 0U)
            known_owner_bad = true;
    }
    bool lanes_busy = false;
    bool lanes_poisoned = false;
    for (uint32_t i = 0U; i < 3U; ++i) {
        if (known_lanes[i].active) lanes_busy = true;
        if (known_lanes[i].poisoned) lanes_poisoned = true;
    }
    if (known_collision || known_owner_bad || lanes_busy || lanes_poisoned) {
        const char *reason = known_collision ? "known-consumer-collision"
                            : known_owner_bad ? "known-consumer-owner-mismatch"
                            : lanes_busy ? "known-lane-busy"
                            : "known-lane-poisoned";
        IOLog("CB-GA2B14 precheck result=skip reason=%s coll=%u ownbad=%u lanes=%u/%u\n",
              reason, known_collision ? 1U : 0U, known_owner_bad ? 1U : 0U,
              lanes_busy ? 1U : 0U, lanes_poisoned ? 1U : 0U);
        finishA2B14(reason, 0U, 0U, pmic.lastError_);
        return;
    }

    const uint64_t observer_address = cheeseburger_gpu_a2b3::spmiV3ObserverAddress(
        mapping.matched_apid, cheeseburger_gpu_a2b3::kSpmiExpectedEe);
    IOMemoryMap *observer_map = mapPhysical(
        observer_address, cheeseburger_gpu_a2b3::kSpmiV3ChannelBytes);
    if (observer_map == nullptr || observer_map->getVirtualAddress() == 0U ||
        observer_map->getLength() < cheeseburger_gpu_a2b3::kSpmiV3ChannelBytes) {
        if (observer_map != nullptr) observer_map->release();
        IOLog("CB-GA2B14 observer result=skip reason=map-failed addr=%llx\n",
              static_cast<unsigned long long>(observer_address));
        finishA2B14("skip", 0U, 0U, pmic.lastError_);
        return;
    }

    const uintptr_t observer_base =
        static_cast<uintptr_t>(observer_map->getVirtualAddress());
    cheeseburger_pmic::SpmiLane lane = {};
    const cheeseburger_pmic::SpmiLane lane_before = lane;
    IOLog("CB-GA2B14 probe-lane before g=%u a=%u p=%u\n",
          lane_before.generation, lane_before.active ? 1U : 0U,
          lane_before.poisoned ? 1U : 0U);

    cheeseburger_gpu_a2b3::IdentityObservation identity = {};
    identity.type_read = ReadOutcome::NotAttempted;
    identity.subtype_read = ReadOutcome::NotAttempted;
    uint32_t identity_reads = 0U;
    uint8_t value = 0U;
    if (pmic.spmiReadAt(observer_base,
                        static_cast<uint8_t>(cheeseburger_gpu_a2b3::kQpnpTypeRegister),
                        &lane, &value)) {
        identity.type_read = ReadOutcome::Ok;
        identity.type_value = value;
    } else {
        identity.type_read = lane.poisoned ? ReadOutcome::Timeout : ReadOutcome::Failed;
    }
    ++identity_reads;
    if (identity.type_read == ReadOutcome::Ok &&
        identity.type_value == cheeseburger_gpu_a2b4::kFts426Type) {
        value = 0U;
        if (pmic.spmiReadAt(observer_base,
                            static_cast<uint8_t>(cheeseburger_gpu_a2b3::kQpnpSubtypeRegister),
                            &lane, &value)) {
            identity.subtype_read = ReadOutcome::Ok;
            identity.subtype_value = value;
        } else {
            identity.subtype_read = lane.poisoned ? ReadOutcome::Timeout : ReadOutcome::Failed;
        }
        ++identity_reads;
    }
    const IdentityMatchStatus id_status = fts426IdentityStatus(identity);
    IOLog("CB-GA2B14 identity result=%s type=%02x subtype=%02x reads=%u\n",
          identityMatchStatusName(id_status), identity.type_value,
          identity.subtype_value, identity_reads);

    Pm8005ConfigObservation config = {};
    bool capture_ok = false;
    uint32_t capture_reads = 0U;
    uint32_t capture_writes = 0U;
    if (id_status == IdentityMatchStatus::Ok) {
        ReadOnlyContext<Pmic> read_context = {&pmic, observer_base, &lane};
        Pm8005S1ProviderCore provider(makeReadOnlyIo(&read_context));
        const Pm8005ProviderOutcome capture = provider.capture(&config);
        const Pm8005ProviderStats stats = provider.stats();
        capture_reads = stats.read_calls;
        capture_writes = stats.write_transactions;
        capture_ok = capture == Pm8005ProviderOutcome::Success;
        IOLog("CB-GA2B14 capture result=%s reads=%u wr_txn=%u wr_cb=0\n",
              providerOutcomeName(capture), capture_reads, capture_writes);
    } else {
        IOLog("CB-GA2B14 capture result=not-run reads=0 wr_txn=0 wr_cb=0\n");
    }
    const cheeseburger_pmic::SpmiLane lane_after = lane;
    IOLog("CB-GA2B14 probe-lane after g=%u a=%u p=%u\n",
          lane_after.generation, lane_after.active ? 1U : 0U,
          lane_after.poisoned ? 1U : 0U);
    observer_map->release();

    EvidenceInputs evidence = {};
    evidence.arb_version = pmic.version_;
    evidence.records = records;
    evidence.record_count = cheeseburger_gpu_a2b3::kSpmiMaxChannels;
    evidence.known_apids = known_apids;
    evidence.known_owners = known_owners;
    evidence.known_count = known_count;
    evidence.identity_ok = id_status == IdentityMatchStatus::Ok;
    evidence.identity_reads = identity_reads;
    evidence.capture_ok = capture_ok;
    evidence.capture_reads = capture_reads;
    evidence.config = config;
    evidence.lane_before = lane_before;
    evidence.lane_after = lane_after;
    evidence.known_lanes = known_lanes;
    evidence.known_lane_count = 3U;
    evidence.pmic_peripheral_writes = 0U;
    evidence.provider_write_transactions = capture_writes;
    const EvidenceReport report = evaluateA2b14Evidence(evidence);
    const uint32_t observer_reads = identity_reads + capture_reads;

    IOLog("CB-GA2B14 cfg set=%04x/%u rd=%s mode=%02x/%s rd=%s en=%02x/%u rd=%s\n",
          report.config_report.voltage.raw, report.config_report.voltage.uv,
          readOutcomeName(config.voltage_read),
          report.config_report.mode.raw, report.config_report.mode.name,
          readOutcomeName(config.mode_read),
          report.config_report.enable.raw,
          report.config_report.software_enabled ? 1U : 0U,
          readOutcomeName(config.enable_read));
    IOLog("CB-GA2B14 cfg uls=%04x/%u rd=%s step=%02x/%u rd=%s summary=%s\n",
          report.config_report.upper_limit.raw,
          report.config_report.upper_limit.uv,
          readOutcomeName(config.upper_limit_read),
          report.config_report.step.raw,
          report.config_report.step.slew_uv_per_us,
          readOutcomeName(config.step_read),
          configStatusName(report.config_report.status));
    IOLog("CB-GA2B14 baseline internal=%u reference=%u drift=%u compat=%u\n",
          report.baseline_internal_ok ? 1U : 0U,
          report.baseline_reference_match ? 1U : 0U,
          report.outcome == ProbeOutcome::BaselineDrift ? 1U : 0U,
          report.config_report.board_config_compatible ? 1U : 0U);
    IOLog("CB-GA2B14 evidence obs=map,owner,type,cfg,lane,known unknown=global-owner,separate-read-owner,rail,write-accept\n");
    IOLog("CB-GA2B14 writes obsreads=%u obs_cmd=%u pmicwr=0 provider_wr=%u wr_cb=0 err=%x\n",
          observer_reads, report.observer_command_writes,
          report.provider_write_transactions, pmic.lastError_);
    finishA2B14(probeOutcomeName(report.outcome), observer_reads,
                report.observer_command_writes, pmic.lastError_,
                report.provider_write_transactions);
}

}  // namespace cheeseburger_gpu_a2b14_io
