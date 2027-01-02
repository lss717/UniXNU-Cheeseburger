// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.76 host-only DarwinBoot handoff -> XNU reader -> CB-DCAL text pipeline.
// The records are clearly synthetic host fixtures; no device or MMIO path is used.
#include "libkern/c++/OSData.h"
#include "../../drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h"

#include <cstdio>
#include <cstring>
#include <string>

extern "C" volatile uint32_t cheeseburger_usb_console_tx_ready = 1U;

static RPM_DEBUG_CALIBRATION_ENVELOPE MakePassSource()
{
    RPM_DEBUG_CALIBRATION_ENVELOPE source{};
    source.BootNonce = 0x27600000000000a1ULL;
    source.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
    source.DarwinResult = RPM_DEBUG_CALIBRATION_DARWIN_NOT_RUN;
    RPM_DEBUG_CALIBRATION_RECORD &r = source.Record;
    r.Magic = RPM_DEBUG_CALIBRATION_RECORD_MAGIC;
    r.Version = RPM_DEBUG_CALIBRATION_RECORD_VERSION;
    r.Completed = 1U;
    r.Overall = RPM_DEBUG_OVERALL_PASS;
    r.Stage = 0x1f0U;
    r.Failure = RPM_DEBUG_FAIL_NONE;
    r.CurrentEl = 4U;
    r.DebugVer = 6U;
    r.BrpCount = 4U;
    r.WrpCount = 4U;
    r.HandlerInstalled = 1U;
    r.HandlerRemoved = 1U;
    r.ExecResult = RPM_DEBUG_RESULT_PASS;
    r.WriteResult = RPM_DEBUG_RESULT_PASS;
    r.RestoreResult = RPM_DEBUG_RESULT_PASS;
    r.MdscrRestoreMismatch = 0U;
    r.DaifRestoreMismatch = 0U;
    r.OslsrAfterLocked = 0U;
    r.UnexpectedCount = 0U;
    r.IdAa64Dfr0 = 6ULL | (3ULL << 12) | (3ULL << 20);
    r.DbgAuthStatus = 3ULL;
    r.MdscrBefore = 0x10000000ULL;
    r.MdscrAfter = 0x10000000ULL;
    r.DaifBefore = 0x40ULL;
    r.DaifAfter = 0x40ULL;
    r.ExecAddress = 0x4000ULL;
    r.ExecBaselineCount = 1ULL;
    r.ExecArmedCount = 1ULL;
    r.ExecHitCount = 1ULL;
    r.ExecHitElr = 0x4000ULL;
    r.ExecHitEsr = 0x00000000c4000000ULL;
    r.WriteAddress = 0x5000ULL;
    r.WriteBaselineCount = 1ULL;
    r.WriteArmedCount = 1ULL;
    r.WriteHitCount = 1ULL;
    r.WriteValueBefore = 0x1122334455667788ULL;
    r.WriteValueAfter = 0x1122334455667788ULL;
    r.WriteHitElr = 0x5010ULL;
    r.WriteHitEsr = 0x00000000d4000040ULL;
    r.WriteHitFar = 0x5000ULL;
    return source;
}

static RPM_DEBUG_CALIBRATION_ENVELOPE DarwinCopy(const RPM_DEBUG_CALIBRATION_ENVELOPE &source)
{
    RPM_DEBUG_CALIBRATION_PROTOCOL proto{};
    proto.Signature = RPM_DEBUG_CALIBRATION_PROTOCOL_SIGNATURE;
    proto.Version = RPM_DEBUG_CALIBRATION_PROTOCOL_VERSION;
    proto.Size = static_cast<uint32_t>(sizeof(source));
    proto.BootNonce = source.BootNonce;
    proto.RecordAddress = reinterpret_cast<uint64_t>(&source);
    proto.State = RPM_DEBUG_CALIBRATION_STATE_PRODUCED;
    RPM_DEBUG_CALIBRATION_ENVELOPE out{};
    (void)RpmDebugCalibrationHandoffCopy(&out, &proto, &source);
    return out;
}

static void EmitScenario(FILE *out, const char *name,
                         const void *property, size_t length)
{
    r249_host::clearChosenProperties();
    r249_host::chosenPresent() = true;
    if (property != nullptr) {
        r249_host::setChosenProperty(RPM_DEBUG_CALIBRATION_RECORD_PROPERTY,
                                     property, length);
    }
    r249_host::clearLog();
    cheeseburger_rpm_debug_cal_io::gSummary = {};
    cheeseburger_rpm_debug_cal_io::captureSummary();
    cheeseburger_rpm_debug_cal_io::emitSummary();
    std::fprintf(out, "R276-SCENARIO name=%s\n%sR276-END name=%s\n",
                 name, r249_host::logText().c_str(), name);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <output.txt>\n", argv[0]);
        return 2;
    }
    FILE *out = std::fopen(argv[1], "wb");
    if (out == nullptr) return 2;

    RPM_DEBUG_CALIBRATION_ENVELOPE source = MakePassSource();
    if (RpmDebugCalibrationEnvelopeSeal(&source) != 0U) return 2;
    const RPM_DEBUG_CALIBRATION_ENVELOPE copied = DarwinCopy(source);
    EmitScenario(out, "copied_pass", &copied, sizeof(copied));

    EmitScenario(out, "absent", nullptr, 0U);

    uint8_t zero[sizeof(RPM_DEBUG_CALIBRATION_ENVELOPE)] = {};
    EmitScenario(out, "zero_slot", zero, sizeof(zero));

    RPM_DEBUG_CALIBRATION_ENVELOPE corrupt = copied;
    corrupt.EnvelopeCrc32 ^= 1ULL;
    EmitScenario(out, "bad_crc", &corrupt, sizeof(corrupt));

    RPM_DEBUG_CALIBRATION_ENVELOPE failed{};
    (void)RpmDebugCalibrationHandoffCopy(&failed, nullptr, nullptr);
    EmitScenario(out, "protocol_missing", &failed, sizeof(failed));

    RPM_DEBUG_CALIBRATION_ENVELOPE partial = source;
    partial.Record.Overall = RPM_DEBUG_OVERALL_PARTIAL;
    partial.Record.WriteResult = RPM_DEBUG_RESULT_UNKNOWN_NO_HIT;
    partial.Record.WriteHitCount = 0U;
    (void)RpmDebugCalibrationEnvelopeSeal(&partial);
    const RPM_DEBUG_CALIBRATION_ENVELOPE partialCopied = DarwinCopy(partial);
    EmitScenario(out, "partial_no_write_hit", &partialCopied,
                 sizeof(partialCopied));

    RPM_DEBUG_CALIBRATION_ENVELOPE noHit = source;
    noHit.Record.Overall = RPM_DEBUG_OVERALL_UNKNOWN;
    noHit.Record.ExecResult = RPM_DEBUG_RESULT_UNKNOWN_NO_HIT;
    noHit.Record.WriteResult = RPM_DEBUG_RESULT_UNKNOWN_NO_HIT;
    noHit.Record.ExecHitCount = 0U;
    noHit.Record.WriteHitCount = 0U;
    (void)RpmDebugCalibrationEnvelopeSeal(&noHit);
    const RPM_DEBUG_CALIBRATION_ENVELOPE noHitCopied = DarwinCopy(noHit);
    EmitScenario(out, "no_hit_unknown", &noHitCopied, sizeof(noHitCopied));

    RPM_DEBUG_CALIBRATION_ENVELOPE restore = source;
    restore.Record.Overall = RPM_DEBUG_OVERALL_RESTORE_FAILED;
    restore.Record.RestoreResult = RPM_DEBUG_RESULT_FAILED;
    restore.Record.Failure = RPM_DEBUG_FAIL_RESTORE_MISMATCH;
    restore.Record.BreakpointRestoreMismatchMask = 1U;
    (void)RpmDebugCalibrationEnvelopeSeal(&restore);
    const RPM_DEBUG_CALIBRATION_ENVELOPE restoreCopied = DarwinCopy(restore);
    EmitScenario(out, "restore_failed", &restoreCopied, sizeof(restoreCopied));

    std::fclose(out);
    return 0;
}
