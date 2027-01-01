// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.76 independent non-RPM debug-calibration reader.  Silent unless the
// exact cb-dbgcal=1 token is present.  It never affects CB-REBS or RPM access.
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#include <string.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "../CheeseburgerUsb/CheeseburgerUsb.h"
#include "../CheeseburgerUsb/native/USBConsoleBridge.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmDebugCalibrationRecord.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"

/* R2.80 isolated control: default 1 preserves the ordinary text report path.
   A 0 compile is used only for the single-variable image that keeps capture,
   offer and the type-4 USB frame while removing reportThread/IOLog output. */
#ifndef CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT
#define CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT 1
#endif

namespace cheeseburger_rpm_debug_cal_io {

struct CachedSummary {
    bool chosenPresent = false;
    bool present = false;
    bool zero = true;
    bool envelopeValid = false;
    bool recordValid = false;
    uint32_t length = 0U;
    RPM_DEBUG_CALIBRATION_ENVELOPE envelope = {};
};

alignas(8) static RPM_DEBUG_CALIBRATION_ENVELOPE gEnvelopeCopy;
static CachedSummary gSummary;
static bool gStarted = false;

static void captureSummary()
{
    gSummary = {};
    gSummary.zero = true;
    memset(&gEnvelopeCopy, 0, sizeof(gEnvelopeCopy));

    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (chosen == nullptr) return;
    gSummary.chosenPresent = true;

    OSData *data = OSDynamicCast(
        OSData, chosen->getProperty(RPM_DEBUG_CALIBRATION_RECORD_PROPERTY));
    if (data != nullptr) {
        const size_t length = data->getLength();
        gSummary.present = true;
        gSummary.length = length > 0xffffffffU ? 0xffffffffU
                                                : static_cast<uint32_t>(length);
        if ((data->getBytesNoCopy() != nullptr) &&
            (length == sizeof(gEnvelopeCopy))) {
            memcpy(&gEnvelopeCopy, data->getBytesNoCopy(), sizeof(gEnvelopeCopy));
            for (uint32_t i = 0U;
                 i < static_cast<uint32_t>(sizeof(gEnvelopeCopy)); ++i) {
                if (reinterpret_cast<const uint8_t *>(&gEnvelopeCopy)[i] != 0U) {
                    gSummary.zero = false;
                    break;
                }
            }
            if (!gSummary.zero) {
                gSummary.envelope = gEnvelopeCopy;
            }
        }
    }
    chosen->release();

    if (!gSummary.present || gSummary.length != sizeof(gEnvelopeCopy) ||
        gSummary.zero) {
        return;
    }

    gSummary.envelopeValid =
        RpmDebugCalibrationEnvelopeValidate(&gEnvelopeCopy, 0U) ==
        RPM_DEBUG_CALIBRATION_HANDOFF_FAIL_NONE;
    if (!gSummary.envelopeValid) return;
    if (gSummary.envelope.State == RPM_DEBUG_CALIBRATION_STATE_FAILED) return;
    if (gSummary.envelope.BootNonce == 0U) {
        gSummary.envelopeValid = false;
        return;
    }
    if ((gSummary.envelope.Record.Magic == RPM_DEBUG_CALIBRATION_RECORD_MAGIC) &&
        (gSummary.envelope.Record.Version == RPM_DEBUG_CALIBRATION_RECORD_VERSION)) {
        gSummary.recordValid = true;
    }
}

#if CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT
static void emitSummary()
{
    if (!gSummary.present) {
        IOLog("CB-DCAL absent chosen=%u present=0 zero=1\n",
              gSummary.chosenPresent ? 1U : 0U);
        return;
    }
    const RPM_DEBUG_CALIBRATION_ENVELOPE &e = gSummary.envelope;
    const RPM_DEBUG_CALIBRATION_RECORD &r = e.Record;
    IOLog("CB-DCAL hdr chosen=%u present=1 len=%u zero=%u valid=%u magic=%016llx ver=%u size=%u nonce=%016llx state=%u dres=%u dfail=%u pfail=%u rcrc=%08x ecrc=%08x\n",
          gSummary.chosenPresent ? 1U : 0U, gSummary.length,
          gSummary.zero ? 1U : 0U, gSummary.envelopeValid ? 1U : 0U,
          static_cast<unsigned long long>(e.Magic), unsigned(e.Version),
          unsigned(e.Size), static_cast<unsigned long long>(e.BootNonce),
          unsigned(e.State), unsigned(e.DarwinResult),
          unsigned(e.DarwinFailure), unsigned(e.ProducerFailure),
          static_cast<unsigned>(e.RecordCrc32),
          static_cast<unsigned>(e.EnvelopeCrc32));
    if (!gSummary.envelopeValid) return;

    IOLog("CB-DCAL rec magic=%08x ver=%u completed=%u overall=%u stage=%x fail=%u el=%u dv=%u brp=%u wrp=%u h=%u/%u exec=%u/%llu/%llu/%llu write=%u/%llu/%llu/%llu restore=%u bp=%x wp=%x md=%u da=%u osl=%u un=%u rc=%u ea=%016llx wa=%016llx\n",
          unsigned(r.Magic), unsigned(r.Version), unsigned(r.Completed),
          unsigned(r.Overall), unsigned(r.Stage), unsigned(r.Failure),
          unsigned(r.CurrentEl), unsigned(r.DebugVer),
          unsigned(r.BrpCount), unsigned(r.WrpCount),
          unsigned(r.HandlerInstalled), unsigned(r.HandlerRemoved),
          unsigned(r.ExecResult),
          static_cast<unsigned long long>(r.ExecBaselineCount),
          static_cast<unsigned long long>(r.ExecArmedCount),
          static_cast<unsigned long long>(r.ExecHitCount),
          unsigned(r.WriteResult),
          static_cast<unsigned long long>(r.WriteBaselineCount),
          static_cast<unsigned long long>(r.WriteArmedCount),
          static_cast<unsigned long long>(r.WriteHitCount),
          unsigned(r.RestoreResult),
          unsigned(r.BreakpointRestoreMismatchMask),
          unsigned(r.WatchpointRestoreMismatchMask),
          unsigned(r.MdscrRestoreMismatch), unsigned(r.DaifRestoreMismatch),
          unsigned(r.OslsrAfterLocked), unsigned(r.UnexpectedCount),
          gSummary.recordValid ? 1U : 0U,
          static_cast<unsigned long long>(r.ExecAddress),
          static_cast<unsigned long long>(r.WriteAddress));

    IOLog("CB-DCAL regs dfr=%016llx auth=%016llx mdscr=%016llx/%016llx daif=%016llx/%016llx oslsr=%016llx/%016llx exc=%016llx/%016llx/%016llx/%016llx ex=%016llx/%016llx/%016llx/%016llx wr=%016llx/%016llx/%016llx/%016llx bcr=%016llx/%016llx wcr=%016llx/%016llx val=%016llx/%016llx ctl=%016llx/%016llx\n",
          static_cast<unsigned long long>(r.IdAa64Dfr0),
          static_cast<unsigned long long>(r.DbgAuthStatus),
          static_cast<unsigned long long>(r.MdscrBefore),
          static_cast<unsigned long long>(r.MdscrAfter),
          static_cast<unsigned long long>(r.DaifBefore),
          static_cast<unsigned long long>(r.DaifAfter),
          static_cast<unsigned long long>(r.OslsrBefore),
          static_cast<unsigned long long>(r.OslsrAfter),
          static_cast<unsigned long long>(r.UnexpectedElr),
          static_cast<unsigned long long>(r.UnexpectedEsr),
          static_cast<unsigned long long>(r.UnexpectedFar),
          static_cast<unsigned long long>(r.UnexpectedSpsr),
          static_cast<unsigned long long>(r.ExecHitElr),
          static_cast<unsigned long long>(r.ExecHitEsr),
          static_cast<unsigned long long>(r.ExecHitFar),
          static_cast<unsigned long long>(r.ExecHitSpsr),
          static_cast<unsigned long long>(r.WriteHitElr),
          static_cast<unsigned long long>(r.WriteHitEsr),
          static_cast<unsigned long long>(r.WriteHitFar),
          static_cast<unsigned long long>(r.WriteHitSpsr),
          static_cast<unsigned long long>(r.Bcr0Before),
          static_cast<unsigned long long>(r.Bcr0AfterRestore),
          static_cast<unsigned long long>(r.Wcr0Before),
          static_cast<unsigned long long>(r.Wcr0AfterRestore),
          static_cast<unsigned long long>(r.WriteValueBefore),
          static_cast<unsigned long long>(r.WriteValueAfter),
          static_cast<unsigned long long>(r.ExecControlAfterProbe),
          static_cast<unsigned long long>(r.WriteControlAfterProbe));
}

static void reportThread(void *, wait_result_t)
{
    for (uint32_t attempt = 0U; attempt < 600U; ++attempt) {
        if (__atomic_load_n(&cheeseburger_usb_console_tx_ready,
                            __ATOMIC_ACQUIRE) != 0U) {
            emitSummary();
            break;
        }
        IOSleep(100);
    }
    thread_terminate(current_thread());
}

#endif

static inline void runOnce()
{
    if (!RpmEbsBootArgIsOne(PE_boot_args(), "cb-dbgcal")) return;
    uint32_t enabled = 0U;
    if (PE_parse_boot_argn("cb-dbgcal", &enabled, sizeof(enabled)) == 0 ||
        enabled != 1U) {
        return;
    }
    if (gStarted) return;
    gStarted = true;
    captureSummary();
    const bool exactEnvelopeLength =
        gSummary.present && (gSummary.length == sizeof(gEnvelopeCopy));
    ml_usb_console_debug_cal_offer(
        gSummary.present ? 1u : 0u,
        exactEnvelopeLength ? &gEnvelopeCopy : nullptr,
        gSummary.length);
#if CHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT
    thread_t thread = nullptr;
    if (kernel_thread_start(reportThread, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
#endif
}

}  // namespace cheeseburger_rpm_debug_cal_io
