// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.40 same-boot NPA EBS reader. Under cb-rebs=1 only, copies the ADT
// capture/status properties before releasing /chosen, then waits in a bounded
// background thread for the USB CDC console to confirm its first TX frame.
// It never writes hardware and never changes ordinary boot behavior.
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#include <string.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "../CheeseburgerUsb/CheeseburgerUsb.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmGlinkHandoffRecord.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmTraceBundle.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsTailDiag.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmGlinkReturnW0.h"
#include "CheeseburgerRpmDebugCal.h"

namespace cheeseburger_rpm_ebs_io {

static constexpr uint8_t kNpaSha[32] = {
    0xc5,0xb1,0x54,0x9f,0xc0,0x43,0x06,0x71,0xbe,0xce,0x73,0xc5,0xd4,0xf0,0xf2,0xe0,
    0x61,0xaa,0x60,0x5f,0x7c,0x8b,0x6b,0x51,0xdb,0xdf,0xe4,0x7e,0x94,0xc7,0x3e,0xa5};
static constexpr uint8_t kGlinkSha[32] = {
    0x79,0x37,0xa8,0xbb,0xa8,0x72,0x76,0xff,0x7a,0x14,0xef,0x2f,0xaa,0x4f,0x0a,0xc9,
    0x48,0x65,0x52,0xc7,0x08,0xac,0x46,0x39,0xff,0x54,0xe1,0xcf,0xfe,0x8c,0x24,0xba};

struct CachedSummary {
    bool chosenPresent = false;
    bool slotPresent = false;
    bool statusPresent = false;
    bool statusDecoded = false;
    bool slotZero = false;
    bool slotMagicOk = false;
    bool headerValid = false;
    bool assessmentValid = false;
    bool diagnosticsPresent = false;
    bool trackerDiagnosticsPresent = false;
    bool orderDiagnosticsPresent = false;
    bool orderDiagnosticsValid = false;
    bool glinkHandoffPresent = false;
    bool glinkHandoffValid = false;
    bool glinkReturnW0Present = false;
    bool glinkReturnW0Valid = false;
    bool tailPresent = false;
    bool tailComplete = false;
    uint32_t slotLength = 0U;
    uint32_t statusLength = 0U;
    uint32_t slotMagic = 0U;
    uint32_t crcExpected = 0U;
    uint32_t crcActual = 0U;
    uint32_t eventCount = 0U;
    RPM_EBS_HEADER header = {};
    RPM_EBS_DIAGNOSTICS diagnostics = {};
    RPM_EBS_TRACKER_DIAGNOSTICS trackerDiagnostics = {};
    RPM_EBS_ORDER_DIAGNOSTICS orderDiagnostics = {};
    RPM_EBS_TAIL_DIAG_RAW tailDiag = {};
    RPM_EBS_ASSESSMENT assessment = {};
    RPM_GLINK_HANDOFF_ASSESSMENT glinkHandoff = {};
    RPM_GLINK_RETURN_W0_ASSESSMENT glinkReturnW0 = {};
    RPM_EBS_STATUS status = {};
    RPM_EBS_EVENT events[RPM_EBS_CAPTURE_MAX_EVENTS] = {};
};

static CachedSummary gSummary;
static uint8_t gSlotCopy[RPM_EBS_CAPTURE_SIZE];
static uint8_t gStatusCopy[RPM_EBS_STATUS_SIZE];
static bool gStarted = false;

static inline uint32_t loadLe32(const uint8_t *p)
{
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static inline void copyProperty(OSData *data, uint8_t *dst, size_t capacity,
                                uint32_t *reportedLength, bool *present)
{
    if (data == nullptr) return;
    const size_t length = data->getLength();
    *present = true;
    *reportedLength = length > 0xffffffffU ? 0xffffffffU
                                           : static_cast<uint32_t>(length);
    if (data->getBytesNoCopy() != nullptr && length <= capacity) {
        memcpy(dst, data->getBytesNoCopy(), length);
    }
}

static void captureSummary()
{
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (chosen == nullptr) return;
    gSummary.chosenPresent = true;

    OSData *slotData = OSDynamicCast(
        OSData, chosen->getProperty(RPM_EBS_CAPTURE_PROPERTY));
    copyProperty(slotData, gSlotCopy, sizeof(gSlotCopy),
                 &gSummary.slotLength, &gSummary.slotPresent);

    OSData *statusData = OSDynamicCast(
        OSData, chosen->getProperty(RPM_EBS_STATUS_PROPERTY));
    copyProperty(statusData, gStatusCopy, sizeof(gStatusCopy),
                 &gSummary.statusLength, &gSummary.statusPresent);
    chosen->release();

    if (gSummary.slotPresent && gSummary.slotLength == RPM_EBS_CAPTURE_SIZE) {
        gSummary.slotZero = true;
        for (uint32_t i = 0U; i < RPM_EBS_CAPTURE_SIZE; ++i) {
            if (gSlotCopy[i] != 0U) { gSummary.slotZero = false; break; }
        }
        gSummary.slotMagic = loadLe32(gSlotCopy);
        gSummary.slotMagicOk = gSummary.slotMagic == RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE;
        if (gSummary.slotMagicOk) {
            gSummary.headerValid = RpmEbsCaptureReadHeader(gSlotCopy, &gSummary.header) != 0U;
        }
        if (gSummary.headerValid) {
            RpmEbsCaptureReadDiagnostics(gSlotCopy, &gSummary.diagnostics);
            gSummary.diagnosticsPresent =
                RpmEbsCaptureDiagnosticsValid(&gSummary.diagnostics) != 0;
            RpmEbsCaptureReadTrackerDiagnostics(gSlotCopy, &gSummary.trackerDiagnostics);
            gSummary.trackerDiagnosticsPresent =
                RpmEbsCaptureTrackerDiagnosticsValid(&gSummary.trackerDiagnostics) != 0;
            gSummary.orderDiagnosticsPresent =
                RpmEbsOrderDiagDecode(gSlotCopy, &gSummary.orderDiagnostics) != 0;
            gSummary.crcExpected = loadLe32(gSlotCopy + RPM_EBS_CAPTURE_CRC_OFFSET);
            gSummary.crcActual = RpmEbsCrc32(gSlotCopy, RPM_EBS_CAPTURE_CRC_OFFSET);
            gSummary.assessmentValid = RpmEbsCaptureAssess(
                gSlotCopy, gSummary.header.BootNonce, kNpaSha, kGlinkSha,
                &gSummary.assessment) != 0U;
            gSummary.tailPresent =
                RpmEbsCaptureReadTailDiag(gSlotCopy, &gSummary.tailDiag) != 0u;
            gSummary.tailComplete =
                gSummary.tailPresent &&
                (RpmEbsTailDiagRawComplete(&gSummary.tailDiag) != 0u);
            gSummary.orderDiagnosticsValid =
                gSummary.orderDiagnosticsPresent && gSummary.assessmentValid &&
                (RpmEbsOrderDiagValidate(&gSummary.orderDiagnostics) != 0u);
            gSummary.eventCount = gSummary.header.EventCount;
            if (gSummary.eventCount > RPM_EBS_CAPTURE_MAX_EVENTS) {
                gSummary.eventCount = RPM_EBS_CAPTURE_MAX_EVENTS;
            }
            for (uint32_t i = 0U; i < gSummary.eventCount; ++i) {
                if (RpmEbsCaptureReadEvent(gSlotCopy, i, &gSummary.events[i]) == 0U) {
                    gSummary.eventCount = i;
                    break;
                }
                if (gSummary.events[i].Stage == RPM_GLINK_RETURN_W0_STAGE) {
                    gSummary.glinkReturnW0Present = true;
                }
                if (gSummary.events[i].Stage >= 0x00000100U) {
                    gSummary.glinkHandoffPresent = true;
                }
            }
            if (gSummary.glinkHandoffPresent) {
                RpmGlinkHandoffAssess(
                    gSlotCopy, gSummary.header.BootNonce, kGlinkSha, 0u,
                    &gSummary.glinkHandoff);
                gSummary.glinkHandoffValid = true;
            }
        }
    }

    if (gSummary.statusPresent && gSummary.statusLength == RPM_EBS_STATUS_SIZE) {
        gSummary.statusDecoded = RpmEbsStatusDecode(
            gStatusCopy, gSummary.statusLength, &gSummary.status) != 0;
    }

    if (gSummary.headerValid && gSummary.glinkReturnW0Present) {
        const uint64_t expectedNonce = gSummary.statusDecoded
            ? gSummary.status.BootNonce : 0ULL;
        RpmGlinkReturnW0Assess(
            gSlotCopy, expectedNonce, kGlinkSha, 0u,
            &gSummary.glinkReturnW0);
        gSummary.glinkReturnW0Valid = gSummary.glinkReturnW0.Valid != 0U;
    }
}

static void emitSummary()
{
    if (!gSummary.chosenPresent) {
        IOLog("CB-REBS no-chosen gated=1\n");
        return;
    }
    IOLog("CB-REBS slot present=%u len=%u magic=%08x zero=%u state=%u events=%u hdr=%u assess=%u crc=%08x/%08x\n",
          unsigned(gSummary.slotPresent), unsigned(gSummary.slotLength),
          unsigned(gSummary.slotMagic), unsigned(gSummary.slotZero),
          unsigned(gSummary.header.State), unsigned(gSummary.header.EventCount),
          unsigned(gSummary.headerValid), unsigned(gSummary.assessmentValid),
          unsigned(gSummary.crcExpected), unsigned(gSummary.crcActual));
    if (gSummary.statusDecoded) {
        const RPM_EBS_STATUS &s = gSummary.status;
        IOLog("CB-REBS status present=1 decoded=1 proto=%u sig=%08x ver=%u stage=%u fail=%u efail=%u cb=%x rec=%u ev=%u darwin=%u dfail=%u slot=%08x/%u/%u/%u nonce=%08x%08x\n",
              unsigned(s.ProtocolFound), unsigned(s.ProtocolSignature),
              unsigned(s.ProtocolVersion), unsigned(s.ProtocolStage),
              unsigned(s.ProtocolFailure), unsigned(s.ProtocolFinalFailure),
              unsigned(s.CallbackMask),
              unsigned(s.RecordState), unsigned(s.Events),
              unsigned(s.DarwinResult), unsigned(s.DarwinFailure),
              unsigned(s.SlotMagic), unsigned(s.SlotZero), unsigned(s.SlotLength),
              unsigned(s.SlotState), unsigned(s.BootNonce >> 32),
              unsigned(s.BootNonce & 0xffffffffU));
    } else {
        IOLog("CB-REBS status present=%u len=%u decoded=0\n",
              unsigned(gSummary.statusPresent), unsigned(gSummary.statusLength));
    }
    if (!gSummary.headerValid || !gSummary.assessmentValid) {
        IOLog("CB-REBS record-invalid header=%u assess=%u\n",
              unsigned(gSummary.headerValid), unsigned(gSummary.assessmentValid));
        return;
    }
    const RPM_EBS_ASSESSMENT &a = gSummary.assessment;
    IOLog("CB-REBS assess ok=1 fmt=%u sealed=%u crc=%u ident=%u complete=%u order=%u attempt=%u alloc=%u\n",
          unsigned(a.FormatValid), unsigned(a.Sealed), unsigned(a.CrcValid),
          unsigned(a.ImageIdentityValid), unsigned(a.CaptureComplete),
          unsigned(a.CallbackOrderNpaBeforeGlink), unsigned(a.SuccessAttempt),
          unsigned(a.NpaAllocationVerified));
    IOLog("CB-REBS npa pre=%u,%u,%u,%u post=%u,%u,%u,%u waiter=%u msg=%u preV=%u postV=%u ctx=%u\n",
          unsigned(a.NpaBeforeCounts[0]), unsigned(a.NpaBeforeCounts[1]),
          unsigned(a.NpaBeforeCounts[2]), unsigned(a.NpaBeforeCounts[3]),
          unsigned(a.NpaAfterCounts[0]), unsigned(a.NpaAfterCounts[1]),
          unsigned(a.NpaAfterCounts[2]), unsigned(a.NpaAfterCounts[3]),
          unsigned(a.NpaWaiterActivity), unsigned(a.NpaMessageIdNext),
          unsigned(a.NpaBeforeSnapshotValid), unsigned(a.NpaAfterSnapshotValid),
          unsigned(a.NpaContextStable));
    IOLog("CB-REBS verdict empty=%u unfinished=%u completed=%u waiter=%u blockers=%08x\n",
          unsigned(a.NpaQueuesEmptyObserved), unsigned(a.NpaUnfinishedObserved),
          unsigned(a.NpaCompletedUnretiredObserved), unsigned(a.NpaWaiterActiveObserved),
          unsigned(a.Blockers));
    if (gSummary.diagnosticsPresent) {
        const RPM_EBS_DIAGNOSTICS &d = gSummary.diagnostics;
        IOLog("CB-REBS diag-gate magic=%08x ver=%u flags=%x hits=%u rejects=%u last=%u calls=%u cand=%u rej=%u first=%u mask=%08x blocked=%u filtered=%u\n",
              unsigned(d.Magic), unsigned(d.Version), unsigned(d.Flags),
              unsigned(d.GateHits), unsigned(d.GateRejects), unsigned(d.GateLastReject),
              unsigned(d.AllocHookCalls), unsigned(d.AllocHookCandidates),
              unsigned(d.AllocHookRejects), unsigned(d.AllocFirstReject),
              unsigned(d.AllocRejectMask), unsigned(d.AllocBlockedState),
              unsigned(d.AllocFiltered));
        IOLog("CB-REBS diag-npa ready=%u failclosed=%u alloc=%u allocfail=%u nextgen=%u nextseq=%u ok=%u failed=%u preTok=%u preSample=%u postTok=%u postSample=%u\n",
              unsigned(d.TrackerReady), unsigned(d.TrackerFailClosed),
              unsigned(d.TrackerAllocSuccess), unsigned(d.TrackerAllocFailure),
              unsigned(d.TrackerNextGeneration), unsigned(d.TrackerNextSequence),
              unsigned(d.NpaSamplesOk), unsigned(d.NpaSamplesFailed),
              unsigned(d.NpaBeforeTokenReason), unsigned(d.NpaBeforeSampleReason),
              unsigned(d.NpaAfterTokenReason), unsigned(d.NpaAfterSampleReason));
    }
    if (gSummary.trackerDiagnosticsPresent) {
        const RPM_EBS_TRACKER_DIAGNOSTICS &t = gSummary.trackerDiagnostics;
        IOLog("CB-REBS diag-tracker magic=%08x ver=%u tv=%u cap=%u size=%u ready=%u fc=%u close=%u live=%u peak=%u gen=%u seq=%u\n",
              unsigned(t.Magic), unsigned(t.Version), unsigned(t.TrackerVersion),
              unsigned(t.TrackerCapacity), unsigned(t.TrackerStructSize),
              unsigned(t.TrackerReady), unsigned(t.TrackerFailClosed),
              unsigned(t.TrackerCloseReason), unsigned(t.LiveCount), unsigned(t.PeakLive),
              unsigned(t.NextGeneration), unsigned(t.NextSequence));
        IOLog("CB-REBS diag-life alloc=%u allocfail=%u recRej=%u free=%u freeUnk=%u freeDbl=%u reuse=%u evict=%u dup=%u inv=%u\n",
              unsigned(t.AllocSuccess), unsigned(t.AllocFailure), unsigned(t.RecordReject),
              unsigned(t.FreeSuccess), unsigned(t.FreeUnknown), unsigned(t.FreeDouble),
              unsigned(t.ReuseDetected), unsigned(t.EvictedTombstones),
              unsigned(t.DuplicateLive), unsigned(t.InvalidArguments));
    }
    for (uint32_t i = 0U; i < gSummary.eventCount; ++i) {
        const RPM_EBS_EVENT &ev = gSummary.events[i];
        IOLog("CB-REBS ev seq=%u att=%u stage=%u flags=%04x fail=%u c=%u,%u,%u,%u w=%u m=%u gen=%u seq2=%u\n",
              unsigned(ev.Sequence), unsigned(ev.Attempt), unsigned(ev.Stage),
              unsigned(ev.Flags), unsigned(ev.FailureReason),
              unsigned(ev.CountFirst[0]), unsigned(ev.CountFirst[1]),
              unsigned(ev.CountFirst[2]), unsigned(ev.CountFirst[3]),
              unsigned(ev.WaiterFirst), unsigned(ev.MessageIdFirst),
              unsigned(ev.AllocationGeneration), unsigned(ev.AllocationSequence));
        if (gSummary.glinkHandoffPresent) {
            IOLog("CB-REBS evx seq=%u c2=%u,%u,%u,%u img=%llx cb=%llx tick=%llu\n",
                  unsigned(ev.Sequence),
                  unsigned(ev.CountSecond[0]), unsigned(ev.CountSecond[1]),
                  unsigned(ev.CountSecond[2]), unsigned(ev.CountSecond[3]),
                  static_cast<unsigned long long>(ev.ImageBase),
                  static_cast<unsigned long long>(ev.CallbackAddress),
                  static_cast<unsigned long long>(ev.Tick));
        }
    }
    if (gSummary.glinkHandoffPresent && gSummary.glinkHandoffValid) {
        const RPM_GLINK_HANDOFF_ASSESSMENT &g = gSummary.glinkHandoff;
        const unsigned wrapperOnly =
            (g.Blockers & RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY) != 0U ? 1U : 0U;
        IOLog("CB-REBS glink outcome=%u history=%u coverage=%u local=%u tx=%u zero=%u post=%u blockers=%08x attempt=%u wrapper=%u\n",
              unsigned(g.Outcome), unsigned(g.HistoryState),
              unsigned(g.CoverageValid), unsigned(g.LocalPathComplete),
              unsigned(g.TxPublished), unsigned(g.ZeroSeen), unsigned(g.PostAccess),
              unsigned(g.Blockers), unsigned(g.Attempt), wrapperOnly);
    }
    if (gSummary.headerValid) {
        const RPM_GLINK_RETURN_W0_ASSESSMENT &w = gSummary.glinkReturnW0;
        const uint64_t nonce = gSummary.statusDecoded
            ? gSummary.status.BootNonce : 0ULL;
        IOLog("CB-REBS glink-w0 present=%u valid=%u w0=%08x attempt=%u seq=%u blockers=%08x nonce=%08x%08x\n",
              unsigned(w.Present), unsigned(w.Valid), unsigned(w.W0),
              unsigned(w.Attempt), unsigned(w.Sequence),
              unsigned(w.Blockers), unsigned(nonce >> 32),
              unsigned(nonce & 0xffffffffULL));
    }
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

struct DiagnosticEbsView {
    bool chosenPresent = false;
    bool slotPresent = false;
    bool headerValid = false;
    bool assessmentValid = false;
    bool statusDecoded = false;
    bool orderDiagnosticsPresent = false;
    bool orderDiagnosticsValid = false;
    bool glinkHandoffPresent = false;
    bool glinkHandoffValid = false;
    bool glinkReturnW0Present = false;
    bool glinkReturnW0Valid = false;
    bool tailPresent = false;
    bool tailComplete = false;
    RPM_EBS_HEADER header = {};
    RPM_EBS_ASSESSMENT assessment = {};
    RPM_EBS_ORDER_DIAGNOSTICS orderDiagnostics = {};
    RPM_EBS_TAIL_DIAG_RAW tailDiag = {};
    RPM_GLINK_RETURN_W0_ASSESSMENT glinkReturnW0 = {};
    RPM_EBS_STATUS status = {};
    uint32_t eventCount = 0U;
    RPM_EBS_EVENT events[RPM_TRACE_BUNDLE_MAX_EVENTS] = {};
};

static inline DiagnosticEbsView diagnosticEbsView()
{
    DiagnosticEbsView view;
    view.chosenPresent = gSummary.chosenPresent;
    view.slotPresent = gSummary.slotPresent;
    view.headerValid = gSummary.headerValid;
    view.assessmentValid = gSummary.assessmentValid;
    view.statusDecoded = gSummary.statusDecoded;
    view.orderDiagnosticsPresent = gSummary.orderDiagnosticsPresent;
    view.orderDiagnosticsValid = gSummary.orderDiagnosticsValid;
    view.glinkHandoffPresent = gSummary.glinkHandoffPresent;
    view.glinkHandoffValid = gSummary.glinkHandoffValid;
    view.glinkReturnW0Present = gSummary.glinkReturnW0Present;
    view.glinkReturnW0Valid = gSummary.glinkReturnW0Valid;
    view.tailPresent = gSummary.tailPresent;
    view.tailComplete = gSummary.tailComplete;
    view.header = gSummary.header;
    view.assessment = gSummary.assessment;
    view.orderDiagnostics = gSummary.orderDiagnostics;
    view.tailDiag = gSummary.tailDiag;
    view.glinkReturnW0 = gSummary.glinkReturnW0;
    view.status = gSummary.status;
    view.eventCount = gSummary.eventCount;
    const uint32_t count = gSummary.eventCount < RPM_TRACE_BUNDLE_MAX_EVENTS
        ? gSummary.eventCount : RPM_TRACE_BUNDLE_MAX_EVENTS;
    for (uint32_t i = 0U; i < count; ++i) view.events[i] = gSummary.events[i];
    return view;
}
static inline uint64_t diagnosticBootNonce()
{
    /* The CB-REBS status line is the printed correlation identifier. Do not
       silently substitute the record-header nonce if that status is absent. */
    if (gSummary.statusPresent && gSummary.statusDecoded)
        return gSummary.status.BootNonce;
    return 0ull;
}

static inline void runOnce()
{
    /* This entry is called unconditionally from Native startup.  The
       calibration reader has its own cb-dbgcal=1 gate and must run even when
       cb-rebs is absent, before the REBS early return below. */
    cheeseburger_rpm_debug_cal_io::runOnce();

    /* Cross-check both the exact token used by DarwinBoot and XNU's own
       numeric boot-argument parser; any mismatch leaves the reader silent. */
    if (!RpmEbsBootArgIsOne(PE_boot_args(), "cb-rebs")) {
        return;
    }
    uint32_t enabled = 0U;
    if (PE_parse_boot_argn("cb-rebs", &enabled, sizeof(enabled)) == 0 ||
        enabled != 1U) {
        return;
    }
    if (gStarted) return;
    gStarted = true;
    captureSummary();
    thread_t thread = nullptr;
    if (kernel_thread_start(reportThread, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}

}  // namespace cheeseburger_rpm_ebs_io
