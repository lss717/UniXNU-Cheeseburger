// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.97 same-boot RPM trace bundle producer inside XNU.
//
// This module is silent unless the exact cb-rpm-bundle=1 token is present.
// It only packages observations already obtained by the default-off REBS,
// CB-RAD and USB diagnostic readers and hands one bounded UXNL1 type-5 frame
// to the existing USB logger.  It adds no MMIO, USB, RPM, SCM or SSR action.
#pragma once

#include <stdint.h>
#include <string.h>
#include <pexpert/pexpert.h>
#include "CheeseburgerRpmEbs.h"
#include "CheeseburgerRpmUsbDiagXnu.h"
#include "CheeseburgerRpmApDescDiag.h"
#include "CheeseburgerRpmTocDiag.h"
#include "../CheeseburgerUsb/RpmTraceBundleCore.h"
#include "../CheeseburgerUsb/native/USBConsoleBridge.h"

namespace cheeseburger_rpm_trace_bundle_io {

static RPM_TRACE_BUNDLE gBundle;
static RPM_EBS_TAIL_DIAG_RAW gTailRaw;
static bool gTailPresent;
static volatile uint32_t gState; /* 0 disabled/initial, 1 begun, 2 offered, 3 failed */

static inline bool selected()
{
    uint32_t value = 0U;
    const bool parsed = PE_parse_boot_argn(
        "cb-rpm-bundle", &value, sizeof(value)) != 0;
    return parsed && value == 1U && RpmEbsBootArgIsOne(
        PE_boot_args(), "cb-rpm-bundle");
}

static inline void begin()
{
    if (!selected() || __atomic_load_n(&gState, __ATOMIC_ACQUIRE) != 0U)
        return;
    uint32_t expected = 0U;
    if (!__atomic_compare_exchange_n(&gState, &expected, 1U, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;

    RpmTraceBundleInit(&gBundle, unixnu_log_boot_id(),
                       unixnu_log_monotonic_ticks());
    const cheeseburger_rpm_usb_diag_io::DiagnosticUsbView usb =
        cheeseburger_rpm_usb_diag_io::diagnosticUsbView();
    RpmTraceBundleImportUsb(&gBundle, usb.present ? 1U : 0U,
                            &usb.record, usb.identityValid ? 1U : 0U);

    const cheeseburger_rpm_ebs_io::DiagnosticEbsView ebs =
        cheeseburger_rpm_ebs_io::diagnosticEbsView();
    gTailPresent = ebs.tailPresent;
    gTailRaw = ebs.tailDiag;
    RPM_TRACE_EBS_SOURCE source = {};
    source.Present = ebs.slotPresent ? 1U : 0U;
    source.HeaderValid = ebs.headerValid ? 1U : 0U;
    source.AssessmentValid = ebs.assessmentValid ? 1U : 0U;
    source.StatusDecoded = ebs.statusDecoded ? 1U : 0U;
    source.GlinkHandoffPresent = ebs.glinkHandoffPresent ? 1U : 0U;
    source.GlinkHandoffValid = ebs.glinkHandoffValid ? 1U : 0U;
    source.EventAvailable = ebs.eventCount;
    source.OrderDiagnosticsPresent = ebs.orderDiagnosticsPresent ? 1U : 0U;
    source.Header = &ebs.header;
    source.Assessment = &ebs.assessment;
    source.Status = &ebs.status;
    source.Events = ebs.events;
    source.OrderDiagnostics = &ebs.orderDiagnostics;
    RpmTraceBundleImportEbs(&gBundle, &source);
}

static inline uint32_t phaseNumber(const char *phase)
{
    if (phase == nullptr) return 0U;
    if (strcmp(phase, "postebs") == 0) return RPM_TRACE_AP_POSTEBS;
    if (strcmp(phase, "first") == 0) return RPM_TRACE_AP_FIRST;
    if (strcmp(phase, "prelocal") == 0) return RPM_TRACE_AP_PRELOCAL;
    return 0U;
}

static inline void recordApPhase(
    const char *phase,
    uint32_t gate,
    bool gateRun,
    bool accessOk,
    bool mapOk,
    unsigned tocRc,
    uint32_t txOffset, uint32_t txBytes,
    uint32_t rxOffset, uint32_t rxBytes,
    const cheeseburger_rpm_ap_desc_diag::Sample &sample,
    const cheeseburger_rpm_ap_desc_diag::Delta *delta,
    uint32_t previousLocalOps,
    uint64_t nonce)
{
    if (!selected() || __atomic_load_n(&gState, __ATOMIC_ACQUIRE) == 0U)
        return;
    const uint32_t number = phaseNumber(phase);
    if (number == 0U) return;

    RPM_TRACE_AP_INPUT input = {};
    input.Phase = number;
    input.Gate = gate;
    input.TocRc = tocRc;
    input.Nonce = nonce;
    input.TxOffset = txOffset;
    input.TxBytes = txBytes;
    input.RxOffset = rxOffset;
    input.RxBytes = rxBytes;
    input.LocalOps = sample.local_ops;
    input.Reads = sample.reads;
    input.LocalOpsDelta = sample.local_ops >= previousLocalOps
        ? sample.local_ops - previousLocalOps : 0U;
    input.TxRead = sample.tx_read;
    input.TxWrite = sample.tx_write;
    input.RxRead = sample.rx_read;
    input.RxWrite = sample.rx_write;
    input.TxRead2 = sample.tx_read2;
    input.TxWrite2 = sample.tx_write2;
    input.RxRead2 = sample.rx_read2;
    input.RxWrite2 = sample.rx_write2;
    input.Valid = sample.valid ? 1U : 0U;
    input.TxValid = sample.tx_valid ? 1U : 0U;
    input.RxValid = sample.rx_valid ? 1U : 0U;
    input.TxStable = sample.tx_stable ? 1U : 0U;
    input.RxStable = sample.rx_stable ? 1U : 0U;
    if (delta != nullptr) {
        input.ChangeClass = static_cast<uint32_t>(delta->change_class);
        input.DeltaMask = delta->mask;
    }

    if (!gateRun) {
        input.Status = RPM_TRACE_AP_STATUS_GATE_SKIPPED;
        input.Valid = input.TxValid = input.RxValid = 0U;
        input.TxStable = input.RxStable = 0U;
    } else if (!accessOk) {
        input.Status = RPM_TRACE_AP_STATUS_ACCESS_BUSY;
        input.Valid = input.TxValid = input.RxValid = 0U;
        input.TxStable = input.RxStable = 0U;
    } else if (!mapOk || !sample.valid) {
        input.Status = RPM_TRACE_AP_STATUS_INVALID;
    } else {
        input.Status = RPM_TRACE_AP_STATUS_VALID;
    }
    RpmTraceBundleRecordAp(&gBundle, &input);
}

static inline void offer()
{
    if (!selected()) return;
    uint32_t expected = 1U;
    if (!__atomic_compare_exchange_n(&gState, &expected, 2U, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return;
    RpmTraceBundleFinalize(&gBundle);
    if (!RpmTraceBundleBasicValid(reinterpret_cast<const uint8_t *>(&gBundle),
                                  RPM_TRACE_BUNDLE_SIZE)) {
        __atomic_store_n(&gState, 3U, __ATOMIC_RELEASE);
        return;
    }
    const int offer_result = ml_usb_console_rpm_bundle_offer(
        1U, &gBundle, RPM_TRACE_BUNDLE_SIZE);
    if (offer_result == 0) {
        __atomic_store_n(&gState, 3U, __ATOMIC_RELEASE);
        return;
    }
    if (gTailPresent) {
        RPM_EBS_TAIL_DIAG_RECORD tail = {};
        if (RpmTraceBundleBuildTailDiag(&gBundle, &gTailRaw, &tail) != 0U) {
            (void)ml_usb_console_rpm_tail_offer(
                1U, &tail, RPM_EBS_TAIL_DIAG_RECORD_SIZE);
        }
    }
}

}  // namespace cheeseburger_rpm_trace_bundle_io