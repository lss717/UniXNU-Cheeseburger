// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.118 independent read-only handoff-boundary evidence reader.
// Default-off: runs only for the exact cb-rebs=1 boot argument. It reads the
// preallocated ADT record, validates its CRC and emits a bounded summary plus
// fixed chunks over the existing XNU console path. It never calls UEFI, maps
// MMIO, consumes a FIFO index, or authorizes RPM/VERSION/OPEN.
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#include <string.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "../CheeseburgerUsb/CheeseburgerUsb.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmHandoffEvidence.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"

namespace cheeseburger_rpm_handoff_evidence_io {

static constexpr uint32_t kChunkBytes = 64u;

struct CachedSummary {
    bool chosenPresent = false;
    bool present = false;
    bool zero = true;
    bool formatValid = false;
    uint32_t length = 0U;
    RPM_EBS_U8 raw[RPM_HANDOFF_EVIDENCE_SIZE] = {};
    RPM_HANDOFF_EVIDENCE_VIEW view = {};
};

static CachedSummary gSummary;
static bool gStarted = false;

static void captureSummary()
{
    gSummary = {};
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (chosen == nullptr) return;
    gSummary.chosenPresent = true;
    OSData *data = OSDynamicCast(
        OSData, chosen->getProperty(RPM_HANDOFF_EVIDENCE_PROPERTY));
    if (data != nullptr) {
        const size_t length = data->getLength();
        gSummary.present = true;
        gSummary.length = length > 0xffffffffU ? 0xffffffffU : static_cast<uint32_t>(length);
        if ((data->getBytesNoCopy() != nullptr) &&
            (length == RPM_HANDOFF_EVIDENCE_SIZE)) {
            memcpy(gSummary.raw, data->getBytesNoCopy(), RPM_HANDOFF_EVIDENCE_SIZE);
            gSummary.zero = true;
            for (uint32_t i = 0U; i < RPM_HANDOFF_EVIDENCE_SIZE; ++i) {
                if (gSummary.raw[i] != 0U) { gSummary.zero = false; break; }
            }
        }
    }
    chosen->release();
    if (!gSummary.present || (gSummary.length != RPM_HANDOFF_EVIDENCE_SIZE) ||
        gSummary.zero) {
        return;
    }
    gSummary.formatValid = RpmHandoffEvidenceParse(
        gSummary.raw, gSummary.length, &gSummary.view) != 0;
}

static void emitChunk(const RPM_EBS_U8 *data, uint32_t offset, uint32_t length)
{
    static const char digits[] = "0123456789abcdef";
    char text[kChunkBytes * 2U + 1U];
    if (length > kChunkBytes) return;
    for (uint32_t i = 0U; i < length; ++i) {
        text[i * 2U] = digits[(data[offset + i] >> 4U) & 0xfU];
        text[i * 2U + 1U] = digits[data[offset + i] & 0xfU];
    }
    text[length * 2U] = 0;
    IOLog("CB-HEV chunk off=%u len=%u hex=%s\n", offset, length, text);
}

static void emitSummary()
{
    if (!gSummary.present) {
        IOLog("CB-HEV hdr chosen=%u present=0 len=0 zero=1 valid=0\n",
              gSummary.chosenPresent ? 1U : 0U);
        return;
    }
    const RPM_HANDOFF_EVIDENCE_VIEW &v = gSummary.view;
    IOLog("CB-HEV hdr chosen=1 present=1 len=%u zero=%u valid=%u fail=%u stage=%u nonce=%016llx attempt=%u handles=%u unique=%u imgsize=%u flags=%08x enum=%08x source=%08x unknown=%08x toc=%u/%u queue=%u pre=%08x post=%08x ebsret=%u used=%u sampled=%u crc=%08x/%08x\n",
          gSummary.length, gSummary.zero ? 1U : 0U,
          gSummary.formatValid ? 1U : 0U, v.Failure, v.Stage,
          static_cast<unsigned long long>(v.BootNonce),
          v.Attempt, v.ProtocolHandleCount, v.UniqueInterfaceCount,
          v.GlinkImageSize, v.Flags, v.EnumerationFlags, v.SourceMask,
          v.UnknownMask, v.TocStatus, v.TocReadCount, v.LocalQueueStatus,
          v.PreEbsMarker, v.PostEbsMarker, v.EbsReturnStatus,
          v.EbsAttemptsUsed, v.PostEbsSampled, v.StoredCrc32, v.ActualCrc32);
    if (!gSummary.formatValid) return;
    for (uint32_t offset = 0U; offset < RPM_HANDOFF_EVIDENCE_SIZE;
         offset += kChunkBytes) {
        const uint32_t remaining = RPM_HANDOFF_EVIDENCE_SIZE - offset;
        const uint32_t length = remaining < kChunkBytes ? remaining : kChunkBytes;
        emitChunk(gSummary.raw, offset, length);
    }
    IOLog("CB-HEV end admission=0 r3=0 note=protocol-instance-evidence-only\n");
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

static inline void runOnce()
{
    if (!RpmEbsBootArgIsOne(PE_boot_args(), "cb-rebs")) return;
    uint32_t enabled = 0U;
    if ((PE_parse_boot_argn("cb-rebs", &enabled, sizeof(enabled)) == 0) ||
        (enabled != 1U)) return;
    if (gStarted) return;
    gStarted = true;
    captureSummary();
    thread_t thread = nullptr;
    if (kernel_thread_start(reportThread, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}

} // namespace cheeseburger_rpm_handoff_evidence_io
