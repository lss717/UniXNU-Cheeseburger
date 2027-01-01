// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.95 independent read-only USB firmware-state diagnostic reader.
// Silent unless the exact cb-usbdiag=1 boot argument is present.  It only
// copies the ADT property and emits bounded summary/chunk lines over the
// existing binary USB console; it never calls UEFI services or writes USB/RPM.
#pragma once

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#include <string.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <stdint.h>

#include "../CheeseburgerUsb/CheeseburgerUsb.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmUsbDiag.h"
#include "../DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h"

namespace cheeseburger_rpm_usb_diag_io {

static constexpr uint8_t kExpectedUsbConfigSha256[32] = {
    0xc8,0x14,0x50,0xd1,0x39,0xad,0xbb,0x7b,0xc1,0x74,0x4a,0x2d,0xc2,0x13,0x88,0xe3,
    0x5d,0xac,0x78,0x76,0x91,0x32,0x24,0xd0,0x4b,0x1c,0x29,0x8c,0x4f,0x38,0x6d,0x6f
};

struct CachedSummary {
    bool chosenPresent = false;
    bool present = false;
    bool zero = true;
    bool formatValid = false;
    bool identityValid = false;
    uint32_t length = 0U;
    uint32_t storedCrc = 0U;
    uint32_t actualCrc = 0U;
    RPM_USB_DIAG_RECORD record = {};
};

static CachedSummary gSummary;
static bool gStarted = false;

static bool phaseStateValid(uint32_t state)
{
    return state <= RPM_USB_DIAG_STATE_UNOBSERVABLE;
}

static void captureSummary()
{
    gSummary = {};
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    if (chosen == nullptr) return;
    gSummary.chosenPresent = true;
    OSData *data = OSDynamicCast(OSData, chosen->getProperty(RPM_USB_DIAG_PROPERTY));
    if (data != nullptr) {
        const size_t length = data->getLength();
        gSummary.present = true;
        gSummary.length = length > 0xffffffffU ? 0xffffffffU : static_cast<uint32_t>(length);
        if ((data->getBytesNoCopy() != nullptr) && (length == sizeof(gSummary.record))) {
            memcpy(&gSummary.record, data->getBytesNoCopy(), sizeof(gSummary.record));
            gSummary.zero = true;
            const uint8_t *raw = reinterpret_cast<const uint8_t *>(&gSummary.record);
            for (uint32_t i = 0U; i < sizeof(gSummary.record); ++i) {
                if (raw[i] != 0U) { gSummary.zero = false; break; }
            }
        }
    }
    chosen->release();
    if (!gSummary.present || (gSummary.length != sizeof(gSummary.record)) ||
        gSummary.zero) return;

    const RPM_USB_DIAG_RECORD &r = gSummary.record;
    gSummary.storedCrc = r.Trailer.Crc32;
    gSummary.actualCrc = RpmUsbDiagCrc32(
        reinterpret_cast<const uint8_t *>(&r), RPM_USB_DIAG_CRC_OFFSET);
    gSummary.formatValid =
        (r.Header.Magic == RPM_USB_DIAG_MAGIC) &&
        (r.Header.Version == RPM_USB_DIAG_VERSION) &&
        (r.Header.HeaderSize == RPM_USB_DIAG_HEADER_SIZE) &&
        (r.Header.TotalSize == RPM_USB_DIAG_SIZE) &&
        (r.Header.BootNonce != 0U) &&
        (gSummary.storedCrc == gSummary.actualCrc) &&
        (r.Trailer.HandoffRecordValid == 0U) &&
        (r.Trailer.HandoffKind == RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY) &&
        phaseStateValid(r.Phases[0].State) &&
        phaseStateValid(r.Phases[1].State) &&
        phaseStateValid(r.Callback.State);
    gSummary.identityValid =
        (memcmp(r.Header.UsbImageSha256, kExpectedUsbConfigSha256,
                sizeof(kExpectedUsbConfigSha256)) == 0);
}

static void emitChunk(const uint8_t *data, uint32_t offset, uint32_t length)
{
    static const char digits[] = "0123456789abcdef";
    char text[RPM_USB_DIAG_CONSOLE_CHUNK_BYTES * 2U + 1U];
    if (length > RPM_USB_DIAG_CONSOLE_CHUNK_BYTES) return;
    for (uint32_t i = 0U; i < length; ++i) {
        text[i * 2U] = digits[(data[offset + i] >> 4U) & 0xfU];
        text[i * 2U + 1U] = digits[data[offset + i] & 0xfU];
    }
    text[length * 2U] = 0;
    IOLog("CB-USBD chunk off=%u len=%u hex=%s\n", offset, length, text);
}

static void emitSummary()
{
    if (!gSummary.present) {
        IOLog("CB-USBD hdr chosen=%u present=0 len=0 zero=1 valid=0\n",
              gSummary.chosenPresent ? 1U : 0U);
        return;
    }
    const RPM_USB_DIAG_RECORD &r = gSummary.record;
    IOLog("CB-USBD hdr chosen=1 present=1 len=%u zero=%u valid=%u ident=%u nonce=%016llx src=%08x fail=%u crc=%08x/%08x handoff_valid=%u handoff_kind=%u\n",
          gSummary.length, gSummary.zero ? 1U : 0U,
          gSummary.formatValid ? 1U : 0U, gSummary.identityValid ? 1U : 0U,
          static_cast<unsigned long long>(r.Header.BootNonce),
          unsigned(r.Header.SourceMask), unsigned(r.Header.Failure),
          unsigned(gSummary.storedCrc), unsigned(gSummary.actualCrc),
          unsigned(r.Trailer.HandoffRecordValid), unsigned(r.Trailer.HandoffKind));
    if (!gSummary.formatValid) return;
    const RPM_USB_DIAG_PHASE &pre = r.Phases[0];
    const RPM_USB_DIAG_PHASE &post = r.Phases[1];
    IOLog("CB-USBD pre st=%u fl=%x fb=%u base=%llx size=%llx rv=%llx cv=%llx ebs=%llx tog=%llx sta=%llx tim=%llx ovr=%llx hst=%llx dev=%llx rcm=%llx ccm=%llx reads=%u\n",
          unsigned(pre.State), unsigned(pre.Flags), unsigned(pre.Failure),
          static_cast<unsigned long long>(pre.ImageBase),
          static_cast<unsigned long long>(pre.ImageSize),
          static_cast<unsigned long long>(pre.RootRevision),
          static_cast<unsigned long long>(pre.ClientRevision),
          static_cast<unsigned long long>(pre.EventEbs),
          static_cast<unsigned long long>(pre.EventToggle),
          static_cast<unsigned long long>(pre.EventStart),
          static_cast<unsigned long long>(pre.EventTimer),
          static_cast<unsigned long long>(pre.Override),
          static_cast<unsigned long long>(pre.HostOwner),
          static_cast<unsigned long long>(pre.DeviceOwner),
          static_cast<unsigned long long>(pre.RootCoreMode),
          static_cast<unsigned long long>(pre.ClientCoreMode), unsigned(pre.ReadCount));
    IOLog("CB-USBD cb st=%u fl=%x fb=%u ent=%u ret=%u ev_b=%llx/%llx/%llx/%llx ev_a=%llx/%llx/%llx/%llx\n",
          unsigned(r.Callback.State), unsigned(r.Callback.Flags),
          unsigned(r.Callback.Failure), unsigned(r.Callback.EnterCount),
          unsigned(r.Callback.ReturnCount),
          static_cast<unsigned long long>(r.Callback.EventBefore[0]),
          static_cast<unsigned long long>(r.Callback.EventBefore[1]),
          static_cast<unsigned long long>(r.Callback.EventBefore[2]),
          static_cast<unsigned long long>(r.Callback.EventBefore[3]),
          static_cast<unsigned long long>(r.Callback.EventAfter[0]),
          static_cast<unsigned long long>(r.Callback.EventAfter[1]),
          static_cast<unsigned long long>(r.Callback.EventAfter[2]),
          static_cast<unsigned long long>(r.Callback.EventAfter[3]));
    IOLog("CB-USBD post st=%u fl=%x fb=%u base=%llx size=%llx rv=%llx cv=%llx ebs=%llx tog=%llx sta=%llx tim=%llx ovr=%llx hst=%llx dev=%llx rcm=%llx ccm=%llx reads=%u\n",
          unsigned(post.State), unsigned(post.Flags), unsigned(post.Failure),
          static_cast<unsigned long long>(post.ImageBase),
          static_cast<unsigned long long>(post.ImageSize),
          static_cast<unsigned long long>(post.RootRevision),
          static_cast<unsigned long long>(post.ClientRevision),
          static_cast<unsigned long long>(post.EventEbs),
          static_cast<unsigned long long>(post.EventToggle),
          static_cast<unsigned long long>(post.EventStart),
          static_cast<unsigned long long>(post.EventTimer),
          static_cast<unsigned long long>(post.Override),
          static_cast<unsigned long long>(post.HostOwner),
          static_cast<unsigned long long>(post.DeviceOwner),
          static_cast<unsigned long long>(post.RootCoreMode),
          static_cast<unsigned long long>(post.ClientCoreMode), unsigned(post.ReadCount));
    for (uint32_t offset = 0U; offset < RPM_USB_DIAG_SIZE;
         offset += RPM_USB_DIAG_CONSOLE_CHUNK_BYTES) {
        const uint32_t remaining = RPM_USB_DIAG_SIZE - offset;
        const uint32_t length = remaining < RPM_USB_DIAG_CONSOLE_CHUNK_BYTES
            ? remaining : RPM_USB_DIAG_CONSOLE_CHUNK_BYTES;
        emitChunk(reinterpret_cast<const uint8_t *>(&r), offset, length);
    }
    IOLog("CB-USBD end handoff_ready=0 r3=0 note=software-observation-only\n");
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

struct DiagnosticUsbView {
    bool present = false;
    bool formatValid = false;
    bool identityValid = false;
    bool callbackComplete = false;
    RPM_USB_DIAG_RECORD record = {};
};

static inline DiagnosticUsbView diagnosticUsbView()
{
    DiagnosticUsbView view;
    view.present = gSummary.present;
    view.formatValid = gSummary.formatValid;
    view.identityValid = gSummary.identityValid;
    view.record = gSummary.record;
    const RPM_USB_DIAG_RECORD &r = gSummary.record;
    const uint32_t need = RPM_USB_DIAG_CALLBACK_FLAG_IDENTITY_VERIFIED |
                          RPM_USB_DIAG_CALLBACK_FLAG_BEFORE_CAPTURED |
                          RPM_USB_DIAG_CALLBACK_FLAG_AFTER_CAPTURED;
    view.callbackComplete = gSummary.formatValid &&
        r.Callback.State == RPM_USB_DIAG_CALLBACK_RETURNED &&
        r.Callback.Failure == RPM_USB_DIAG_FAIL_NONE &&
        r.Callback.EnterCount == 1U && r.Callback.ReturnCount == 1U &&
        (r.Callback.Flags & need) == need;
    return view;
}
static inline void runOnce()
{
    if (!RpmEbsBootArgIsOne(PE_boot_args(), "cb-usbdiag")) return;
    uint32_t enabled = 0U;
    if ((PE_parse_boot_argn("cb-usbdiag", &enabled, sizeof(enabled)) == 0) ||
        (enabled != 1U)) return;
    if (gStarted) return;
    gStarted = true;
    captureSummary();
    thread_t thread = nullptr;
    if (kernel_thread_start(reportThread, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}

}  // namespace cheeseburger_rpm_usb_diag_io
