// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.95 host compile-time layout check.  This does not inspect a device.
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>

#include "CheeseburgerRpmUsbDiag.h"

static_assert(RPM_USB_DIAG_HEADER_SIZE == 64u, "header");
static_assert(RPM_USB_DIAG_PHASE_SIZE == 192u, "phase");
static_assert(RPM_USB_DIAG_CALLBACK_OFFSET == 0x1c0u, "callback");
static_assert(RPM_USB_DIAG_TRAILER_OFFSET == 0x240u, "trailer");
static_assert(RPM_USB_DIAG_CRC_OFFSET == 0x27cu, "crc");
static_assert(RPM_USB_DIAG_CONSOLE_CHUNK_BYTES == 96u, "console-chunk");
static_assert(sizeof(RPM_USB_DIAG_RECORD) == 640u, "record");
static_assert(offsetof(RPM_USB_DIAG_RECORD, Callback) == 0x1c0u, "callback-offset");

int main()
{
  RPM_USB_DIAG_RECORD record{};
  record.Header.Magic = RPM_USB_DIAG_MAGIC;
  record.Header.Version = RPM_USB_DIAG_VERSION;
  record.Header.HeaderSize = RPM_USB_DIAG_HEADER_SIZE;
  record.Header.TotalSize = RPM_USB_DIAG_SIZE;
  record.Header.Flags = RPM_USB_DIAG_FLAG_READ_ONLY |
                        RPM_USB_DIAG_FLAG_NO_HANDOFF_RECORD |
                        RPM_USB_DIAG_FLAG_NO_POST_EBS_FW_SERVICES;
  record.Header.BootNonce = 1u;
  record.Header.SourceMask = RPM_USB_DIAG_SOURCE_STATIC_AUDIT |
                             RPM_USB_DIAG_SOURCE_HOST_MODEL;
  record.Phases[RPM_USB_DIAG_PHASE_PRE_MAP].State = RPM_USB_DIAG_STATE_OBSERVED;
  record.Phases[RPM_USB_DIAG_PHASE_POST_EBS].State = RPM_USB_DIAG_STATE_UNOBSERVABLE;
  record.Callback.State = RPM_USB_DIAG_CALLBACK_NOT_RUN;
  record.Trailer.HandoffRecordValid = 0u;
  record.Trailer.HandoffKind = RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY;
  record.Trailer.PhaseMask = 1u;
  const uint8_t vector[] = {'1','2','3','4','5','6','7','8','9'};
  if (RpmUsbDiagCrc32(vector, sizeof(vector)) != 0xcbf43926u)
    return 1;
  if (sizeof(record) != RPM_USB_DIAG_SIZE ||
      record.Trailer.HandoffRecordValid != 0u)
    return 1;
  std::puts("PASS: R2.95 USB diagnostic record layout (host model only)");
  return 0;
}
