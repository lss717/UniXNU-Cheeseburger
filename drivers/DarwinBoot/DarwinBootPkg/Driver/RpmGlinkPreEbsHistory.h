/** @file
  R2.71 host model for a single-boot pre-EBS Glink history sidecar.

  This is NOT wired into the firmware.  It models the minimum state needed
  to preserve information from GlinkDxe load time across RpmEbsCaptureInit's
  zeroing of the 4608-byte REBS record.  The sidecar is a separate
  caller-provided object and is imported only as the payload of the normal
  PROBE_ENTER event; it never writes into an existing REBS event or tracker
  region.

  Deployment contract (not implemented by this host-only header):
    * the sidecar is allocated by the platform before DXE driver dispatch;
    * EarlyInit generates the boot nonce, initializes and arms it before any
      GlinkDxe load-time access; the pointer is bound only to this boot;
    * after CoreTerminateMemoryMap succeeds, Freeze is called immediately
      before RpmEbsCaptureInit clears the separate 4608-byte REBS record;
    * after BeginAttempt, ImportEnter consumes the sidecar once and only
      appends the normal PROBE_ENTER event through the existing event writer.

  The model is deliberately fail-closed:
    * no arm before the first relevant access -> UNKNOWN;
    * a missed/pre-arm access, wrong boot/image, overflow, drop, late access
      after freeze, or corrupt snapshot -> UNKNOWN;
    * no recorded events means NONE only after successful arm/freeze and
      complete coverage checks;
    * a history object may be imported into one attempt only.  A retry emits
      UNKNOWN instead of reusing the old frozen evidence.
**/
#ifndef DARWINBOOT_RPM_GLINK_PRE_EBS_HISTORY_H_
#define DARWINBOOT_RPM_GLINK_PRE_EBS_HISTORY_H_

#include <stddef.h>
#include "RpmEbsCapture.h"
#include "RpmGlinkHandoffRecord.h"

#define RPM_GLINK_PRE_EBS_HISTORY_MAGIC          0x48534C47u /* "GLSH" LE */
#define RPM_GLINK_PRE_EBS_HISTORY_VERSION        1u
#define RPM_GLINK_PRE_EBS_HISTORY_MAX_EVENTS     16u

#define RPM_GLINK_PRE_EBS_FAIL_NONE              0u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_MAGIC         1u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY      2u
#define RPM_GLINK_PRE_EBS_FAIL_NOT_ARMED         3u
#define RPM_GLINK_PRE_EBS_FAIL_OVERFLOW          4u
#define RPM_GLINK_PRE_EBS_FAIL_DROPPED           5u
#define RPM_GLINK_PRE_EBS_FAIL_INTEGRITY         6u
#define RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS       7u
#define RPM_GLINK_PRE_EBS_FAIL_CRC               8u
#define RPM_GLINK_PRE_EBS_FAIL_REUSE             9u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_RECORD       10u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_ATTEMPT      11u

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U32  Version;
  RPM_EBS_U32  Size;
  RPM_EBS_U32  Armed;
  RPM_EBS_U32  CoverageComplete;
  RPM_EBS_U32  Frozen;
  RPM_EBS_U32  EventCount;
  RPM_EBS_U32  OpenCalls;
  RPM_EBS_U32  OpenSuccesses;
  RPM_EBS_U32  OpenFailures;
  RPM_EBS_U32  CloseCalls;
  RPM_EBS_U32  Overflow;
  RPM_EBS_U32  Dropped;
  RPM_EBS_U32  IntegrityFailures;
  RPM_EBS_U32  FirstFailure;
  RPM_EBS_U32  ImportedAttempt;
  RPM_EBS_U32  ImportedState;
  RPM_EBS_U32  ReuseRejected;
  RPM_EBS_U64  BootNonce;
  RPM_EBS_U64  ImageBase;
  RPM_EBS_U64  ImageSize;
  RPM_EBS_U64  ArmTick;
  RPM_EBS_U64  FreezeTick;
  RPM_EBS_U8   ImageSha256[32];
  RPM_EBS_U32  Crc32;
} RPM_GLINK_PRE_EBS_HISTORY;

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryShaEqual (
  const RPM_EBS_U8  *A,
  const RPM_EBS_U8  *B
  )
{
  RPM_EBS_U32  Index;
  if ((A == (const RPM_EBS_U8 *)0) || (B == (const RPM_EBS_U8 *)0)) return 0u;
  for (Index = 0u; Index < 32u; Index++) {
    if (A[Index] != B[Index]) return 0u;
  }
  return 1u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryComputeCrc (
  const RPM_GLINK_PRE_EBS_HISTORY  *History
  )
{
  if (History == (const RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  return RpmEbsCrc32 ((const RPM_EBS_U8 *)History,
                      (RPM_EBS_U32)offsetof (RPM_GLINK_PRE_EBS_HISTORY, Crc32));
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryIdentityMatches (
  const RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                       BootNonce,
  RPM_EBS_U64                       ImageBase,
  RPM_EBS_U64                       ImageSize,
  const RPM_EBS_U8                 *ImageSha256
  )
{
  if ((History == (const RPM_GLINK_PRE_EBS_HISTORY *)0) ||
      (History->Magic != RPM_GLINK_PRE_EBS_HISTORY_MAGIC) ||
      (History->Version != RPM_GLINK_PRE_EBS_HISTORY_VERSION) ||
      (History->Size != (RPM_EBS_U32)sizeof (*History))) {
    return 0u;
  }
  return (History->BootNonce == BootNonce) &&
         (History->ImageBase == ImageBase) &&
         (History->ImageSize == ImageSize) &&
         RpmGlinkPreEbsHistoryShaEqual (History->ImageSha256, ImageSha256);
}

static inline void
RpmGlinkPreEbsHistoryInit (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 BootNonce,
  RPM_EBS_U64                 ImageBase,
  RPM_EBS_U64                 ImageSize,
  const RPM_EBS_U8           *ImageSha256
  )
{
  RPM_EBS_U32  Index;
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return;
  RpmEbsZero ((RPM_EBS_U8 *)History, (RPM_EBS_U32)sizeof (*History));
  History->Magic = RPM_GLINK_PRE_EBS_HISTORY_MAGIC;
  History->Version = RPM_GLINK_PRE_EBS_HISTORY_VERSION;
  History->Size = (RPM_EBS_U32)sizeof (*History);
  History->BootNonce = BootNonce;
  History->ImageBase = ImageBase;
  History->ImageSize = ImageSize;
  if (ImageSha256 != (const RPM_EBS_U8 *)0) {
    for (Index = 0u; Index < 32u; Index++) History->ImageSha256[Index] = ImageSha256[Index];
  }
  History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_NOT_ARMED;
  History->ImportedState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryArm (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 BootNonce,
  RPM_EBS_U64                 ImageBase,
  RPM_EBS_U64                 ImageSize,
  const RPM_EBS_U8           *ImageSha256,
  RPM_EBS_U64                 Tick
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if (!RpmGlinkPreEbsHistoryIdentityMatches (History, BootNonce, ImageBase,
                                             ImageSize, ImageSha256)) {
    History->IntegrityFailures++;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE || History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NOT_ARMED) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY;
    }
    History->CoverageComplete = 0u;
    return 0u;
  }
  if (History->Armed != 0u || History->Frozen != 0u) {
    History->IntegrityFailures++;
    History->CoverageComplete = 0u;
    return 0u;
  }
  History->Armed = 1u;
  History->ArmTick = Tick;
  /* If an access was attempted before this arm, coverage remains incomplete. */
  if (History->EventCount == 0u && History->IntegrityFailures == 0u) {
    History->CoverageComplete = 1u;
    History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_NONE;
    return 1u;
  }
  return 0u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryRecordOpen (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 Tick,
  RPM_EBS_U32                 Success
  )
{
  (void)Tick;
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if (History->Frozen != 0u) {
    History->IntegrityFailures++;
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS;
    }
    return 0u;
  }
  if (History->Armed == 0u) {
    History->IntegrityFailures++;
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE ||
        History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NOT_ARMED) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_NOT_ARMED;
    }
    return 0u;
  }
  if (History->EventCount >= RPM_GLINK_PRE_EBS_HISTORY_MAX_EVENTS) {
    History->Overflow++;
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_OVERFLOW;
    }
    return 0u;
  }
  History->EventCount++;
  History->OpenCalls++;
  if (Success != 0u) History->OpenSuccesses++;
  else History->OpenFailures++;
  return 1u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryRecordClose (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 Tick
  )
{
  (void)Tick;
  if ((History == (RPM_GLINK_PRE_EBS_HISTORY *)0) || (History->Armed == 0u) ||
      (History->Frozen != 0u) || (History->EventCount >= RPM_GLINK_PRE_EBS_HISTORY_MAX_EVENTS)) {
    if (History != (RPM_GLINK_PRE_EBS_HISTORY *)0) {
      History->IntegrityFailures++;
      History->CoverageComplete = 0u;
      if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
        History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_INTEGRITY;
      }
    }
    return 0u;
  }
  History->EventCount++;
  History->CloseCalls++;
  return 1u;
}

static inline void
RpmGlinkPreEbsHistoryMarkDrop (
  RPM_GLINK_PRE_EBS_HISTORY  *History
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return;
  History->Dropped++;
  History->CoverageComplete = 0u;
  if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
    History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_DROPPED;
  }
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryFreeze (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 BootNonce,
  RPM_EBS_U64                 ImageBase,
  RPM_EBS_U64                 ImageSize,
  const RPM_EBS_U8           *ImageSha256,
  RPM_EBS_U64                 Tick
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if (History->Frozen != 0u) {
    History->IntegrityFailures++;
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS;
    }
    return 0u;
  }
  if (!RpmGlinkPreEbsHistoryIdentityMatches (History, BootNonce, ImageBase,
                                             ImageSize, ImageSha256)) {
    History->IntegrityFailures++;
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY;
    }
  }
  if (History->Armed == 0u || History->CoverageComplete == 0u ||
      History->Overflow != 0u || History->Dropped != 0u ||
      History->IntegrityFailures != 0u) {
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_NOT_ARMED;
    }
  }
  History->Frozen = 1u;
  History->FreezeTick = Tick;
  History->Crc32 = RpmGlinkPreEbsHistoryComputeCrc (History);
  return History->CoverageComplete;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryState (
  const RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                       BootNonce,
  RPM_EBS_U64                       ImageBase,
  RPM_EBS_U64                       ImageSize,
  const RPM_EBS_U8                 *ImageSha256
  )
{
  if (!RpmGlinkPreEbsHistoryIdentityMatches (History, BootNonce, ImageBase,
                                             ImageSize, ImageSha256)) {
    return RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }
  if ((History->Armed == 0u) || (History->Frozen == 0u) ||
      (History->CoverageComplete == 0u) || (History->Overflow != 0u) ||
      (History->Dropped != 0u) || (History->IntegrityFailures != 0u)) {
    return RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }
  if (History->OpenSuccesses != 0u) {
    return RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED;
  }
  /* No events is NONE only after explicit arm + complete coverage + freeze. */
  return RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED;
}

/**
  Import the frozen history into the normal PROBE_ENTER event.

  A history object is single-use per attempt: first import consumes it and
  records the computed history state.  A second import on another attempt
  (or a retry) records HISTORY_UNKNOWN and sets ReuseRejected; it never reuses
  the old evidence.  The append is performed by the normal REBS event writer,
  so existing events and the tracker diagnostic tail are not overwritten.
**/
static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryImportEnter (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U8                 *Record,
  RPM_EBS_U32                 Attempt,
  RPM_EBS_U64                 Tick,
  RPM_EBS_U64                 BootNonce,
  RPM_EBS_U64                 ImageBase,
  RPM_EBS_U64                 ImageSize,
  const RPM_EBS_U8           *ImageSha256,
  RPM_EBS_U32                *OutHistoryState
  )
{
  RPM_EBS_U32  Payload[8];
  RPM_EBS_U32  State;
  RPM_EBS_U32  Flags;
  RPM_EBS_U32  FirstImport;
  RPM_EBS_U32  Crc;
  RPM_EBS_HEADER Header;

  if (OutHistoryState != (RPM_EBS_U32 *)0) *OutHistoryState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  if ((History == (RPM_GLINK_PRE_EBS_HISTORY *)0) || (Record == (RPM_EBS_U8 *)0)) {
    return 0u;
  }
  FirstImport = (History->ImportedAttempt == 0u) ? 1u : 0u;
  if (FirstImport != 0u) {
    if ((Attempt == 0u) || (Attempt > RPM_EBS_CAPTURE_MAX_ATTEMPTS) ||
        !RpmEbsCaptureReadHeader (Record, &Header) ||
        (Header.State != 1u) ||
        (Header.BootNonce != History->BootNonce) ||
        (Header.GlinkImageBase != History->ImageBase) ||
        (Header.GlinkImageSize != History->ImageSize) ||
        !RpmGlinkPreEbsHistoryShaEqual (Header.GlinkSha256, History->ImageSha256) ||
        (Header.AttemptsUsed != Attempt) ||
        (RpmEbsAttemptEnded (Record, Attempt) != 0u)) {
      History->IntegrityFailures++;
      History->CoverageComplete = 0u;
      if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
        History->FirstFailure = (Attempt == 0u) ?
                                  RPM_GLINK_PRE_EBS_FAIL_BAD_ATTEMPT :
                                  RPM_GLINK_PRE_EBS_FAIL_BAD_RECORD;
      }
      History->ImportedAttempt = (Attempt == 0u) ? 0xffffffffu : Attempt;
      History->ImportedState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
      History->ReuseRejected = 1u;
      return 0u;
    }
  }
  if (FirstImport != 0u) {
    Crc = RpmGlinkPreEbsHistoryComputeCrc (History);
    State = RpmGlinkPreEbsHistoryState (History, BootNonce, ImageBase,
                                        ImageSize, ImageSha256);
    if ((History->Crc32 != Crc) && (History->Frozen != 0u)) {
      History->IntegrityFailures++;
      History->CoverageComplete = 0u;
      if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
        History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_CRC;
      }
      State = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
    }
    History->ImportedAttempt = Attempt;
    History->ImportedState = State;
  } else {
    History->ReuseRejected = 1u;
    State = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }
  Payload[0] = State;
  Payload[1] = History->OpenSuccesses;
  Payload[2] = History->OpenFailures;
  Payload[3] = 1u;
  Payload[4] = 0u;
  Payload[5] = 0u;
  Payload[6] = 0u;
  Payload[7] = 0u;
  Flags = RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP | RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID;
  if (OutHistoryState != (RPM_EBS_U32 *)0) *OutHistoryState = State;
  return RpmGlinkHandoffAppendEvent (Record, Attempt, RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER,
                                     Flags, Tick, ImageBase,
                                     ImageBase + RPM_EBS_GLINK_BODY_RVA,
                                     Payload, RPM_GLINK_PRE_EBS_FAIL_NONE);
}

#endif
