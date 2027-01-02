/** @file
  R2.110 same-boot return-W0 observation for the exact GlinkDxe callback.

  This is an explicitly build-specific machine-code observation, not a C
  language contract.  On the pinned GlinkDxe PE, the registered callback
  0x1464 branches to 0x4c18.  Every returning path reaches 0x4d4c with W0
  equal either to the nonzero failed-open result or to the zero returned by
  the wait predicate wrapper.  The value is only meaningful when the exact
  GlinkDxe SHA-256, registered entry, image base and callback site are all
  verified.  It never proves TX publication, peer cleanup or FIFO exclusion.
**/
#ifndef DARWINBOOT_RPM_GLINK_RETURN_W0_H_
#define DARWINBOOT_RPM_GLINK_RETURN_W0_H_

#include "RpmEbsCapture.h"

#define RPM_GLINK_RETURN_W0_STAGE                  0x00000106u
#define RPM_GLINK_RETURN_W0_FLAG_VALID             0x10000000u
#define RPM_GLINK_RETURN_W0_ENTRY_RVA              0x00001464u
#define RPM_GLINK_RETURN_W0_BODY_RVA               0x00004c18u
#define RPM_GLINK_RETURN_W0_TRAMPOLINE_WORD        0x14000dedu
#define RPM_GLINK_RETURN_W0_ABI_VERSION            1u
#define RPM_GLINK_RETURN_W0_META_MAGIC             0x57300000u
#define RPM_GLINK_RETURN_W0_META_VALID             1u
#define RPM_GLINK_RETURN_W0_META                   \
  (RPM_GLINK_RETURN_W0_META_MAGIC |                 \
   ((RPM_GLINK_RETURN_W0_ABI_VERSION & 0xffu) << 8) | \
   RPM_GLINK_RETURN_W0_META_VALID)

/* Stage-specific field meanings for RPM_GLINK_RETURN_W0_STAGE:
   WaiterFirst/WaiterSecond hold the captured W0.  MessageIdFirst/Second hold
   the ABI/version/valid metadata word.  The type-5 bundle already copies
   WaiterFirst and MessageIdFirst, so no type-5 or type-6 layout change is
   needed.  CountFirst/CountSecond stay COUNT_UNKNOWN because they are not
   NPA queue counts. */

typedef struct {
  RPM_EBS_U32  W0;
  RPM_EBS_U32  Valid;
} RPM_GLINK_RETURN_W0_CAPTURE;

static inline void
RpmGlinkReturnW0CaptureInit (
  RPM_GLINK_RETURN_W0_CAPTURE  *Capture
  )
{
  if (Capture == (RPM_GLINK_RETURN_W0_CAPTURE *)0) { return; }
  Capture->W0 = 0u;
  Capture->Valid = 0u;
}

static inline RPM_EBS_U32
RpmGlinkReturnW0Append (
  RPM_EBS_U8   *Record,
  RPM_EBS_U32   Attempt,
  RPM_EBS_U64   Tick,
  RPM_EBS_U64   ImageBase,
  RPM_EBS_U64   CallbackAddress,
  RPM_EBS_U32   W0,
  RPM_EBS_U32   Valid
  )
{
  RPM_EBS_SNAPSHOT Snapshot;
  RPM_EBS_U32 Index;

  if ((Record == (RPM_EBS_U8 *)0) || (Valid != 1u) || (ImageBase == 0u) ||
      (CallbackAddress != (ImageBase + RPM_GLINK_RETURN_W0_ENTRY_RVA))) {
    return 0u;
  }
  RpmEbsZero ((RPM_EBS_U8 *)&Snapshot, (RPM_EBS_U32)sizeof (Snapshot));
  for (Index = 0u; Index < 4u; Index++) {
    Snapshot.CountFirst[Index] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
    Snapshot.CountSecond[Index] = RPM_EBS_CAPTURE_COUNT_UNKNOWN;
  }
  Snapshot.WaiterFirst = W0;
  Snapshot.WaiterSecond = W0;
  Snapshot.MessageIdFirst = RPM_GLINK_RETURN_W0_META;
  Snapshot.MessageIdSecond = RPM_GLINK_RETURN_W0_META;
  Snapshot.FailureReason = RPM_EBS_FAILURE_NONE;
  return RpmEbsCaptureAppendEvent (
           Record, Attempt, RPM_GLINK_RETURN_W0_STAGE,
           RPM_GLINK_RETURN_W0_FLAG_VALID, Tick, ImageBase, CallbackAddress,
           0u, &Snapshot, RPM_EBS_FAILURE_NONE);
}

#define RPM_GLINK_RETURN_W0_BLOCK_FORMAT               0x00000001u
#define RPM_GLINK_RETURN_W0_BLOCK_SEAL                 0x00000002u
#define RPM_GLINK_RETURN_W0_BLOCK_CRC                  0x00000004u
#define RPM_GLINK_RETURN_W0_BLOCK_CROSS_BOOT           0x00000008u
#define RPM_GLINK_RETURN_W0_BLOCK_IMAGE_IDENTITY       0x00000010u
#define RPM_GLINK_RETURN_W0_BLOCK_SEQUENCE             0x00000020u
#define RPM_GLINK_RETURN_W0_BLOCK_CAPTURE_FAILURE      0x00000040u
#define RPM_GLINK_RETURN_W0_BLOCK_MISSING              0x00000080u
#define RPM_GLINK_RETURN_W0_BLOCK_DUPLICATE            0x00000100u
#define RPM_GLINK_RETURN_W0_BLOCK_FLAGS                0x00000200u
#define RPM_GLINK_RETURN_W0_BLOCK_PAYLOAD              0x00000400u
#define RPM_GLINK_RETURN_W0_BLOCK_ORDER                0x00000800u

typedef struct {
  RPM_EBS_U32  Valid;
  RPM_EBS_U32  Present;
  RPM_EBS_U32  W0;
  RPM_EBS_U32  Attempt;
  RPM_EBS_U32  Sequence;
  RPM_EBS_U32  Blockers;
} RPM_GLINK_RETURN_W0_ASSESSMENT;

static inline void
RpmGlinkReturnW0Assess (
  const RPM_EBS_U8                 *Record,
  RPM_EBS_U64                       ExpectedBootNonce,
  const RPM_EBS_U8                 *ExpectedGlinkSha256,
  RPM_EBS_U64                       ExpectedGlinkBase,
  RPM_GLINK_RETURN_W0_ASSESSMENT   *Out
  )
{
  RPM_EBS_HEADER Header;
  RPM_EBS_EVENT Event;
  RPM_EBS_U32 Index;
  RPM_EBS_U32 SelectedAttempt;
  RPM_EBS_U32 LastTickValid;
  RPM_EBS_U64 LastTick;
  RPM_EBS_U32 GlinkBeforeCount;
  RPM_EBS_U32 GlinkAfterCount;
  RPM_EBS_U32 SuccessCount;
  RPM_EBS_U32 TotalW0Count;
  RPM_EBS_U32 W0Count;
  RPM_EBS_U32 GlinkAfterSequence;
  RPM_EBS_U32 GlinkBeforeSequence;
  RPM_EBS_U32 SuccessSequence;
  RPM_EBS_U64 GlinkAfterTick;
  RPM_EBS_U64 SuccessTick;
  RPM_EBS_U32 W0Sequence;
  RPM_EBS_U32 W0Attempt;
  RPM_EBS_U32 W0Value;
  RPM_EBS_U32 W0Validated;
  RPM_EBS_U32 Healthy;

  if (Out == (RPM_GLINK_RETURN_W0_ASSESSMENT *)0) { return; }
  RpmEbsZero ((RPM_EBS_U8 *)Out, (RPM_EBS_U32)sizeof (*Out));

  if ((Record == (const RPM_EBS_U8 *)0) ||
      !RpmEbsCaptureReadHeader (Record, &Header)) {
    Out->Blockers = RPM_GLINK_RETURN_W0_BLOCK_FORMAT;
    return;
  }
  if (Header.State != 2u) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_SEAL;
  } else if (RpmEbsLoad32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET) !=
             RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_CRC;
  }
  if ((ExpectedBootNonce == 0u) || (Header.BootNonce != ExpectedBootNonce)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_CROSS_BOOT;
  }
  if ((Header.GlinkImageBase == 0u) ||
      (Header.GlinkImageSize != RPM_EBS_GLINK_IMAGE_SIZE) ||
      ((ExpectedGlinkBase != 0u) &&
       (ExpectedGlinkBase != Header.GlinkImageBase)) ||
      (ExpectedGlinkSha256 == (const RPM_EBS_U8 *)0)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_IMAGE_IDENTITY;
  } else {
    for (Index = 0u; Index < 32u; Index++) {
      if (Header.GlinkSha256[Index] != ExpectedGlinkSha256[Index]) {
        Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_IMAGE_IDENTITY;
        break;
      }
    }
  }
  if (Header.CaptureFailures != 0u) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_CAPTURE_FAILURE;
  }
  if ((Header.Version != RPM_EBS_CAPTURE_VERSION) ||
      (Header.TotalSize != RPM_EBS_CAPTURE_SIZE) ||
      (Header.EventCount == 0u) ||
      (Header.EventCount > RPM_EBS_CAPTURE_MAX_EVENTS) ||
      (Header.AttemptsUsed == 0u) ||
      (Header.AttemptsUsed > RPM_EBS_CAPTURE_MAX_ATTEMPTS) ||
      (Header.LastSuccessAttempt == 0u) ||
      (Header.LastSuccessAttempt > Header.AttemptsUsed) ||
      (Header.NextSequence != Header.EventCount + 1u)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_FORMAT;
  }
  if (Out->Blockers != 0u) { return; }

  SelectedAttempt = Header.LastSuccessAttempt;
  LastTickValid = 0u;
  LastTick = 0u;
  GlinkBeforeCount = 0u;
  GlinkAfterCount = 0u;
  SuccessCount = 0u;
  TotalW0Count = 0u;
  W0Count = 0u;
  GlinkAfterSequence = 0u;
  GlinkBeforeSequence = 0u;
  SuccessSequence = 0u;
  GlinkAfterTick = 0u;
  SuccessTick = 0u;
  W0Sequence = 0u;
  W0Attempt = 0u;
  W0Value = 0u;
  W0Validated = 0u;
  Healthy = 1u;

  for (Index = 0u; Index < Header.EventCount; Index++) {
    if (!RpmEbsCaptureReadEvent (Record, Index, &Event)) {
      Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_FORMAT;
      Healthy = 0u;
      break;
    }
    if ((Event.Sequence != Index + 1u) ||
        ((Event.Flags & RPM_EBS_EVENT_FLAG_PRESENT) == 0u) ||
        (Event.Attempt == 0u) ||
        (Event.Attempt > Header.AttemptsUsed)) {
      Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_SEQUENCE;
      Healthy = 0u;
    }
    if ((LastTickValid != 0u) && (Event.Tick < LastTick)) {
      Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_SEQUENCE;
      Healthy = 0u;
    }
    LastTick = Event.Tick;
    LastTickValid = 1u;

    if (Event.Stage == RPM_GLINK_RETURN_W0_STAGE) {
      TotalW0Count++;
    }

    if (Event.Attempt != SelectedAttempt) { continue; }
    if (Event.Stage == RPM_EBS_STAGE_GLINK_BEFORE) {
      GlinkBeforeCount++;
      if (GlinkBeforeCount == 1u) {
        GlinkBeforeSequence = Event.Sequence;
      }
    } else if (Event.Stage == RPM_EBS_STAGE_GLINK_AFTER) {
      GlinkAfterCount++;
      if (GlinkAfterCount == 1u) {
        GlinkAfterSequence = Event.Sequence;
        GlinkAfterTick = Event.Tick;
        if ((Event.ImageBase != Header.GlinkImageBase) ||
            (Event.CallbackAddress !=
             (Header.GlinkImageBase + RPM_GLINK_RETURN_W0_ENTRY_RVA)) ||
            ((Event.Flags & RPM_EBS_EVENT_FLAG_CALLBACK_RETURNED) == 0u)) {
          Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_ORDER;
          Healthy = 0u;
        }
      }
    } else if (Event.Stage == RPM_EBS_STAGE_EBS_SUCCESS) {
      SuccessCount++;
      if (SuccessCount == 1u) {
        SuccessSequence = Event.Sequence;
        SuccessTick = Event.Tick;
      }
    } else if (Event.Stage == RPM_GLINK_RETURN_W0_STAGE) {
      W0Count++;
      if (W0Count == 1u) {
        W0Sequence = Event.Sequence;
        W0Attempt = Event.Attempt;
        W0Value = Event.WaiterFirst;
        W0Validated = 1u;
        if ((Event.Flags & (RPM_EBS_EVENT_FLAG_PRESENT |
                            RPM_GLINK_RETURN_W0_FLAG_VALID)) !=
            (RPM_EBS_EVENT_FLAG_PRESENT | RPM_GLINK_RETURN_W0_FLAG_VALID) ||
            (Event.Flags & ~(RPM_EBS_EVENT_FLAG_PRESENT |
                             RPM_GLINK_RETURN_W0_FLAG_VALID)) != 0u) {
          Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_FLAGS;
          W0Validated = 0u;
        }
        if ((Event.FailureReason != RPM_EBS_FAILURE_NONE) ||
            (Event.ImageBase != Header.GlinkImageBase) ||
            (Event.CallbackAddress !=
             (Header.GlinkImageBase + RPM_GLINK_RETURN_W0_ENTRY_RVA)) ||
            (Event.WaiterFirst != Event.WaiterSecond) ||
            (Event.MessageIdFirst != RPM_GLINK_RETURN_W0_META) ||
            (Event.MessageIdSecond != RPM_GLINK_RETURN_W0_META)) {
          Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_PAYLOAD;
          W0Validated = 0u;
        }
      } else {
        Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_DUPLICATE;
      }
    }
  }

  if (TotalW0Count == 0u) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_MISSING;
  }
  if (TotalW0Count > 1u) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_DUPLICATE;
  }
  if ((TotalW0Count == 1u) && (W0Count != 1u)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_ORDER;
  }
  if ((GlinkBeforeCount != 1u) || (GlinkAfterCount != 1u) ||
      (SuccessCount != 1u)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_ORDER;
  }
  if ((W0Count == 1u) && (GlinkAfterCount == 1u) &&
      (SuccessCount == 1u)) {
    if ((W0Attempt != SelectedAttempt) ||
        (GlinkBeforeSequence >= GlinkAfterSequence) ||
        (W0Sequence <= GlinkAfterSequence) ||
        (W0Sequence >= SuccessSequence) ||
        (GlinkAfterTick > SuccessTick)) {
      Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_ORDER;
    }
  }
  if ((LastTickValid == 0u) || (Header.LastTick != LastTick)) {
    Out->Blockers |= RPM_GLINK_RETURN_W0_BLOCK_SEQUENCE;
  }

  Out->Attempt = SelectedAttempt;
  Out->Sequence = W0Sequence;
  Out->Present = (TotalW0Count != 0u) ? 1u : 0u;
  Out->Valid = (Healthy != 0u && Out->Blockers == 0u && W0Validated != 0u) ? 1u : 0u;
  if (Out->Valid != 0u) {
    Out->W0 = W0Value;
  } else {
    Out->W0 = 0u;
  }
}

#endif
