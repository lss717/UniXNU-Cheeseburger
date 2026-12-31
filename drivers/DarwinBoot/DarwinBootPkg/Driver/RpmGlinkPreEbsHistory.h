/** @file
  R2.72 host/isolated-DxeCore model for a single-boot pre-EBS Glink sidecar.

  The sidecar is a caller-provided object separate from the 4608-byte REBS
  record.  It is initialized after the boot nonce is known, bound to the exact
  loaded GlinkDxe instance later, and remains intact across RpmEbsCaptureInit.

  Required lifecycle:
    * EarlyInit: InitBoot (reserve/zero the sidecar and bind the boot nonce);
    * CoreLoadImageCommon success for the exact GlinkDxe PE: BindAndArm;
    * only after a real, connected event producer starts: MarkProducerConnected;
    * pre-EBS producer events: RecordOpen / RecordClose / MarkDrop;
    * at a verified cleanup callback boundary before the body: Freeze;
    * once at the body-entry producer: ImportEnterEx.

  Fail-closed boundaries:
    * no bound Glink image, no producer, missed pre-bind access, wrong boot or
      image, dropped/overflowed events, late access, or reuse all yield UNKNOWN;
    * an armed/frozen sidecar with EventCount=0 is NONE only when a producer
      was explicitly connected before the first event and complete coverage was
      then frozen; the model never fills counts on behalf of a missing source;
    * a DxeCore wrapper-only PROBE_ENTER is marked wrapper-only and cannot be
      promoted to an actual cleanup-body probe by the R2.69 assessor.

  This header performs no hardware access, allocation, logging, or firmware
  emission by itself.  It is compiled into the isolated R2.72 diagnostic
  DxeCore only; the default firmware is unchanged.
**/
#ifndef DARWINBOOT_RPM_GLINK_PRE_EBS_HISTORY_H_
#define DARWINBOOT_RPM_GLINK_PRE_EBS_HISTORY_H_

#include <stddef.h>
#include "RpmEbsCapture.h"
#include "RpmGlinkHandoffRecord.h"

#define RPM_GLINK_PRE_EBS_HISTORY_MAGIC          0x48534C47u /* "GLSH" LE */
#define RPM_GLINK_PRE_EBS_HISTORY_VERSION        2u
#define RPM_GLINK_PRE_EBS_HISTORY_MAX_EVENTS     16u

#define RPM_GLINK_PRE_EBS_PRODUCER_NONE          0u
#define RPM_GLINK_PRE_EBS_PRODUCER_HOST_TEST     1u
#define RPM_GLINK_PRE_EBS_PRODUCER_GLINK_BODY    2u

#define RPM_GLINK_PRE_EBS_ORIGIN_BODY            0u
#define RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER     1u

#define RPM_GLINK_PRE_EBS_FAIL_NONE              0u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_MAGIC         1u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY      2u
#define RPM_GLINK_PRE_EBS_FAIL_NOT_BOUND         3u
#define RPM_GLINK_PRE_EBS_FAIL_OVERFLOW          4u
#define RPM_GLINK_PRE_EBS_FAIL_DROPPED           5u
#define RPM_GLINK_PRE_EBS_FAIL_INTEGRITY         6u
#define RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS       7u
#define RPM_GLINK_PRE_EBS_FAIL_CRC               8u
#define RPM_GLINK_PRE_EBS_FAIL_REUSE             9u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_RECORD       10u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_ATTEMPT      11u
#define RPM_GLINK_PRE_EBS_FAIL_NO_PRODUCER      12u
#define RPM_GLINK_PRE_EBS_FAIL_BAD_TIMING       13u

typedef struct {
  RPM_EBS_U64  BootNonce;
  RPM_EBS_U64  ImageHandle;
  RPM_EBS_U64  ImageBase;
  RPM_EBS_U64  ImageSize;
  RPM_EBS_U32  ImageLoadSerial;
  RPM_EBS_U32  Reserved;
  RPM_EBS_U8   ImageSha256[32];
} RPM_GLINK_PRE_EBS_IDENTITY;

typedef struct {
  RPM_EBS_U32  Magic;
  RPM_EBS_U32  Version;
  RPM_EBS_U32  Size;
  RPM_EBS_U32  Armed;
  RPM_EBS_U32  ProducerConnected;
  RPM_EBS_U32  ProducerKind;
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
  RPM_EBS_U32  ImageLoadSerial;
  RPM_EBS_U64  BootNonce;
  RPM_EBS_U64  ImageHandle;
  RPM_EBS_U64  ImageBase;
  RPM_EBS_U64  ImageSize;
  RPM_EBS_U64  ArmTick;
  RPM_EBS_U64  CoverageStartTick;
  RPM_EBS_U64  LastEventTick;
  RPM_EBS_U64  FreezeTick;
  RPM_EBS_U8   ImageSha256[32];
  const RPM_EBS_U8  *ImportedRecord;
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
RpmGlinkPreEbsHistoryShaNonZero (
  const RPM_EBS_U8  *Sha
  )
{
  RPM_EBS_U32  Index;
  RPM_EBS_U32  NonZero;
  if (Sha == (const RPM_EBS_U8 *)0) return 0u;
  NonZero = 0u;
  for (Index = 0u; Index < 32u; Index++) NonZero |= Sha[Index];
  return (NonZero != 0u) ? 1u : 0u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryInitialized (
  const RPM_GLINK_PRE_EBS_HISTORY  *History
  )
{
  return ((History != (const RPM_GLINK_PRE_EBS_HISTORY *)0) &&
          (History->Magic == RPM_GLINK_PRE_EBS_HISTORY_MAGIC) &&
          (History->Version == RPM_GLINK_PRE_EBS_HISTORY_VERSION) &&
          (History->Size == (RPM_EBS_U32)sizeof (*History))) ? 1u : 0u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryIdentityValid (
  const RPM_GLINK_PRE_EBS_IDENTITY  *Identity
  )
{
  if (Identity == (const RPM_GLINK_PRE_EBS_IDENTITY *)0) return 0u;
  return ((Identity->BootNonce != 0u) &&
          (Identity->ImageHandle != 0u) &&
          (Identity->ImageBase != 0u) &&
          (Identity->ImageSize != 0u) &&
          (Identity->ImageLoadSerial != 0u) &&
          RpmGlinkPreEbsHistoryShaNonZero (Identity->ImageSha256)) ? 1u : 0u;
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

static inline void
RpmGlinkPreEbsHistorySetFailure (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U32                 Failure
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return;
  History->IntegrityFailures++;
  History->CoverageComplete = 0u;
  if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
    History->FirstFailure = Failure;
  }
}

static inline void
RpmGlinkPreEbsHistoryInitBoot (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 BootNonce
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return;
  RpmEbsZero ((RPM_EBS_U8 *)History, (RPM_EBS_U32)sizeof (*History));
  History->Magic = RPM_GLINK_PRE_EBS_HISTORY_MAGIC;
  History->Version = RPM_GLINK_PRE_EBS_HISTORY_VERSION;
  History->Size = (RPM_EBS_U32)sizeof (*History);
  History->BootNonce = BootNonce;
  History->FirstFailure = (BootNonce != 0u) ?
                            RPM_GLINK_PRE_EBS_FAIL_NOT_BOUND :
                            RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY;
  History->ImportedState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryBindingMatches (
  const RPM_GLINK_PRE_EBS_HISTORY    *History,
  const RPM_GLINK_PRE_EBS_IDENTITY   *Identity
  )
{
  if (!RpmGlinkPreEbsHistoryInitialized (History) ||
      !RpmGlinkPreEbsHistoryIdentityValid (Identity) ||
      (History->Armed == 0u)) {
    return 0u;
  }
  return ((History->BootNonce == Identity->BootNonce) &&
          (History->ImageHandle == Identity->ImageHandle) &&
          (History->ImageBase == Identity->ImageBase) &&
          (History->ImageSize == Identity->ImageSize) &&
          (History->ImageLoadSerial == Identity->ImageLoadSerial) &&
          RpmGlinkPreEbsHistoryShaEqual (History->ImageSha256,
                                         Identity->ImageSha256)) ? 1u : 0u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryBindAndArm (
  RPM_GLINK_PRE_EBS_HISTORY          *History,
  const RPM_GLINK_PRE_EBS_IDENTITY   *Identity,
  RPM_EBS_U64                         Tick
  )
{
  RPM_EBS_U32  Index;
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if (!RpmGlinkPreEbsHistoryInitialized (History) ||
      !RpmGlinkPreEbsHistoryIdentityValid (Identity)) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY);
    return 0u;
  }
  if ((History->Armed != 0u) || (History->Frozen != 0u)) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_INTEGRITY);
    return 0u;
  }
  if ((History->BootNonce == 0u) || (History->BootNonce != Identity->BootNonce)) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY);
    return 0u;
  }
  /* A pre-bind event or integrity fault means coverage was already lost. */
  if ((History->EventCount != 0u) || (History->OpenCalls != 0u) ||
      (History->CloseCalls != 0u) || (History->Overflow != 0u) ||
      (History->Dropped != 0u) || (History->IntegrityFailures != 0u)) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_NOT_BOUND);
    return 0u;
  }
  History->ImageHandle = Identity->ImageHandle;
  History->ImageBase = Identity->ImageBase;
  History->ImageSize = Identity->ImageSize;
  History->ImageLoadSerial = Identity->ImageLoadSerial;
  for (Index = 0u; Index < 32u; Index++) {
    History->ImageSha256[Index] = Identity->ImageSha256[Index];
  }
  History->Armed = 1u;
  History->ArmTick = Tick;
  History->ProducerConnected = 0u;
  History->ProducerKind = RPM_GLINK_PRE_EBS_PRODUCER_NONE;
  History->CoverageComplete = 0u;
  History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_NONE;
  return 1u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryMarkProducerConnected (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U32                 ProducerKind,
  RPM_EBS_U64                 Tick
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if ((ProducerKind == RPM_GLINK_PRE_EBS_PRODUCER_NONE) ||
      (History->Armed == 0u) || (History->Frozen != 0u) ||
      (History->ProducerConnected != 0u) ||
      (History->CoverageComplete != 0u) ||
      (History->EventCount != 0u) || (History->IntegrityFailures != 0u) ||
      (Tick < History->ArmTick)) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_INTEGRITY);
    return 0u;
  }
  History->ProducerConnected = 1u;
  History->ProducerKind = ProducerKind;
  History->CoverageStartTick = Tick;
  History->CoverageComplete = 1u;
  return 1u;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryRecordOpen (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 Tick,
  RPM_EBS_U32                 Success
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if ((History->Armed == 0u) || (History->Frozen != 0u) ||
      (History->ProducerConnected == 0u) || (History->CoverageComplete == 0u)) {
    RpmGlinkPreEbsHistorySetFailure (
      History,
      (History->Frozen != 0u) ? RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS :
      ((History->ProducerConnected == 0u) ?
        RPM_GLINK_PRE_EBS_FAIL_NO_PRODUCER : RPM_GLINK_PRE_EBS_FAIL_NOT_BOUND)
      );
    return 0u;
  }
  if ((Tick < History->ArmTick) || (Tick < History->CoverageStartTick) ||
      ((History->EventCount != 0u) && (Tick < History->LastEventTick))) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_TIMING);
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
  History->LastEventTick = Tick;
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
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if ((History->Armed == 0u) || (History->Frozen != 0u) ||
      (History->ProducerConnected == 0u) || (History->CoverageComplete == 0u)) {
    RpmGlinkPreEbsHistorySetFailure (
      History,
      (History->Frozen != 0u) ? RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS :
      ((History->ProducerConnected == 0u) ?
        RPM_GLINK_PRE_EBS_FAIL_NO_PRODUCER : RPM_GLINK_PRE_EBS_FAIL_NOT_BOUND)
      );
    return 0u;
  }
  if ((Tick < History->ArmTick) || (Tick < History->CoverageStartTick) ||
      ((History->EventCount != 0u) && (Tick < History->LastEventTick))) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_TIMING);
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
  History->LastEventTick = Tick;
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

static inline void
RpmGlinkPreEbsHistoryInvalidateBinding (
  RPM_GLINK_PRE_EBS_HISTORY  *History,
  RPM_EBS_U64                 ImageHandle,
  RPM_EBS_U64                 ImageBase
  )
{
  if ((History == (RPM_GLINK_PRE_EBS_HISTORY *)0) ||
      (History->Armed == 0u) ||
      (History->ImageHandle != ImageHandle) ||
      (History->ImageBase != ImageBase)) {
    return;
  }
  RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_INTEGRITY);
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryFreeze (
  RPM_GLINK_PRE_EBS_HISTORY          *History,
  const RPM_GLINK_PRE_EBS_IDENTITY   *Identity,
  RPM_EBS_U64                         Tick
  )
{
  if (History == (RPM_GLINK_PRE_EBS_HISTORY *)0) return 0u;
  if (!RpmGlinkPreEbsHistoryInitialized (History)) return 0u;
  if (History->Frozen != 0u) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_LATE_ACCESS);
    return 0u;
  }
  if (!RpmGlinkPreEbsHistoryBindingMatches (History, Identity)) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY);
    History->Frozen = 1u;
    History->FreezeTick = Tick;
    History->Crc32 = RpmGlinkPreEbsHistoryComputeCrc (History);
    return 0u;
  }
  if ((History->ProducerConnected == 0u) || (History->CoverageComplete == 0u)) {
    History->CoverageComplete = 0u;
    if (History->FirstFailure == RPM_GLINK_PRE_EBS_FAIL_NONE) {
      History->FirstFailure = RPM_GLINK_PRE_EBS_FAIL_NO_PRODUCER;
    }
  }
  if ((Tick < History->ArmTick) ||
      ((History->EventCount != 0u) && (Tick < History->LastEventTick))) {
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_TIMING);
  }
  if ((History->Overflow != 0u) || (History->Dropped != 0u) ||
      (History->IntegrityFailures != 0u)) {
    History->CoverageComplete = 0u;
  }
  History->Frozen = 1u;
  History->FreezeTick = Tick;
  History->Crc32 = RpmGlinkPreEbsHistoryComputeCrc (History);
  return History->CoverageComplete;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryState (
  const RPM_GLINK_PRE_EBS_HISTORY    *History,
  const RPM_GLINK_PRE_EBS_IDENTITY   *Identity
  )
{
  if (!RpmGlinkPreEbsHistoryBindingMatches (History, Identity)) {
    return RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }
  if ((History->Armed == 0u) || (History->ProducerConnected == 0u) ||
      (History->Frozen == 0u) || (History->CoverageComplete == 0u) ||
      (History->Overflow != 0u) || (History->Dropped != 0u) ||
      (History->IntegrityFailures != 0u) ||
      (History->ImportedAttempt != 0u) || (History->ReuseRejected != 0u)) {
    return RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }
  if (History->OpenSuccesses != 0u) {
    return RPM_GLINK_HANDOFF_HISTORY_ESTABLISHED;
  }
  return RPM_GLINK_HANDOFF_HISTORY_NONE_OBSERVED;
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryImportEnterEx (
  RPM_GLINK_PRE_EBS_HISTORY          *History,
  RPM_EBS_U8                         *Record,
  RPM_EBS_U32                         Attempt,
  RPM_EBS_U64                         Tick,
  const RPM_GLINK_PRE_EBS_IDENTITY   *Identity,
  RPM_EBS_U32                         ProbeOrigin,
  RPM_EBS_U32                         ExtraFlags,
  RPM_EBS_U32                        *OutHistoryState
  )
{
  RPM_EBS_U32   Payload[8];
  RPM_EBS_U32   State;
  RPM_EBS_U32   Flags;
  RPM_EBS_U32   FirstImport;
  RPM_EBS_U32   Crc;
  RPM_EBS_U64   CallbackAddress;
  RPM_EBS_HEADER Header;

  if (OutHistoryState != (RPM_EBS_U32 *)0) {
    *OutHistoryState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }
  if ((History == (RPM_GLINK_PRE_EBS_HISTORY *)0) ||
      (Record == (RPM_EBS_U8 *)0) ||
      !RpmGlinkPreEbsHistoryInitialized (History) ||
      !RpmGlinkPreEbsHistoryIdentityValid (Identity)) {
    return 0u;
  }
  if ((Attempt == 0u) || (Attempt > RPM_EBS_CAPTURE_MAX_ATTEMPTS) ||
      !RpmEbsCaptureReadHeader (Record, &Header) ||
      (Header.State != 1u) ||
      (Header.BootNonce != Identity->BootNonce) ||
      (Header.GlinkImageBase != Identity->ImageBase) ||
      (Header.GlinkImageSize != Identity->ImageSize) ||
      !RpmGlinkPreEbsHistoryShaEqual (Header.GlinkSha256, Identity->ImageSha256) ||
      (Header.AttemptsUsed != Attempt) ||
      (RpmEbsAttemptEnded (Record, Attempt) != 0u)) {
    History->ImportedAttempt = (Attempt == 0u) ? 0xffffffffu : Attempt;
    History->ImportedState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
    History->ReuseRejected = 1u;
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_RECORD);
    return 0u;
  }
  if ((History->Armed != 0u) &&
      !RpmGlinkPreEbsHistoryBindingMatches (History, Identity)) {
    History->ImportedAttempt = Attempt;
    History->ImportedState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
    History->ReuseRejected = 1u;
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_BAD_IDENTITY);
    return 0u;
  }
  if ((ProbeOrigin != RPM_GLINK_PRE_EBS_ORIGIN_BODY) &&
      (ProbeOrigin != RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER)) {
    History->ImportedAttempt = Attempt;
    History->ImportedState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
    History->ReuseRejected = 1u;
    RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_INTEGRITY);
    return 0u;
  }

  if ((History->ImportedAttempt != 0u) &&
      (History->ImportedRecord == Record) &&
      (History->ImportedAttempt == Attempt)) {
    History->ReuseRejected = 1u;
    return 0u;
  }
  FirstImport = (History->ImportedAttempt == 0u) ? 1u : 0u;
  if (FirstImport != 0u) {
    Crc = RpmGlinkPreEbsHistoryComputeCrc (History);
    State = RpmGlinkPreEbsHistoryState (History, Identity);
    if ((History->Crc32 != Crc) && (History->Frozen != 0u)) {
      RpmGlinkPreEbsHistorySetFailure (History, RPM_GLINK_PRE_EBS_FAIL_CRC);
      State = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
    }
    History->ImportedAttempt = Attempt;
    History->ImportedState = State;
    History->ImportedRecord = Record;
  } else {
    History->ReuseRejected = 1u;
    State = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  }

  Payload[0] = State;
  Payload[1] = (History->Armed != 0u) ? History->OpenSuccesses : 0u;
  Payload[2] = (History->Armed != 0u) ? History->OpenFailures : 0u;
  Payload[3] = 1u;
  Payload[4] = ProbeOrigin;
  Payload[5] = History->ProducerConnected;
  Payload[6] = History->CoverageComplete;
  Payload[7] = History->Armed ? History->ImageLoadSerial : 0u;
  Flags = RPM_GLINK_HANDOFF_FLAG_APSS_CLEANUP | ExtraFlags;
  if (ProbeOrigin == RPM_GLINK_PRE_EBS_ORIGIN_BODY) {
    Flags |= RPM_GLINK_HANDOFF_FLAG_COVERAGE_VALID;
    CallbackAddress = Identity->ImageBase + RPM_EBS_GLINK_BODY_RVA;
  } else {
    Flags |= RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER;
    CallbackAddress = Identity->ImageBase + RPM_EBS_GLINK_ENTRY_RVA;
  }
  if (OutHistoryState != (RPM_EBS_U32 *)0) *OutHistoryState = State;
  return RpmGlinkHandoffAppendEvent (Record, Attempt,
                                     RPM_GLINK_HANDOFF_STAGE_PROBE_ENTER,
                                     Flags, Tick, Identity->ImageBase,
                                     CallbackAddress, Payload,
                                     RPM_GLINK_PRE_EBS_FAIL_NONE);
}

static inline RPM_EBS_U32
RpmGlinkPreEbsHistoryImportEnter (
  RPM_GLINK_PRE_EBS_HISTORY          *History,
  RPM_EBS_U8                         *Record,
  RPM_EBS_U32                         Attempt,
  RPM_EBS_U64                         Tick,
  const RPM_GLINK_PRE_EBS_IDENTITY   *Identity,
  RPM_EBS_U32                        *OutHistoryState
  )
{
  return RpmGlinkPreEbsHistoryImportEnterEx (
           History, Record, Attempt, Tick, Identity,
           RPM_GLINK_PRE_EBS_ORIGIN_BODY, 0u, OutHistoryState
           );
}

#endif
