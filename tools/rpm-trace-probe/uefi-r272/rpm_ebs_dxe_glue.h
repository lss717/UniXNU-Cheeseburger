/** @file
  R2.72 isolated DxeCore glue for the same-boot NPA EBS diagnostic plus a
  pre-EBS Glink sidecar lifecycle prototype.

  The R2.53 tracker/NPA diagnostic is retained, but the pre-EBS history is
  held in a separate static DxeCore object initialized in EarlyInit and bound
  to the exact loaded GlinkDxe instance only after CoreLoadImageCommon has
  measured its raw-file identity.  No producer is connected in this build:
  the sidecar therefore remains HISTORY_UNKNOWN.  The GLINK_BEFORE wrapper
  freezes the sidecar and appends one explicitly wrapper-only PROBE_ENTER
  event before invoking the unchanged GlinkDxe callback body.  The assessor
  must never promote wrapper-only evidence to cleanup-body coverage.

  This file is compiled only into the isolated diagnostic DxeCore. It records
  the measured load-time file identity and loaded .text digest of DAlSys,
  NpaDxe and GlinkDxe, verifies the same live instances at EBS, and exposes a
  small preallocated record to DarwinBoot. Target modules are selected by
  their FV file-name GUID before any slot/failure state is touched. No
  RPM/SCM/SSR request or hardware write is performed here.
**/
#ifndef RPM_EBS_R240_DXE_GLUE_H_
#define RPM_EBS_R240_DXE_GLUE_H_

#include <Library/TimerLib.h>
#include <Library/HobLib.h>
#include <Library/PcdLib.h>
#include <Pi/PiHob.h>
#define RPM_ALLOC_TRACKER_CAPACITY 512u

#include "Hand/Handle.h"
#include "RpmEbsCapture.h"
#include "RpmEbsCaptureProtocol.h"
#include "RpmEbsStatus.h"
#include "RpmEbsAllocSample.h"
#include "RpmEbsImage.h"
#include "RpmSha256.h"
#include "RpmGlinkPreEbsHistory.h"

STATIC RPM_ALLOC_TRACKER          *mRpmEbsTracker = NULL;
STATIC RPM_EBS_U8                 *mRpmEbsRecord = NULL;
STATIC RPM_EBS_CAPTURE_PROTOCOL    mRpmEbsProtocol;
STATIC CONST EFI_GUID              mRpmEbsProtocolGuid = {
  0x1c8b5f6e, 0x4d2a, 0x4f3b, { 0x9e, 0x77, 0x3a, 0x22, 0xc1, 0x5b, 0x61, 0x07 }
};
STATIC EFI_HANDLE                  mRpmEbsHandle = NULL;
STATIC UINT64                      mRpmEbsBootNonce = 0;
STATIC UINT64                      mRpmEbsStackAnchor = 0;
STATIC UINT64                      mRpmEbsPrimaryStackBase = 0;
STATIC UINT64                      mRpmEbsPrimaryStackSize = 0;
STATIC UINT32                      mRpmEbsStackRangeValid = 0;
STATIC UINT32                      mRpmEbsClosed = 0;
STATIC RPM_EBS_IMAGE_RECORD        mRpmEbsImages[3];
STATIC UINT32                      mRpmEbsLoadSerial = 0;
STATIC UINT32                      mRpmEbsEarlyReady = 0;
STATIC UINT32                      mRpmEbsInitializing = 0;
STATIC UINT32                      mRpmEbsActive = 0;
STATIC UINT32                      mRpmEbsAttempt = 0;
STATIC UINT32                      mRpmEbsSealed = 0;
STATIC UINT32                      mRpmEbsGateHits = 0;
STATIC UINT32                      mRpmEbsGateRejects = 0;
STATIC UINT32                      mRpmEbsNpaSamplesOk = 0;
STATIC UINT32                      mRpmEbsNpaSamplesFailed = 0;
STATIC UINT32                      mRpmEbsGateLastReject = 0;
STATIC UINT32                      mRpmEbsAllocHookCalls = 0;
STATIC UINT32                      mRpmEbsAllocHookCandidates = 0;
STATIC UINT32                      mRpmEbsAllocHookRejects = 0;
STATIC UINT32                      mRpmEbsAllocFirstReject = 0;
STATIC UINT32                      mRpmEbsAllocRejectMask = 0;
STATIC UINT32                      mRpmEbsAllocBlockedState = 0;
STATIC UINT32                      mRpmEbsAllocFiltered = 0;
STATIC UINT32                      mRpmEbsNpaBeforeTokenReason = 0;
STATIC UINT32                      mRpmEbsNpaBeforeSampleReason = 0;
STATIC UINT32                      mRpmEbsNpaAfterTokenReason = 0;
STATIC UINT32                      mRpmEbsNpaAfterSampleReason = 0;
STATIC RPM_GLINK_PRE_EBS_HISTORY   mRpmEbsGlinkPreHistory;
STATIC UINT32                      mRpmEbsGlinkHistoryBound = 0;
STATIC UINT32                      mRpmEbsGlinkHistoryFreezeCalls = 0;
STATIC UINT32                      mRpmEbsGlinkHistoryImportCalls = 0;
STATIC UINT32                      mRpmEbsGlinkHistoryImportSuccess = 0;
STATIC UINT32                      mRpmEbsGlinkHistoryLastState = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
STATIC UINT64                      mRpmEbsGlinkHistoryLastCallback = 0;

#define RPM_EBS_ALLOC_REJECT_STACK             4u
#define RPM_EBS_ALLOC_REJECT_RA0               5u
#define RPM_EBS_ALLOC_REJECT_DALSYS_FP         6u
#define RPM_EBS_ALLOC_REJECT_RA1               7u
#define RPM_EBS_ALLOC_REJECT_NPA_FP            8u
#define RPM_EBS_ALLOC_REJECT_RA2               9u
#define RPM_EBS_ALLOC_REJECT_GATE              10u
#define RPM_EBS_ALLOC_REJECT_TRACKER           11u

STATIC
VOID
RpmEbsAllocCandidateReject (
  UINT32  Reason
  )
{
  if (mRpmEbsAllocFirstReject == 0u) {
    mRpmEbsAllocFirstReject = Reason;
  }
  if ((Reason >= 1u) && (Reason <= 32u)) {
    mRpmEbsAllocRejectMask |= (1u << (Reason - 1u));
  }
  mRpmEbsAllocHookRejects++;
}

STATIC
RPM_EBS_IMAGE_RECORD *
RpmEbsImageSlot (
  UINT32  Kind
  )
{
  if (Kind == RPM_EBS_IMAGE_KIND_DALSYS) { return &mRpmEbsImages[0]; }
  if (Kind == RPM_EBS_IMAGE_KIND_NPA)    { return &mRpmEbsImages[1]; }
  if (Kind == RPM_EBS_IMAGE_KIND_GLINK)  { return &mRpmEbsImages[2]; }
  return NULL;
}

STATIC
BOOLEAN
RpmEbsFvGuidFromDevicePath (
  VOID        *DevicePath,
  EFI_GUID    *OutGuid
  )
{
  EFI_DEVICE_PATH_PROTOCOL  *Node;
  UINT32                     Index;

  if ((DevicePath == NULL) || (OutGuid == NULL)) { return FALSE; }
  Node = (EFI_DEVICE_PATH_PROTOCOL *)DevicePath;
  for (Index = 0u; Index < 64u; Index++) {
    if (IsDevicePathEnd (Node)) { return FALSE; }
    if ((Node->Type == MEDIA_DEVICE_PATH) &&
        (Node->SubType == MEDIA_PIWG_FW_FILE_DP)) {
      if (DevicePathNodeLength (Node) != sizeof (MEDIA_FW_VOL_FILEPATH_DEVICE_PATH)) { return FALSE; }
      *OutGuid = ((MEDIA_FW_VOL_FILEPATH_DEVICE_PATH *)Node)->FvFileName;
      return TRUE;
    }
    if (DevicePathNodeLength (Node) < sizeof (EFI_DEVICE_PATH_PROTOCOL)) { return FALSE; }
    Node = NextDevicePathNode (Node);
  }
  return FALSE;
}

STATIC
VOID
RpmEbsSetFailure (
  UINT32  Failure
  )
{
  if ((Failure == RPM_EBS_FAIL_NONE) || (Failure == RPM_EBS_FAIL_NOT_RUN)) { return; }
  if ((mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NONE) ||
      (mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NOT_RUN)) {
    mRpmEbsProtocol.Failure = Failure;
  }
  mRpmEbsProtocol.FinalFailure = Failure;
}

STATIC
VOID
RpmEbsUpdateRecordSummary (
  VOID
  )
{
  RPM_EBS_HEADER  Header;

  if (mRpmEbsRecord == NULL) { return; }
  if (RpmEbsCaptureReadHeader (mRpmEbsRecord, &Header)) {
    mRpmEbsProtocol.RecordState = Header.State;
    mRpmEbsProtocol.Events = Header.EventCount;
  } else {
    mRpmEbsProtocol.RecordState = 0u;
    mRpmEbsProtocol.Events = 0u;
  }
}

STATIC
UINT32
RpmEbsReadWord (
  UINT64  Address
  )
{
  return *(volatile UINT32 *)(UINTN)Address;
}

STATIC
int
RpmEbsRead32 (
  void          *Context,
  RPM_ALLOC_U64  Address,
  RPM_ALLOC_U32 *Value
  )
{
  (void)Context;
  if (Value == (RPM_ALLOC_U32 *)0) { return 0; }
  *Value = *(volatile UINT32 *)(UINTN)Address;
  return 1;
}

STATIC
int
RpmEbsRead64 (
  void          *Context,
  RPM_ALLOC_U64  Address,
  RPM_ALLOC_U64 *Value
  )
{
  (void)Context;
  if (Value == (RPM_ALLOC_U64 *)0) { return 0; }
  *Value = *(volatile UINT64 *)(UINTN)Address;
  return 1;
}

STATIC
UINT64
RpmEbsMix (
  UINT64  Hash,
  UINT64  Value
  )
{
  UINT32  Index;
  for (Index = 0u; Index < 8u; Index++) {
    Hash ^= (Value >> (Index * 8u)) & 0xffu;
    Hash *= 0x100000001b3ULL;
  }
  return Hash;
}

STATIC
UINT64
RpmEbsMakeNonce (
  VOID
  )
{
  UINT64  Nonce;
  Nonce = 0xcbf29ce484222325ULL;
  Nonce = RpmEbsMix (Nonce, GetPerformanceCounter ());
  Nonce = RpmEbsMix (Nonce, GetPerformanceCounter ());
  Nonce = RpmEbsMix (Nonce, (UINT64)(UINTN)gDxeCoreImageHandle);
  Nonce = RpmEbsMix (Nonce, (UINT64)(UINTN)gDxeCoreST);
  Nonce = RpmEbsMix (Nonce, (UINT64)(UINTN)gDxeCoreRT);
  if (Nonce == 0u) { Nonce = 1u; }
  return Nonce;
}

STATIC
BOOLEAN
RpmEbsRangeContains (
  UINT64  Base,
  UINT64  Size,
  UINT64  Address,
  UINT64  Length
  )
{
  return (Address >= Base) && (Length <= Size) && (Address - Base <= Size - Length);
}

STATIC
BOOLEAN
RpmEbsAddU64 (
  UINT64  Left,
  UINT64  Right,
  UINT64  *Result
  )
{
  if ((Result == NULL) || (Left > (~(UINT64)0) - Right)) { return FALSE; }
  *Result = Left + Right;
  return TRUE;
}

STATIC CONST EFI_GUID mRpmEbsStackHobGuid = {
  0x4ed4bf27u, 0x4092u, 0x42e9u,
  { 0x80u, 0x7du, 0x52u, 0x7bu, 0x1du, 0x00u, 0xc9u, 0xbdu }
};

STATIC
BOOLEAN
RpmEbsStackRangeContains (
  UINT64  Address,
  UINT64  Length
  )
{
  if ((mRpmEbsStackRangeValid == 0u) || (mRpmEbsPrimaryStackSize == 0u)) { return FALSE; }
  return RpmEbsRangeContains (mRpmEbsPrimaryStackBase, mRpmEbsPrimaryStackSize,
                              Address, Length);
}

STATIC
BOOLEAN
RpmEbsStackReadableU64 (
  UINT64  Address
  )
{
  return ((Address & 7u) == 0u) && RpmEbsStackRangeContains (Address, sizeof (UINT64));
}

STATIC
BOOLEAN
RpmEbsResolvePrimaryStackRange (
  UINT64  StackAnchor,
  VOID    *HobList
  )
{
  UINT64                    PrimarySize;
  UINT64                    SecondarySize;
  UINT64                    CoreCount;
  UINT64                    SecondaryTotal;
  UINT64                    ExpectedLength;
  UINT64                    BaseAddress;
  UINT64                    Length;
  UINT64                    PrimaryBase;
  UINT64                    PrimaryEnd;
  UINT64                    HobAddress;
  UINT32                    Step;
  UINT32                    Matches;
  UINT32                    EndFound;
  UINT8                    *Cursor;
  EFI_HOB_GENERIC_HEADER   *Header;
  EFI_HOB_MEMORY_ALLOCATION *MemoryHob;

  mRpmEbsStackRangeValid = 0u;
  mRpmEbsPrimaryStackBase = 0u;
  mRpmEbsPrimaryStackSize = 0u;
  if ((HobList == NULL) || (StackAnchor == 0u) || ((StackAnchor & 7u) != 0u)) {
    return FALSE;
  }
  if ((((UINT64)(UINTN)HobList) & 7u) != 0u) { return FALSE; }

  PrimarySize   = (UINT64)FixedPcdGet32 (PcdCPUCorePrimaryStackSize);
  SecondarySize = (UINT64)FixedPcdGet32 (PcdCPUCoreSecondaryStackSize);
  CoreCount     = (UINT64)FixedPcdGet32 (PcdCoreCount);
  if ((PrimarySize < 0x1000u) || ((PrimarySize & 0xFFFu) != 0u) ||
      (SecondarySize < 0x1000u) || ((SecondarySize & 0xFFFu) != 0u) ||
      (CoreCount == 0u) || (CoreCount > 1024u)) {
    return FALSE;
  }
  if ((CoreCount > 1u) &&
      (SecondarySize > ((~(UINT64)0) - PrimarySize) / (CoreCount - 1u))) {
    return FALSE;
  }
  SecondaryTotal = (CoreCount - 1u) * SecondarySize;
  if (!RpmEbsAddU64 (PrimarySize, SecondaryTotal, &ExpectedLength) ||
      (ExpectedLength == 0u)) {
    return FALSE;
  }

  Cursor   = (UINT8 *)HobList;
  Matches  = 0u;
  EndFound = 0u;
  PrimaryBase = 0u;
  PrimaryEnd  = 0u;
  for (Step = 0u; Step < 65536u; Step++) {
    HobAddress = (UINT64)(UINTN)Cursor;
    if (HobAddress > (~(UINT64)0) - sizeof (EFI_HOB_GENERIC_HEADER)) { return FALSE; }
    Header = (EFI_HOB_GENERIC_HEADER *)Cursor;
    if (Header->HobType == EFI_HOB_TYPE_END_OF_HOB_LIST) {
      if (Header->HobLength != sizeof (EFI_HOB_GENERIC_HEADER)) { return FALSE; }
      EndFound = 1u;
      break;
    }
    if ((Header->HobLength < sizeof (EFI_HOB_GENERIC_HEADER)) ||
        ((Header->HobLength & 7u) != 0u)) {
      return FALSE;
    }
    if ((Step == 0u) && (Header->HobType != EFI_HOB_TYPE_HANDOFF)) { return FALSE; }
    if (HobAddress > (~(UINT64)0) - Header->HobLength) { return FALSE; }
    if (Header->HobType == EFI_HOB_TYPE_MEMORY_ALLOCATION) {
      if (Header->HobLength < sizeof (EFI_HOB_MEMORY_ALLOCATION)) { return FALSE; }
      MemoryHob = (EFI_HOB_MEMORY_ALLOCATION *)Cursor;
      if (RpmEbsImageMemEqual ((const RPM_EBS_U8 *)&MemoryHob->AllocDescriptor.Name,
                               (const RPM_EBS_U8 *)&mRpmEbsStackHobGuid, 16u)) {
        Matches++;
        if (Matches != 1u) { return FALSE; }
        if (Header->HobLength != sizeof (EFI_HOB_MEMORY_ALLOCATION)) { return FALSE; }
        if (MemoryHob->AllocDescriptor.MemoryType != EfiBootServicesData) { return FALSE; }
        BaseAddress = (UINT64)MemoryHob->AllocDescriptor.MemoryBaseAddress;
        Length      = MemoryHob->AllocDescriptor.MemoryLength;
        if ((BaseAddress == 0u) || ((BaseAddress & 0xFFFu) != 0u) ||
            (Length != ExpectedLength) ||
            (BaseAddress > (~(UINT64)0) - Length)) {
          return FALSE;
        }
        if (!RpmEbsAddU64 (BaseAddress, SecondaryTotal, &PrimaryBase) ||
            !RpmEbsAddU64 (BaseAddress, Length, &PrimaryEnd)) {
          return FALSE;
        }
        if ((PrimaryEnd <= PrimaryBase) ||
            ((PrimaryEnd - PrimaryBase) != PrimarySize) ||
            (StackAnchor < PrimaryBase) ||
            (StackAnchor > PrimaryEnd - sizeof (UINT64))) {
          return FALSE;
        }
      }
    }
    Cursor += Header->HobLength;
  }
  if ((EndFound == 0u) || (Matches != 1u) || (PrimaryBase == 0u) ||
      (PrimaryEnd <= PrimaryBase) || ((PrimaryEnd - PrimaryBase) != PrimarySize)) {
    return FALSE;
  }
  mRpmEbsPrimaryStackBase = PrimaryBase;
  mRpmEbsPrimaryStackSize = PrimarySize;
  mRpmEbsStackRangeValid = 1u;
  return TRUE;
}

VOID
RpmEbsR239EarlyInit (
  VOID
  )
{
  EFI_STATUS  Status;
  VOID        *Buffer;
  UINT64      Local;

  if (mRpmEbsEarlyReady != 0u) { return; }
  mRpmEbsInitializing = 1u;
  mRpmEbsClosed = 0u;
  mRpmEbsStackAnchor = (UINT64)(UINTN)&Local;
  mRpmEbsBootNonce = RpmEbsMakeNonce ();
  RpmGlinkPreEbsHistoryInitBoot (&mRpmEbsGlinkPreHistory, mRpmEbsBootNonce);
  RpmEbsZero ((RPM_EBS_U8 *)&mRpmEbsProtocol, (RPM_EBS_U32)sizeof (mRpmEbsProtocol));
  mRpmEbsProtocol.Signature = RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE;
  mRpmEbsProtocol.Version = RPM_EBS_CAPTURE_PROTOCOL_VERSION;
  mRpmEbsProtocol.Size = RPM_EBS_CAPTURE_SIZE;
  mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_UNINIT;
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_EARLY_INIT;
  mRpmEbsProtocol.Failure = RPM_EBS_FAIL_NOT_RUN;
  mRpmEbsProtocol.FinalFailure = RPM_EBS_FAIL_NOT_RUN;
  mRpmEbsProtocol.BootNonce = (RPM_EBS_P_U64)mRpmEbsBootNonce;
  RpmEbsZero ((RPM_EBS_U8 *)mRpmEbsImages, (RPM_EBS_U32)sizeof (mRpmEbsImages));
  mRpmEbsStackRangeValid = 0u;
  mRpmEbsPrimaryStackBase = 0u;
  mRpmEbsPrimaryStackSize = 0u;
  if (!RpmEbsResolvePrimaryStackRange (mRpmEbsStackAnchor, GetHobList ())) {
    RpmEbsSetFailure (RPM_EBS_FAIL_STACK_RANGE);
  }

  Status = CoreAllocatePool (EfiBootServicesData, sizeof (RPM_ALLOC_TRACKER), &Buffer);
  if (!EFI_ERROR (Status) && (Buffer != NULL)) {
    mRpmEbsTracker = (RPM_ALLOC_TRACKER *)Buffer;
    RpmAllocZeroMemory (mRpmEbsTracker, sizeof (*mRpmEbsTracker));
    RpmAllocTrackInit (mRpmEbsTracker, mRpmEbsBootNonce);
  } else {
    RpmEbsSetFailure (RPM_EBS_FAIL_ALLOC);
  }

  Status = CoreAllocatePool (EfiBootServicesData, RPM_EBS_CAPTURE_SIZE, &Buffer);
  if (!EFI_ERROR (Status) && (Buffer != NULL)) {
    mRpmEbsRecord = (RPM_EBS_U8 *)Buffer;
    RpmEbsZero (mRpmEbsRecord, RPM_EBS_CAPTURE_SIZE);
    mRpmEbsProtocol.RecordAddress = (RPM_EBS_P_U64)(UINTN)mRpmEbsRecord;
  } else {
    RpmEbsSetFailure (RPM_EBS_FAIL_ALLOC);
  }

  if ((mRpmEbsTracker != NULL) && (mRpmEbsRecord != NULL)) {
    mRpmEbsProtocol.Stage = RPM_EBS_STAGE_TRACKER_READY;
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_READY;
  } else {
    mRpmEbsProtocol.Stage = RPM_EBS_STAGE_EARLY_INIT;
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
  }

  Status = CoreInstallMultipleProtocolInterfaces (
             &mRpmEbsHandle,
             (EFI_GUID *)&mRpmEbsProtocolGuid,
             &mRpmEbsProtocol,
             NULL
             );
  if (EFI_ERROR (Status)) {
    mRpmEbsHandle = NULL;
    RpmEbsSetFailure (RPM_EBS_FAIL_PROTOCOL_INSTALL);
    mRpmEbsProtocol.Stage = RPM_EBS_STAGE_PROTOCOL_INSTALL_FAILED;
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
  } else if (mRpmEbsProtocol.State != RPM_EBS_PROTOCOL_STATE_FAILED) {
    mRpmEbsProtocol.Stage = RPM_EBS_STAGE_PROTOCOL_INSTALLED;
  }
  mRpmEbsInitializing = 0u;
  mRpmEbsEarlyReady = 1u;
}

STATIC
VOID
RpmEbsR272IdentityFromImage (
  const RPM_EBS_IMAGE_RECORD       *Slot,
  RPM_GLINK_PRE_EBS_IDENTITY       *Identity
  )
{
  UINT32  Index;

  if ((Slot == NULL) || (Identity == NULL)) { return; }
  RpmAllocZeroMemory (Identity, sizeof (*Identity));
  Identity->BootNonce = mRpmEbsBootNonce;
  Identity->ImageHandle = Slot->Handle;
  Identity->ImageBase = Slot->ImageBase;
  Identity->ImageSize = Slot->ImageSize;
  Identity->ImageLoadSerial = Slot->LoadSerial;
  for (Index = 0u; Index < 32u; Index++) {
    Identity->ImageSha256[Index] = Slot->RawFileSha256[Index];
  }
}

STATIC
VOID
RpmEbsR272GlinkEnterProbe (
  UINT64  Callback
  )
{
  RPM_GLINK_PRE_EBS_IDENTITY  Identity;
  UINT32                      State;
  UINT64                      Tick;
  UINT32                      Result;

  if ((mRpmEbsActive == 0u) || (mRpmEbsRecord == NULL) ||
      (mRpmEbsGlinkHistoryImportCalls != 0u) ||
      (mRpmEbsImages[2].Valid == 0u)) {
    return;
  }
  if (Callback != (mRpmEbsImages[2].ImageBase + RPM_EBS_GLINK_ENTRY_RVA)) {
    return;
  }
  RpmEbsR272IdentityFromImage (&mRpmEbsImages[2], &Identity);
  Tick = GetPerformanceCounter ();
  (void)RpmGlinkPreEbsHistoryFreeze (&mRpmEbsGlinkPreHistory, &Identity, Tick);
  mRpmEbsGlinkHistoryFreezeCalls++;
  Tick = GetPerformanceCounter ();
  State = RPM_GLINK_HANDOFF_HISTORY_UNKNOWN;
  Result = RpmGlinkPreEbsHistoryImportEnterEx (
             &mRpmEbsGlinkPreHistory,
             mRpmEbsRecord,
             mRpmEbsAttempt,
             Tick,
             &Identity,
             RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER,
             RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER,
             &State
             );
  mRpmEbsGlinkHistoryImportCalls++;
  if (Result != 0u) { mRpmEbsGlinkHistoryImportSuccess++; }
  mRpmEbsGlinkHistoryLastState = State;
  mRpmEbsGlinkHistoryLastCallback = Callback;
}

/* Build one measured file+loaded-.text identity at CoreLoadImageCommon
   success, before the source buffer is released.  The FV file-name GUID is
   the primary target discriminator: other 0xc000 modules are ignored without
   touching any target slot or the latched failure state. */
VOID
RpmEbsR239ObserveLoadedImage (
  VOID        *Source,
  UINTN        SourceSize,
  VOID        *ImageBase,
  UINTN        ImageSize,
  UINT64       EntryPoint,
  EFI_HANDLE   Handle,
  VOID        *DevicePath
  )
{
  UINT32                Kind;
  RPM_EBS_IMAGE_RECORD *Slot;
  RPM_EBS_IMAGE_RECORD  Built;
  EFI_GUID              FvGuid;

  if ((mRpmEbsEarlyReady == 0u) || (Source == NULL) || (ImageBase == NULL)) { return; }
  if (!RpmEbsFvGuidFromDevicePath (DevicePath, &FvGuid)) { return; }
  Kind = RpmEbsImageKindForFvGuid ((const RPM_EBS_U8 *)&FvGuid);
  if (Kind == 0u) { return; }
  Slot = RpmEbsImageSlot (Kind);
  if (Slot == NULL) { return; }
  mRpmEbsLoadSerial++;
  if (mRpmEbsLoadSerial == 0u) { mRpmEbsLoadSerial = 1u; }
  if (!RpmEbsImageRecordBuild (
         &Built,
         Kind,
         (RPM_EBS_U64)(UINTN)Handle,
         (const RPM_EBS_U8 *)Source,
         (RPM_EBS_U64)SourceSize,
         (const RPM_EBS_U8 *)ImageBase,
         (RPM_EBS_U64)(UINTN)ImageBase,
         (RPM_EBS_U64)ImageSize,
         EntryPoint,
         mRpmEbsLoadSerial
         )) {
    RpmEbsZero ((RPM_EBS_U8 *)Slot, (RPM_EBS_U32)sizeof (*Slot));
    RpmEbsSetFailure (RPM_EBS_FAIL_LOAD_RECORD_REJECTED);
    return;
  }
  *Slot = Built;
  if (Kind == RPM_EBS_IMAGE_KIND_GLINK) {
    RPM_GLINK_PRE_EBS_IDENTITY  Identity;
    RpmEbsR272IdentityFromImage (&Built, &Identity);
    if (RpmGlinkPreEbsHistoryBindAndArm (
          &mRpmEbsGlinkPreHistory,
          &Identity,
          GetPerformanceCounter ()
          ) != 0u) {
      mRpmEbsGlinkHistoryBound = 1u;
    } else {
      mRpmEbsGlinkHistoryBound = 0u;
    }
  }
}

VOID
RpmEbsR239ObserveUnloadedImage (
  EFI_HANDLE  Handle,
  UINT64      ImageBase
  )
{
  UINT32  Index;
  if (mRpmEbsEarlyReady == 0u) { return; }
  for (Index = 0u; Index < 3u; Index++) {
    if ((Index == 2u) && (mRpmEbsImages[Index].Valid != 0u) &&
        (mRpmEbsImages[Index].Handle == (RPM_EBS_U64)(UINTN)Handle) &&
        (mRpmEbsImages[Index].ImageBase == ImageBase)) {
      RpmGlinkPreEbsHistoryInvalidateBinding (
        &mRpmEbsGlinkPreHistory, (RPM_EBS_U64)(UINTN)Handle, ImageBase
        );
    }
    RpmEbsImageRecordInvalidate (&mRpmEbsImages[Index], (RPM_EBS_U64)(UINTN)Handle, ImageBase);
  }
}

STATIC
BOOLEAN
RpmEbsAllocStackBoundsOkay (
  UINT64  FrameAddress
  )
{
  return RpmEbsStackReadableU64 (FrameAddress);
}

/* NPA-specific allocation gate. Only the immediate DALSys return address and
   two bounded caller frames are read. Each frame read is translated only
   after the complete 8-byte read range is proven inside the trusted primary
   stack range. */
VOID
RpmEbsR239AllocHook (
  UINT32  PoolType,
  UINT32  Size,
  VOID   *Buffer,
  UINT64  Ra0,
  UINT64  FrameAddress
  )
{
  RPM_EBS_IMAGE_RECORD *Dalsys;
  RPM_EBS_IMAGE_RECORD *Npa;
  UINT64                DalsysFp;
  UINT64                NpaFp;
  UINT64                FieldAddress;
  UINT64                Ra1;
  UINT64                Ra2;
  UINT32                Fail;

  mRpmEbsAllocHookCalls++;
  if ((mRpmEbsEarlyReady == 0u) || (mRpmEbsInitializing != 0u) ||
      (mRpmEbsClosed != 0u) || (mRpmEbsStackRangeValid == 0u) ||
      (mRpmEbsTracker == NULL)) {
    mRpmEbsAllocBlockedState++;
    return;
  }
  Dalsys = &mRpmEbsImages[0];
  Npa = &mRpmEbsImages[1];
  if ((Dalsys->Valid == 0u) || (Npa->Valid == 0u)) {
    mRpmEbsAllocFiltered++;
    return;
  }
  if ((PoolType != RPM_ALLOC_POOL_TYPE_BOOT_SERVICES_DATA) ||
      ((Size != RPM_EBS_ALLOC_MQ_TRACKED_SIZE) && (Size != RPM_EBS_ALLOC_LIST_TRACKED_SIZE)) ||
      (Buffer == NULL)) {
    mRpmEbsAllocFiltered++;
    return;
  }
  mRpmEbsAllocHookCandidates++;
  if (!RpmEbsAllocStackBoundsOkay (FrameAddress) ||
      (Ra0 < 16u) || ((Ra0 & 3u) != 0u)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_STACK);
    return;
  }
  if (!RpmEbsRangeContains (Dalsys->ImageBase, Dalsys->ImageSize, Ra0 - 16u, 16u) ||
      !RpmEbsRangeContains (Dalsys->ImageBase, Dalsys->ImageSize, Ra0 - 4u, 4u)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_RA0);
    return;
  }

  /* FrameAddress is the actual frame of CoreAllocatePool. [frame] is the
     saved caller x29; [caller x29 + 8] is Dalsys's return address. */
  DalsysFp = *(volatile UINT64 *)(UINTN)FrameAddress;
  if ((DalsysFp <= FrameAddress) || ((DalsysFp & 7u) != 0u) ||
      !RpmEbsAllocStackBoundsOkay (DalsysFp) ||
      (DalsysFp - FrameAddress > 0x00010000u)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_DALSYS_FP);
    return;
  }
  if (!RpmEbsAddU64 (DalsysFp, 8u, &FieldAddress) ||
      !RpmEbsAllocStackBoundsOkay (FieldAddress)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_DALSYS_FP);
    return;
  }
  Ra1 = *(volatile UINT64 *)(UINTN)FieldAddress;
  if ((Ra1 < 12u) ||
      !RpmEbsRangeContains (Npa->ImageBase, Npa->ImageSize, Ra1 - 12u, 12u) ||
      !RpmEbsRangeContains (Npa->ImageBase, Npa->ImageSize, Ra1 - 4u, 4u)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_RA1);
    return;
  }

  NpaFp = *(volatile UINT64 *)(UINTN)DalsysFp;
  if ((NpaFp <= DalsysFp) || ((NpaFp & 7u) != 0u) ||
      !RpmEbsAllocStackBoundsOkay (NpaFp) ||
      (NpaFp - DalsysFp > 0x00010000u)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_NPA_FP);
    return;
  }
  if (!RpmEbsAddU64 (NpaFp, 8u, &FieldAddress) ||
      !RpmEbsAllocStackBoundsOkay (FieldAddress)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_NPA_FP);
    return;
  }
  Ra2 = *(volatile UINT64 *)(UINTN)FieldAddress;
  if ((Ra2 < 4u) ||
      !RpmEbsRangeContains (Npa->ImageBase, Npa->ImageSize, Ra2 - 4u, 4u)) {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_RA2);
    return;
  }
  if (RpmEbsAllocGateCode (Ra0, Ra1, Ra2, RpmEbsRead32, NULL, &Fail) == 0) {
    mRpmEbsGateRejects++;
    mRpmEbsGateLastReject = Fail;
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_GATE);
    return;
  }
  if (RpmAllocTrackRecordAlloc (mRpmEbsTracker, (UINT64)(UINTN)Buffer,
                                Size, PoolType, Ra0, Ra1, Ra2,
                                GetPerformanceCounter (), NULL) != 0) {
    mRpmEbsGateHits++;
  } else {
    RpmEbsAllocCandidateReject (RPM_EBS_ALLOC_REJECT_TRACKER);
  }
}

VOID
RpmEbsR239FreeHook (
  VOID  *Buffer
  )
{
  if ((mRpmEbsEarlyReady == 0u) || (mRpmEbsClosed != 0u) ||
      (mRpmEbsStackRangeValid == 0u) || (mRpmEbsTracker == NULL) ||
      (Buffer == NULL)) {
    return;
  }
  (VOID)RpmAllocTrackRecordFree (mRpmEbsTracker, (UINT64)(UINTN)Buffer, 0u,
                                 GetPerformanceCounter ());
}

STATIC
UINT32
RpmEbsValidateLiveImage (
  RPM_EBS_IMAGE_RECORD  *Record
  )
{
  EFI_LOADED_IMAGE_PROTOCOL  *Loaded;
  LOADED_IMAGE_PRIVATE_DATA  *Private;
  EFI_STATUS                  Status;

  if ((Record == NULL) || (Record->Valid == 0u)) {
    return RPM_EBS_FAIL_IMAGE_RECORD_MISSING;
  }
  Loaded = NULL;
  Status = CoreHandleProtocol (
             (EFI_HANDLE)(UINTN)Record->Handle,
             (EFI_GUID *)&gEfiLoadedImageProtocolGuid,
             (VOID **)&Loaded
             );
  if (EFI_ERROR (Status) || (Loaded == NULL) || (Loaded->ImageBase == NULL)) {
    return RPM_EBS_FAIL_IMAGE_INSTANCE_INVALID;
  }
  Private = LOADED_IMAGE_PRIVATE_DATA_FROM_THIS (Loaded);
  if (((UINT64)(UINTN)Loaded->ImageBase != Record->ImageBase) ||
      ((UINT64)Loaded->ImageSize != Record->ImageSize) ||
      ((UINT64)(UINTN)Private->Handle != Record->Handle) ||
      ((UINT64)(UINTN)Private->EntryPoint != Record->EntryPoint)) {
    return RPM_EBS_FAIL_IMAGE_INSTANCE_INVALID;
  }
  if (!RpmEbsImageRecordValidate (
         Record,
         (RPM_EBS_U64)(UINTN)Private->Handle,
         (RPM_EBS_U64)(UINTN)Loaded->ImageBase,
         (RPM_EBS_U64)Loaded->ImageSize,
         (RPM_EBS_U64)(UINTN)Private->EntryPoint,
         (const RPM_EBS_U8 *)(UINTN)Loaded->ImageBase
         )) {
    return RPM_EBS_FAIL_IMAGE_CODE_CHANGED;
  }
  return RPM_EBS_FAIL_NONE;
}

STATIC
UINT32
RpmEbsValidateImages (
  VOID
  )
{
  UINT32  Result;

  Result = RpmEbsValidateLiveImage (&mRpmEbsImages[0]);
  if (Result != RPM_EBS_FAIL_NONE) { return Result; }
  Result = RpmEbsValidateLiveImage (&mRpmEbsImages[1]);
  if (Result != RPM_EBS_FAIL_NONE) { return Result; }
  Result = RpmEbsValidateLiveImage (&mRpmEbsImages[2]);
  if (Result != RPM_EBS_FAIL_NONE) { return Result; }
  return RPM_EBS_FAIL_NONE;
}

STATIC
UINT32
RpmEbsValidateEntries (
  VOID
  )
{
  UINT32  Word;

  if (!RpmEbsRangeContains (mRpmEbsImages[1].ImageBase, mRpmEbsImages[1].ImageSize,
                            mRpmEbsImages[1].ImageBase + RPM_EBS_NPA_CALLBACK_RVA, 4u)) {
    return RPM_EBS_FAIL_ENTRY_WORD_MISMATCH;
  }
  Word = RpmEbsReadWord (mRpmEbsImages[1].ImageBase + RPM_EBS_NPA_CALLBACK_RVA);
  if (Word != RPM_EBS_NPA_ENTRY_WORD) { return RPM_EBS_FAIL_ENTRY_WORD_MISMATCH; }
  if (!RpmEbsRangeContains (mRpmEbsImages[2].ImageBase, mRpmEbsImages[2].ImageSize,
                            mRpmEbsImages[2].ImageBase + RPM_EBS_GLINK_ENTRY_RVA, 4u)) {
    return RPM_EBS_FAIL_ENTRY_WORD_MISMATCH;
  }
  Word = RpmEbsReadWord (mRpmEbsImages[2].ImageBase + RPM_EBS_GLINK_ENTRY_RVA);
  if (Word != RPM_EBS_GLINK_TRAMPOLINE_WORD) { return RPM_EBS_FAIL_ENTRY_WORD_MISMATCH; }
  return RPM_EBS_FAIL_NONE;
}

VOID
RpmEbsR239BeginEbs (
  VOID
  )
{
  UINT64  Tick;
  UINT32  Failure;

  if ((mRpmEbsActive != 0u) || (mRpmEbsSealed != 0u) || (mRpmEbsClosed != 0u)) { return; }
  RpmEbsR239EarlyInit ();
  if ((mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_FAILED) ||
      (mRpmEbsRecord == NULL) || (mRpmEbsTracker == NULL)) {
    mRpmEbsProtocol.Stage = RPM_EBS_STAGE_EBS_BEGIN;
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    return;
  }
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_EBS_BEGIN;
  mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_CAPTURING;
  mRpmEbsProtocol.FinalFailure = RPM_EBS_FAIL_NOT_RUN;
  Failure = RpmEbsValidateImages ();
  if (Failure != RPM_EBS_FAIL_NONE) {
    RpmEbsSetFailure (Failure);
    mRpmEbsProtocol.Stage = RPM_EBS_STAGE_EBS_BEGIN;
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    return;
  }
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_IMAGES_VALID;
  Failure = RpmEbsValidateEntries ();
  if (Failure != RPM_EBS_FAIL_NONE) {
    RpmEbsSetFailure (Failure);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    return;
  }
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_ENTRIES_VALID;
  if (RpmEbsCaptureInit (mRpmEbsRecord, mRpmEbsBootNonce,
                         mRpmEbsImages[1].ImageBase, RPM_EBS_NPA_IMAGE_SIZE,
                         mRpmEbsImages[1].RawFileSha256,
                         mRpmEbsImages[2].ImageBase, RPM_EBS_GLINK_IMAGE_SIZE,
                         mRpmEbsImages[2].RawFileSha256) == 0u) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CAPTURE_INIT);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    RpmEbsUpdateRecordSummary ();
    return;
  }
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_CAPTURE_INIT;
  mRpmEbsAttempt = 1u;
  Tick = GetPerformanceCounter ();
  if (RpmEbsCaptureBeginAttempt (mRpmEbsRecord, mRpmEbsAttempt, Tick) == 0u) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CAPTURE_BEGIN);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    RpmEbsUpdateRecordSummary ();
    return;
  }
  if (mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NOT_RUN) {
    mRpmEbsProtocol.Failure = RPM_EBS_FAIL_NONE;
  }
  mRpmEbsProtocol.FinalFailure = RPM_EBS_FAIL_NONE;
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_CAPTURE_BEGIN;
  mRpmEbsActive = 1u;
  RpmEbsUpdateRecordSummary ();
}

STATIC
VOID
RpmEbsR253WriteHeaderDiagnostics (
  VOID
  )
{
  RPM_EBS_DIAGNOSTICS  Diagnostics;

  RpmAllocZeroMemory (&Diagnostics, sizeof (Diagnostics));
  Diagnostics.Magic                   = RPM_EBS_DIAG_MAGIC;
  Diagnostics.Version                 = RPM_EBS_DIAG_VERSION;
  Diagnostics.Flags                   = (mRpmEbsTracker != NULL) ?
                                        RPM_EBS_DIAG_FLAG_TRACKER_PRESENT : 0u;
  Diagnostics.GateHits                = mRpmEbsGateHits;
  Diagnostics.GateRejects             = mRpmEbsGateRejects;
  Diagnostics.GateLastReject          = mRpmEbsGateLastReject;
  Diagnostics.AllocHookCalls          = mRpmEbsAllocHookCalls;
  Diagnostics.AllocHookCandidates     = mRpmEbsAllocHookCandidates;
  Diagnostics.AllocHookRejects        = mRpmEbsAllocHookRejects;
  Diagnostics.AllocFirstReject        = mRpmEbsAllocFirstReject;
  Diagnostics.AllocRejectMask         = mRpmEbsAllocRejectMask;
  Diagnostics.AllocBlockedState       = mRpmEbsAllocBlockedState;
  Diagnostics.AllocFiltered           = mRpmEbsAllocFiltered;
  Diagnostics.NpaSamplesOk            = mRpmEbsNpaSamplesOk;
  Diagnostics.NpaSamplesFailed        = mRpmEbsNpaSamplesFailed;
  Diagnostics.NpaBeforeTokenReason    = mRpmEbsNpaBeforeTokenReason;
  Diagnostics.NpaBeforeSampleReason   = mRpmEbsNpaBeforeSampleReason;
  Diagnostics.NpaAfterTokenReason     = mRpmEbsNpaAfterTokenReason;
  Diagnostics.NpaAfterSampleReason    = mRpmEbsNpaAfterSampleReason;
  if (mRpmEbsTracker != NULL) {
    Diagnostics.TrackerReady          = mRpmEbsTracker->Ready;
    Diagnostics.TrackerFailClosed     = mRpmEbsTracker->FailClosed;
    Diagnostics.TrackerAllocSuccess   = mRpmEbsTracker->AllocSuccess;
    Diagnostics.TrackerAllocFailure   = mRpmEbsTracker->AllocFailure;
    Diagnostics.TrackerNextGeneration = mRpmEbsTracker->NextGeneration;
    Diagnostics.TrackerNextSequence   = mRpmEbsTracker->NextSequence;
  }
  RpmEbsCaptureWriteDiagnostics (mRpmEbsRecord, &Diagnostics);
}

STATIC
VOID
RpmEbsR253WriteTrackerDiagnostics (
  VOID
  )
{
  RPM_EBS_TRACKER_DIAGNOSTICS  Diagnostics;

  RpmAllocZeroMemory (&Diagnostics, sizeof (Diagnostics));
  Diagnostics.Magic              = RPM_EBS_TRACKER_DIAG_MAGIC;
  Diagnostics.Version            = RPM_EBS_TRACKER_DIAG_VERSION;
  Diagnostics.TrackerVersion     = RPM_ALLOC_TRACKER_VERSION;
  Diagnostics.TrackerCapacity    = RPM_ALLOC_TRACKER_CAPACITY;
  Diagnostics.TrackerStructSize  = (UINT32)sizeof (RPM_ALLOC_TRACKER);
  Diagnostics.AllocFailure       = 0u;
  Diagnostics.InvalidArguments   = 0u;
  if (mRpmEbsTracker != NULL) {
    Diagnostics.TrackerReady          = mRpmEbsTracker->Ready;
    Diagnostics.TrackerFailClosed     = mRpmEbsTracker->FailClosed;
    Diagnostics.TrackerCloseReason    = mRpmEbsTracker->CloseReason;
    Diagnostics.AllocSuccess          = mRpmEbsTracker->AllocSuccess;
    Diagnostics.AllocFailure          = mRpmEbsTracker->AllocFailure;
    Diagnostics.RecordReject          = mRpmEbsTracker->RecordReject;
    Diagnostics.FreeSuccess           = mRpmEbsTracker->FreeSuccess;
    Diagnostics.FreeUnknown           = mRpmEbsTracker->FreeUnknown;
    Diagnostics.FreeDouble            = mRpmEbsTracker->FreeDouble;
    Diagnostics.ReuseDetected         = mRpmEbsTracker->ReuseDetected;
    Diagnostics.EvictedTombstones     = mRpmEbsTracker->EvictedTombstones;
    Diagnostics.DuplicateLive         = mRpmEbsTracker->DuplicateLive;
    Diagnostics.InvalidArguments      = mRpmEbsTracker->InvalidArguments;
    Diagnostics.NextGeneration        = mRpmEbsTracker->NextGeneration;
    Diagnostics.NextSequence          = mRpmEbsTracker->NextSequence;
    Diagnostics.LiveCount             = mRpmEbsTracker->LiveCount;
    Diagnostics.PeakLive              = mRpmEbsTracker->PeakLive;
  }
  RpmEbsCaptureWriteTrackerDiagnostics (mRpmEbsRecord, &Diagnostics);
}

VOID
RpmEbsR239FinishEbs (
  VOID
  )
{
  UINT64  Tick;
  UINT32  CallbackMask;
  UINT32  Success;

  /* The patched DxeMain calls Finish only after CoreTerminateMemoryMap
     succeeded and CoreNotifySignalList(EBS) returned.  Once those callbacks
     have returned, no allocation/free hook may touch the tracker again even
     when capture startup never became active or sealing later fails. */
  mRpmEbsClosed = 1u;
  if (mRpmEbsActive == 0u) { return; }
  Tick = GetPerformanceCounter ();
  CallbackMask = mRpmEbsProtocol.CallbackMask;
  if ((CallbackMask & 0x0fu) != 0x0fu) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE);
  }
  Success = ((CallbackMask & 0x0fu) == 0x0fu) ? 1u : 0u;
  if (RpmEbsCaptureFinishAttempt (mRpmEbsRecord, mRpmEbsAttempt,
                                  Success, Tick, 0u) == 0u) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CAPTURE_FINISH);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    mRpmEbsActive = 0u;
    RpmEbsUpdateRecordSummary ();
    return;
  }
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_EBS_NOTIFY_DONE;
  RpmEbsR253WriteHeaderDiagnostics ();
  RpmEbsR253WriteTrackerDiagnostics ();
  if (RpmEbsCaptureSeal (mRpmEbsRecord) == 0u) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CAPTURE_SEAL);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    mRpmEbsActive = 0u;
    RpmEbsUpdateRecordSummary ();
    return;
  }
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_CAPTURE_FINISHED;
  RpmEbsUpdateRecordSummary ();
  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_SEALED;
  mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_SEALED;
  mRpmEbsActive = 0u;
  mRpmEbsSealed = 1u;
}

STATIC
UINT32
RpmEbsMapAllocFailure (
  UINT32  AllocFailure
  )
{
  switch (AllocFailure) {
    case RPM_EBS_ALLOC_FAIL_CONTEXT_OWNER:
    case RPM_EBS_ALLOC_FAIL_LIST_OWNER:
      return RPM_EBS_FAILURE_OWNER_UNVERIFIED;
    case RPM_EBS_ALLOC_FAIL_TOKEN_STALE:
    case RPM_EBS_ALLOC_FAIL_BOOT_MISMATCH:
    case RPM_EBS_ALLOC_FAIL_TOKEN_NOT_VALID:
      return RPM_EBS_FAILURE_TOKEN_STALE;
    case RPM_EBS_ALLOC_FAIL_STAGE_NOT_BOUNDARY:
      return RPM_EBS_FAILURE_STAGE_INVALID;
    case RPM_EBS_ALLOC_FAIL_COUNT_READ:
    case RPM_EBS_ALLOC_FAIL_SCALAR_READ:
    case RPM_EBS_ALLOC_FAIL_CONTEXT_READ:
    case RPM_EBS_ALLOC_FAIL_LIST_READ:
      return RPM_EBS_FAILURE_READ_FAILED;
    default:
      return RPM_EBS_FAILURE_ALLOCATION_UNVERIFIED;
  }
}

STATIC
BOOLEAN
RpmEbsNpaCurrentContextMatches (
  const RPM_EBS_ALLOC_TOKEN  *Token
  )
{
  RPM_ALLOC_U64  Current;

  if ((Token == NULL) || (Token->Valid == 0u) || (Token->Context == 0u)) { return FALSE; }
  Current = 0u;
  if (RpmEbsRead64 (NULL,
                    mRpmEbsImages[1].ImageBase + RPM_EBS_ALLOC_NPA_MQ_POINTER_RVA,
                    &Current) == 0) {
    return FALSE;
  }
  return (Current == Token->Context) ? TRUE : FALSE;
}

STATIC
UINT32
RpmEbsNpaSample (
  UINT32                 Stage,
  RPM_EBS_ALLOC_TOKEN   *Token,
  RPM_EBS_READ_SET      *Reads,
  UINT32                *Failure
  )
{
  RPM_EBS_ALLOC_SAMPLE  Sample;

  *Failure = RPM_EBS_FAILURE_ALLOCATION_UNVERIFIED;
  if (Token == NULL) {
    if (Stage == RPM_EBS_STAGE_NPA_BEFORE) {
      mRpmEbsNpaBeforeTokenReason = RPM_EBS_ALLOC_FAIL_INVALID_ARGUMENT;
    } else {
      mRpmEbsNpaAfterTokenReason = RPM_EBS_ALLOC_FAIL_INVALID_ARGUMENT;
    }
    *Failure = RPM_EBS_FAILURE_ALLOCATION_UNVERIFIED;
    mRpmEbsNpaSamplesFailed++;
    return 0u;
  }
  if (Stage == RPM_EBS_STAGE_NPA_BEFORE) {
    if (RpmEbsAllocCaptureToken (mRpmEbsTracker, 1u, mRpmEbsImages[1].ImageBase,
                                 RpmEbsRead64, RpmEbsRead32, NULL,
                                 Token) == 0) {
      mRpmEbsNpaBeforeTokenReason = Token->FailureReason;
      mRpmEbsNpaBeforeSampleReason = 0u;
      *Failure = RpmEbsMapAllocFailure (Token->FailureReason);
      mRpmEbsNpaSamplesFailed++;
      return 0u;
    }
    mRpmEbsNpaBeforeTokenReason = 0u;
  } else if (Stage == RPM_EBS_STAGE_NPA_AFTER) {
    /* This is a consistency check of the already-captured token, not a token
       recapture.  A valid token is bound to the context pointer that existed
       before the original callback.  If NpaDxe replaced that global with a
       different live context during the callback, reject the AFTER sample. */
    mRpmEbsNpaAfterTokenReason = (Token->Valid != 0u) ? 0u : Token->FailureReason;
    if ((Token->Valid != 0u) && (RpmEbsNpaCurrentContextMatches (Token) == FALSE)) {
      mRpmEbsNpaAfterSampleReason = RPM_EBS_DIAG_SAMPLE_CONTEXT_CHANGED;
      *Failure = RPM_EBS_FAILURE_CONTEXT_INVALID;
      mRpmEbsNpaSamplesFailed++;
      return 0u;
    }
  }
  if (RpmEbsAllocSample (mRpmEbsTracker, 1u, mRpmEbsImages[1].ImageBase, Token,
                         Stage, RpmEbsRead32, NULL, &Sample) == 0) {
    if (Stage == RPM_EBS_STAGE_NPA_BEFORE) {
      mRpmEbsNpaBeforeSampleReason = Sample.FailureReason;
    } else {
      mRpmEbsNpaAfterSampleReason = Sample.FailureReason;
    }
    *Failure = RpmEbsMapAllocFailure (Sample.FailureReason);
    mRpmEbsNpaSamplesFailed++;
    return 0u;
  }
  if ((Stage == RPM_EBS_STAGE_NPA_AFTER) &&
      (RpmEbsNpaCurrentContextMatches (Token) == FALSE)) {
    mRpmEbsNpaAfterSampleReason = RPM_EBS_DIAG_SAMPLE_CONTEXT_CHANGED;
    *Failure = RPM_EBS_FAILURE_CONTEXT_INVALID;
    mRpmEbsNpaSamplesFailed++;
    return 0u;
  }
  if (Stage == RPM_EBS_STAGE_NPA_BEFORE) {
    mRpmEbsNpaBeforeSampleReason = 0u;
  } else {
    mRpmEbsNpaAfterSampleReason = 0u;
  }
  *Reads = Sample.Reads;
  mRpmEbsNpaSamplesOk++;
  return 1u;
}
STATIC
VOID
RpmEbsNpaBoundary (
  UINT32                 Stage,
  UINT64                 Callback,
  RPM_EBS_ALLOC_TOKEN   *Token
  )
{
  RPM_EBS_READ_SET      Reads;
  UINT32                Failure;
  UINT64                Tick;
  UINT32                Result;

  RpmAllocZeroMemory (&Reads, sizeof (Reads));
  Failure = RPM_EBS_FAILURE_NONE;
  Tick = GetPerformanceCounter ();
  if (RpmEbsNpaSample (Stage, Token, &Reads, &Failure) != 0u) {
    Result = RpmEbsCaptureRecordBoundaryAllocation (
               mRpmEbsRecord, mRpmEbsAttempt, Stage, Tick,
               mRpmEbsImages[1].ImageBase, Callback, 1u, &Reads,
               Token->ContextGeneration, Token->ContextSequence
               );
  } else {
    Result = RpmEbsCaptureRecordBoundaryFailure (
               mRpmEbsRecord, mRpmEbsAttempt, Stage, Tick,
               mRpmEbsImages[1].ImageBase, Callback, 1u, Failure
               );
  }
  if (Result == 0u) { RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE); }
}

VOID
RpmEbsR239InvokeNotify (
  EFI_EVENT         Event,
  EFI_EVENT_NOTIFY  NotifyFunction,
  VOID             *NotifyContext
  )
{
  RPM_EBS_ALLOC_TOKEN  NpaToken;
  UINT64               Callback;
  UINT64               Tick;
  UINT32               Result;

  if (NotifyFunction == NULL) { return; }
  if (mRpmEbsActive == 0u) {
    NotifyFunction (Event, NotifyContext);
    return;
  }
  Callback = (UINT64)(UINTN)NotifyFunction;
  if (Callback == (mRpmEbsImages[1].ImageBase + RPM_EBS_NPA_CALLBACK_RVA)) {
    /* One token belongs to this single callback invocation.  It is initialized
       exactly once, before BEFORE, and remains on this stack frame across the
       original callback so AFTER can revalidate the same allocations. */
    RpmAllocZeroMemory (&NpaToken, sizeof (NpaToken));
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_NPA_BEFORE;
    RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_BEFORE, Callback, &NpaToken);
    NotifyFunction (Event, NotifyContext);
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_NPA_AFTER;
    RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_AFTER, Callback, &NpaToken);
    return;
  }
  if (Callback == (mRpmEbsImages[2].ImageBase + RPM_EBS_GLINK_ENTRY_RVA)) {
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_GLINK_BEFORE;
    Tick = GetPerformanceCounter ();
    Result = RpmEbsCaptureRecordBoundary (
               mRpmEbsRecord, mRpmEbsAttempt, RPM_EBS_STAGE_GLINK_BEFORE,
               Tick, mRpmEbsImages[2].ImageBase, Callback, 1u, NULL
               );
    if (Result == 0u) {
      RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE);
    } else {
      RpmEbsR272GlinkEnterProbe (Callback);
    }
    NotifyFunction (Event, NotifyContext);
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_GLINK_AFTER;
    Tick = GetPerformanceCounter ();
    Result = RpmEbsCaptureRecordBoundary (
               mRpmEbsRecord, mRpmEbsAttempt, RPM_EBS_STAGE_GLINK_AFTER,
               Tick, mRpmEbsImages[2].ImageBase, Callback, 1u, NULL
               );
    if (Result == 0u) { RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE); }
    return;
  }
  NotifyFunction (Event, NotifyContext);
}

#endif
