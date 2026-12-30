/** @file
  Pure-logic R2.40 DxeCore -> DarwinBoot handoff validation/copy.

  Called by DarwinBoot after gBS->ExitBootServices succeeds, before entering
  XNU. Uses only byte loops (no boot services, no allocation). On any failed
  check the destination is zeroed so XNU reads "not captured" rather than a
  stale or partially copied record. A separate reason code preserves the
  exact failed stage in the status sidecar.
**/
#ifndef DARWINBOOT_RPM_EBS_HANDOFF_H_
#define DARWINBOOT_RPM_EBS_HANDOFF_H_

#include "RpmEbsCapture.h"
#include "RpmEbsCaptureProtocol.h"
#include "RpmEbsStatus.h"

static inline void
RpmEbsHandoffZero (
  RPM_EBS_U8  *Data,
  RPM_EBS_U32  Size
  )
{
  RPM_EBS_U32  Index;
  for (Index = 0u; Index < Size; Index++) { Data[Index] = 0u; }
}

/**
  Validate a sealed record against its DxeCore protocol and copy it into the
  ADT property slot. Returns RPM_EBS_FAIL_NONE on success; otherwise the
  destination is zeroed and a deterministic failure code is returned.
**/
static inline RPM_EBS_U32
RpmEbsHandoffValidateAndCopyReason (
  RPM_EBS_U8                       *Destination,
  RPM_EBS_U32                       DestinationSize,
  const RPM_EBS_CAPTURE_PROTOCOL   *Protocol,
  const RPM_EBS_U8                 *Record
  )
{
  RPM_EBS_HEADER  Header;
  RPM_EBS_U32     Index;
  RPM_EBS_U32     ExpectedCrc;
  RPM_EBS_U32     ActualCrc;

  if ((Destination == (RPM_EBS_U8 *)0) || (DestinationSize < RPM_EBS_CAPTURE_SIZE)) {
    return RPM_EBS_FAIL_SLOT_INVALID;
  }
  if (Protocol == (const RPM_EBS_CAPTURE_PROTOCOL *)0) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_PROTOCOL_NOT_FOUND;
  }
  if ((Protocol->Signature != RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE) ||
      (Protocol->Version != RPM_EBS_CAPTURE_PROTOCOL_VERSION) ||
      (Protocol->Size != RPM_EBS_CAPTURE_SIZE) ||
      (Protocol->Reserved0 != 0u)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_PROTOCOL_BAD_SIGNATURE;
  }
  if ((Protocol->State != RPM_EBS_PROTOCOL_STATE_SEALED) ||
      (Protocol->RecordAddress == 0u) || (Protocol->BootNonce == 0u)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_PROTOCOL_NOT_READY;
  }
  if (Record == (const RPM_EBS_U8 *)0) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_SLOT_NOT_WRITTEN;
  }
  if (Protocol->RecordAddress != (RPM_EBS_P_U64)(unsigned long long)(Record)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_IMAGE_INSTANCE_INVALID;
  }
  if (!RpmEbsCaptureReadHeader (Record, &Header)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_SLOT_INVALID;
  }
  if ((Header.State != 2u) || (Header.BootNonce == 0u) ||
      (Header.EventCount == 0u) || (Header.EventCount > RPM_EBS_CAPTURE_MAX_EVENTS)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_SLOT_INVALID;
  }
  if (Header.BootNonce != Protocol->BootNonce) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_NONCE_MISMATCH;
  }
  ExpectedCrc = RpmEbsLoad32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET);
  ActualCrc = RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET);
  if (ExpectedCrc != ActualCrc) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return RPM_EBS_FAIL_CRC_BAD;
  }
  for (Index = 0u; Index < RPM_EBS_CAPTURE_SIZE; Index++) {
    Destination[Index] = Record[Index];
  }
  return RPM_EBS_FAIL_NONE;
}

static inline int
RpmEbsHandoffValidateAndCopy (
  RPM_EBS_U8                       *Destination,
  RPM_EBS_U32                       DestinationSize,
  const RPM_EBS_CAPTURE_PROTOCOL   *Protocol,
  const RPM_EBS_U8                 *Record
  )
{
  return RpmEbsHandoffValidateAndCopyReason (Destination, DestinationSize, Protocol, Record)
           == RPM_EBS_FAIL_NONE ? 1 : 0;
}

#endif
