/** @file
  Pure-logic R2.39 DxeCore -> DarwinBoot handoff validation/copy.

  Called by DarwinBoot after gBS->ExitBootServices succeeds, before entering
  XNU. Uses only byte loops (no boot services, no allocation). On any failed
  check the destination is zeroed so XNU reads "not captured" rather than a
  stale or partially copied record.
**/
#ifndef DARWINBOOT_RPM_EBS_HANDOFF_H_
#define DARWINBOOT_RPM_EBS_HANDOFF_H_

#include "RpmEbsCapture.h"
#include "RpmEbsCaptureProtocol.h"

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
  ADT property slot. Returns 1 on success, 0 on failure (destination zeroed).
**/
static inline int
RpmEbsHandoffValidateAndCopy (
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
    return 0;
  }
  if ((Protocol == (const RPM_EBS_CAPTURE_PROTOCOL *)0) ||
      (Record == (const RPM_EBS_U8 *)0)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return 0;
  }
  if ((Protocol->Signature != RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE) ||
      (Protocol->Version != RPM_EBS_CAPTURE_PROTOCOL_VERSION) ||
      (Protocol->Size != RPM_EBS_CAPTURE_SIZE) ||
      (Protocol->RecordAddress != (RPM_EBS_P_U64)(unsigned long long)(Record)) ||
      (Protocol->BootNonce == 0u)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return 0;
  }
  if (!RpmEbsCaptureReadHeader (Record, &Header)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return 0;
  }
  if ((Header.State != 2u) || (Header.BootNonce == 0u) ||
      (Header.BootNonce != Protocol->BootNonce) ||
      (Header.EventCount == 0u) || (Header.EventCount > RPM_EBS_CAPTURE_MAX_EVENTS)) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return 0;
  }
  ExpectedCrc = RpmEbsLoad32 (Record + RPM_EBS_CAPTURE_CRC_OFFSET);
  ActualCrc = RpmEbsCrc32 (Record, RPM_EBS_CAPTURE_CRC_OFFSET);
  if (ExpectedCrc != ActualCrc) {
    RpmEbsHandoffZero (Destination, RPM_EBS_CAPTURE_SIZE);
    return 0;
  }
  for (Index = 0u; Index < RPM_EBS_CAPTURE_SIZE; Index++) {
    Destination[Index] = Record[Index];
  }
  return 1;
}

#endif
