/** @file
  R2.118 pre-EBS Glink protocol-instance and loaded-image pin collector.

  Runs only while UEFI Boot Services and the pre-final memory map are valid.
  It creates a pure local record before the ExitBootServices retry loop. No
  pointer to a boot-services object is retained in the record; only normalized
  digests and bounded scalar evidence leave this file.
**/
#ifndef DARWINBOOT_RPM_HANDOFF_EVIDENCE_DXE_H_
#define DARWINBOOT_RPM_HANDOFF_EVIDENCE_DXE_H_

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Protocol/LoadedImage.h>
#include "RpmHandoffEvidence.h"

#define RPM_HANDOFF_EV_GLINK_HANDLE_LIMIT       32u
#define RPM_HANDOFF_EV_LOADED_IMAGE_LIMIT      128u

typedef struct {
  RPM_EBS_U32  Offset;
  RPM_EBS_U32  ExpectedRva;
} RPM_HANDOFF_EV_INTERFACE_PIN;

typedef struct {
  RPM_EBS_U32  Rva;
  RPM_EBS_U32  ExpectedWord;
} RPM_HANDOFF_EV_CODE_PIN;

static inline int
RpmHandoffEvidenceBytesEqual (
  const RPM_EBS_U8  *A,
  const RPM_EBS_U8  *B,
  RPM_EBS_U32        Length
  )
{
  RPM_EBS_U32  Index;
  if ((A == (const RPM_EBS_U8 *)0) || (B == (const RPM_EBS_U8 *)0)) { return 0; }
  for (Index = 0u; Index < Length; Index++) {
    if (A[Index] != B[Index]) { return 0; }
  }
  return 1;
}

static inline int
RpmHandoffEvidenceTrustedType (
  EFI_MEMORY_TYPE  Type
  )
{
  return (Type == EfiLoaderCode) || (Type == EfiLoaderData) ||
         (Type == EfiBootServicesCode) || (Type == EfiBootServicesData);
}

/* Full-span check against trusted ordinary RAM. A hole, MMIO, runtime,
   ACPI, reserved or reclaimed page makes the range invalid. */
static inline int
RpmHandoffEvidenceMapCoversTrustedRam (
  EFI_MEMORY_DESCRIPTOR  *Map,
  UINTN                   MapSize,
  UINTN                   Stride,
  UINT64                  Base,
  UINT64                  Length
  )
{
  UINT64  Cursor;
  UINT64  End;
  UINT64  Available;
  UINT64  Step;
  UINT64  DescriptorEnd;
  UINTN   Offset;
  UINTN   Pass;
  UINTN   Passes;
  int     Progress;
  EFI_MEMORY_DESCRIPTOR  *Descriptor;

  if ((Map == (EFI_MEMORY_DESCRIPTOR *)0) || (Stride < sizeof (EFI_MEMORY_DESCRIPTOR)) ||
      (MapSize == 0u) || ((MapSize % Stride) != 0u) ||
      (Length == 0u) || (Base > (~(UINT64)0) - Length)) {
    return 0;
  }
  Cursor = Base;
  End = Base + Length;
  Passes = MapSize / Stride + 1u;
  for (Pass = 0u; Pass < Passes; Pass++) {
    Progress = 0;
    Available = 0u;
    for (Offset = 0u; Offset + Stride <= MapSize; Offset += Stride) {
      Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
      if (!RpmHandoffEvidenceTrustedType (Descriptor->Type) ||
          (Descriptor->NumberOfPages == 0u) ||
          (Descriptor->NumberOfPages > ((~(UINT64)0) - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
        continue;
      }
      DescriptorEnd = Descriptor->PhysicalStart +
                      (UINT64)Descriptor->NumberOfPages * EFI_PAGE_SIZE;
      if ((Descriptor->PhysicalStart <= Cursor) && (DescriptorEnd > Cursor)) {
        Step = DescriptorEnd - Cursor;
        if (Step > Available) { Available = Step; }
      }
    }
    if (Available == 0u) { return 0; }
    if (Available > End - Cursor) { Available = End - Cursor; }
    Cursor += Available;
    Progress = 1;
    if (Cursor >= End) { return 1; }
    if (!Progress) { return 0; }
  }
  return 0;
}

static inline const RPM_HANDOFF_EV_INTERFACE_PIN *
RpmHandoffEvidenceInterfacePins (
  RPM_EBS_U32  *Count
  )
{
  static const RPM_HANDOFF_EV_INTERFACE_PIN  Pins[] = {
    { 0x08u, 0x1510u }, { 0x10u, 0x1548u }, { 0x18u, 0x1580u },
    { 0x20u, 0x15b8u }, { 0x28u, 0x15f0u }, { 0x30u, 0x1628u },
    { 0x38u, 0x1660u }, { 0x40u, 0x1698u }, { 0x48u, 0x16d0u },
    { 0x50u, 0x1708u }, { 0x58u, 0x1740u }, { 0x60u, 0x1778u },
    { 0x68u, 0x17b0u }
  };
  if (Count != (RPM_EBS_U32 *)0) {
    *Count = (RPM_EBS_U32)(sizeof (Pins) / sizeof (Pins[0]));
  }
  return Pins;
}

static inline const RPM_HANDOFF_EV_CODE_PIN *
RpmHandoffEvidenceCodePins (
  RPM_EBS_U32  *Count
  )
{
  static const RPM_HANDOFF_EV_CODE_PIN  Pins[] = {
    { 0x1464u, 0x14000dedu }, /* registered trampoline: b 0x4c18 */
    { 0x2d14u, 0xa9bb67fau }, /* internal diagnostic logger */
    { 0x3d20u, 0xa9be4ff4u }, /* wait wrapper */
    { 0x4c18u, 0xa9be4ff4u }, /* cleanup body */
    { 0x4d20u, 0x97fff9e4u }, /* call 0x34b0 */
    { 0x4da8u, 0xa9bb67fau }, /* send command */
    { 0x4ec0u, 0xb9000571u }, /* TX write-index store */
    { 0x50c8u, 0xa9bf7bfdu }, /* xport send trampoline */
    { 0x5610u, 0xf9406008u }, /* all-zero predicate */
    { 0x4becu, 0xd0000029u }, /* notification writer */
    { 0x4ef0u, 0x97fff789u }  /* post-store logger call */
  };
  if (Count != (RPM_EBS_U32 *)0) {
    *Count = (RPM_EBS_U32)(sizeof (Pins) / sizeof (Pins[0]));
  }
  return Pins;
}

static inline int
RpmHandoffEvidenceValidateImagePin (
  UINT64  ImageBase,
  UINT64  ImageSize,
  UINT64  Interface,
  RPM_EBS_U8  PinDigest[32]
  )
{
  const RPM_HANDOFF_EV_INTERFACE_PIN  *InterfacePins;
  const RPM_HANDOFF_EV_CODE_PIN       *CodePins;
  RPM_EBS_U32  InterfaceCount;
  RPM_EBS_U32  CodeCount;
  RPM_EBS_U32  Index;
  RPM_EBS_U32  Word;
  UINT64       Pointer;
  RPM_EBS_U8   Canonical[224];
  RPM_EBS_U8   Expected[32] = RPM_HANDOFF_EV_EXPECTED_IMAGE_PIN_SHA256;
  RPM_EBS_U32  At;
  static const RPM_EBS_U8  Domain[16] = {
    'U','X','R','H','G','L','I','N','K','P','I','N','1',0,0,0
  };

  if ((ImageBase == 0u) || ((ImageBase & (EFI_PAGE_SIZE - 1u)) != 0u) ||
      (ImageSize != RPM_HANDOFF_EV_GLINK_IMAGE_SIZE) ||
      (ImageBase > (~(UINT64)0) - ImageSize) ||
      (Interface != ImageBase + RPM_HANDOFF_EV_GLINK_INTERFACE_RVA) ||
      (Interface < ImageBase) || (Interface >= ImageBase + ImageSize)) {
    return 0;
  }
  InterfacePins = RpmHandoffEvidenceInterfacePins (&InterfaceCount);
  CodePins = RpmHandoffEvidenceCodePins (&CodeCount);
  if ((InterfaceCount != 13u) || (CodeCount != 11u)) { return 0; }
  for (Index = 0u; Index < InterfaceCount; Index++) {
    if ((RPM_HANDOFF_EV_GLINK_INTERFACE_RVA + InterfacePins[Index].Offset + 8u) >
        RPM_HANDOFF_EV_GLINK_IMAGE_SIZE) {
      return 0;
    }
    Pointer = ReadUnaligned64 ((CONST UINT64 *)(UINTN)(
                ImageBase + RPM_HANDOFF_EV_GLINK_INTERFACE_RVA +
                InterfacePins[Index].Offset));
    if ((ImageBase > (~(UINT64)0) - InterfacePins[Index].ExpectedRva) ||
        (Pointer != ImageBase + InterfacePins[Index].ExpectedRva)) {
      return 0;
    }
  }
  for (Index = 0u; Index < CodeCount; Index++) {
    if ((CodePins[Index].Rva > ImageSize) ||
        (CodePins[Index].Rva + 4u > ImageSize)) {
      return 0;
    }
    Word = ReadUnaligned32 ((CONST UINT32 *)(UINTN)(ImageBase + CodePins[Index].Rva));
    if (Word != CodePins[Index].ExpectedWord) { return 0; }
  }

  for (Index = 0u; Index < 16u; Index++) { Canonical[Index] = Domain[Index]; }
  At = 16u;
  RpmHandoffEvidenceStore32 (Canonical + At, (RPM_EBS_U32)ImageSize); At += 4u;
  RpmHandoffEvidenceStore32 (Canonical + At, RPM_HANDOFF_EV_GLINK_INTERFACE_RVA); At += 4u;
  for (Index = 0u; Index < InterfaceCount; Index++) {
    RpmHandoffEvidenceStore32 (Canonical + At, InterfacePins[Index].Offset); At += 4u;
    RpmHandoffEvidenceStore32 (Canonical + At, InterfacePins[Index].ExpectedRva); At += 4u;
  }
  for (Index = 0u; Index < CodeCount; Index++) {
    RpmHandoffEvidenceStore32 (Canonical + At, CodePins[Index].Rva); At += 4u;
    RpmHandoffEvidenceStore32 (Canonical + At, CodePins[Index].ExpectedWord); At += 4u;
  }
  RpmSha256 (Canonical, (RPM_SHA_U64)At, PinDigest);
  return RpmHandoffEvidenceBytesEqual (PinDigest, Expected, 32u);
}

static inline void
RpmHandoffEvidenceHashInstances (
  UINT64       BootNonce,
  UINT64       ImageBase,
  UINT64       ImageSize,
  UINT64       Interface,
  RPM_EBS_U8   InstanceDigest[32],
  RPM_EBS_U8   InterfaceDigest[32]
  )
{
  RPM_EBS_U8   Buffer[64];
  RPM_EBS_U32  At;
  static const RPM_EBS_U8  InstanceDomain[16] = {
    'U','X','R','H','G','L','I','N','K','I','N','S','T','1',0,0
  };
  static const RPM_EBS_U8  InterfaceDomain[16] = {
    'U','X','R','H','G','L','I','N','K','I','F','A','C','1',0,0
  };

  for (At = 0u; At < 16u; At++) { Buffer[At] = InstanceDomain[At]; }
  At = 16u;
  RpmHandoffEvidenceStore64 (Buffer + At, BootNonce); At += 8u;
  RpmHandoffEvidenceStore64 (Buffer + At, ImageBase); At += 8u;
  RpmHandoffEvidenceStore64 (Buffer + At, ImageSize); At += 8u;
  RpmHandoffEvidenceStore64 (Buffer + At, Interface); At += 8u;
  RpmSha256 (Buffer, (RPM_SHA_U64)At, InstanceDigest);

  for (At = 0u; At < 16u; At++) { Buffer[At] = InterfaceDomain[At]; }
  At = 16u;
  RpmHandoffEvidenceStore64 (Buffer + At, BootNonce); At += 8u;
  RpmHandoffEvidenceStore64 (Buffer + At, Interface); At += 8u;
  RpmSha256 (Buffer, (RPM_SHA_U64)At, InterfaceDigest);
}

static inline int
RpmHandoffEvidenceFindLoadedImage (
  EFI_BOOT_SERVICES    *BootServices,
  UINT64                Interface,
  EFI_LOADED_IMAGE_PROTOCOL  **Matched
  )
{
  EFI_HANDLE  Handles[RPM_HANDOFF_EV_LOADED_IMAGE_LIMIT];
  UINTN       Bytes;
  UINTN       Index;
  EFI_STATUS  Status;
  EFI_LOADED_IMAGE_PROTOCOL  *Image;
  UINT64      ImageBase;

  if ((BootServices == (EFI_BOOT_SERVICES *)0) ||
      (Matched == (EFI_LOADED_IMAGE_PROTOCOL **)0)) {
    return RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_INVALID;
  }
  *Matched = (EFI_LOADED_IMAGE_PROTOCOL *)0;
  Bytes = sizeof (Handles);
  Status = BootServices->LocateHandle (
             ByProtocol, &gEfiLoadedImageProtocolGuid, (VOID *)0,
             &Bytes, Handles);
  if (Status == EFI_BUFFER_TOO_SMALL) { return RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_INVALID; }
  if (EFI_ERROR (Status) || (Bytes == 0u) || ((Bytes % sizeof (EFI_HANDLE)) != 0u) ||
      (Bytes > sizeof (Handles))) {
    return RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_NOT_FOUND;
  }
  for (Index = 0u; Index < Bytes / sizeof (EFI_HANDLE); Index++) {
    Image = (EFI_LOADED_IMAGE_PROTOCOL *)0;
    Status = BootServices->HandleProtocol (
               Handles[Index], &gEfiLoadedImageProtocolGuid,
               (VOID **)&Image);
    if (EFI_ERROR (Status) || (Image == (EFI_LOADED_IMAGE_PROTOCOL *)0)) {
      return RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_INVALID;
    }
    ImageBase = (UINT64)(UINTN)Image->ImageBase;
    if ((ImageBase > (~(UINT64)0) - RPM_HANDOFF_EV_GLINK_INTERFACE_RVA) ||
        (ImageBase + RPM_HANDOFF_EV_GLINK_INTERFACE_RVA != Interface)) {
      continue;
    }
    if (*Matched != (EFI_LOADED_IMAGE_PROTOCOL *)0) {
      return RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_AMBIGUOUS;
    }
    *Matched = Image;
  }
  return (*Matched != (EFI_LOADED_IMAGE_PROTOCOL *)0)
           ? RPM_HANDOFF_EV_FAIL_NONE
           : RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_NOT_FOUND;
}

/* Prepare the local diagnostic before the final GetMemoryMap/retry loop.
   The returned code is the first failure; the record is always finalized
   with a failure code so a later successful ExitBootServices can publish the
   exact reason instead of a false success. */
static inline UINT32
RpmHandoffEvidencePrepare (
  RPM_EBS_U8                *Record,
  UINT8                     *Destination,
  UINT64                     BootNonce,
  UINT64                     PreEbsTick,
  UINT32                     RpmEbsProtocolState,
  UINT32                     RpmEbsProtocolStage,
  EFI_BOOT_SERVICES         *BootServices,
  EFI_MEMORY_DESCRIPTOR     *Map,
  UINTN                      MapSize,
  UINTN                      Stride,
  const EFI_GUID            *GlinkProtocolGuid
  )
{
  EFI_HANDLE  Handles[RPM_HANDOFF_EV_GLINK_HANDLE_LIMIT];
  UINTN       Bytes;
  UINTN       Index;
  UINTN       UniqueIndex;
  UINT32      UniqueCount;
  VOID        *Interfaces[RPM_HANDOFF_EV_GLINK_HANDLE_LIMIT];
  VOID        *Interface;
  VOID        *FirstInterface;
  EFI_STATUS  Status;
  EFI_LOADED_IMAGE_PROTOCOL  *LoadedImage;
  UINT64      ImageBase;
  UINT64      ImageSize;
  UINT32      Failure;
  UINT32      Flags;
  RPM_EBS_U8  PinDigest[32];
  RPM_EBS_U8  InstanceDigest[32];
  RPM_EBS_U8  InterfaceDigest[32];

  RpmHandoffEvidenceInit (
    Record, BootNonce, PreEbsTick,
    RpmEbsProtocolState, RpmEbsProtocolStage);
  Failure = RPM_HANDOFF_EV_FAIL_NONE;
  Flags = 0u;

  if (BootNonce == 0u) {
    Failure = RPM_HANDOFF_EV_FAIL_NONCE_MISSING;
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }
  RpmHandoffEvidenceAddSource (Record, RPM_HANDOFF_EV_SOURCE_REBS_NONCE);
  if ((Destination == (UINT8 *)0) || (BootServices == (EFI_BOOT_SERVICES *)0) ||
      (Map == (EFI_MEMORY_DESCRIPTOR *)0) || (GlinkProtocolGuid == (const EFI_GUID *)0) ||
      !RpmHandoffEvidenceMapCoversTrustedRam (
         Map, MapSize, Stride, (UINT64)(UINTN)Destination,
         RPM_HANDOFF_EVIDENCE_SIZE)) {
    Failure = RPM_HANDOFF_EV_FAIL_DESTINATION_INVALID;
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }
  RpmHandoffEvidenceAddSource (Record, RPM_HANDOFF_EV_SOURCE_PRE_EBS_BOOT_SERVICES);

  Bytes = sizeof (Handles);
  Status = BootServices->LocateHandle (
             ByProtocol, (EFI_GUID *)GlinkProtocolGuid, (VOID *)0,
             &Bytes, Handles);
  if (Status == EFI_BUFFER_TOO_SMALL) {
    Failure = RPM_HANDOFF_EV_FAIL_HANDLE_LIMIT;
  } else if (Status == EFI_NOT_FOUND) {
    Failure = RPM_HANDOFF_EV_FAIL_PROTOCOL_NOT_FOUND;
  } else if (EFI_ERROR (Status) ||
             ((Bytes % sizeof (EFI_HANDLE)) != 0u) || (Bytes > sizeof (Handles))) {
    Failure = RPM_HANDOFF_EV_FAIL_HANDLE_ENUMERATION;
  } else if (Bytes == 0u) {
    Failure = RPM_HANDOFF_EV_FAIL_NO_HANDLES;
  }
  if (Failure != RPM_HANDOFF_EV_FAIL_NONE) {
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }

  UniqueCount = 0u;
  for (Index = 0u; Index < Bytes / sizeof (EFI_HANDLE); Index++) {
    Interface = (VOID *)0;
    Status = BootServices->HandleProtocol (
               Handles[Index], (EFI_GUID *)GlinkProtocolGuid, &Interface);
    if (EFI_ERROR (Status) || (Interface == (VOID *)0)) {
      Failure = RPM_HANDOFF_EV_FAIL_HANDLE_PROTOCOL;
      break;
    }
    for (UniqueIndex = 0u; UniqueIndex < UniqueCount; UniqueIndex++) {
      if (Interfaces[UniqueIndex] == Interface) { break; }
    }
    if (UniqueIndex == UniqueCount) {
      Interfaces[UniqueCount++] = Interface;
    }
  }
  RpmHandoffEvidenceSetEnumeration (
    Record, (RPM_EBS_U32)(Bytes / sizeof (EFI_HANDLE)), UniqueCount,
    (Failure == RPM_HANDOFF_EV_FAIL_NONE)
      ? RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES : 0u);
  if (Failure == RPM_HANDOFF_EV_FAIL_NONE && (UniqueCount != 1u)) {
    Failure = (UniqueCount == 0u) ? RPM_HANDOFF_EV_FAIL_NO_HANDLES
                                  : RPM_HANDOFF_EV_FAIL_MULTIPLE_INTERFACES;
  }
  if (Failure != RPM_HANDOFF_EV_FAIL_NONE) {
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }

  Flags = RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES |
          RPM_HANDOFF_EV_FLAG_UNIQUE_INTERFACE;
  if (Bytes / sizeof (EFI_HANDLE) > 1u) {
    Flags |= RPM_HANDOFF_EV_FLAG_MULTI_HANDLE_SAME_IFACE;
  }
  RpmHandoffEvidenceSetEnumeration (
    Record, (RPM_EBS_U32)(Bytes / sizeof (EFI_HANDLE)), 1u, Flags);
  FirstInterface = Interfaces[0];

  Failure = RpmHandoffEvidenceFindLoadedImage (
              BootServices, (UINT64)(UINTN)FirstInterface, &LoadedImage);
  if (Failure != RPM_HANDOFF_EV_FAIL_NONE) {
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }

  ImageBase = (UINT64)(UINTN)LoadedImage->ImageBase;
  ImageSize = (UINT64)LoadedImage->ImageSize;
  if ((LoadedImage->Revision != EFI_LOADED_IMAGE_PROTOCOL_REVISION) ||
      (LoadedImage->ImageCodeType != EfiBootServicesCode) ||
      (LoadedImage->ImageDataType != EfiBootServicesData) ||
      (ImageSize != RPM_HANDOFF_EV_GLINK_IMAGE_SIZE) ||
      (ImageBase == 0u) || (ImageBase > (~(UINT64)0) - ImageSize) ||
      (((UINT64)(UINTN)FirstInterface) !=
       ImageBase + RPM_HANDOFF_EV_GLINK_INTERFACE_RVA)) {
    Failure = RPM_HANDOFF_EV_FAIL_LOADED_IMAGE_INVALID;
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }
  if (!RpmHandoffEvidenceMapCoversTrustedRam (
         Map, MapSize, Stride, ImageBase, ImageSize)) {
    Failure = RPM_HANDOFF_EV_FAIL_MAP_RANGE_INVALID;
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }
  if (!RpmHandoffEvidenceValidateImagePin (
         ImageBase, ImageSize, (UINT64)(UINTN)FirstInterface, PinDigest)) {
    Failure = RPM_HANDOFF_EV_FAIL_IMAGE_PIN_MISMATCH;
    RpmHandoffEvidenceSetFailure (Record, Failure);
    RpmHandoffEvidenceFinalizePreEbs (Record, 0u);
    return Failure;
  }

  RpmHandoffEvidenceHashInstances (
    BootNonce, ImageBase, ImageSize, (UINT64)(UINTN)FirstInterface,
    InstanceDigest, InterfaceDigest);
  RpmHandoffEvidenceSetGlinkIdentity (
    Record, (RPM_EBS_U32)ImageSize, PinDigest, InstanceDigest, InterfaceDigest);
  RpmHandoffEvidenceFinalizePreEbs (
    Record, RPM_HANDOFF_EV_FLAG_PRE_EBS_READY |
            RPM_HANDOFF_EV_FLAG_PROTOCOL_HANDLES |
            RPM_HANDOFF_EV_FLAG_UNIQUE_INTERFACE |
            RPM_HANDOFF_EV_FLAG_LOADED_IMAGE_VALID |
            RPM_HANDOFF_EV_FLAG_IMAGE_PIN_VALID |
            RPM_HANDOFF_EV_FLAG_INSTANCE_DIGEST_VALID |
            RPM_HANDOFF_EV_FLAG_INTERFACE_DIGEST_VALID |
            RPM_HANDOFF_EV_FLAG_MEMORY_MAP_VALID |
            RPM_HANDOFF_EV_FLAG_TOC_UNAVAILABLE |
            RPM_HANDOFF_EV_FLAG_LOCAL_QUEUE_UNOBSERVED |
            Flags);
  return RPM_HANDOFF_EV_FAIL_NONE;
}

#endif
