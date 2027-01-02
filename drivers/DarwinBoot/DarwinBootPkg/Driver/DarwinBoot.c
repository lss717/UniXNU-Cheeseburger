// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <Uefi.h>
#include <Guid/FileInfo.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiLib.h>
#include <Guid/HobList.h>
#include <Protocol/UniXNULoader.h>
#include <Protocol/BlockIo.h>
#include <Protocol/Decompress.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/SimpleFileSystem.h>
#include "BootArgs.h"
#include "BootVideo.h"
#include "PackedRamdisk.h"
#include "WindowSize.h"

// Dedicated 32-bit physical DMA window handed to the USB controller.
#define USB_DMA_POOL_BYTES 0x400000ULL
#include "MemoryWindow.h"
#include "LoaderInputs.h"
#include "RpmObservation.h"
#include "RpmEbsCapture.h"
#include "RpmEbsCaptureProtocol.h"
#include "RpmEbsHandoff.h"
#include "RpmEbsStatus.h"
#include "RpmDebugCalibrationRecord.h"
#include "RpmEbsImage.h"
#include "RpmUsbDiag.h"
#include "RpmUsbDiagDxe.h"
#include "RpmHandoffEvidence.h"
#include "RpmHandoffEvidenceDxe.h"

STATIC CONST EFI_GUID mRpmEbsCaptureProtocolGuid = {
  0x1c8b5f6e, 0x4d2a, 0x4f3b, { 0x9e, 0x77, 0x3a, 0x22, 0xc1, 0x5b, 0x61, 0x07 }
};
STATIC CONST EFI_GUID mRpmDebugCalibrationProtocolGuid = {
  0xca1b2763, 0x4d2a, 0x4f3b, { 0x9e, 0x77, 0x3a, 0x22, 0xc1, 0x5b, 0x61, 0x07 }
};
STATIC CONST EFI_GUID mRpmGlinkProtocolGuid = {
  0x3bfcf64d, 0x00cd, 0x41cb, { 0xbe, 0xa5, 0xa7, 0x6c, 0x3a, 0x24, 0x3d, 0xed }
};

#define WINDOW_SIZE  SIZE_256MB
#define BLOCK_SIZE   SIZE_2MB
// The largest kernel file read: the default window. A macOS kernel collection is about 137 MiB; the window check
// below still bounds the kernel with everything placed after it.
#define KERNEL_LIMIT SIZE_256MB
#define MAX_SEGMENTS 64

typedef struct {
  UINT64  Address;
  UINT64  Size;
  UINT64  FileOffset;
  UINT64  FileSize;
  UINT32  Protection;
} SEGMENT;

typedef struct {
  SEGMENT  Segments[MAX_SEGMENTS];
  UINTN    Count;
  UINT64   Base;
  UINT64   End;
  UINT64   Entry;
} KERNEL;

// Where the parts of the loaded image go, and the bytes they take from the start of the window.
typedef struct {
  UINT64  Args;
  UINT64  Tree;
  UINT64  Ramdisk;
  UINT64  TrustCache;
  UINT64  Addon;
  UINT64  Policy;
  UINT64  Used;
} LAYOUT;

STATIC EFI_HANDLE  mImage;
UINT64 EFIAPI DarwinCurrentEl (VOID);
VOID EFIAPI DarwinEnter (UINT64 Args, UINT64 Entry, UINT64 Memory, UINT64 Size, UINT64 VideoBase, UINT64 VideoBytes, UINT64 DebugEnabled);
VOID EFIAPI DarwinFlush (UINT64 Memory, UINT64 Size);

#define READ_SYSREG(Name)  ({ UINT64 Value_; __asm__ volatile ("mrs %0, " #Name : "=r" (Value_)); Value_; })

STATIC UINT32 U32 (CONST VOID *P) { return ReadUnaligned32 ((CONST UINT32 *)P); }
STATIC UINT64 U64 (CONST VOID *P) { return ReadUnaligned64 ((CONST UINT64 *)P); }

STATIC
EFI_STATUS
ReadBootVideo (UINT64 Video[6])
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL           *Gop;
  EFI_STATUS                            Status;

  ZeroMem (Video, 6 * sizeof (*Video));
  Status = gBS->HandleProtocol (gST->ConsoleOutHandle, &gEfiGraphicsOutputProtocolGuid, (VOID **)&Gop);
  if (EFI_ERROR (Status)) {
    Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  }
  if (Status == EFI_NOT_FOUND) { return EFI_SUCCESS; }
  if (EFI_ERROR (Status)) { return Status; }
  return DarwinBootVideoFromGop (Gop, Video);
}

STATIC
EFI_STATUS
ReadFile (
  EFI_FILE_PROTOCOL *Root,
  CONST CHAR16      *Path,
  UINTN             Limit,
  VOID              **Data,
  UINTN             *Size
  )
{
  EFI_STATUS         Status;
  EFI_FILE_PROTOCOL  *File;
  EFI_FILE_INFO      *Info;
  UINTN              InfoSize;
  UINTN              Actual;

  *Data = NULL;
  *Size = 0;
  Status = Root->Open (Root, &File, (CHAR16 *)Path, EFI_FILE_MODE_READ, 0);
  if (EFI_ERROR (Status)) { return Status; }
  Info = NULL;
  InfoSize = 0;
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, NULL);
  if (Status != EFI_BUFFER_TOO_SMALL) { goto Done; }
  Info = AllocatePool (InfoSize);
  if (Info == NULL) { Status = EFI_OUT_OF_RESOURCES; goto Done; }
  Status = File->GetInfo (File, &gEfiFileInfoGuid, &InfoSize, Info);
  if (EFI_ERROR (Status)) { goto Done; }
  if ((Info->Attribute & EFI_FILE_DIRECTORY) || (Info->FileSize == 0) || (Info->FileSize > Limit)) {
    Print (L"DARWINBOOT: %s attr %lx size %lu limit %lu\n", Path, (UINT64)Info->Attribute, (UINT64)Info->FileSize, (UINT64)Limit);
    Status = EFI_BAD_BUFFER_SIZE;
    goto Done;
  }
  *Size = (UINTN)Info->FileSize;
  *Data = AllocatePool (*Size);
  if (*Data == NULL) { Status = EFI_OUT_OF_RESOURCES; goto Done; }
  Actual = *Size;
  Status = File->Read (File, &Actual, *Data);
  if (!EFI_ERROR (Status) && (Actual != *Size)) { Status = EFI_DEVICE_ERROR; }
Done:
  if (Info != NULL) { FreePool (Info); }
  File->Close (File);
  if (EFI_ERROR (Status) && (*Data != NULL)) { FreePool (*Data); *Data = NULL; }
  return Status;
}

STATIC
EFI_STATUS
ParseKernelHeader (CONST UINT8 *Data, UINTN Size, UINTN Header, KERNEL *Kernel)
{
  UINTN    Offset;
  UINTN    End;
  UINTN    Index;
  UINTN    Other;
  UINT32   Count;
  UINT32   Command;
  UINT32   Length;
  SEGMENT  *Segment;
  BOOLEAN  HasEntry;
  BOOLEAN  Executable;

  if ((Header > Size) || (Size - Header < 32) ||
      (U32 (Data + Header) != 0xfeedfacf) || (U32 (Data + Header + 4) != 0x100000c) ||
      (((U32 (Data + Header + 8) & 0x00ffffff) != 0) &&
       ((U32 (Data + Header + 8) & 0x00ffffff) != 2)) ||
      ((U32 (Data + Header + 12) != 2) &&
       ((Header != 0) || (U32 (Data + Header + 12) != 12)))) {
    return EFI_UNSUPPORTED;
  }
  if (U32 (Data + Header + 20) > Size - Header - 32) { return EFI_LOAD_ERROR; }
  ZeroMem (Kernel, sizeof (*Kernel));
  Count = U32 (Data + Header + 16);
  End = Header + 32 + U32 (Data + Header + 20);
  Offset = Header + 32;
  HasEntry = FALSE;
  for (Index = 0; Index < Count; Index++) {
    if (End - Offset < 8) { return EFI_LOAD_ERROR; }
    Command = U32 (Data + Offset);
    Length = U32 (Data + Offset + 4);
    if ((Length < 8) || (Length & 7) || (Length > End - Offset)) { return EFI_LOAD_ERROR; }
    if (Command == 0x19) {
      if ((Length < 72) || (U32 (Data + Offset + 64) > (Length - 72) / 80) ||
          (Kernel->Count == MAX_SEGMENTS)) { return EFI_LOAD_ERROR; }
      if (U64 (Data + Offset + 32) != 0) {
        Segment = &Kernel->Segments[Kernel->Count++];
        Segment->Address = U64 (Data + Offset + 24);
        Segment->Size = U64 (Data + Offset + 32);
        Segment->FileOffset = U64 (Data + Offset + 40);
        Segment->FileSize = U64 (Data + Offset + 48);
        Segment->Protection = U32 (Data + Offset + 60);
        if ((Segment->Size > WINDOW_SIZE) || (Segment->Address > MAX_UINT64 - Segment->Size) ||
            (Segment->FileSize > Segment->Size) || (Segment->FileOffset > Size) ||
            (Segment->FileSize > Size - Segment->FileOffset)) { return EFI_LOAD_ERROR; }
      }
    } else if (Command == 5) {
      if (HasEntry || (Length != 288) || (U32 (Data + Offset + 8) != 6) ||
          (U32 (Data + Offset + 12) != 68)) { return EFI_LOAD_ERROR; }
      Kernel->Entry = U64 (Data + Offset + 272);
      HasEntry = TRUE;
    }
    Offset += Length;
  }
  if ((Offset != End) || !HasEntry || (Kernel->Count == 0)) { return EFI_LOAD_ERROR; }
  Kernel->Base = MAX_UINT64;
  Executable = FALSE;
  for (Index = 0; Index < Kernel->Count; Index++) {
    Segment = &Kernel->Segments[Index];
    Kernel->Base = MIN (Kernel->Base, Segment->Address);
    Kernel->End = MAX (Kernel->End, Segment->Address + Segment->Size);
    if ((Kernel->Entry >= Segment->Address) && (Kernel->Entry - Segment->Address < Segment->FileSize) &&
        ((Segment->Protection & 4) != 0)) { Executable = TRUE; }
    for (Other = 0; Other < Index; Other++) {
      if ((Segment->Address < Kernel->Segments[Other].Address + Kernel->Segments[Other].Size) &&
          (Kernel->Segments[Other].Address < Segment->Address + Segment->Size)) { return EFI_LOAD_ERROR; }
    }
  }
  if (!Executable || (Kernel->Entry & 3) || (Kernel->Base & EFI_PAGE_MASK) ||
      (Kernel->Base > MAX_UINT64 - WINDOW_SIZE) ||
      (Kernel->End - Kernel->Base > WINDOW_SIZE - SIZE_2MB)) { return EFI_LOAD_ERROR; }
  return EFI_SUCCESS;
}

// Fileset segment offsets are absolute in the collection. XNU rebases and
// signs its own fixup chains after entry; firmware only copies root mappings.
STATIC
EFI_STATUS
ParseKernel (CONST UINT8 *Data, UINTN Size, KERNEL *Kernel)
{
  EFI_STATUS Status;
  KERNEL     Member;
  UINTN      Offset;
  UINTN      End;
  UINTN      Header;
  UINTN      Name;
  UINTN      Index;
  UINTN      Other;
  UINT32     Length;
  BOOLEAN    Found;
  BOOLEAN    Covered;
  SEGMENT    *Child;
  SEGMENT    *Parent;

  Status = ParseKernelHeader (Data, Size, 0, Kernel);
  if (EFI_ERROR (Status) || (U32 (Data + 12) != 12)) { return Status; }
  Offset = 32;
  End = 32 + U32 (Data + 20);
  Found = FALSE;
  while (Offset < End) {
    Length = U32 (Data + Offset + 4);
    if (U32 (Data + Offset) == 0x80000035) {
      if (Length < 40) { return EFI_LOAD_ERROR; }
      Name = U32 (Data + Offset + 24);
      if ((Name < 32) || (Name >= Length)) { return EFI_LOAD_ERROR; }
      for (Index = Name; (Index < Length) && (Data[Offset + Index] != 0); Index++) {}
      if (Index == Length) { return EFI_LOAD_ERROR; }
      Header = U64 (Data + Offset + 16);
      if ((Header > Size) || (Size - Header < 32) || (Header & 7)) { return EFI_LOAD_ERROR; }
      // Every indexed header must actually be loaded at its advertised VA.
      Covered = FALSE;
      for (Other = 0; Other < Kernel->Count; Other++) {
        Parent = &Kernel->Segments[Other];
        if ((Header >= Parent->FileOffset) &&
            (Header - Parent->FileOffset <= Parent->FileSize) &&
            (32 <= Parent->FileSize - (Header - Parent->FileOffset)) &&
            (U64 (Data + Offset + 8) == Parent->Address + Header - Parent->FileOffset)) {
          Covered = TRUE;
        }
      }
      if (!Covered) { return EFI_LOAD_ERROR; }
      if ((Index - Name == sizeof ("com.apple.kernel") - 1) &&
          (CompareMem (Data + Offset + Name, "com.apple.kernel", sizeof ("com.apple.kernel")) == 0)) {
        if (Found || (U32 (Data + Header + 12) != 2) ||
            (U32 (Data + Header + 8) != U32 (Data + 8)) ||
            ((U32 (Data + Header + 24) & 0x80000000) == 0)) { return EFI_LOAD_ERROR; }
        Found = TRUE;
        Status = ParseKernelHeader (Data, Size, Header, &Member);
        if (EFI_ERROR (Status) || (Member.Entry != Kernel->Entry)) { return EFI_LOAD_ERROR; }
        for (Index = 0; Index < Member.Count; Index++) {
          Child = &Member.Segments[Index];
          Covered = FALSE;
          for (Other = 0; Other < Kernel->Count; Other++) {
            Parent = &Kernel->Segments[Other];
            if ((Child->Address >= Parent->Address) &&
                (Child->Address - Parent->Address <= Parent->Size) &&
                (Child->Size <= Parent->Size - (Child->Address - Parent->Address)) &&
                ((Child->Protection & ~Parent->Protection) == 0) &&
                ((Child->FileSize == 0) ||
                 ((Child->Address - Parent->Address <= Parent->FileSize) &&
                  (Child->FileSize <= Parent->FileSize - (Child->Address - Parent->Address)) &&
                  (Child->FileOffset == Parent->FileOffset + Child->Address - Parent->Address)))) {
              Covered = TRUE;
            }
          }
          if (!Covered) { return EFI_LOAD_ERROR; }
        }
      }
    }
    Offset += Length;
  }
  return Found ? EFI_SUCCESS : EFI_LOAD_ERROR;
}

STATIC
BOOLEAN
AdtNode (CONST UINT8 *Data, UINTN Size, UINTN *Offset, UINTN Depth, UINTN ParentPath, UINTN *RamdiskOffset, UINTN *TrustCacheOffset, UINTN *AddonOffset, UINTN *PolicyOffset, UINT64 *WindowSize, BOOLEAN *KeepPacked, UINTN *ExcludedOffset, UINTN *ExcludedCapacity, UINTN *InputsOffset, UINTN *UsbDmaOffset, UINTN *RpmObservationOffset, UINTN *RpmEbsCaptureOffset, UINTN *RpmEbsStatusOffset, UINTN *RpmDebugCalibrationOffset, UINTN *RpmUsbDiagOffset, UINTN *RpmHandoffEvidenceOffset, BOOLEAN *DebugEnabled)
{
  UINT32 Properties;
  UINT32 Children;
  UINT32 Length;
  UINTN  Index;
  UINTN  Path;
  UINTN  Candidate;
  UINTN  TrustCandidate;
  UINTN  AddonCandidate;
  UINTN  PolicyCandidate;
  UINTN  MemoryCandidate;
  UINTN  ExcludedCandidate;
  UINTN  ExcludedLength;
  UINTN  InputsCandidate;
  UINTN  UsbDmaCandidate;
  UINTN  RpmObservationCandidate;
  UINTN  RpmEbsCaptureCandidate;
  UINTN  RpmEbsStatusCandidate;
  UINTN  RpmDebugCalibrationCandidate;
  UINTN  RpmUsbDiagCandidate;
  UINTN  RpmHandoffEvidenceCandidate;
  CONST UINT8 *DebugCandidate;
  UINT32 DebugCandidateLength;
  CONST UINT8 *Name;
  UINTN  NameLength;

  Name = NULL;
  NameLength = 0;
  Candidate = MAX_UINTN;
  TrustCandidate = MAX_UINTN;
  AddonCandidate = MAX_UINTN;
  PolicyCandidate = MAX_UINTN;
  MemoryCandidate = MAX_UINTN;
  ExcludedCandidate = MAX_UINTN;
  ExcludedLength = 0;
  InputsCandidate = MAX_UINTN;
  UsbDmaCandidate = MAX_UINTN;
  RpmObservationCandidate = MAX_UINTN;
  RpmEbsCaptureCandidate = MAX_UINTN;
  RpmEbsStatusCandidate = MAX_UINTN;
  RpmDebugCalibrationCandidate = MAX_UINTN;
  RpmUsbDiagCandidate = MAX_UINTN;
  RpmHandoffEvidenceCandidate = MAX_UINTN;
  DebugCandidate = NULL;
  DebugCandidateLength = 0;
  if ((Depth > 64) || (Size - *Offset < 8)) { return FALSE; }
  Properties = U32 (Data + *Offset);
  Children = U32 (Data + *Offset + 4);
  *Offset += 8;
  if (Properties > (Size - *Offset) / 36) { return FALSE; }
  for (Index = 0; Index < Properties; Index++) {
    if (Size - *Offset < 36) { return FALSE; }
    if (ScanMem8 (Data + *Offset, 32, 0) == NULL) { return FALSE; }
    Length = U32 (Data + *Offset + 32);
    *Offset += 36;
    if (Length > Size - *Offset) { return FALSE; }
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "name") == 0) {
      if (Name != NULL) { return FALSE; }
      Name = Data + *Offset;
      NameLength = Length;
    }
    if ((AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "RAMDisk") == 0) ||
        (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "PackedRAMDisk") == 0)) {
      if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "PackedRAMDisk") == 0) {
        if (*KeepPacked) { return FALSE; }
        *KeepPacked = TRUE;
      }
      if ((Candidate != MAX_UINTN) || (Length != 16)) { return FALSE; }
      Candidate = *Offset;
    }
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "TrustCache") == 0) {
      if ((TrustCandidate != MAX_UINTN) || (Length != 16)) { return FALSE; }
      TrustCandidate = *Offset;
    }
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "debug") == 0) {
      if (DebugCandidate != NULL) { return FALSE; }
      DebugCandidate = Data + *Offset;
      DebugCandidateLength = Length;
    }
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "GpuAddon") == 0) {
      if ((AddonCandidate != MAX_UINTN) || (Length != 16)) { return FALSE; }
      AddonCandidate = *Offset;
    }
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "RootPolicies") == 0) {
      if ((PolicyCandidate != MAX_UINTN) || (Length != 16)) { return FALSE; }
      PolicyCandidate = *Offset;
    }
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "darwinboot-memory-size") == 0) {
      if ((MemoryCandidate != MAX_UINTN) || (Length != 8)) { return FALSE; }
      MemoryCandidate = *Offset;
    }
    // The table the loader fills with the ranges of the window XNU must not use (MemoryWindow.h): empty pairs.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "darwinboot-memory-excluded") == 0) {
      if ((ExcludedCandidate != MAX_UINTN) || (Length < 16) || (Length & 15) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      ExcludedCandidate = *Offset;
      ExcludedLength = Length;
    }
    // The records the loader fills with the memory of its inputs (LoaderInputs.h): empty.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "darwinboot-loader-inputs") == 0) {
      if ((InputsCandidate != MAX_UINTN) || (Length != DARWIN_INPUT_COUNT * DARWIN_INPUT_RECORD_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      InputsCandidate = *Offset;
    }
    // Reserved output range for cheeseburger USB's low physical DMA pool.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), "cheeseburger-usb-dma") == 0) {
      if ((UsbDmaCandidate != MAX_UINTN) || (Length != 16) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      UsbDmaCandidate = *Offset;
    }
    // Placeholder written by DarwinBoot at the final ADT handoff only when
    // cb-gpu-a2b26=1 and w1=0 are both present.  Non-experiment boots leave it
    // untouched and emit no RPM-observation log.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), RPM_OBSERVATION_PROPERTY) == 0) {
      if ((RpmObservationCandidate != MAX_UINTN) || (Length != RPM_OBSERVATION_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      RpmObservationCandidate = *Offset;
    }
    // Empty 4608-byte slot filled by DarwinBoot after a successful
    // ExitBootServices from the sealed DxeCore R2.39 record. Ordinary boots
    // leave it zeroed; XNU ignores a zero/unsealed slot.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), RPM_EBS_CAPTURE_PROPERTY) == 0) {
      if ((RpmEbsCaptureCandidate != MAX_UINTN) || (Length != RPM_EBS_CAPTURE_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      RpmEbsCaptureCandidate = *Offset;
    }
    // Empty 96-byte staged-status sidecar filled by DarwinBoot after EBS.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), RPM_EBS_STATUS_PROPERTY) == 0) {
      if ((RpmEbsStatusCandidate != MAX_UINTN) || (Length != RPM_EBS_STATUS_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      RpmEbsStatusCandidate = *Offset;
    }
    // Independent non-RPM debug-calibration record written after a successful
    // ExitBootServices only under cb-dbgcal=1.  It never aliases REBS/tracker.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), RPM_DEBUG_CALIBRATION_RECORD_PROPERTY) == 0) {
      if ((RpmDebugCalibrationCandidate != MAX_UINTN) ||
          (Length != RPM_DEBUG_CALIBRATION_ENVELOPE_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      RpmDebugCalibrationCandidate = *Offset;
    }
    // Independent 640-byte read-only USB software diagnostic record.  It is
    // never a qcom,usb-firmware-stop or qcom,rpm-transport-cold-handoff ABI.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), RPM_USB_DIAG_PROPERTY) == 0) {
      if ((RpmUsbDiagCandidate != MAX_UINTN) || (Length != RPM_USB_DIAG_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      RpmUsbDiagCandidate = *Offset;
    }
    // Independent 256-byte local handoff-boundary diagnostic record.  It is
    // never a 40/64-byte handoff ABI and never occupies a REBS event slot.
    if (AsciiStrCmp ((CONST CHAR8 *)(Data + *Offset - 36), RPM_HANDOFF_EVIDENCE_PROPERTY) == 0) {
      if ((RpmHandoffEvidenceCandidate != MAX_UINTN) ||
          (Length != RPM_HANDOFF_EVIDENCE_SIZE) ||
          !IsZeroBuffer (Data + *Offset, Length)) { return FALSE; }
      RpmHandoffEvidenceCandidate = *Offset;
    }
    *Offset += Length;
    if (ALIGN_VALUE (*Offset, 4) > Size) { return FALSE; }
    *Offset = ALIGN_VALUE (*Offset, 4);
  }
  Path = 3;
  if (Depth == 0) { Path = 0; }
  if ((Depth == 1) && (ParentPath == 0) && (NameLength == 7) && (CompareMem (Name, "chosen", 7) == 0)) { Path = 1; }
  if ((Depth == 2) && (ParentPath == 1) && (NameLength == 11) && (CompareMem (Name, "memory-map", 11) == 0)) { Path = 2; }
  if ((Depth == 2) && (ParentPath == 1) && (NameLength == 11) && (CompareMem (Name, "unixnu-log", 11) == 0)) { Path = 4; }
  if ((Path == 2) && (Candidate != MAX_UINTN)) {
    if (*RamdiskOffset != MAX_UINTN) { return FALSE; }
    *RamdiskOffset = Candidate;
  }
  if ((Path == 2) && (TrustCandidate != MAX_UINTN)) {
    if (*TrustCacheOffset != MAX_UINTN) { return FALSE; }
    *TrustCacheOffset = TrustCandidate;
  }
  if ((Path == 2) && (AddonCandidate != MAX_UINTN)) {
    if (*AddonOffset != MAX_UINTN) { return FALSE; }
    *AddonOffset = AddonCandidate;
  }
  if (PolicyCandidate != MAX_UINTN) {
    if ((Path != 2) || (*PolicyOffset != MAX_UINTN)) { return FALSE; }
    *PolicyOffset = PolicyCandidate;
  }
  if (MemoryCandidate != MAX_UINTN) {
    if ((Path != 1) || (*WindowSize != 0)) { return FALSE; }
    *WindowSize = U64 (Data + MemoryCandidate);
    if (!DarwinWindowSizeValid (*WindowSize)) { return FALSE; }
  }
  if (ExcludedCandidate != MAX_UINTN) {
    if ((Path != 1) || (*ExcludedOffset != MAX_UINTN)) { return FALSE; }
    *ExcludedOffset = ExcludedCandidate;
    *ExcludedCapacity = ExcludedLength / 16;
  }
  if (InputsCandidate != MAX_UINTN) {
    if ((Path != 1) || (*InputsOffset != MAX_UINTN)) { return FALSE; }
    *InputsOffset = InputsCandidate;
  }
  if (UsbDmaCandidate != MAX_UINTN) {
    if ((Path != 1) || (*UsbDmaOffset != MAX_UINTN)) { return FALSE; }
    *UsbDmaOffset = UsbDmaCandidate;
  }
  if (RpmObservationCandidate != MAX_UINTN) {
    if ((Path != 1) || (*RpmObservationOffset != MAX_UINTN)) { return FALSE; }
    *RpmObservationOffset = RpmObservationCandidate;
  }
  if (RpmEbsCaptureCandidate != MAX_UINTN) {
    if ((Path != 1) || (*RpmEbsCaptureOffset != MAX_UINTN)) { return FALSE; }
    *RpmEbsCaptureOffset = RpmEbsCaptureCandidate;
  }
  if (RpmEbsStatusCandidate != MAX_UINTN) {
    if ((Path != 1) || (*RpmEbsStatusOffset != MAX_UINTN)) { return FALSE; }
    *RpmEbsStatusOffset = RpmEbsStatusCandidate;
  }
  if (RpmDebugCalibrationCandidate != MAX_UINTN) {
    if ((Path != 1) || (*RpmDebugCalibrationOffset != MAX_UINTN)) { return FALSE; }
    *RpmDebugCalibrationOffset = RpmDebugCalibrationCandidate;
  }
  if (RpmUsbDiagCandidate != MAX_UINTN) {
    if ((Path != 1) || (*RpmUsbDiagOffset != MAX_UINTN)) { return FALSE; }
    *RpmUsbDiagOffset = RpmUsbDiagCandidate;
  }
  if (RpmHandoffEvidenceCandidate != MAX_UINTN) {
    if ((Path != 1) || (*RpmHandoffEvidenceOffset != MAX_UINTN)) { return FALSE; }
    *RpmHandoffEvidenceOffset = RpmHandoffEvidenceCandidate;
  }
  if ((Path == 4) && (DebugCandidate != NULL)) {
    if ((DebugCandidateLength != 4) || (*DebugEnabled != FALSE)) { return FALSE; }
    *DebugEnabled = (U32 (DebugCandidate) == 1);
  }
  if (Children > (Size - *Offset) / 8) { return FALSE; }
  for (Index = 0; Index < Children; Index++) {
    if (!AdtNode (Data, Size, Offset, Depth + 1, Path, RamdiskOffset, TrustCacheOffset, AddonOffset, PolicyOffset, WindowSize, KeepPacked, ExcludedOffset, ExcludedCapacity, InputsOffset, UsbDmaOffset, RpmObservationOffset, RpmEbsCaptureOffset, RpmEbsStatusOffset, RpmDebugCalibrationOffset, RpmUsbDiagOffset, RpmHandoffEvidenceOffset, DebugEnabled)) { return FALSE; }
  }
  return TRUE;
}

STATIC
BOOLEAN
ValidTrustCaches (CONST UINT8 *Data, UINTN Size)
{
  UINTN Count;
  UINTN Index;
  UINTN Start;
  UINTN End;
  UINTN Entries;
  UINTN Entry;

  if (Size < 8) { return FALSE; }
  Count = U32 (Data);
  if ((Count == 0) || (Count > 128) || (Count > (Size - 4) / 4)) { return FALSE; }
  for (Index = 0; Index < Count; Index++) {
    Start = U32 (Data + 4 + Index * 4);
    End = (Index + 1 < Count) ? U32 (Data + 8 + Index * 4) : Size;
    if ((Start < 4 + Count * 4) || (Start & 3) || (End > Size) ||
        (End < Start) || (End - Start < 24) || (U32 (Data + Start) != 2)) { return FALSE; }
    Entries = U32 (Data + Start + 20);
    if ((Entries > (End - Start - 24) / 24) || (End - Start != 24 + Entries * 24)) { return FALSE; }
    for (Entry = 0; Entry < Entries; Entry++) {
      CONST UINT8 *Hash = Data + Start + 24 + Entry * 24;
      if ((Hash[20] < 1) || (Hash[20] > 4) ||
          ((Entry != 0) && (CompareMem (Hash - 24, Hash, 20) >= 0))) { return FALSE; }
    }
  }
  return TRUE;
}

STATIC
EFI_STATUS
GetMap (EFI_MEMORY_DESCRIPTOR **Map, UINTN *Capacity, UINTN *Size, UINTN *Key, UINTN *Stride)
{
  EFI_STATUS Status;
  UINT32     Version;
  UINTN      Attempt;

  for (Attempt = 0; Attempt < 3; Attempt++) {
    *Size = *Capacity;
    Status = gBS->GetMemoryMap (Size, *Map, Key, Stride, &Version);
    if (Status != EFI_BUFFER_TOO_SMALL) { return Status; }
    if (*Map != NULL) { FreePool (*Map); }
    *Capacity = *Size + 48 * sizeof (EFI_MEMORY_DESCRIPTOR);
    *Map = AllocatePool (*Capacity);
    if (*Map == NULL) { return EFI_OUT_OF_RESOURCES; }
  }
  return EFI_OUT_OF_RESOURCES;
}

STATIC
VOID
WriteRpmObservation (
  OUT UINT8                 *Destination,
  IN EFI_MEMORY_DESCRIPTOR  *Map,
  IN UINTN                   MapSize,
  IN UINTN                   Stride,
  IN UINT32                  Version
  )
{
  RPM_OBSERVATION_BUILDER  Builder;
  EFI_MEMORY_DESCRIPTOR   *Descriptor;
  UINTN                    Offset;
  UINT32                   Count;
  UINT64                   Size;

  if ((Destination == NULL) || (Map == NULL) || (Stride < sizeof (EFI_MEMORY_DESCRIPTOR))) {
    return;
  }
  RpmObservationInit (&Builder);
  Count = 0;
  for (Offset = 0; Offset + Stride <= MapSize; Offset += Stride) {
    Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
    Count++;
    if ((Descriptor->NumberOfPages == 0) ||
        (Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
      continue;
    }
    Size = Descriptor->NumberOfPages * EFI_PAGE_SIZE;
    RpmObservationAdd (&Builder, (RPM_OBS_U64)Descriptor->PhysicalStart,
                       (RPM_OBS_U64)Size, (RPM_OBS_U64)Descriptor->Attribute,
                       (RPM_OBS_U32)Descriptor->Type);
  }
  (VOID)RpmObservationEncode (&Builder, 0u, RPM_OBSERVATION_STAGE_FDT_PREP,
                              (RPM_OBS_U32)Version, (RPM_OBS_U32)Stride,
                              Count, (RPM_OBS_U8 *)Destination);
}

/* Run after gBS->ExitBootServices succeeds.  No boot services and no
   allocation are used.  The sidecar is written even when the protocol or
   record is absent/invalid so XNU can tell "not filled" from "cleared". */
STATIC
VOID
WriteRpmEbsHandoff (
  IN UINTN                         TreeAddress,
  IN UINTN                         CaptureOffset,
  IN UINTN                         StatusOffset,
  IN const RPM_EBS_CAPTURE_PROTOCOL *Proto
  )
{
  RPM_EBS_STATUS  Status;
  RPM_EBS_U8     *Slot;
  RPM_EBS_U32     Failure;
  RPM_EBS_U32     SlotMagic;
  RPM_EBS_HEADER  Header;

  if (StatusOffset == MAX_UINTN) { return; }
  RpmEbsStatusInit (&Status);
  Slot = (CaptureOffset == MAX_UINTN) ? NULL
       : (RPM_EBS_U8 *)(UINTN)(TreeAddress + CaptureOffset);
  Status.SlotLength = (Slot == NULL) ? 0u : RPM_EBS_CAPTURE_SIZE;
  Status.SlotZero = 1u;
  if (Proto != NULL) {
    Status.ProtocolFound = 1u;
    Status.ProtocolSignature = Proto->Signature;
    Status.ProtocolVersion = Proto->Version;
    Status.ProtocolStage = Proto->Stage;
    Status.ProtocolFailure = Proto->Failure;
    Status.ProtocolFinalFailure = Proto->FinalFailure;
    Status.CallbackMask = Proto->CallbackMask;
    Status.RecordState = Proto->RecordState;
    Status.Events = Proto->Events;
    Status.BootNonce = Proto->BootNonce;
    Status.RecordAddress = Proto->RecordAddress;
  } else {
    Status.ProtocolFailure = RPM_EBS_FAIL_PROTOCOL_NOT_FOUND;
  }

  Failure = RpmEbsHandoffValidateAndCopyReason (
              Slot,
              (Slot == NULL) ? 0u : RPM_EBS_CAPTURE_SIZE,
              Proto,
              (Proto == NULL) ? NULL : (const RPM_EBS_U8 *)(UINTN)Proto->RecordAddress
              );
  if (Slot != NULL) {
    SlotMagic = RpmEbsLoad32 (Slot);
    Status.SlotMagic = SlotMagic;
    Status.SlotZero = IsZeroBuffer (Slot, RPM_EBS_CAPTURE_SIZE) ? 1u : 0u;
    if ((SlotMagic == RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE) &&
        RpmEbsCaptureReadHeader (Slot, &Header)) {
      Status.SlotState = Header.State;
    }
    if (Failure == RPM_EBS_FAIL_NONE) {
      Status.DarwinResult = RPM_EBS_DARWIN_RESULT_COPIED;
      Status.DarwinFailure = RPM_EBS_FAIL_NONE;
      Status.CrcExpected = RpmEbsLoad32 (Slot + RPM_EBS_CAPTURE_CRC_OFFSET);
      Status.CrcActual = RpmEbsCrc32 (Slot, RPM_EBS_CAPTURE_CRC_OFFSET);
    } else {
      Status.DarwinResult = RPM_EBS_DARWIN_RESULT_INVALID_ZEROED;
      Status.DarwinFailure = Failure;
    }
  } else {
    Status.DarwinResult = RPM_EBS_DARWIN_RESULT_INVALID_ZEROED;
    Status.DarwinFailure = RPM_EBS_FAIL_SLOT_INVALID;
  }
  RpmEbsStatusEncode (&Status, (RPM_EBS_U8 *)(UINTN)(TreeAddress + StatusOffset));
  DarwinFlush ((UINT64)(UINTN)(TreeAddress + StatusOffset), RPM_EBS_STATUS_SIZE);
}

/* Independent non-RPM copy after ExitBootServices.  No boot services, no pool
   allocation and no reliance on the RPM REBS/status slots. */
STATIC
VOID
WriteRpmDebugCalibrationHandoff (
  IN UINTN                                          TreeAddress,
  IN UINTN                                          Offset,
  IN const RPM_DEBUG_CALIBRATION_PROTOCOL          *Protocol
  )
{
  RPM_DEBUG_CALIBRATION_ENVELOPE  *Destination;
  const RPM_DEBUG_CALIBRATION_ENVELOPE *Source;

  if (Offset == MAX_UINTN) { return; }
  Destination = (RPM_DEBUG_CALIBRATION_ENVELOPE *)(UINTN)(TreeAddress + Offset);
  Source = NULL;
  if ((Protocol != NULL) && (Protocol->RecordAddress != 0u)) {
    Source = (const RPM_DEBUG_CALIBRATION_ENVELOPE *)(UINTN)Protocol->RecordAddress;
  }
  (VOID)RpmDebugCalibrationHandoffCopy (Destination, Protocol, Source);
  DarwinFlush ((UINT64)(UINTN)Destination,
               (UINT64)sizeof (RPM_DEBUG_CALIBRATION_ENVELOPE));
}


/* R2.95 read-only USB software diagnostic handoff.  No USB lifecycle call is
   made here: this only consumes the already-verified UsbConfigDxe identity and
   the raw event-slot observations captured by the DxeCore EBS wrapper. */
STATIC
RPM_USB_DIAG_DXE_STATE *
RpmUsbDiagStateFromProtocol (
  IN const RPM_EBS_CAPTURE_PROTOCOL *Protocol
  )
{
  RPM_USB_DIAG_DXE_STATE *State;

  if ((Protocol == NULL) ||
      (Protocol->Signature != RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE) ||
      (Protocol->Version != RPM_EBS_CAPTURE_PROTOCOL_VERSION) ||
      (Protocol->Size != RPM_EBS_CAPTURE_SIZE) ||
      (Protocol->UsbDiagAddress == 0u)) {
    return NULL;
  }
  State = (RPM_USB_DIAG_DXE_STATE *)(UINTN)Protocol->UsbDiagAddress;
  if ((State->Magic != RPM_USB_DIAG_DXE_MAGIC) ||
      (State->Version != RPM_USB_DIAG_DXE_VERSION)) {
    return NULL;
  }
  return State;
}

STATIC
VOID
RpmUsbDiagSetFailureOnce (
  IN RPM_USB_DIAG_RECORD *Record,
  IN UINT32               Failure
  )
{
  if ((Record != NULL) && (Failure != RPM_USB_DIAG_FAIL_NONE) &&
      (Record->Header.Failure == RPM_USB_DIAG_FAIL_NONE)) {
    Record->Header.Failure = Failure;
  }
}

STATIC
VOID
RpmUsbDiagSetPhaseFailure (
  IN RPM_USB_DIAG_PHASE *Phase,
  IN UINT32              State,
  IN UINT32              Failure
  )
{
  if (Phase == NULL) { return; }
  RpmEbsZero ((RPM_EBS_U8 *)Phase, (RPM_EBS_U32)sizeof (*Phase));
  Phase->State = State;
  Phase->Failure = Failure;
}

STATIC
VOID
RpmUsbDiagFinalize (
  IN RPM_USB_DIAG_RECORD *Record
  )
{
  if (Record == NULL) { return; }
  Record->Trailer.HandoffRecordValid = 0u;
  Record->Trailer.HandoffKind = RPM_USB_DIAG_HANDOFF_DIAGNOSTIC_ONLY;
  Record->Trailer.WriterMask =
    RPM_USB_DIAG_WRITER_NPA_GLINK_BOUNDARY_STATIC |
    RPM_USB_DIAG_WRITER_USBCONFIG_NPA_STATIC |
    RPM_USB_DIAG_WRITER_CLOCK_NPA_STATIC |
    RPM_USB_DIAG_WRITER_PMIC_NPA_STATIC;
  Record->Trailer.Crc32 = RpmUsbDiagCrc32 (
                            (const uint8_t *)Record,
                            RPM_USB_DIAG_CRC_OFFSET
                            );
}

STATIC
BOOLEAN
RpmUsbDiagMapCoversRange (
  IN EFI_MEMORY_DESCRIPTOR *Map,
  IN UINTN                 MapSize,
  IN UINTN                 Stride,
  IN UINT64                Base,
  IN UINT64                Length
  )
{
  UINT64  Cursor;
  UINT64  End;
  UINT64  DescriptionEnd;
  UINTN   Offset;
  UINTN   Step;
  UINTN   Steps;
  BOOLEAN Progress;

  if ((Map == NULL) || (Stride < sizeof (EFI_MEMORY_DESCRIPTOR)) ||
      (MapSize == 0u) || (Length == 0u) ||
      (Base > (~(UINT64)0) - Length)) {
    return FALSE;
  }
  Cursor = Base;
  End = Base + Length;
  Steps = MapSize / Stride + 1u;
  for (Step = 0u; Step < Steps; ++Step) {
    Progress = FALSE;
    for (Offset = 0u; Offset + Stride <= MapSize; Offset += Stride) {
      EFI_MEMORY_DESCRIPTOR *Descriptor =
        (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
      if ((Descriptor->Type == EfiConventionalMemory) ||
          (Descriptor->NumberOfPages == 0u) ||
          (Descriptor->NumberOfPages >
           ((~(UINT64)0) - Descriptor->PhysicalStart) / EFI_PAGE_SIZE)) {
        continue;
      }
      DescriptionEnd = Descriptor->PhysicalStart +
                       (UINT64)Descriptor->NumberOfPages * EFI_PAGE_SIZE;
      if ((Descriptor->PhysicalStart <= Cursor) && (DescriptionEnd > Cursor)) {
        Cursor = DescriptionEnd;
        Progress = TRUE;
        if (Cursor >= End) { return TRUE; }
      }
    }
    if (!Progress) { return FALSE; }
  }
  return Cursor >= End;
}

STATIC
VOID
WriteRpmUsbDiagPreMap (
  IN UINTN                           TreeAddress,
  IN UINTN                           Offset,
  IN const RPM_EBS_CAPTURE_PROTOCOL *Protocol
  )
{
  RPM_USB_DIAG_RECORD     *Record;
  RPM_USB_DIAG_DXE_STATE  *State;

  if (Offset == MAX_UINTN) { return; }
  Record = (RPM_USB_DIAG_RECORD *)(UINTN)(TreeAddress + Offset);
  RpmEbsZero ((RPM_EBS_U8 *)Record, RPM_USB_DIAG_SIZE);
  Record->Header.Magic = RPM_USB_DIAG_MAGIC;
  Record->Header.Version = RPM_USB_DIAG_VERSION;
  Record->Header.HeaderSize = RPM_USB_DIAG_HEADER_SIZE;
  Record->Header.TotalSize = RPM_USB_DIAG_SIZE;
  Record->Header.Flags = RPM_USB_DIAG_FLAG_READ_ONLY |
                         RPM_USB_DIAG_FLAG_NO_HANDOFF_RECORD |
                         RPM_USB_DIAG_FLAG_NO_POST_EBS_FW_SERVICES;
  Record->Header.SourceMask = RPM_USB_DIAG_SOURCE_STATIC_AUDIT;
  RpmUsbDiagSetPhaseFailure (&Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP],
                             RPM_USB_DIAG_STATE_UNOBSERVABLE,
                             RPM_USB_DIAG_FAIL_PROTOCOL_NOT_FOUND);
  State = RpmUsbDiagStateFromProtocol (Protocol);
  if (State == NULL) {
    Record->Header.Failure = RPM_USB_DIAG_FAIL_PROTOCOL_NOT_FOUND;
    RpmUsbDiagFinalize (Record);
    DarwinFlush ((UINT64)(UINTN)Record, RPM_USB_DIAG_SIZE);
    return;
  }
  State->Enabled = 1u;
  Record->Header.BootNonce = (UINT64)Protocol->BootNonce;
  if (Record->Header.BootNonce != 0u) {
    Record->Header.SourceMask |= RPM_USB_DIAG_SOURCE_REBS_NONCE_LINK;
  }
  if (State->ImageSeen == 0u) {
    RpmUsbDiagSetPhaseFailure (&Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP],
                               RPM_USB_DIAG_STATE_IMAGE_ABSENT,
                               RPM_USB_DIAG_FAIL_IMAGE_NOT_SEEN);
    RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_IMAGE_NOT_SEEN);
  } else if ((State->ImageValid == 0u) || (State->Image.Valid == 0u)) {
    Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP].ImageBase = State->Image.ImageBase;
    Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP].ImageSize = State->Image.ImageSize;
    RpmUsbDiagSetPhaseFailure (&Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP],
                               (State->Failure == RPM_USB_DIAG_FAIL_IMAGE_UNLOADED) ?
                                 RPM_USB_DIAG_STATE_STALE_OR_UNLOADED :
                                 RPM_USB_DIAG_STATE_IDENTITY_MISMATCH,
                               (State->Failure != RPM_USB_DIAG_FAIL_NONE) ?
                                 State->Failure : RPM_USB_DIAG_FAIL_IMAGE_IDENTITY);
    RpmUsbDiagSetFailureOnce (Record, Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP].Failure);
  } else if (RpmUsbDiagDxeValidateImage (State) == 0u) {
    RpmUsbDiagSetPhaseFailure (&Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP],
                               RPM_USB_DIAG_STATE_IDENTITY_MISMATCH,
                               RPM_USB_DIAG_FAIL_IMAGE_CHANGED);
    Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP].ImageBase = State->Image.ImageBase;
    Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP].ImageSize = State->Image.ImageSize;
    RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_IMAGE_CHANGED);
  } else if (RpmUsbDiagCapturePhase (
               &State->Image, &Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP], 0u) == 0u) {
    RpmUsbDiagSetPhaseFailure (&Record->Phases[RPM_USB_DIAG_PHASE_PRE_MAP],
                               RPM_USB_DIAG_STATE_READ_FAILED,
                               RPM_USB_DIAG_FAIL_READ_FAILED);
    RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_READ_FAILED);
  } else {
    for (UINTN Index = 0u; Index < 32u; ++Index) {
      Record->Header.UsbImageSha256[Index] = State->Image.RawFileSha256[Index];
    }
    Record->Header.SourceMask |= RPM_USB_DIAG_SOURCE_UEFI_PRE_MAP;
    Record->Trailer.PhaseMask |= 1u;
  }
  RpmUsbDiagFinalize (Record);
  DarwinFlush ((UINT64)(UINTN)Record, RPM_USB_DIAG_SIZE);
}

STATIC
VOID
WriteRpmUsbDiagHandoff (
  IN UINTN                           TreeAddress,
  IN UINTN                           Offset,
  IN const RPM_EBS_CAPTURE_PROTOCOL *Protocol,
  IN EFI_MEMORY_DESCRIPTOR          *Map,
  IN UINTN                           MapSize,
  IN UINTN                           Stride
  )
{
  RPM_USB_DIAG_RECORD     *Record;
  RPM_USB_DIAG_DXE_STATE  *State;
  RPM_USB_DIAG_PHASE      *Post;
  UINT32                   ExtraFlags;
  UINT64                   StateAddress;

  if (Offset == MAX_UINTN) { return; }
  Record = (RPM_USB_DIAG_RECORD *)(UINTN)(TreeAddress + Offset);
  if (Record->Header.Magic != RPM_USB_DIAG_MAGIC) { return; }
  Post = &Record->Phases[RPM_USB_DIAG_PHASE_POST_EBS];
  /* Do not dereference either object unless the final map still covers its
     complete range.  The pointers were obtained before ExitBootServices, but
     that alone is not proof that the post-EBS mapping remains usable. */
  State = NULL;
  StateAddress = 0u;
  if ((Protocol != NULL) &&
      RpmUsbDiagMapCoversRange (Map, MapSize, Stride,
                                (UINT64)(UINTN)Protocol,
                                (UINT64)sizeof (*Protocol)) &&
      (Protocol->UsbDiagAddress != 0u) &&
      RpmUsbDiagMapCoversRange (Map, MapSize, Stride,
                                Protocol->UsbDiagAddress,
                                (UINT64)sizeof (RPM_USB_DIAG_DXE_STATE))) {
    StateAddress = Protocol->UsbDiagAddress;
    State = RpmUsbDiagStateFromProtocol (Protocol);
    if (State != (RPM_USB_DIAG_DXE_STATE *)(UINTN)StateAddress) {
      State = NULL;
    }
  }
  if (State == NULL) {
    Record->Callback.State = RPM_USB_DIAG_CALLBACK_INVALID;
    Record->Callback.Failure = RPM_USB_DIAG_FAIL_PROTOCOL_INVALID;
    RpmUsbDiagSetPhaseFailure (Post, RPM_USB_DIAG_STATE_UNOBSERVABLE,
                               RPM_USB_DIAG_FAIL_PROTOCOL_INVALID);
    RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_PROTOCOL_INVALID);
    RpmUsbDiagFinalize (Record);
    DarwinFlush ((UINT64)(UINTN)Record, RPM_USB_DIAG_SIZE);
    return;
  }

  Record->Callback = State->Callback;
  if ((State->Callback.EnterCount != 0u) || (State->Callback.ReturnCount != 0u)) {
    Record->Header.SourceMask |= RPM_USB_DIAG_SOURCE_DXE_CALLBACK_BOUNDARY;
  }
  if ((State->ImageValid != 0u) && (State->Image.Valid != 0u) &&
      (State->Image.ImageBase != 0u) && (State->Image.ImageSize != 0u)) {
    if (!RpmUsbDiagMapCoversRange (Map, MapSize, Stride,
                                   State->Image.ImageBase, State->Image.ImageSize)) {
      RpmUsbDiagSetPhaseFailure (Post, RPM_USB_DIAG_STATE_UNOBSERVABLE,
                                 RPM_USB_DIAG_FAIL_MAP_NO_LONGER_COVERS);
      RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_MAP_NO_LONGER_COVERS);
    } else if (RpmUsbDiagDxeValidateImage (State) == 0u) {
      RpmUsbDiagSetPhaseFailure (Post, RPM_USB_DIAG_STATE_STALE_OR_UNLOADED,
                                 RPM_USB_DIAG_FAIL_IMAGE_CHANGED);
      RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_IMAGE_CHANGED);
    } else {
      ExtraFlags = RPM_USB_DIAG_PHASE_FLAG_MAP_VALID;
      if ((State->Callback.EnterCount != 0u) && (State->Callback.ReturnCount != 0u)) {
        ExtraFlags |= RPM_USB_DIAG_PHASE_FLAG_CALLBACK_OBSERVED;
      }
      if (RpmUsbDiagCapturePhase (&State->Image, Post, ExtraFlags) != 0u) {
        Record->Header.SourceMask |= RPM_USB_DIAG_SOURCE_UEFI_POST_EBS;
        Record->Trailer.PhaseMask |= 2u;
      } else {
        RpmUsbDiagSetPhaseFailure (Post, RPM_USB_DIAG_STATE_READ_FAILED,
                                   RPM_USB_DIAG_FAIL_READ_FAILED);
        RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_READ_FAILED);
      }
    }
  } else if (State->ImageSeen == 0u) {
    RpmUsbDiagSetPhaseFailure (Post, RPM_USB_DIAG_STATE_IMAGE_ABSENT,
                               RPM_USB_DIAG_FAIL_IMAGE_NOT_SEEN);
    RpmUsbDiagSetFailureOnce (Record, RPM_USB_DIAG_FAIL_IMAGE_NOT_SEEN);
  } else {
    RpmUsbDiagSetPhaseFailure (Post,
                               (State->Failure == RPM_USB_DIAG_FAIL_IMAGE_UNLOADED) ?
                                 RPM_USB_DIAG_STATE_STALE_OR_UNLOADED :
                                 RPM_USB_DIAG_STATE_IDENTITY_MISMATCH,
                               (State->Failure != RPM_USB_DIAG_FAIL_NONE) ?
                                 State->Failure : RPM_USB_DIAG_FAIL_IMAGE_IDENTITY);
    RpmUsbDiagSetFailureOnce (Record, Post->Failure);
  }
  RpmUsbDiagFinalize (Record);
  DarwinFlush ((UINT64)(UINTN)Record, RPM_USB_DIAG_SIZE);
}

// End of the run of EfiConventionalMemory that begins at Start: the UEFI map often lists physically
// adjacent free ranges as separate descriptors, so extend over every descriptor that continues the run.
STATIC
UINT64
RunEnd (EFI_MEMORY_DESCRIPTOR *Map, UINTN Size, UINTN Stride, UINT64 Start, UINT64 End)
{
  EFI_MEMORY_DESCRIPTOR *Descriptor;
  UINTN                 Offset;
  BOOLEAN               Extended;

  do {
    Extended = FALSE;
    for (Offset = 0; Offset + Stride <= Size; Offset += Stride) {
      Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
      if ((Descriptor->Type == EfiConventionalMemory) && (Descriptor->PhysicalStart == End) &&
          (Descriptor->NumberOfPages != 0) && (Descriptor->NumberOfPages < (MAX_UINT64 - End) / EFI_PAGE_SIZE)) {
        End += EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages);
        Extended = TRUE;
      }
    }
  } while (Extended);
  (VOID)Start;
  return End;
}

// Large diagnostic text straight into the GOP framebuffer: the UEFI text console font is too small to
// photograph. 5x12 glyphs from DiagFont.h scaled 4x, white on a black box; wraps at the right edge.
#include "DiagFont.h"
STATIC CONST UINT64 mDiagFont[] = GLYPH_FONT;

STATIC
VOID
DiagDraw (CONST CHAR16 *Text, UINTN Row)
{
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop;
  UINT64                       Video[6];
  UINTN                        Scale = 4, X = 0, Y, Index, Gx, Gy, Dx, Dy, Cell, Line;
  UINT32                       *Fb;
  UINT64                       Glyph, Data;
  CHAR16                       Ch;

  if (EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) ||
      EFI_ERROR (DarwinBootVideoFromGop (Gop, Video))) { return; }
  Cell = 6 * Scale;
  Line = 14 * Scale;
  Y = Video[4] / 4 + Row * Line;
  Fb = (UINT32 *)(UINTN)Video[0];
  for (Index = 0; Text[Index] != 0; Index++) {
    Ch = Text[Index];
    if ((Ch < 32) || (Ch > 126)) { continue; }
    if (X + Cell > Video[3]) { X = 0; Y += Line; }
    if (Y + Line > Video[4]) { return; }
    Glyph = mDiagFont[Ch - 32];
    for (Gy = 0; Gy < 14 * Scale; Gy++) {
      for (Gx = 0; Gx < Cell; Gx++) {
        Fb[(Y + Gy) * (Video[2] / 4) + X + Gx] = 0xFF000000;
      }
    }
    for (Gy = 0; Gy < 12; Gy++) {
      Data = (Gy < 6) ? ((Glyph >> 32) >> (Gy * 5)) : ((Glyph & 0xFFFFFFFFULL) >> ((Gy - 6) * 5));
      for (Gx = 0; Gx < 5; Gx++) {
        if ((Data >> Gx) & 1) {
          for (Dy = 0; Dy < Scale; Dy++) {
            for (Dx = 0; Dx < Scale; Dx++) {
              Fb[(Y + Gy * Scale + Dy) * (Video[2] / 4) + X + Gx * Scale + Dx] = 0xFFFFFFFF;
            }
          }
        }
      }
    }
    X += Cell;
  }
}

STATIC
EFI_STATUS
AllocateWindow (KERNEL *Kernel, UINT64 WindowSize, EFI_PHYSICAL_ADDRESS *Address)
{
  EFI_MEMORY_DESCRIPTOR *Map;
  EFI_MEMORY_DESCRIPTOR *Descriptor;
  EFI_STATUS            Status;
  UINTN                 Capacity;
  UINTN                 Size;
  UINTN                 Key;
  UINTN                 Stride;
  UINTN                 Offset;
  UINT64                End;
  UINT64                Candidate;
  UINT64                BestStart;
  UINT64                BestBytes;
  UINT64                RunBytes;

  *Address = 0;
  Map = NULL;
  Capacity = 0;
  BestStart = 0;
  BestBytes = 0;
  Status = GetMap (&Map, &Capacity, &Size, &Key, &Stride);
  if (EFI_ERROR (Status)) { if (Map != NULL) { FreePool (Map); } return Status; }
  Status = EFI_OUT_OF_RESOURCES;
  for (Offset = 0; Offset + Stride <= Size; Offset += Stride) {
    Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
    if ((Descriptor->Type != EfiConventionalMemory) || (Descriptor->NumberOfPages == 0)) { continue; }
    End = RunEnd (Map, Size, Stride, Descriptor->PhysicalStart,
                  Descriptor->PhysicalStart + EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages));
    RunBytes = End - Descriptor->PhysicalStart;
    if (RunBytes > BestBytes) { BestBytes = RunBytes; BestStart = Descriptor->PhysicalStart; }
    Candidate = ALIGN_VALUE (Descriptor->PhysicalStart, BLOCK_SIZE) + (Kernel->Base & (BLOCK_SIZE - 1));
    if ((Candidate < Descriptor->PhysicalStart) || (End < Candidate) || (End - Candidate < WindowSize)) { continue; }
    Status = gBS->AllocatePages (AllocateAddress, EfiLoaderCode, EFI_SIZE_TO_PAGES (WindowSize), &Candidate);
    if (!EFI_ERROR (Status)) { *Address = Candidate; break; }
  }
  if (EFI_ERROR (Status)) {
    CHAR16 Line[96];
    UINTN  Row = 1;
    UnicodeSPrint (Line, sizeof (Line), L"NO WINDOW %lx BIG RUN %lx @ %lx", WindowSize, BestBytes, BestStart);
    DiagDraw (Line, 0);
    for (Offset = 0; Offset + Stride <= Size; Offset += Stride) {
      Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
      if ((Descriptor->Type == EfiConventionalMemory) && (Descriptor->NumberOfPages >= 0x400) && (Row < 8)) {
        UnicodeSPrint (Line, sizeof (Line), L"FREE %lx + %lx", Descriptor->PhysicalStart, EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages));
        DiagDraw (Line, Row++);
      }
    }

  }
  FreePool (Map);
  return Status;
}

// The window of a kernel that accepts excluded ranges (MemoryWindow.h): the start with the most usable memory
// inside WindowSize bytes. Only the head is allocated. The rest of the window is whatever the final memory map
// leaves usable, so the firmware keeps the memory it needs until ExitBootServices.
STATIC
EFI_STATUS
AllocateSpan (KERNEL *Kernel, UINT64 WindowSize, UINT64 HeadSize, EFI_PHYSICAL_ADDRESS *Address)
{
  EFI_MEMORY_DESCRIPTOR *Map;
  EFI_STATUS            Status;
  UINTN                 Capacity;
  UINTN                 Size;
  UINTN                 Key;
  UINTN                 Stride;
  UINT64                Candidate;
  UINT64                Usable;
  UINT64                SkipUsable;
  UINT64                SkipAddress;
  CHAR16                Line[96];

  *Address = 0;
  Map = NULL;
  Capacity = 0;
  Status = GetMap (&Map, &Capacity, &Size, &Key, &Stride);
  if (EFI_ERROR (Status)) { if (Map != NULL) { FreePool (Map); } return Status; }
  SkipUsable = MAX_UINT64;
  SkipAddress = 0;
  for (;;) {
    Candidate = DarwinWindowStart (Map, Size, Stride, BLOCK_SIZE, Kernel->Base & (BLOCK_SIZE - 1), HeadSize, WindowSize,
                                   SkipUsable, SkipAddress, &Usable);
    if (Candidate == 0) { Status = EFI_OUT_OF_RESOURCES; break; }
    SkipUsable = Usable;
    SkipAddress = Candidate;
    Status = gBS->AllocatePages (AllocateAddress, EfiLoaderCode, EFI_SIZE_TO_PAGES (HeadSize), &Candidate);
    if (!EFI_ERROR (Status)) { *Address = Candidate; break; }
  }
  if (EFI_ERROR (Status)) {
    UnicodeSPrint (Line, sizeof (Line), L"NO WINDOW %lx HEAD %lx", WindowSize, HeadSize);
    DiagDraw (Line, 0);
  }
  FreePool (Map);
  return Status;
}

// The image behind the kernel: boot arguments, device tree, RAM disk, trust caches, GPU addon, root policies.
// Every boundary is aligned to at most 16 KiB, so the bytes used are the same at every address that has the
// kernel's offset inside a 2 MiB block.
STATIC
VOID
PlaceImage (
  UINT64        Address,
  CONST KERNEL  *Kernel,
  UINTN         TreeSize,
  UINTN         RamdiskBytes,
  UINTN         TrustCacheSize,
  UINTN         AddonSize,
  UINTN         PolicySize,
  LAYOUT        *Layout
  )
{
  Layout->Args = ALIGN_VALUE (Address + Kernel->End - Kernel->Base, SIZE_16KB);
  Layout->Tree = Layout->Args + EFI_PAGE_SIZE;
  Layout->Ramdisk = ALIGN_VALUE (Layout->Tree + TreeSize, EFI_PAGE_SIZE);
  Layout->TrustCache = Layout->Ramdisk + RamdiskBytes;
  Layout->Addon = ALIGN_VALUE (Layout->TrustCache + TrustCacheSize, SIZE_16KB);
  Layout->Policy = ALIGN_VALUE (Layout->Addon + AddonSize, SIZE_16KB);
  Layout->Used = ALIGN_VALUE (Layout->Policy + PolicySize, SIZE_16KB) - Address;
}

// The table for free memory outside the window (MemoryWindow.h DarwinOutsideRanges): the property
// darwinboot-memory-outside of the flattened tree, whose value is empty (base, size) pairs. A property record is a
// 32-byte name, a 32-bit length and the value. FALSE when the tree has none or its value is not such a table.
STATIC
BOOLEAN
FindOutsideTable (CONST UINT8 *Tree, UINTN TreeSize, UINTN *TableOffset, UINTN *Capacity)
{
  STATIC CONST CHAR8  Name[32] = "darwinboot-memory-outside";
  UINTN               Offset;
  UINT32              Length;

  for (Offset = 0; Offset + 36 <= TreeSize; Offset += 4) {
    if (CompareMem (Tree + Offset, Name, sizeof (Name)) != 0) { continue; }
    Length = ReadUnaligned32 ((CONST UINT32 *)(Tree + Offset + 32)) & 0x7fffffff;
    if ((Length < 16) || (Length & 15) || (Length > TreeSize - Offset - 36) ||
        !IsZeroBuffer (Tree + Offset + 36, Length)) { return FALSE; }
    *TableOffset = Offset + 36;
    *Capacity = Length / 16;
    return TRUE;
  }
  return FALSE;
}

// Fill the device tree's table from a memory map and report the usable bytes as the memory size. FALSE when the
// head is no longer whole, which the head allocation rules out.
STATIC
BOOLEAN
DescribeWindow (
  CONST VOID        *Map,
  UINTN             MapSize,
  UINTN             Stride,
  UINT64            Address,
  UINT64            WindowSize,
  UINT64            HeadSize,
  UINT8             *Table,
  UINTN             Capacity,
  DARWIN_BOOT_ARGS  *Args,
  UINTN             *Count
  )
{
  UINT64 Excluded;

  if (DarwinRunEnd (Map, MapSize, Stride, FALSE, Address, Address + HeadSize) != Address + HeadSize) { return FALSE; }
  *Count = DarwinWindowExclusions (Map, MapSize, Stride, Address, WindowSize, Table, Capacity, &Excluded);
  Args->MemorySizeActual = WindowSize - Excluded;
  return TRUE;
}

// The entry argument the firmware's SEC phase keeps from the first-stage boot loader: the address of that
// loader's device tree, as a 64-bit value in this GUID extension HOB.
STATIC CONST EFI_GUID mEntryArgumentHobGuid = {
  0xDAEE82E6, 0x8090, 0x4E72, { 0xBF, 0xB9, 0x78, 0xC1, 0x3C, 0xD4, 0xE3, 0x59 }
};

// Where the loader's inputs lie (LoaderInputs.h). The initrd is the caller's buffer. The payload RAM disk is
// the range the first-stage loader's device tree names, rounded up to whole sectors as the firmware's block
// device publishes it; it counts as verified when the boot volume's block device has exactly that size and
// reads its first and last sector from that memory, which is touched only once the size matches.
STATIC
BOOLEAN
DarwinIsReadableRamType (UINT32 Type)
{
  return (Type == EfiReservedMemoryType) ||
         (Type == EfiLoaderCode) || (Type == EfiLoaderData) ||
         (Type == EfiBootServicesCode) || (Type == EfiBootServicesData) ||
         (Type == EfiRuntimeServicesCode) || (Type == EfiRuntimeServicesData) ||
         (Type == EfiConventionalMemory) ||
         (Type == EfiACPIReclaimMemory) || (Type == EfiACPIMemoryNVS);
}

STATIC
UINT64
DarwinReadableRamRun (CONST VOID *Map, UINTN MapSize, UINTN Stride, UINT64 Address, UINT64 MaxBytes)
{
  UINT64   Cursor;
  UINT64   Limit;
  BOOLEAN  Extended;
  UINTN    Offset;

  if ((Map == NULL) || (MaxBytes == 0)) { return 0; }
  Limit = (Address > MAX_UINT64 - MaxBytes) ? MAX_UINT64 : (Address + MaxBytes);
  Cursor = Address;
  do {
    Extended = FALSE;
    for (Offset = 0; (Offset + Stride <= MapSize) && (Cursor < Limit); Offset += Stride) {
      CONST EFI_MEMORY_DESCRIPTOR  *D = (CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset);
      UINT64  S, E;
      if (!DarwinIsReadableRamType (D->Type) || (D->NumberOfPages == 0) ||
          (D->NumberOfPages > (MAX_UINT64 - D->PhysicalStart) / EFI_PAGE_SIZE)) { continue; }
      S = D->PhysicalStart;
      E = S + D->NumberOfPages * EFI_PAGE_SIZE;
      if ((S <= Cursor) && (Cursor < E)) {
        Cursor = (E < Limit) ? E : Limit;
        Extended = TRUE;
      }
    }
  } while (Extended && (Cursor < Limit));
  return Cursor - Address;
}

STATIC
UINT64
LocateFirmwareFdt (CONST VOID *Map, UINTN MapSize, UINTN Stride)
{
  VOID    *Hob;
  UINT64  HobAvail;
  UINTN   HobLimit;
  UINTN   HobSize;
  UINT64  Tree;
  UINT32  Total;

  Hob = NULL;
  if (EFI_ERROR (EfiGetSystemConfigurationTable (&gEfiHobListGuid, &Hob)) || (Hob == NULL)) { return 0; }
  HobAvail = DarwinReadableRamRun (Map, MapSize, Stride, (UINT64)(UINTN)Hob, SIZE_16MB);
  if (HobAvail < 56) { return 0; }
  HobLimit = (HobAvail > SIZE_16MB) ? SIZE_16MB : (UINTN)HobAvail;
  // DXE Core relocates the HOB list via AllocateCopyPool without rewriting PHIT->EfiEndOfHobList, so walk
  // up to EFI_HOB_TYPE_END_OF_HOB_LIST bounded strictly by readable RAM from the EFI memory map.
  HobSize = DarwinHobScanSize (Hob, HobLimit);
  if (HobSize == 0) {
    HobSize = DarwinHobListSize (Hob, (UINT64)(UINTN)Hob, HobLimit);
  }
  if ((HobSize == 0) || !DarwinHobValue (Hob, HobSize, (CONST UINT8 *)&mEntryArgumentHobGuid, &Tree) ||
      (Tree == 0) || (Tree & 3)) { return 0; }
  if (DarwinReadableRamRun (Map, MapSize, Stride, Tree, 40) < 40) { return 0; }
  if (DarwinBe32 ((CONST UINT8 *)(UINTN)Tree) != 0xD00DFEED) { return 0; }
  Total = DarwinBe32 ((CONST UINT8 *)(UINTN)Tree + 4);
  if ((Total < 40) || (Total > DARWIN_FDT_LIMIT) ||
      (DarwinReadableRamRun (Map, MapSize, Stride, Tree, Total) < Total)) { return 0; }
  return Tree;
}

STATIC
BOOLEAN
VerifyPackedSector (
  EFI_DECOMPRESS_PROTOCOL  *Decompress,
  CONST UINT8              *Base,
  UINT64                   RawSize,
  UINT64                   LogicalBytes,
  UINT32                   ChunkCount,
  UINT32                   ChunkIndex,
  EFI_BLOCK_IO_PROTOCOL    *BlockIo,
  EFI_LBA                  Lba,
  UINT32                   OffsetInChunk
  )
{
  UINT32   Offset;
  UINT32   Length;
  UINT32   DestBytes;
  UINT32   ScratchBytes;
  UINT64   Remaining;
  UINT32   Expected;
  UINT8    *Dest;
  VOID     *Scratch;
  UINT8    Sector[512];
  BOOLEAN  Match;

  if (!DarwinPackedFatChunk (Base, RawSize, ChunkCount, ChunkIndex, &Offset, &Length)) { return FALSE; }
  Remaining = LogicalBytes - (UINT64)ChunkIndex * DARWIN_PACKED_FAT_CHUNK;
  Expected = (Remaining < DARWIN_PACKED_FAT_CHUNK) ? (UINT32)Remaining : DARWIN_PACKED_FAT_CHUNK;
  if ((OffsetInChunk > Expected) || (Expected - OffsetInChunk < sizeof (Sector))) { return FALSE; }
  if (EFI_ERROR (Decompress->GetInfo (Decompress, (VOID *)(Base + Offset), Length, &DestBytes, &ScratchBytes)) ||
      (DestBytes != Expected)) { return FALSE; }
  Dest = AllocatePool (DestBytes);
  Scratch = (ScratchBytes != 0) ? AllocatePool (ScratchBytes) : NULL;
  Match = FALSE;
  if ((Dest != NULL) && ((ScratchBytes == 0) || (Scratch != NULL)) &&
      !EFI_ERROR (Decompress->Decompress (Decompress, (VOID *)(Base + Offset), Length, Dest, DestBytes, Scratch, ScratchBytes)) &&
      !EFI_ERROR (BlockIo->ReadBlocks (BlockIo, BlockIo->Media->MediaId, Lba, sizeof (Sector), Sector)) &&
      (CompareMem (Sector, Dest + OffsetInChunk, sizeof (Sector)) == 0)) {
    Match = TRUE;
  }
  if (Scratch != NULL) { FreePool (Scratch); }
  if (Dest != NULL) { FreePool (Dest); }
  return Match;
}

STATIC
UINTN
CollectUnreleasedInputs (
  CONST DARWIN_LOADER_INPUT  *Inputs,
  BOOLEAN                    ReleasePayloadDiskOutside,
  DARWIN_PHYS_RANGE          *Exclude
  )
{
  UINTN  Count = 0;
  UINTN  I;

  for (I = 0; I < DARWIN_INPUT_COUNT; I++) {
    BOOLEAN  Verified;
    BOOLEAN  Allowed;

    if (Inputs[I].Size == 0) { continue; }
    Verified = (Inputs[I].State & DARWIN_INPUT_VERIFIED) != 0;
    Allowed = (I == DARWIN_INPUT_PAYLOAD_DISK) ? (ReleasePayloadDiskOutside && Verified) : Verified;
    if (!Allowed) {
      Exclude[Count].Base = Inputs[I].Base;
      Exclude[Count].Size = Inputs[I].Size;
      Count++;
    }
  }
  return Count;
}

STATIC
VOID
LocateInputs (
  CONST UNIXNU_LOADER_BOOT_REQUEST  *Request,
  CONST VOID                        *Map,
  UINTN                             MapSize,
  UINTN                             Stride,
  UINT64                            Tree,
  DARWIN_LOADER_INPUT               *Inputs
  )
{
  EFI_BLOCK_IO_PROTOCOL    *BlockIo;
  EFI_DECOMPRESS_PROTOCOL  *Decompress;
  UINT64                   Start;
  UINT64                   End;
  UINT64                   RawSize;
  UINT64                   Size;
  UINT64                   LogicalBytes;
  UINT32                   ChunkCount;
  UINT32                   LastChunkBytes;
  UINT8                    Sector[512];

  ZeroMem (Inputs, DARWIN_INPUT_COUNT * sizeof (*Inputs));
  if ((Request->Ramdisk != NULL) && (Request->RamdiskSize != 0)) {
    Inputs[DARWIN_INPUT_INITRD].Base = (UINT64)(UINTN)Request->Ramdisk;
    Inputs[DARWIN_INPUT_INITRD].Size = Request->RamdiskSize;
    Inputs[DARWIN_INPUT_INITRD].State = DARWIN_INPUT_LOCATED | DARWIN_INPUT_VERIFIED;
  }
  if ((Tree == 0) || !DarwinFdtInitrd ((CONST UINT8 *)(UINTN)Tree, &Start, &End)) { return; }
  RawSize = End - Start;
  if ((RawSize == 0) || (DarwinReadableRamRun (Map, MapSize, Stride, Start, RawSize) < RawSize)) { return; }
  if (DarwinPackedFatGeometry ((CONST UINT8 *)(UINTN)Start, RawSize, &LogicalBytes, &ChunkCount)) {
    Inputs[DARWIN_INPUT_PAYLOAD_DISK].Base = Start;
    Inputs[DARWIN_INPUT_PAYLOAD_DISK].Size = RawSize;
    Inputs[DARWIN_INPUT_PAYLOAD_DISK].State = DARWIN_INPUT_LOCATED;
    if (EFI_ERROR (gBS->HandleProtocol (Request->Volume, &gEfiBlockIoProtocolGuid, (VOID **)&BlockIo)) ||
        (BlockIo->Media == NULL) || BlockIo->Media->LogicalPartition || !BlockIo->Media->MediaPresent ||
        (BlockIo->Media->BlockSize != sizeof (Sector)) || (BlockIo->Media->LastBlock != LogicalBytes / sizeof (Sector) - 1)) { return; }
    if (EFI_ERROR (gBS->LocateProtocol (&gEfiDecompressProtocolGuid, NULL, (VOID **)&Decompress)) || (Decompress == NULL)) { return; }
    LastChunkBytes = (UINT32)(LogicalBytes - (UINT64)(ChunkCount - 1) * DARWIN_PACKED_FAT_CHUNK);
    if (!VerifyPackedSector (Decompress, (CONST UINT8 *)(UINTN)Start, RawSize, LogicalBytes, ChunkCount, 0, BlockIo, 0, 0) ||
        !VerifyPackedSector (Decompress, (CONST UINT8 *)(UINTN)Start, RawSize, LogicalBytes, ChunkCount, ChunkCount - 1,
                             BlockIo, BlockIo->Media->LastBlock, LastChunkBytes - sizeof (Sector))) { return; }
    Inputs[DARWIN_INPUT_PAYLOAD_DISK].State |= DARWIN_INPUT_VERIFIED;
    return;
  }
  if ((RawSize > MAX_UINT64 - 511) || (ALIGN_VALUE (RawSize, 512) > MAX_UINT64 - Start)) { return; }
  Size = ALIGN_VALUE (RawSize, 512);
  Inputs[DARWIN_INPUT_PAYLOAD_DISK].Base = Start;
  Inputs[DARWIN_INPUT_PAYLOAD_DISK].Size = Size;
  Inputs[DARWIN_INPUT_PAYLOAD_DISK].State = DARWIN_INPUT_LOCATED;
  if (EFI_ERROR (gBS->HandleProtocol (Request->Volume, &gEfiBlockIoProtocolGuid, (VOID **)&BlockIo)) ||
      (BlockIo->Media == NULL) || BlockIo->Media->LogicalPartition || !BlockIo->Media->MediaPresent ||
      (BlockIo->Media->BlockSize != sizeof (Sector)) || (BlockIo->Media->LastBlock != Size / sizeof (Sector) - 1)) { return; }
  if (EFI_ERROR (BlockIo->ReadBlocks (BlockIo, BlockIo->Media->MediaId, 0, sizeof (Sector), Sector)) ||
      (CompareMem (Sector, (CONST VOID *)(UINTN)Start, sizeof (Sector)) != 0) ||
      EFI_ERROR (BlockIo->ReadBlocks (BlockIo, BlockIo->Media->MediaId, BlockIo->Media->LastBlock, sizeof (Sector), Sector)) ||
      (CompareMem (Sector, (CONST VOID *)(UINTN)(Start + Size - sizeof (Sector)), sizeof (Sector)) != 0)) { return; }
  Inputs[DARWIN_INPUT_PAYLOAD_DISK].State |= DARWIN_INPUT_VERIFIED;
}

// An explicit darwinboot-memory-size is a contract, not a hint. Dynamic
// high-memory expansion remains the default only when the device tree did
// not request a window. The command line can still override either default.
STATIC
BOOLEAN
DarwinBootWindowAutoEnabled (
  CONST CHAR8 *CommandLine,
  BOOLEAN      WindowConfigured
  )
{
  if (DarwinBootArgDisabled (CommandLine, "window-auto=0")) { return FALSE; }
  if (DarwinBootArgDisabled (CommandLine, "window-auto=1")) { return TRUE; }
  return !WindowConfigured;
}

STATIC
EFI_STATUS
EFIAPI
Boot (
  IN UNIXNU_LOADER_PROTOCOL    *This,
  IN CONST UNIXNU_LOADER_BOOT_REQUEST *Request
  )
{
  EFI_STATUS                      Status;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs;
  EFI_FILE_PROTOCOL               *Root;
  VOID                            *Image;
  VOID                            *Tree;
  VOID                            *TrustCaches;
  VOID                            *Addon;
  UINTN                           ImageSize;
  UINTN                           TreeSize;
  UINTN                           TrustCacheSize;
  UINTN                           AddonSize;
  CHAR16                          *TreePath;
  UINTN                           Length;
  UINTN                           Index;
  UINTN                           Offset;
  KERNEL                          Kernel;
  EFI_PHYSICAL_ADDRESS            Address;
  UINT64                          ArgsAddress;
  UINT64                          TreeAddress;
  UINT64                          Used;
  UINT64                          WindowSize;
  BOOLEAN                         WindowConfigured;
  UINT64                          RamdiskAddress;
  UINTN                           RamdiskOffset;
  UINTN                           RamdiskBytes;
  UINTN                           RamdiskExpandedSize;
  BOOLEAN                         RamdiskPacked;
  BOOLEAN                         DebugEnabled;
  BOOLEAN                         KeepPacked;
  UINTN                           TrustCacheOffset;
  UINT64                          TrustCacheAddress;
  UINTN                           AddonOffset;
  UINT64                          AddonAddress;
  VOID                            *Policies;
  UINTN                           PolicySize;
  UINTN                           PolicyOffset;
  UINT64                          PolicyAddress;
  DARWIN_BOOT_ARGS                *Args;
  EFI_MEMORY_DESCRIPTOR           *Map;
  UINTN                           Capacity;
  UINTN                           MapSize;
  UINTN                           Key;
  UINTN                           Stride;
  UINT32                          Version;
  UINTN                           Attempt;
  CHAR8                           CommandLine[1024];
  UINT64                          Video[6];
  LAYOUT                          Layout;
  UINTN                           ExcludedOffset;
  UINTN                           ExcludedCapacity;
  UINTN                           ExcludedCount;
  UINT8                           *Excluded;
  UINT64                          HeadSize;
  UINT64                          Allocated;
  UINT64                          Cursor;
  UINTN                           InputsOffset;
  UINTN                           UsbDmaOffset;
  UINTN                           RpmObservationOffset;
  UINTN                           RpmEbsCaptureOffset;
  UINTN                           RpmEbsStatusOffset;
  UINTN                           RpmDebugCalibrationOffset;
  UINTN                           RpmUsbDiagOffset;
  UINTN                           RpmHandoffEvidenceOffset;
  BOOLEAN                         RpmEbsGate;
  BOOLEAN                         RpmDebugCalibrationGate;
  BOOLEAN                         RpmUsbDiagGate;
  BOOLEAN                         RpmHandoffEvidenceGate;
  UINT8                           RpmHandoffEvidenceLocal[RPM_HANDOFF_EVIDENCE_SIZE];
  UINT8                           *RpmHandoffEvidenceDestination;
  RPM_EBS_CAPTURE_PROTOCOL       *RpmEbsProto;
  VOID                           *RpmEbsInterface;
  RPM_DEBUG_CALIBRATION_PROTOCOL *RpmDebugCalibrationProto;
  VOID                           *RpmDebugCalibrationInterface;
  BOOLEAN                         RpmObservation;
  EFI_PHYSICAL_ADDRESS            UsbDmaAddress;
  UINT64                          UsbDmaBytes;
  UINTN                           OutsideOffset;
  UINTN                           OutsideCapacity;
  UINTN                           OutsideCount;
  UINT64                          OutsideBytes;
  DARWIN_LOADER_INPUT             Inputs[DARWIN_INPUT_COUNT];
  BOOLEAN                         ReleaseOutsidePayload;
  BOOLEAN                         OutsideBootServices;
  BOOLEAN                         ReleaseOutsideSplashTail;
  BOOLEAN                         ReleaseOutsideUnusedPil;
  UINT64                          FirmwareFdt;
  UINT64                          VideoBytes;
  UINT64                          SplashTailBytes;
  UINT64                          UnusedPilBytes;
  DARWIN_PHYS_RANGE               UnusedPil[8];
  UINTN                           UnusedPilCount;

  (VOID)This;
  if ((Request == NULL) || (Request->Volume == NULL) || (Request->KernelPath == NULL)) { return EFI_INVALID_PARAMETER; }
  if ((Request->KextCount != 0) || (Request->DeviceTree != NULL) || (Request->DeviceTreeSize != 0) ||
      (DarwinCurrentEl () != 4)) {
    Print (L"DARWINBOOT: unsupported inputs or exception level; firmware retained\n");
    return EFI_UNSUPPORTED;
  }
  if (!RamdiskLayout (Request->Ramdisk, Request->RamdiskSize, &RamdiskExpandedSize, &RamdiskPacked)) {
    Print (L"DARWINBOOT: ramdisk layout rejected, %lu bytes\n", (UINT64)Request->RamdiskSize);
    return EFI_BAD_BUFFER_SIZE;
  }
  ZeroMem (CommandLine, sizeof (CommandLine));
  if (Request->BootArgs != NULL) {
    for (Index = 0; Request->BootArgs[Index] != 0; Index++) {
      if ((Index >= sizeof (CommandLine) - 1) || (Request->BootArgs[Index] > 0x7f)) {
        Print (L"DARWINBOOT: boot args rejected at %lu\n", (UINT64)Index);
        return EFI_BAD_BUFFER_SIZE;
      }
      CommandLine[Index] = (CHAR8)Request->BootArgs[Index];
    }
  }
  RpmObservation = (BOOLEAN)RpmObservationGate (CommandLine);
  RpmEbsGate = (BOOLEAN)RpmEbsBootArgIsOne (CommandLine, "cb-rebs");
  RpmDebugCalibrationGate = (BOOLEAN)RpmEbsBootArgIsOne (CommandLine, "cb-dbgcal");
  RpmUsbDiagGate = (BOOLEAN)RpmEbsBootArgIsOne (CommandLine, "cb-usbdiag");
  // Default-off independent local handoff record.  Reuse the existing
  // cb-rebs=1 gate so no new token is forced into the already-full command line.
  RpmHandoffEvidenceGate = RpmEbsGate;
  Root = NULL;
  Image = NULL;
  Tree = NULL;
  TrustCaches = NULL;
  Addon = NULL;
  AddonSize = 0;
  Policies = NULL;
  PolicySize = 0;
  TreePath = NULL;
  Map = NULL;
  Address = 0;
  Allocated = 0;
  HeadSize = 0;
  Excluded = NULL;
  ExcludedCount = 0;
  Capacity = 0;
  Status = gBS->HandleProtocol (Request->Volume, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status)) { return Status; }
  Status = Fs->OpenVolume (Fs, &Root);
  if (EFI_ERROR (Status)) { return Status; }
  Status = ReadFile (Root, Request->KernelPath, KERNEL_LIMIT, &Image, &ImageSize);
  if (EFI_ERROR (Status)) { goto Fail; }
  Status = ParseKernel (Image, ImageSize, &Kernel);
  if (EFI_ERROR (Status)) { goto Fail; }
  Length = StrSize (Request->KernelPath);
  TreePath = AllocatePool (Length + 11 * sizeof (CHAR16));
  if (TreePath == NULL) { Status = EFI_OUT_OF_RESOURCES; goto Fail; }
  CopyMem (TreePath, Request->KernelPath, Length);
  StrCatS (TreePath, Length / sizeof (CHAR16) + 11, L".adt");
  Status = ReadFile (Root, TreePath, SIZE_16MB, &Tree, &TreeSize);
  if (EFI_ERROR (Status)) { goto Fail; }
  Offset = 0;
  RamdiskOffset = MAX_UINTN;
  TrustCacheOffset = MAX_UINTN;
  AddonOffset = MAX_UINTN;
  PolicyOffset = MAX_UINTN;
  DebugEnabled = FALSE;
  WindowSize = 0;
  KeepPacked = FALSE;
  ExcludedOffset = MAX_UINTN;
  ExcludedCapacity = 0;
  InputsOffset = MAX_UINTN;
  UsbDmaOffset = MAX_UINTN;
  RpmObservationOffset = MAX_UINTN;
  RpmEbsCaptureOffset = MAX_UINTN;
  RpmEbsStatusOffset = MAX_UINTN;
  RpmDebugCalibrationOffset = MAX_UINTN;
  RpmUsbDiagOffset = MAX_UINTN;
  RpmHandoffEvidenceOffset = MAX_UINTN;
  RpmHandoffEvidenceDestination = NULL;
  ZeroMem (RpmHandoffEvidenceLocal, sizeof (RpmHandoffEvidenceLocal));
  RpmEbsProto = NULL;
  RpmEbsInterface = NULL;
  RpmDebugCalibrationProto = NULL;
  RpmDebugCalibrationInterface = NULL;
  UsbDmaAddress = 0;
  UsbDmaBytes = 0;
  OutsideOffset = MAX_UINTN;
  OutsideCapacity = 0;
  if (!FindOutsideTable (Tree, TreeSize, &OutsideOffset, &OutsideCapacity)) { OutsideOffset = MAX_UINTN; }
  if (!AdtNode (Tree, TreeSize, &Offset, 0, 3, &RamdiskOffset, &TrustCacheOffset, &AddonOffset, &PolicyOffset, &WindowSize, &KeepPacked, &ExcludedOffset, &ExcludedCapacity, &InputsOffset, &UsbDmaOffset, &RpmObservationOffset, &RpmEbsCaptureOffset, &RpmEbsStatusOffset, &RpmDebugCalibrationOffset, &RpmUsbDiagOffset, &RpmHandoffEvidenceOffset, &DebugEnabled) || (Offset != TreeSize)) { Status = EFI_COMPROMISED_DATA; goto Fail; }
  if (KeepPacked && (!RamdiskPacked || (RamdiskOffset == MAX_UINTN))) { Status = EFI_COMPROMISED_DATA; goto Fail; }
  WindowConfigured = (BOOLEAN)(WindowSize != 0);
  if (WindowSize == 0) { WindowSize = WINDOW_SIZE; }
  if (Kernel.Base > MAX_UINT64 - WindowSize) { Status = EFI_LOAD_ERROR; goto Fail; }
  if (Request->Ramdisk != NULL) {
    if ((RamdiskOffset == MAX_UINTN) || (U64 ((UINT8 *)Tree + RamdiskOffset) != 0) ||
        (U64 ((UINT8 *)Tree + RamdiskOffset + 8) != 0)) { Status = EFI_COMPROMISED_DATA; goto Fail; }
  } else if (RamdiskOffset != MAX_UINTN) {
    Status = EFI_UNSUPPORTED;
    goto Fail;
  }
  CopyMem (TreePath, Request->KernelPath, Length);
  StrCatS (TreePath, Length / sizeof (CHAR16) + 11, L".trustcache");
  Status = ReadFile (Root, TreePath, SIZE_16MB, &TrustCaches, &TrustCacheSize);
  if (EFI_ERROR (Status) && (Status != EFI_NOT_FOUND)) { goto Fail; }
  if (TrustCaches != NULL) {
    if ((TrustCacheOffset == MAX_UINTN) || (U64 ((UINT8 *)Tree + TrustCacheOffset) != 0) ||
        (U64 ((UINT8 *)Tree + TrustCacheOffset + 8) != 0) || !ValidTrustCaches (TrustCaches, TrustCacheSize)) {
      Status = EFI_COMPROMISED_DATA;
      goto Fail;
    }
  } else if (TrustCacheOffset != MAX_UINTN) {
    Status = EFI_COMPROMISED_DATA;
    goto Fail;
  }
  //
  // The GPU addon (kernel.macho.gpuaddon, scripts/make-gpu-addon.py): files the kernel writes into the Data volume before its addon
  // mounts. Only its header is checked here; the kernel validates every entry.
  //
  CopyMem (TreePath, Request->KernelPath, Length);
  StrCatS (TreePath, Length / sizeof (CHAR16) + 11, L".gpuaddon");
  Status = ReadFile (Root, TreePath, SIZE_64MB, &Addon, &AddonSize);
  if (EFI_ERROR (Status) && (Status != EFI_NOT_FOUND)) { goto Fail; }
  if (Addon != NULL) {
    if ((AddonOffset == MAX_UINTN) || (U64 ((UINT8 *)Tree + AddonOffset) != 0) || (U64 ((UINT8 *)Tree + AddonOffset + 8) != 0) ||
        (AddonSize < 24) || (CompareMem (Addon, "NGPUADD2", 8) != 0) || (U64 ((UINT8 *)Addon + 16) != AddonSize)) {
      Status = EFI_COMPROMISED_DATA;
      goto Fail;
    }
  } else if (AddonOffset != MAX_UINTN) {
    Status = EFI_COMPROMISED_DATA;
    goto Fail;
  }
  // Root hash tables live outside the kernel's coalesced constant segments.
  // The kernel authenticates each envelope against its compiled owner anchor.
  CopyMem (TreePath, Request->KernelPath, Length);
  StrCatS (TreePath, Length / sizeof (CHAR16) + 11, L".vroot");
  Status = ReadFile (Root, TreePath, SIZE_128MB, &Policies, &PolicySize);
  if (EFI_ERROR (Status) && (Status != EFI_NOT_FOUND)) { goto Fail; }
  if (Policies != NULL) {
    if ((PolicyOffset == MAX_UINTN) || (U64 ((UINT8 *)Tree + PolicyOffset) != 0) ||
        (U64 ((UINT8 *)Tree + PolicyOffset + 8) != 0) || (PolicySize < 32) ||
        (CompareMem (Policies, "VROOTB01", 8) != 0) || (U64 ((UINT8 *)Policies + 8) != 1) ||
        (U64 ((UINT8 *)Policies + 16) == 0) || (U64 ((UINT8 *)Policies + 16) > 16) ||
        (U64 ((UINT8 *)Policies + 24) != PolicySize)) {
      Status = EFI_COMPROMISED_DATA;
      goto Fail;
    }
  } else if (PolicyOffset != MAX_UINTN) {
    Status = EFI_COMPROMISED_DATA;
    goto Fail;
  }
  Status = ReadBootVideo (Video);
  if (EFI_ERROR (Status)) { goto Fail; }
  RamdiskBytes = ALIGN_VALUE (KeepPacked ? Request->RamdiskSize : RamdiskExpandedSize, EFI_PAGE_SIZE);
  if (ExcludedOffset == MAX_UINTN) {
    Status = AllocateWindow (&Kernel, WindowSize, &Address);
    Allocated = WindowSize;
  } else {
    UINT64  ConfigWindowSize;

    ConfigWindowSize = WindowSize;
    if (DarwinBootWindowAutoEnabled (CommandLine, WindowConfigured)) {
      EFI_MEMORY_DESCRIPTOR  *AutoMap;
      UINTN                  AutoCap;
      UINTN                  AutoMapSize;
      UINTN                  AutoKey;
      UINTN                  AutoStride;
      UINT64                 HighMin;
      UINT64                 HighMax;
      UINT64                 HighUsable;
      UINT64                 DynSize;

      AutoMap = NULL;
      AutoCap = 0;
      AutoMapSize = 0;
      if (!EFI_ERROR (GetMap (&AutoMap, &AutoCap, &AutoMapSize, &AutoKey, &AutoStride))) {
        DynSize = DarwinDynamicHighWindowSize (
                    AutoMap,
                    AutoMapSize,
                    AutoStride,
                    BLOCK_SIZE,
                    0x10000000ULL,
                    0x400000000ULL,
                    ConfigWindowSize,
                    &HighMin,
                    &HighMax,
                    &HighUsable
                    );
        if (DarwinWindowSizeValid (DynSize) && (Kernel.Base <= MAX_UINT64 - DynSize)) {
          WindowSize = DynSize;
          if (DebugEnabled) Print (L"DARWINBOOT: window auto 0x%lx (config 0x%lx, high 0x%lx..0x%lx usable 0x%lx)\n",
                 (UINT64)WindowSize, (UINT64)ConfigWindowSize, (UINT64)HighMin, (UINT64)HighMax, (UINT64)HighUsable);
        }
      }
      if (AutoMap != NULL) { FreePool (AutoMap); }
    }
    PlaceImage (BLOCK_SIZE + (Kernel.Base & (BLOCK_SIZE - 1)), &Kernel, TreeSize, RamdiskBytes, TrustCacheSize, AddonSize, PolicySize, &Layout);
    HeadSize = ALIGN_VALUE (Layout.Used + DARWIN_WINDOW_RESERVE (WindowSize), EFI_PAGE_SIZE);
    Status = AllocateSpan (&Kernel, WindowSize, HeadSize, &Address);
    if (EFI_ERROR (Status) && (WindowSize != ConfigWindowSize)) {
      if (DebugEnabled) Print (L"DARWINBOOT: window auto 0x%lx failed (%r), falling back to config 0x%lx\n",
             (UINT64)WindowSize, Status, (UINT64)ConfigWindowSize);
      WindowSize = ConfigWindowSize;
      HeadSize = ALIGN_VALUE (Layout.Used + DARWIN_WINDOW_RESERVE (WindowSize), EFI_PAGE_SIZE);
      Status = AllocateSpan (&Kernel, WindowSize, HeadSize, &Address);
    }
    Allocated = HeadSize;
  }
  if (EFI_ERROR (Status)) { goto Fail; }
  PlaceImage (Address, &Kernel, TreeSize, RamdiskBytes, TrustCacheSize, AddonSize, PolicySize, &Layout);
  ArgsAddress = Layout.Args;
  TreeAddress = Layout.Tree;
  RamdiskAddress = Layout.Ramdisk;
  TrustCacheAddress = Layout.TrustCache;
  AddonAddress = Layout.Addon;
  PolicyAddress = Layout.Policy;
  Used = Layout.Used;
  if (Used > WindowSize - BLOCK_SIZE) {
    Print (L"DARWINBOOT: used %lu window %lu kernel %lu ramdisk %lu\n", (UINT64)Used, (UINT64)WindowSize, (UINT64)(Kernel.End - Kernel.Base), (UINT64)RamdiskBytes);
    Status = EFI_BAD_BUFFER_SIZE;
    goto Fail;
  }
  ZeroMem ((VOID *)(UINTN)Address, (UINTN)Used);
  for (Index = 0; Index < Kernel.Count; Index++) {
    CopyMem ((VOID *)(UINTN)(Address + Kernel.Segments[Index].Address - Kernel.Base),
             (UINT8 *)Image + Kernel.Segments[Index].FileOffset, (UINTN)Kernel.Segments[Index].FileSize);
  }
  Args = (DARWIN_BOOT_ARGS *)(UINTN)ArgsAddress;
  Args->Revision = 2;
  Args->Version = 2;
  Args->VirtualBase = Kernel.Base;
  Args->PhysicalBase = Address;
  Args->MemorySize = WindowSize;
  Args->MemorySizeActual = WindowSize;
  Args->TopOfKernelData = Address + Used;
  CopyMem (Args->Video, Video, sizeof (Video));
  Args->DeviceTree = Kernel.Base + TreeAddress - Address;
  Args->DeviceTreeLength = (UINT32)TreeSize;
  CopyMem (Args->CommandLine, CommandLine, sizeof (CommandLine));
  CopyMem ((VOID *)(UINTN)TreeAddress, Tree, TreeSize);
  if (Request->Ramdisk != NULL) {
    if (KeepPacked) { CopyMem ((VOID *)(UINTN)RamdiskAddress, Request->Ramdisk, Request->RamdiskSize); }
    else { CopyRamdisk ((VOID *)(UINTN)RamdiskAddress, Request->Ramdisk, Request->RamdiskSize, RamdiskPacked); }
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + RamdiskOffset), RamdiskAddress);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + RamdiskOffset + 8), KeepPacked ? Request->RamdiskSize : RamdiskBytes);
  }
  if (TrustCaches != NULL) {
    CopyMem ((VOID *)(UINTN)TrustCacheAddress, TrustCaches, TrustCacheSize);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + TrustCacheOffset), TrustCacheAddress);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + TrustCacheOffset + 8), TrustCacheSize);
    FreePool (TrustCaches); TrustCaches = NULL;
  }
  if (Addon != NULL) {
    CopyMem ((VOID *)(UINTN)AddonAddress, Addon, AddonSize);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + AddonOffset), AddonAddress);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + AddonOffset + 8), AddonSize);
    FreePool (Addon); Addon = NULL;
  }
  if (Policies != NULL) {
    CopyMem ((VOID *)(UINTN)PolicyAddress, Policies, PolicySize);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + PolicyOffset), PolicyAddress);
    WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + PolicyOffset + 8), PolicySize);
    FreePool (Policies); Policies = NULL;
  }
  FreePool (Image); Image = NULL;
  FreePool (Tree); Tree = NULL;
  FreePool (TreePath); TreePath = NULL;
  Root->Close (Root); Root = NULL;
  if (UsbDmaOffset != MAX_UINTN) {
    // Reserve an exclusive physical pool below 4 GiB from the EFI memory map,
    // outside XNU's owned high window. The USB controller cannot address the
    // high window, so this is handed to the kernel through the ADT.
    static CONST EFI_PHYSICAL_ADDRESS Caps[] = {
      0x00000000F0000000ULL, 0x00000000FFFFFFFFULL,
      0x00000000E0000000ULL, 0x00000000D8000000ULL,
      0x00000000C0000000ULL, 0x0000000080000000ULL
    };
    for (Index = 0; Index < ARRAY_SIZE (Caps); Index++) {
      EFI_PHYSICAL_ADDRESS Candidate = Caps[Index];
      Status = gBS->AllocatePages (AllocateMaxAddress, EfiLoaderData,
                   EFI_SIZE_TO_PAGES (USB_DMA_POOL_BYTES), &Candidate);
      if (!EFI_ERROR (Status) && (Candidate < 0x100000000ULL) &&
          (USB_DMA_POOL_BYTES <= 0x100000000ULL - Candidate)) {
        UsbDmaAddress = Candidate;
        UsbDmaBytes = USB_DMA_POOL_BYTES;
        break;
      }
      if (!EFI_ERROR (Status)) {
        gBS->FreePages (Candidate, EFI_SIZE_TO_PAGES (USB_DMA_POOL_BYTES));
      }
    }
    if (UsbDmaBytes != 0) {
      WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + UsbDmaOffset), UsbDmaAddress);
      WriteUnaligned64 ((UINT64 *)(UINTN)(TreeAddress + UsbDmaOffset + 8), UsbDmaBytes);
      if (DebugEnabled) Print (L"DARWINBOOT: usb dma pool 0x%lx + 0x%lx (32-bit physical)\n",
             (UINT64)UsbDmaAddress, UsbDmaBytes);
    } else {
      if (DebugEnabled) Print (L"DARWINBOOT: usb dma pool unavailable (%r)\n", Status);
    }
  }
  // Every file is read; the block device is asked once more, and only for a tree that wants the record.
  Status = GetMap (&Map, &Capacity, &MapSize, &Key, &Stride);
  if (EFI_ERROR (Status)) { goto Fail; }
  FirmwareFdt = ((InputsOffset != MAX_UINTN) || (OutsideOffset != MAX_UINTN)) ? LocateFirmwareFdt (Map, MapSize, Stride) : 0;
  if ((InputsOffset != MAX_UINTN) || (OutsideOffset != MAX_UINTN)) {
    LocateInputs (Request, Map, MapSize, Stride, FirmwareFdt, Inputs);
    Status = GetMap (&Map, &Capacity, &MapSize, &Key, &Stride);
    if (EFI_ERROR (Status)) { goto Fail; }
  }
  if (DebugEnabled) Print (L"DARWINBOOT: ARM64 va=0x%lx pa=0x%lx args=0x%lx entry=0x%lx owned=0x%lx\n",
         Kernel.Base, Address, ArgsAddress, Address + Kernel.Entry - Kernel.Base, (UINT64)WindowSize);
  ReleaseOutsidePayload = (InputsOffset != MAX_UINTN) && (OutsideOffset != MAX_UINTN) &&
                          !DarwinBootArgDisabled (CommandLine, "payload-disk-outside=0");
  OutsideBootServices = (OutsideOffset != MAX_UINTN) &&
                        !DarwinBootArgDisabled (CommandLine, "outside-bs=0");
  if (OutsideBootServices && (Inputs[DARWIN_INPUT_PAYLOAD_DISK].Size == 0)) {
    if (DebugEnabled) Print (L"DARWINBOOT: payload disk not located; disabling outside-bs for safety\n");
    OutsideBootServices = FALSE;
  }
  ReleaseOutsideSplashTail = (OutsideOffset != MAX_UINTN) &&
                             !DarwinBootArgDisabled (CommandLine, "outside-splash-tail=0");
  ReleaseOutsideUnusedPil = (OutsideOffset != MAX_UINTN) &&
                            DarwinBootArgDisabled (CommandLine, "outside-unused-pil=1");
  VideoBytes = ((Video[0] != 0) && (Video[2] != 0) && (Video[4] != 0) && (Video[2] <= MAX_UINT64 / Video[4])) ?
               (Video[2] * Video[4]) : 0;
  UnusedPilCount = (ReleaseOutsideUnusedPil && (FirmwareFdt != 0)) ?
                   DarwinFdtUnusedPil ((CONST UINT8 *)(UINTN)FirmwareFdt, UnusedPil, ARRAY_SIZE (UnusedPil)) : 0;
  if (InputsOffset != MAX_UINTN) {
    // The inputs as this map gives them; the records XNU reads come from the map ExitBootServices accepts.
    DarwinDescribeInputs (Map, &MapSize, Capacity, Stride, Address, WindowSize, ExcludedOffset != MAX_UINTN, Inputs);
    if (ReleaseOutsidePayload) {
      DarwinReleaseOutsidePayload (Map, &MapSize, Capacity, Stride, Address, WindowSize, Inputs);
    }
    DarwinWriteInputs ((UINT8 *)(UINTN)(TreeAddress + InputsOffset), Inputs);
    if (DebugEnabled) Print (L"DARWINBOOT: payload disk 0x%lx + 0x%lx type %d state %x usable 0x%lx\n",
           Inputs[DARWIN_INPUT_PAYLOAD_DISK].Base, Inputs[DARWIN_INPUT_PAYLOAD_DISK].Size, (INT32)Inputs[DARWIN_INPUT_PAYLOAD_DISK].Type,
           Inputs[DARWIN_INPUT_PAYLOAD_DISK].State, Inputs[DARWIN_INPUT_PAYLOAD_DISK].Usable);
    if (DebugEnabled) Print (L"DARWINBOOT: initrd buffer 0x%lx + 0x%lx type %d state %x usable 0x%lx\n",
           Inputs[DARWIN_INPUT_INITRD].Base, Inputs[DARWIN_INPUT_INITRD].Size, (INT32)Inputs[DARWIN_INPUT_INITRD].Type,
           Inputs[DARWIN_INPUT_INITRD].State, Inputs[DARWIN_INPUT_INITRD].Usable);
  }
  if (OutsideOffset != MAX_UINTN) {
    // As this map gives it; the table XNU reads comes from the map ExitBootServices accepts.
    {
      DARWIN_PHYS_RANGE  InputEx[DARWIN_INPUT_COUNT];
      UINTN              InputExCount = CollectUnreleasedInputs (Inputs, ReleaseOutsidePayload, InputEx);
      SplashTailBytes = (ReleaseOutsideSplashTail && (FirmwareFdt != 0)) ?
                        DarwinReleaseOutsideSplashTail (Map, &MapSize, Capacity, Stride, Address, WindowSize,
                                                        (CONST UINT8 *)(UINTN)FirmwareFdt, Video[0], VideoBytes, SIZE_2MB) : 0;
      UnusedPilBytes = (UnusedPilCount != 0) ?
                       DarwinReleaseOutsideReservedRanges (Map, &MapSize, Capacity, Stride, Address, WindowSize, UnusedPil, UnusedPilCount) : 0;
      OutsideCount = DarwinOutsideRangesEx (
                       Map, MapSize, Stride, Address, WindowSize,
                       OutsideBootServices ? EFI_PAGE_SIZE : SIZE_64KB,
                       OutsideBootServices ? EFI_PAGE_SIZE : SIZE_1MB,
                       OutsideBootServices,
                       InputEx, InputExCount,
                       (UINT8 *)(UINTN)(TreeAddress + OutsideOffset), OutsideCapacity, &OutsideBytes);
    }
    if (DebugEnabled) Print (L"DARWINBOOT: free memory outside the window: %lu ranges of %lu, 0x%lx bytes (fdt=0x%lx bs=%u splash-tail=0x%lx pil=0x%lx)\n",
           (UINT64)OutsideCount, (UINT64)OutsideCapacity, OutsideBytes, FirmwareFdt,
           OutsideBootServices ? 1U : 0U, SplashTailBytes, UnusedPilBytes);
    for (Offset = 0; Offset + Stride <= MapSize; Offset += Stride) {
      CONST EFI_MEMORY_DESCRIPTOR  *Desc = (CONST EFI_MEMORY_DESCRIPTOR *)((CONST UINT8 *)Map + Offset);
      UINT64  DStart = Desc->PhysicalStart;
      UINT64  DEnd;
      if ((Desc->NumberOfPages == 0) || (Desc->NumberOfPages > (MAX_UINT64 - DStart) / EFI_PAGE_SIZE)) { continue; }
      DEnd = DStart + Desc->NumberOfPages * EFI_PAGE_SIZE;
      if ((DEnd > 0xB0000000ULL) && (DStart < 0xD0000000ULL) && !DarwinMemoryOutsideReleasable (Desc->Type)) {
        if (DebugEnabled) Print (L"DARWINBOOT: dxe-hole 0x%lx + 0x%lx type=%u\n", DStart, DEnd - DStart, Desc->Type);
      }
    }
    for (Index = 0; Index < OutsideCount; Index++) {
      if (DebugEnabled) Print (L"DARWINBOOT: outside 0x%lx + 0x%lx\n",
             DarwinRangeBase ((UINT8 *)(UINTN)(TreeAddress + OutsideOffset), Index),
             DarwinRangeSize ((UINT8 *)(UINTN)(TreeAddress + OutsideOffset), Index));
    }
  }
  if (ExcludedOffset != MAX_UINTN) {
    // The table as this map gives it; the map ExitBootServices accepts decides the one XNU reads.
    Excluded = (UINT8 *)(UINTN)(TreeAddress + ExcludedOffset);
    if (!DescribeWindow (Map, MapSize, Stride, Address, WindowSize, HeadSize, Excluded, ExcludedCapacity, Args, &ExcludedCount)) {
      Status = EFI_LOAD_ERROR;
      goto Fail;
    }
    Print (L"DARWINBOOT: window head=0x%lx usable=0x%lx excluded ranges=%lu of %lu\n",
           HeadSize, Args->MemorySizeActual, (UINT64)ExcludedCount, (UINT64)ExcludedCapacity);
    for (Index = 0; Index < ExcludedCount; Index++) {
      Print (L"DARWINBOOT: excluded 0x%lx + 0x%lx\n", DarwinRangeBase (Excluded, Index), DarwinRangeSize (Excluded, Index));
    }
  }
  if (DebugEnabled) Print (L"DARWINBOOT: video base=0x%lx display=%lu row=%lu width=%lu height=%lu depth=%lu\n",
         Video[0], Video[1], Video[2], Video[3], Video[4], Video[5]);
  if (DebugEnabled) Print (L"DARWINBOOT: command line: %a\n", CommandLine);
  if (DebugEnabled) Print (L"DARWINBOOT: inputs validated; exiting boot services\n");
  {
    UINT64 PrimeMode;
    if (DarwinBootArgU64 (CommandLine, "diag-prime-ram", &PrimeMode)) {
      // The OnePlus Android ramoops driver places its 256 KiB console zone after
      // 382 4 KiB dump records: 0xAC000000 + 0x17E000. Prime a valid persistent
      // RAM buffer so the next Linux boot exposes this text through pstore.
      volatile UINT32                 *Persistent;
      CONST CHAR8                     Message[] = "CB-UEFI handoff checkpoint\n";
      UINT32                          MessageBytes = sizeof (Message) - 1;
      Persistent = (volatile UINT32 *)(UINTN)0xAC17E000ULL;
      Persistent[0] = 0x43474244U; // PERSISTENT_RAM_SIG (DBGC)
      Persistent[1] = 0;           // start
      Persistent[2] = MessageBytes;
      CopyMem ((VOID *)(UINTN)(0xAC17E000ULL + 12), (VOID *)Message, MessageBytes);
      for (UINTN Flush = 0; Flush < 12 + MessageBytes; Flush += 64) {
        __asm__ volatile ("dc civac, %0" :: "r" (0xAC17E000ULL + Flush) : "memory");
      }
      __asm__ volatile ("dsb sy" ::: "memory");
      gBS->Stall (1000 * 1000);
      if (PrimeMode >= 3) {
        *(volatile UINT32 *)(UINTN)0x146BF65CULL = 0x77665500U;
        __asm__ volatile ("dsb sy" ::: "memory");
      }
      if (PrimeMode >= 2) {
        gST->RuntimeServices->ResetSystem (EfiResetWarm, EFI_SUCCESS, 0, NULL);
        CpuDeadLoop ();
      }
    }
  }

  //
  // The same facts in large type over the whole screen. The firmware's log
  // draws far larger than the text console, and the form feed clears the
  // screen first. This is what stays visible if the kernel never draws.
  //
  if (DebugEnabled) {
    DEBUG ((DEBUG_ERROR, "\fDARWINBOOT: hand-off to the kernel\n\n"));
    DEBUG ((DEBUG_ERROR, "kernel   va 0x%lx  pa 0x%lx\n", Kernel.Base, Address));
    DEBUG ((DEBUG_ERROR, "entry    pa 0x%lx\n", Address + Kernel.Entry - Kernel.Base));
    DEBUG ((DEBUG_ERROR, "args     pa 0x%lx  window 0x%lx bytes\n", ArgsAddress, (UINT64)WindowSize));
    if (Excluded != NULL) {
      DEBUG ((DEBUG_ERROR, "memory   usable 0x%lx  excluded ranges %lu\n", Args->MemorySizeActual, (UINT64)ExcludedCount));
    }
    if (InputsOffset != MAX_UINTN) {
      DEBUG ((DEBUG_ERROR, "disk     0x%lx + 0x%lx  type %d  state %x\n", Inputs[DARWIN_INPUT_PAYLOAD_DISK].Base,
              Inputs[DARWIN_INPUT_PAYLOAD_DISK].Size, (INT32)Inputs[DARWIN_INPUT_PAYLOAD_DISK].Type, Inputs[DARWIN_INPUT_PAYLOAD_DISK].State));
      DEBUG ((DEBUG_ERROR, "initrd   0x%lx + 0x%lx  type %d  state %x\n", Inputs[DARWIN_INPUT_INITRD].Base,
              Inputs[DARWIN_INPUT_INITRD].Size, (INT32)Inputs[DARWIN_INPUT_INITRD].Type, Inputs[DARWIN_INPUT_INITRD].State));
    }
    DEBUG ((DEBUG_ERROR, "video    base 0x%lx  %lux%lu  row %lu bytes  %lu bpp\n", Video[0], Video[3], Video[4], Video[2], Video[5]));
    if (DarwinBootArgDisabled (CommandLine, "darwin-diag-hold=1")) {
      CHAR16 Diag[128];

      UnicodeSPrint (Diag, sizeof (Diag), L"DARWINBOOT HANDOFF HOLD");
      DiagDraw (Diag, 0);
      UnicodeSPrint (Diag, sizeof (Diag), L"VIDEO PA %lx %lux%lu ROW %lu BPP %lu",
                     Video[0], Video[3], Video[4], Video[2], Video[5]);
      DiagDraw (Diag, 1);
      UnicodeSPrint (Diag, sizeof (Diag), L"KERNEL VA %lx PA %lx", Kernel.Base, Address);
      DiagDraw (Diag, 2);
      UnicodeSPrint (Diag, sizeof (Diag), L"ENTRY PA %lx ARGS PA %lx",
                     Address + Kernel.Entry - Kernel.Base, ArgsAddress);
      DiagDraw (Diag, 3);
      UnicodeSPrint (Diag, sizeof (Diag), L"WINDOW %lx USED %lx BOOT SERVICES ACTIVE",
                     WindowSize, (UINT64)Used);
      DiagDraw (Diag, 4);
      Print (L"DARWINBOOT: DIAG HOLD video 0x%lx %lux%lu row %lu bpp %lu kernel pa 0x%lx entry pa 0x%lx args 0x%lx window 0x%lx\n",
             Video[0], Video[3], Video[4], Video[2], Video[5], Address,
             Address + Kernel.Entry - Kernel.Base, ArgsAddress, (UINT64)WindowSize);
      gBS->Stall (30 * 1000 * 1000);
    }
    {
      UINT64 RecordAddress = 0;
      UINT64 RequestedRecordAddress;
      if (DarwinBootArgDisabled (CommandLine, "darwin-diag-read=1")) {
        RecordAddress = 0x1E0000000ULL;
      } else if (DarwinBootArgDisabled (CommandLine, "diag-read-console=1")) {
        RecordAddress = 0xAC17E000ULL;
      } else if (DarwinBootArgU64 (CommandLine, "darwin-diag-read-ramoops", &RequestedRecordAddress)) {
        if (RequestedRecordAddress == 1) {
          RecordAddress = 0xAC000000ULL;
        } else if (RequestedRecordAddress == 2) {
          // Linux's ramoops console reuses the head of this reservation. Keep our
          // diagnostic record in the final page so it survives an Android boot.
          RecordAddress = 0xAC1FF000ULL;
        } else if (RequestedRecordAddress == 3) {
          RecordAddress = 0xAC2FF000ULL; // final page of the 1 MiB param reservation
        } else if (RequestedRecordAddress == 4) {
          RecordAddress = 0xAC4FF000ULL; // safe page inside the 11 MiB MTP reservation
        } else {
          RecordAddress = RequestedRecordAddress;
        }
      }
      if (RecordAddress != 0) {
      volatile UINT64 *Record = (volatile UINT64 *)(UINTN)RecordAddress;
      CHAR16             Diag[128];
      UINT32             Stage;
      UINT32             RowBytes;
      UINT32             Width;
      UINT32             Height;
      UINT32             Depth;

      if (*(volatile UINT32 *)(UINTN)RecordAddress == 0x43474244U) {
        // Linux persistent_ram_buffer: sig, start, size, then text.
        volatile UINT32 *Words = (volatile UINT32 *)(UINTN)RecordAddress;
        UINT32           Start = Words[1];
        UINT32           Size = Words[2];
        CHAR16           Text[96];
        CONST CHAR8      *Source = (CONST CHAR8 *)(UINTN)(RecordAddress + 12 + Start);
        UINTN            Copy = 80;
        UINTN            Index;
        if ((Start > Size) || (Size > 256 * 1024 - 12)) {
          UnicodeSPrint (Diag, sizeof (Diag), L"RAM CONSOLE INVALID %u/%u", Start, Size);
          DiagDraw (Diag, 0);
        } else {
          if (Copy > Size - Start) { Copy = Size - Start; }
          for (Index = 0; Index < Copy && Source[Index] != 0; Index++) {
            Text[Index] = (CHAR16)(UINT8)Source[Index];
          }
          Text[Index] = 0;
          UnicodeSPrint (Diag, sizeof (Diag), L"RAM CONSOLE OK %u BYTES", Size);
          DiagDraw (Diag, 0);
          DiagDraw (Text, 1);
          Print (L"DARWINBOOT: RAM CONSOLE start=%u size=%u text=%a\n", Start, Size, Source);
        }
      } else if (Record[0] == 0x3130474F4C5A4843ULL) {
        Stage = (UINT32)Record[2];
        RowBytes = (UINT32)Record[4];
        Width = (UINT32)(Record[4] >> 32);
        Height = (UINT32)Record[5];
        Depth = (UINT32)(Record[5] >> 32);
        UnicodeSPrint (Diag, sizeof (Diag), L"RAM RECORD MAGIC OK");
        DiagDraw (Diag, 0);
        UnicodeSPrint (Diag, sizeof (Diag), L"BUILD %lx STAGE %u", Record[1], Stage);
        DiagDraw (Diag, 1);
        UnicodeSPrint (Diag, sizeof (Diag), L"FB PA %lx %ux%u ROW %u DEPTH %u",
                       Record[3], Width, Height, RowBytes, Depth);
        DiagDraw (Diag, 2);
        Print (L"DARWINBOOT: RAM RECORD build=0x%lx stage=%u fb=0x%lx %lux%lu row=%u depth=%u\n",
               Record[1], Stage, Record[3], Width, Height, RowBytes, Depth);
      } else {
        UnicodeSPrint (Diag, sizeof (Diag), L"RAM RECORD EMPTY MAGIC %lx", Record[0]);
        DiagDraw (Diag, 0);
        Print (L"DARWINBOOT: RAM RECORD empty magic=0x%lx\n", Record[0]);
      }
      gBS->Stall (30 * 1000 * 1000);
      }
    }
    DEBUG ((DEBUG_ERROR, "entry words %08x %08x %08x %08x\n",
            ReadUnaligned32 ((CONST UINT32 *)(UINTN)(Address + Kernel.Entry - Kernel.Base)),
            ReadUnaligned32 ((CONST UINT32 *)(UINTN)(Address + Kernel.Entry - Kernel.Base + 4)),
            ReadUnaligned32 ((CONST UINT32 *)(UINTN)(Address + Kernel.Entry - Kernel.Base + 8)),
            ReadUnaligned32 ((CONST UINT32 *)(UINTN)(Address + Kernel.Entry - Kernel.Base + 12))));
    DEBUG ((DEBUG_ERROR, "CurrentEL %lu  SCTLR_EL1 0x%lx  TCR_EL1 0x%lx\n", DarwinCurrentEl () >> 2, READ_SYSREG (sctlr_el1), READ_SYSREG (tcr_el1)));
    DEBUG ((DEBUG_ERROR, "ID_AA64MMFR0_EL1 0x%lx  (PARange %lu, 4 KiB granule %a)\n", READ_SYSREG (id_aa64mmfr0_el1),
            READ_SYSREG (id_aa64mmfr0_el1) & 0xF, (((READ_SYSREG (id_aa64mmfr0_el1) >> 28) & 0xF) == 0xF) ? "NOT supported" : "supported"));
    DEBUG ((DEBUG_ERROR, "ID_AA64PFR0_EL1  0x%lx\n", READ_SYSREG (id_aa64pfr0_el1)));
    DEBUG ((DEBUG_ERROR, "\nExiting boot services. A green square in the bottom-right\ncorner marks the loader handoff before the kernel branch.\n"));
  }
  if (RpmEbsGate || RpmUsbDiagGate) {
    RpmEbsInterface = NULL;
    if (!EFI_ERROR (gBS->LocateProtocol ((EFI_GUID *)&mRpmEbsCaptureProtocolGuid, NULL, &RpmEbsInterface))) {
      RpmEbsProto = (RPM_EBS_CAPTURE_PROTOCOL *)RpmEbsInterface;
    }
  }
  if (RpmDebugCalibrationGate) {
    RpmDebugCalibrationInterface = NULL;
    if (!EFI_ERROR (gBS->LocateProtocol ((EFI_GUID *)&mRpmDebugCalibrationProtocolGuid, NULL, &RpmDebugCalibrationInterface))) {
      RpmDebugCalibrationProto = (RPM_DEBUG_CALIBRATION_PROTOCOL *)RpmDebugCalibrationInterface;
    }
  }
  if (RpmHandoffEvidenceGate && (RpmHandoffEvidenceOffset != MAX_UINTN)) {
    UINT64 RpmHandoffPreEbsCount = 0u;
    UINT64 RpmHandoffBootNonce = 0u;
    UINT32 RpmHandoffProtocolState = 0u;
    UINT32 RpmHandoffProtocolStage = 0u;
    UINT32 RpmHandoffFailure;

    RpmHandoffEvidenceDestination =
      (UINT8 *)(UINTN)(TreeAddress + RpmHandoffEvidenceOffset);
    if ((RpmEbsProto != NULL) &&
        (RpmEbsProto->Signature == RPM_EBS_CAPTURE_PROTOCOL_SIGNATURE) &&
        (RpmEbsProto->Version == RPM_EBS_CAPTURE_PROTOCOL_VERSION) &&
        (RpmEbsProto->Size == RPM_EBS_CAPTURE_SIZE)) {
      RpmHandoffBootNonce = RpmEbsProto->BootNonce;
      RpmHandoffProtocolState = RpmEbsProto->State;
      RpmHandoffProtocolStage = RpmEbsProto->Stage;
    }
    if (gBS->GetNextMonotonicCount != NULL) {
      (VOID)gBS->GetNextMonotonicCount (&RpmHandoffPreEbsCount);
    }
    RpmHandoffFailure = RpmHandoffEvidencePrepare (
      RpmHandoffEvidenceLocal,
      RpmHandoffEvidenceDestination,
      RpmHandoffBootNonce,
      RpmHandoffPreEbsCount,
      RpmHandoffProtocolState,
      RpmHandoffProtocolStage,
      gBS,
      Map,
      MapSize,
      Stride,
      &mRpmGlinkProtocolGuid
      );
    if (RpmHandoffFailure == RPM_HANDOFF_EV_FAIL_DESTINATION_INVALID) {
      RpmHandoffEvidenceDestination = NULL;
    }
  }
  for (Attempt = 0; Attempt < 3; Attempt++) {
    if (RpmHandoffEvidenceGate && (RpmHandoffEvidenceDestination != NULL)) {
      RpmHandoffEvidenceBeginAttempt (
        RpmHandoffEvidenceLocal, (UINT32)Attempt + 1u);
    }
    if (RpmUsbDiagGate) {
      WriteRpmUsbDiagPreMap (TreeAddress, RpmUsbDiagOffset, RpmEbsProto);
    }
    MapSize = Capacity;
    Status = gBS->GetMemoryMap (&MapSize, Map, &Key, &Stride, &Version);
    if (EFI_ERROR (Status)) {
      if (Attempt == 0) { goto Fail; }
      CpuDeadLoop ();
    }
    // No boot service runs between this map and ExitBootServices, so the records and the tables describe the
    // memory XNU gets and the free memory outside it.
    if (InputsOffset != MAX_UINTN) {
      DarwinDescribeInputs (Map, &MapSize, Capacity, Stride, Address, WindowSize, Excluded != NULL, Inputs);
      if (ReleaseOutsidePayload) {
        DarwinReleaseOutsidePayload (Map, &MapSize, Capacity, Stride, Address, WindowSize, Inputs);
      }
      DarwinWriteInputs ((UINT8 *)(UINTN)(TreeAddress + InputsOffset), Inputs);
    }
    if (OutsideOffset != MAX_UINTN) {
      {
        DARWIN_PHYS_RANGE  InputEx[DARWIN_INPUT_COUNT];
        UINTN              InputExCount = CollectUnreleasedInputs (Inputs, ReleaseOutsidePayload, InputEx);
        if (ReleaseOutsideSplashTail && (FirmwareFdt != 0)) {
          DarwinReleaseOutsideSplashTail (Map, &MapSize, Capacity, Stride, Address, WindowSize,
                                          (CONST UINT8 *)(UINTN)FirmwareFdt, Video[0], VideoBytes, SIZE_2MB);
        }
        if (UnusedPilCount != 0) {
          DarwinReleaseOutsideReservedRanges (Map, &MapSize, Capacity, Stride, Address, WindowSize, UnusedPil, UnusedPilCount);
        }
        OutsideCount = DarwinOutsideRangesEx (
                         Map, MapSize, Stride, Address, WindowSize,
                         OutsideBootServices ? EFI_PAGE_SIZE : SIZE_64KB,
                         OutsideBootServices ? EFI_PAGE_SIZE : SIZE_1MB,
                         OutsideBootServices,
                         InputEx, InputExCount,
                         (UINT8 *)(UINTN)(TreeAddress + OutsideOffset), OutsideCapacity, &OutsideBytes);
      }
    }
    if ((Excluded != NULL) &&
        !DescribeWindow (Map, MapSize, Stride, Address, WindowSize, HeadSize, Excluded, ExcludedCapacity, Args, &ExcludedCount)) {
      if (Attempt == 0) { Status = EFI_LOAD_ERROR; goto Fail; }
      CpuDeadLoop ();
    }
    if (RpmObservation) {
      if (RpmObservationOffset != MAX_UINTN) {
        WriteRpmObservation ((UINT8 *)(UINTN)(TreeAddress + RpmObservationOffset),
                             Map, MapSize, Stride, Version);
        if (DebugEnabled) Print (L"DARWINBOOT: rpm map observation written\n");
      } else if (DebugEnabled) {
        Print (L"DARWINBOOT: rpm map observation placeholder missing\n");
      }
    }
    Status = gBS->ExitBootServices (mImage, Key);
    if (!EFI_ERROR (Status)) {
      if (RpmHandoffEvidenceGate && (RpmHandoffEvidenceDestination != NULL)) {
        RpmHandoffEvidenceFinalizePostEbs (
          RpmHandoffEvidenceLocal, (UINT32)Attempt + 1u, (UINT32)Status);
        RpmHandoffEvidenceCopy (
          RpmHandoffEvidenceDestination, RpmHandoffEvidenceLocal);
        DarwinFlush (
          (UINT64)(UINTN)RpmHandoffEvidenceDestination,
          RPM_HANDOFF_EVIDENCE_SIZE);
      }
      if (RpmEbsGate && (RpmEbsStatusOffset != MAX_UINTN)) {
        WriteRpmEbsHandoff (TreeAddress, RpmEbsCaptureOffset, RpmEbsStatusOffset, RpmEbsProto);
      }
      if (RpmEbsGate && (RpmEbsCaptureOffset != MAX_UINTN)) {
        DarwinFlush ((UINT64)(UINTN)(TreeAddress + RpmEbsCaptureOffset), RPM_EBS_CAPTURE_SIZE);
      }
      if (RpmDebugCalibrationGate && (RpmDebugCalibrationOffset != MAX_UINTN)) {
        WriteRpmDebugCalibrationHandoff (TreeAddress, RpmDebugCalibrationOffset,
                                         RpmDebugCalibrationProto);
      }
      if (RpmUsbDiagGate) {
        WriteRpmUsbDiagHandoff (TreeAddress, RpmUsbDiagOffset, RpmEbsProto,
                                Map, MapSize, Stride);
      }
      if (UsbDmaBytes != 0) { DarwinFlush (UsbDmaAddress, UsbDmaBytes); }
      if (Excluded == NULL) {
        DarwinEnter (ArgsAddress, Address + Kernel.Entry - Kernel.Base, Address, WindowSize, Video[0], Video[2] * Video[4], DebugEnabled ? 1 : 0);
        CpuDeadLoop ();
      }
      // The usable memory behind the head leaves the data cache as the head does in DarwinEnter. An excluded
      // range is not touched: the firmware may not even map it.
      Cursor = Address + HeadSize;
      for (Index = 0; Index < ExcludedCount; Index++) {
        if (DarwinRangeBase (Excluded, Index) > Cursor) { DarwinFlush (Cursor, DarwinRangeBase (Excluded, Index) - Cursor); }
        Cursor = DarwinRangeBase (Excluded, Index) + DarwinRangeSize (Excluded, Index);
      }
      if (Address + WindowSize > Cursor) { DarwinFlush (Cursor, Address + WindowSize - Cursor); }
      DarwinEnter (ArgsAddress, Address + Kernel.Entry - Kernel.Base, Address, HeadSize, Video[0], Video[2] * Video[4], DebugEnabled ? 1 : 0);
      CpuDeadLoop ();
    }
    if (Status != EFI_INVALID_PARAMETER) { CpuDeadLoop (); }
  }
  CpuDeadLoop ();
  return EFI_ABORTED;
Fail:
  if (Root != NULL) { Root->Close (Root); }
  if (Image != NULL) { FreePool (Image); }
  if (Tree != NULL) { FreePool (Tree); }
  if (TrustCaches != NULL) { FreePool (TrustCaches); }
  if (Addon != NULL) { FreePool (Addon); }
  if (Policies != NULL) { FreePool (Policies); }
  if (TreePath != NULL) { FreePool (TreePath); }
  if (Map != NULL) { FreePool (Map); }
  if (Address != 0) { gBS->FreePages (Address, EFI_SIZE_TO_PAGES (Allocated)); }
  Print (L"DARWINBOOT: boot refused: %r; firmware retained\n", Status);
  return Status;
}

STATIC UNIXNU_LOADER_PROTOCOL mLoader = { UNIXNU_LOADER_REVISION, Boot };

STATIC
EFI_STATUS
EFIAPI
Unload (EFI_HANDLE ImageHandle)
{
  return gBS->UninstallMultipleProtocolInterfaces (ImageHandle, &gUniXNULoaderProtocolGuid, &mLoader, NULL);
}

EFI_STATUS
EFIAPI
DarwinBootEntry (EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_LOADED_IMAGE_PROTOCOL *Loaded;
  EFI_STATUS               Status;
  VOID                     *Existing;

  (VOID)SystemTable;
  Status = gBS->LocateProtocol (&gUniXNULoaderProtocolGuid, NULL, &Existing);
  if (!EFI_ERROR (Status)) { return EFI_ALREADY_STARTED; }
  Status = gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded);
  if (EFI_ERROR (Status)) { return Status; }
  mImage = ImageHandle;
  Status = gBS->InstallMultipleProtocolInterfaces (&ImageHandle, &gUniXNULoaderProtocolGuid, &mLoader, NULL);
  if (!EFI_ERROR (Status)) {
    Loaded->Unload = Unload;
  }
  return Status;
}
