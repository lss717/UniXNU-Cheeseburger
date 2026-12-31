#!/usr/bin/env python3
"""Patch a clean isolated EDK2 tree for the R2.72 pre-EBS history diagnostic.

Usage: patch_dxecore.py <edk2-msm8998-root>

This script is intentionally not applied to a default build tree. It copies
the versioned pure headers and glue from this repository into the isolated
MdeModulePkg/Core/Dxe build, then adds the minimal Pool/Event/DxeMain/Image
call-site edits. Re-running on an already patched tree is rejected.
"""
from __future__ import annotations
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
EVID = Path(__file__).resolve().parent
ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else None
if ROOT is None:
    raise SystemExit("usage: patch_dxecore.py <edk2-msm8998-root>")
DXE = ROOT / "Common/edk2/MdeModulePkg/Core/Dxe"
if not DXE.is_dir():
    raise SystemExit(f"missing Dxe directory: {DXE}")

HEADERS = [
    "RpmAllocTracker.h", "RpmEbsAllocSample.h", "RpmEbsCapture.h",
    "RpmEbsCaptureProtocol.h", "RpmEbsStatus.h", "RpmEbsImage.h",
    "RpmSha256.h", "RpmEbsHandoff.h", "RpmGlinkHandoffRecord.h",
    "RpmGlinkPreEbsHistory.h",
]
for name in HEADERS:
    src = REPO / "drivers/DarwinBoot/DarwinBootPkg/Driver" / name
    if not src.is_file():
        raise SystemExit(f"missing source header: {src}")
    shutil.copyfile(src, DXE / name)
for name in ("rpm_ebs_dxe_api.h", "rpm_ebs_dxe_glue.h"):
    shutil.copyfile(EVID / name, DXE / name)


def normalize(path: Path) -> str:
    return path.read_bytes().decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def rep(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected 1 occurrence, got {count}")
    return text.replace(old, new)


def write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8", newline="\n")


pool = DXE / "Mem/Pool.c"
s = normalize(pool)
if "rpm_ebs_dxe_api.h" in s:
    raise SystemExit("tree already appears patched (Pool.c)")
s = rep(s, '#include "HeapGuard.h"\n', '#include "HeapGuard.h"\n#include "rpm_ebs_dxe_api.h"\n', "pool include")
s = rep(
    s,
    '''  EFI_STATUS  Status;

  Status = CoreInternalAllocatePool (PoolType, Size, Buffer);
  if (!EFI_ERROR (Status)) {
    CoreUpdateProfile (''',
    '''  EFI_STATUS  Status;
  UINT64      RpmRa0;
  UINT64      RpmFrame;

  RpmRa0 = (UINT64)(UINTN)RETURN_ADDRESS (0);
  RpmFrame = (UINT64)(UINTN)__builtin_frame_address (0);

  Status = CoreInternalAllocatePool (PoolType, Size, Buffer);
  if (!EFI_ERROR (Status)) {
    RpmEbsR239AllocHook ((UINT32)PoolType, (UINT32)Size, *Buffer, RpmRa0, RpmFrame);
    CoreUpdateProfile (''',
    "CoreAllocatePool hook",
)
s = rep(
    s,
    '''  Status = CoreInternalFreePool (Buffer, &PoolType);
  if (!EFI_ERROR (Status)) {
    CoreUpdateProfile (''',
    '''  Status = CoreInternalFreePool (Buffer, &PoolType);
  if (!EFI_ERROR (Status)) {
    RpmEbsR239FreeHook (Buffer);
    CoreUpdateProfile (''',
    "CoreFreePool hook",
)
write(pool, s)

event = DXE / "Event/Event.c"
s = normalize(event)
s = rep(s, '#include "Event.h"\n', '#include "Event.h"\n#include "rpm_ebs_dxe_glue.h"\n', "event include")
s = rep(
    s,
    '''    ASSERT (Event->NotifyFunction != NULL);
    Event->NotifyFunction (Event, Event->NotifyContext);''',
    '''    ASSERT (Event->NotifyFunction != NULL);
    RpmEbsR239InvokeNotify (Event, Event->NotifyFunction, Event->NotifyContext);''',
    "event notify",
)
write(event, s)

mainc = DXE / "DxeMain/DxeMain.c"
s = normalize(mainc)
s = rep(s, '#include "DxeMain.h"\n', '#include "DxeMain.h"\n#include "rpm_ebs_dxe_api.h"\n', "main include")
s = rep(
    s,
    '''  Status = CoreInitializeEventServices ();
  ASSERT_EFI_ERROR (Status);
''',
    '''  Status = CoreInitializeEventServices ();
  ASSERT_EFI_ERROR (Status);
  RpmEbsR239EarlyInit ();
''',
    "early init",
)
s = rep(
    s,
    '''  //
  // Notify other drivers that we are exiting boot services.
  //
  CoreNotifySignalList (&gEfiEventExitBootServicesGuid);
''',
    '''  //
  // Notify other drivers that we are exiting boot services.
  //
  RpmEbsR239BeginEbs ();
  CoreNotifySignalList (&gEfiEventExitBootServicesGuid);
  RpmEbsR239FinishEbs ();
''',
    "ebs hooks",
)
write(mainc, s)

inf = DXE / "DxeMain.inf"
s = normalize(inf)
s = rep(s, '''  MdeModulePkg/MdeModulePkg.dec
''', '''  MdeModulePkg/MdeModulePkg.dec
  ArmPlatformPkg/ArmPlatformPkg.dec
''', "DxeMain package dependency")
s = rep(s, '''[Pcd]
''', '''[FixedPcd]
  gArmPlatformTokenSpaceGuid.PcdCPUCorePrimaryStackSize
  gArmPlatformTokenSpaceGuid.PcdCPUCoreSecondaryStackSize
  gArmPlatformTokenSpaceGuid.PcdCoreCount

[Pcd]
''', "DxeMain fixed PCDs")
write(inf, s)

image = DXE / "Image/Image.c"
s = normalize(image)
s = rep(s, '#include "Image.h"\n', '#include "Image.h"\n#include "rpm_ebs_dxe_api.h"\n', "image include")
s = rep(
    s,
    '''  HandleBuffer      = NULL;
  ProtocolGuidArray = NULL;

  if (Image->Started) {''',
    '''  HandleBuffer      = NULL;
  ProtocolGuidArray = NULL;

  RpmEbsR239ObserveUnloadedImage (
    Image->Handle,
    (UINT64)(UINTN)Image->Info.ImageBase
    );

  if (Image->Started) {''',
    "unload hook",
)
s = rep(
    s,
    '''  ProtectUefiImage (&Image->Info, Image->LoadedImageDevicePath);

  //
  // Success.  Return the image handle
  //
  *ImageHandle = Image->Handle;''',
    '''  ProtectUefiImage (&Image->Info, Image->LoadedImageDevicePath);

  RpmEbsR239ObserveLoadedImage (
    FHand.Source,
    FHand.SourceSize,
    (VOID *)(UINTN)Image->Info.ImageBase,
    Image->Info.ImageSize,
    (UINT64)(UINTN)Image->EntryPoint,
    Image->Handle,
    OriginalFilePath
    );

  //
  // Success.  Return the image handle
  //
  *ImageHandle = Image->Handle;''',
    "load hook",
)
write(image, s)
print("R272_DXE_PATCH_OK")
