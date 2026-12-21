/** @file
  UniXNUDxe: registers the UniXNU application in this firmware volume
  as the first boot option.

  Only standard UEFI variables are used (Boot####, BootOrder). On platforms
  whose variable store is RAM-backed the option is simply re-created on every
  boot.

  Copyright (c) 2026, UniXNU contributors. All rights reserved.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <PiDxe.h>

#include <Guid/GlobalVariable.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/FirmwareVolume2.h>
#include <Protocol/LoadedImage.h>

#define OPTION_ATTRIBUTES  (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)

//
// Engaged only by the cheeseburger platform, which is currently the sole
// platform listing this driver.  NPA is published by NpaDxe (APRIORI on that
// board); leave an explicit status record for UniXNU to pass to XNU as
// cb-tp/cb-ts boot arguments, because USB CDC logging is not available yet.
//
#define UNIXNU_TOUCH_POWER_RESOURCE  "/pmic/client/touch_screen"
#define UNIXNU_TOUCH_POWER_CLIENT    "UniXNU touch"
#define UNIXNU_TOUCH_POWER_ACTIVE    2U
#define UNIXNU_TOUCH_POWER_VARIABLE  L"UniXNUTouchPower"

typedef struct {
  UINT64  Revision;
  EFI_STATUS (EFIAPI *NpaInit) (VOID);
  EFI_STATUS (EFIAPI *CreateSyncClientEx) (
    CONST CHAR8 *ResourceName, CONST CHAR8 *ClientName, UINT32 ClientType,
    UINT32 ClientValue, VOID *ClientRef, VOID **ClientHandle);
  EFI_STATUS (EFIAPI *CompleteRequest) (VOID *ClientHandle);
  EFI_STATUS (EFIAPI *DefineNodeCb) (VOID *Node, VOID *InitialState, VOID *Callback, VOID *Context);
  EFI_STATUS (EFIAPI *ScalarRequest) (VOID *ClientHandle, UINT32 State);
} UNIXNU_NPA_PREFIX;

typedef struct {
  UINT32  Tag;
  UINT32  Detail;
} UNIXNU_TOUCH_POWER_RECORD;

STATIC CONST EFI_GUID  mNpaProtocolGuid = {
  0x79d6c870, 0x725e, 0x489e, { 0xa0, 0xa1, 0x27, 0xe7, 0xa5, 0xd0, 0xcb, 0x35 }
};
extern EFI_GUID  gUniXNUVariableGuid;

STATIC EFI_EVENT   mNpaNotifyEvent;
STATIC BOOLEAN     mTouchPowerDone;
STATIC VOID        *mTouchPowerClient;
STATIC UINT8       mTouchLocateStatus;
STATIC UINT8       mTouchRevisionStatus;
STATIC UINT8       mTouchCreateStatus;
STATIC UINT8       mTouchRequestStatus;
STATIC UINT8       mTouchResult;

STATIC
VOID
StoreTouchPowerRecord (
  IN UINT8  Stage,
  IN UINT8  Result
  )
{
  UNIXNU_TOUCH_POWER_RECORD  Record;
  UINT32                     Handle;

  mTouchResult = Result;
  Handle       = (UINT32)(UINTN)mTouchPowerClient;
  Record.Tag   = (0xA5U << 24) | ((UINT32)Stage << 16) | ((UINT32)Result << 8) | (Handle & 0xFFU);
  Record.Detail = (UINT32)mTouchLocateStatus |
                  ((UINT32)mTouchRevisionStatus << 8) |
                  ((UINT32)mTouchCreateStatus << 16) |
                  ((UINT32)mTouchRequestStatus << 24);
  gRT->SetVariable (
         UNIXNU_TOUCH_POWER_VARIABLE,
         &gUniXNUVariableGuid,
         EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
         sizeof (Record),
         &Record
         );
  DEBUG ((
    DEBUG_INFO,
    "UniXNUDxe: touch power stage=%u result=%u handle=%02x status=%02x/%02x/%02x/%02x\n",
    Stage, Result, Handle & 0xFFU, mTouchLocateStatus, mTouchRevisionStatus,
    mTouchCreateStatus, mTouchRequestStatus
    ));
}

STATIC
VOID
EFIAPI
NpaProtocolReady (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  );

STATIC
VOID
RequestTouchPower (
  IN BOOLEAN  FromNotify
  )
{
  EFI_STATUS              Status;
  UNIXNU_NPA_PREFIX       *Npa;
  VOID                    *Client;

  if (mTouchPowerDone) {
    return;
  }

  Npa    = NULL;
  Client = NULL;
  Status = gBS->LocateProtocol ((EFI_GUID *)&mNpaProtocolGuid, NULL, (VOID **)&Npa);
  mTouchLocateStatus = (UINT8)Status;
  if (EFI_ERROR (Status) || (Npa == NULL)) {
    StoreTouchPowerRecord (1, 1);
    if (!FromNotify && (mNpaNotifyEvent == NULL)) {
      Status = gBS->CreateEvent (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, NpaProtocolReady, NULL, &mNpaNotifyEvent);
      if (!EFI_ERROR (Status)) {
        Status = gBS->RegisterProtocolNotify ((EFI_GUID *)&mNpaProtocolGuid, mNpaNotifyEvent, NULL);
        if (EFI_ERROR (Status)) {
          gBS->CloseEvent (mNpaNotifyEvent);
          mNpaNotifyEvent = NULL;
        }
      }
    } else if (FromNotify) {
      mTouchPowerDone = TRUE;
      if (mNpaNotifyEvent != NULL) {
        gBS->CloseEvent (mNpaNotifyEvent);
        mNpaNotifyEvent = NULL;
      }
    }
    return;
  }

  mTouchPowerDone = TRUE;
  if (mNpaNotifyEvent != NULL) {
    gBS->CloseEvent (mNpaNotifyEvent);
    mNpaNotifyEvent = NULL;
  }

  mTouchRevisionStatus = (Npa->Revision == 0x0000000000010002ULL) ? 0U : 1U;
  StoreTouchPowerRecord (2, 0);
  if (mTouchRevisionStatus != 0U) {
    mTouchResult = 2;
    StoreTouchPowerRecord (2, 2);
    return;
  }

  // NPA_CLIENT_REQUIRED (BIT(6)); touch_screen has modes 0 off, 1 LPM,
  // 2 active.  A synchronous client is created without an initial request.
  Status = Npa->CreateSyncClientEx (
                  UNIXNU_TOUCH_POWER_RESOURCE,
                  UNIXNU_TOUCH_POWER_CLIENT,
                  1U << 6,
                  0U,
                  NULL,
                  &Client
                  );
  mTouchCreateStatus = (UINT8)Status;
  if (EFI_ERROR (Status) || (Client == NULL)) {
    mTouchPowerClient = Client;
    StoreTouchPowerRecord (3, EFI_ERROR (Status) ? 3 : 4);
    return;
  }

  mTouchPowerClient = Client;
  StoreTouchPowerRecord (4, 0);
  Status = Npa->ScalarRequest (Client, UNIXNU_TOUCH_POWER_ACTIVE);
  mTouchRequestStatus = (UINT8)Status;
  if (EFI_ERROR (Status)) {
    StoreTouchPowerRecord (5, 5);
    return;
  }

  // Keep the client and active request for the remainder of the boot.  The
  // request is intentionally not completed or destroyed before handoff.
  StoreTouchPowerRecord (6, 0);
}

//
// Optional data of the boot option; the application treats it as "started
// by firmware". Keep in sync with UniXNU.c.
//
STATIC CONST CHAR16  mFirmwareMarker[] = L"unixnu:firmware";
STATIC CONST CHAR16  mDescription[]    = L"UniXNU";

STATIC
VOID
EFIAPI
NpaProtocolReady (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  RequestTouchPower (TRUE);
}

STATIC
BOOLEAN
FvHasFile (
  IN EFI_HANDLE      Handle,
  IN CONST EFI_GUID  *File
  )
{
  EFI_FIRMWARE_VOLUME2_PROTOCOL  *Fv;
  EFI_FV_FILETYPE                Type;
  EFI_FV_FILE_ATTRIBUTES         Attributes;
  UINT32                         AuthStatus;
  UINTN                          Size;

  if (EFI_ERROR (gBS->HandleProtocol (Handle, &gEfiFirmwareVolume2ProtocolGuid, (VOID **)&Fv))) {
    return FALSE;
  }

  return !EFI_ERROR (Fv->ReadFile (Fv, File, NULL, &Size, &Type, &Attributes, &AuthStatus));
}

//
// Device path of the application file: our own FV first, then any FV.
//
STATIC
EFI_DEVICE_PATH_PROTOCOL *
FindApplication (
  IN EFI_HANDLE  ImageHandle
  )
{
  EFI_LOADED_IMAGE_PROTOCOL          *Loaded;
  CONST EFI_GUID                     *File;
  EFI_HANDLE                         Fv;
  EFI_HANDLE                         *Handles;
  UINTN                              Count;
  UINTN                              Index;
  MEDIA_FW_VOL_FILEPATH_DEVICE_PATH  Node;

  File = (CONST EFI_GUID *)PcdGetPtr (PcdUniXNUApplicationFile);
  Fv   = NULL;
  if (!EFI_ERROR (gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Loaded)) &&
      FvHasFile (Loaded->DeviceHandle, File))
  {
    Fv = Loaded->DeviceHandle;
  }

  if ((Fv == NULL) &&
      !EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiFirmwareVolume2ProtocolGuid, NULL, &Count, &Handles)))
  {
    for (Index = 0; Index < Count && Fv == NULL; Index++) {
      if (FvHasFile (Handles[Index], File)) {
        Fv = Handles[Index];
      }
    }

    FreePool (Handles);
  }

  if ((Fv == NULL) || (DevicePathFromHandle (Fv) == NULL)) {
    return NULL;
  }

  EfiInitializeFwVolDevicepathNode (&Node, File);
  return AppendDevicePathNode (DevicePathFromHandle (Fv), (EFI_DEVICE_PATH_PROTOCOL *)&Node);
}

//
// Serialize an EFI_LOAD_OPTION (UEFI spec 3.1.3).
//
STATIC
VOID *
BuildLoadOption (
  IN  EFI_DEVICE_PATH_PROTOCOL  *Path,
  OUT UINTN                     *Size
  )
{
  UINTN  PathSize;
  UINT8  *Option;
  UINT8  *P;

  PathSize = GetDevicePathSize (Path);
  *Size    = sizeof (UINT32) + sizeof (UINT16) + sizeof (mDescription) + PathSize + sizeof (mFirmwareMarker);
  Option   = AllocateZeroPool (*Size);
  if (Option == NULL) {
    return NULL;
  }

  P = Option;
  WriteUnaligned32 ((UINT32 *)P, LOAD_OPTION_ACTIVE);
  P += sizeof (UINT32);
  WriteUnaligned16 ((UINT16 *)P, (UINT16)PathSize);
  P += sizeof (UINT16);
  CopyMem (P, mDescription, sizeof (mDescription));
  P += sizeof (mDescription);
  CopyMem (P, Path, PathSize);
  P += PathSize;
  CopyMem (P, mFirmwareMarker, sizeof (mFirmwareMarker));
  return Option;
}

EFI_STATUS
EFIAPI
UniXNUDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                Status;
  EFI_DEVICE_PATH_PROTOCOL  *Path;
  VOID                      *Option;
  UINTN                     OptionSize;
  UINT16                    *Order;
  UINTN                     OrderSize;
  UINT16                    *NewOrder;
  UINTN                     Index;
  UINTN                     Out;
  UINT16                    Number;
  CHAR16                    Name[sizeof ("Boot####")];
  VOID                      *Existing;
  UINTN                     ExistingSize;
  BOOLEAN                   Found;

  RequestTouchPower (FALSE);

  Path = FindApplication (ImageHandle);
  if (Path == NULL) {
    DEBUG ((DEBUG_ERROR, "UniXNUDxe: application %g not found in any FV\n", PcdGetPtr (PcdUniXNUApplicationFile)));
    return EFI_NOT_FOUND;
  }

  Option = BuildLoadOption (Path, &OptionSize);
  FreePool (Path);
  if (Option == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Order     = NULL;
  OrderSize = 0;
  GetEfiGlobalVariable2 (EFI_BOOT_ORDER_VARIABLE_NAME, (VOID **)&Order, &OrderSize);

  //
  // Reuse an identical Boot#### if one exists, otherwise take the lowest
  // free number.
  //
  Found = FALSE;
  for (Index = 0; Index < OrderSize / sizeof (UINT16) && !Found; Index++) {
    UnicodeSPrint (Name, sizeof (Name), L"Boot%04x", Order[Index]);
    if (!EFI_ERROR (GetEfiGlobalVariable2 (Name, &Existing, &ExistingSize))) {
      Found = (ExistingSize == OptionSize) && (CompareMem (Existing, Option, OptionSize) == 0);
      if (Found) {
        Number = Order[Index];
      }

      FreePool (Existing);
    }
  }

  if (!Found) {
    for (Number = 0; Number < 0xFFFF; Number++) {
      UnicodeSPrint (Name, sizeof (Name), L"Boot%04x", Number);
      if (EFI_ERROR (GetEfiGlobalVariable2 (Name, &Existing, &ExistingSize))) {
        break;
      }

      FreePool (Existing);
    }

    Status = gRT->SetVariable (Name, &gEfiGlobalVariableGuid, OPTION_ATTRIBUTES, OptionSize, Option);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "UniXNUDxe: cannot write %s: %r\n", Name, Status));
      FreePool (Option);
      return Status;
    }
  }

  FreePool (Option);

  //
  // BootOrder = Number, then everything else in its old order.
  //
  NewOrder = AllocatePool (OrderSize + sizeof (UINT16));
  if (NewOrder == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  NewOrder[0] = Number;
  Out         = 1;
  for (Index = 0; Index < OrderSize / sizeof (UINT16); Index++) {
    if (Order[Index] != Number) {
      NewOrder[Out++] = Order[Index];
    }
  }

  Status = gRT->SetVariable (EFI_BOOT_ORDER_VARIABLE_NAME, &gEfiGlobalVariableGuid, OPTION_ATTRIBUTES, Out * sizeof (UINT16), NewOrder);
  DEBUG ((DEBUG_INFO, "UniXNUDxe: Boot%04x first in BootOrder: %r\n", Number, Status));

  FreePool (NewOrder);
  if (Order != NULL) {
    FreePool (Order);
  }

  return Status;
}
