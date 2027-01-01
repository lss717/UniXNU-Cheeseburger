// SPDX-License-Identifier: BSD-2-Clause-Patent
// R2.95 shared DxeCore -> DarwinBoot state for the independent, default-off
// USB software-state diagnostic.  This file contains no firmware service
// calls and no writes outside the diagnostic state/record structures.
#ifndef DARWINBOOT_RPM_USB_DIAG_DXE_H_
#define DARWINBOOT_RPM_USB_DIAG_DXE_H_

#include "RpmUsbDiag.h"
#include "RpmEbsImage.h"

#define RPM_USB_DIAG_DXE_MAGIC             0x55534444u
#define RPM_USB_DIAG_DXE_VERSION           1u
#define RPM_USB_DIAG_EBS_CALLBACK_RVA      0x0000219cu
#define RPM_USB_DIAG_ROOT_OFFSET           0x000112d8u
#define RPM_USB_DIAG_CLIENT_OFFSET         0x00011208u
#define RPM_USB_DIAG_OVERRIDE_OFFSET       0x000112a8u
#define RPM_USB_DIAG_HOST_OWNER_OFFSET     0x000111e8u
#define RPM_USB_DIAG_DEVICE_OWNER_OFFSET   0x000111f0u
#define RPM_USB_DIAG_CORE_MODE_OFFSET      0x00000088u

/* Event slot order is intentionally the same as R2.92/R2.95 analysis. */
#define RPM_USB_DIAG_EVENT_EBS_OFFSET      0x000114b0u
#define RPM_USB_DIAG_EVENT_TOGGLE_OFFSET   0x000114b8u
#define RPM_USB_DIAG_EVENT_START_OFFSET    0x000114c0u
#define RPM_USB_DIAG_EVENT_TIMER_OFFSET    0x000114f0u
#define RPM_USB_DIAG_EVENT_COUNT           4u
#define RPM_USB_DIAG_PHASE_READ_COUNT      11u

#define RPM_USB_DIAG_CALLBACK_FLAG_CONTINUED  0u

typedef struct {
  RPM_EBS_U32            Magic;
  RPM_EBS_U32            Version;
  RPM_EBS_U32            Enabled;
  RPM_EBS_U32            Failure;
  RPM_EBS_U32            ImageSeen;
  RPM_EBS_U32            ImageValid;
  RPM_EBS_U32            LoadSerial;
  RPM_EBS_U32            Reserved;
  RPM_EBS_IMAGE_RECORD   Image;
  RPM_USB_DIAG_CALLBACK  Callback;
} RPM_USB_DIAG_DXE_STATE;

static inline RPM_EBS_U64
RpmUsbDiagRead64 (
  RPM_EBS_U64 Address
  )
{
  return *(volatile RPM_EBS_U64 *)(uintptr_t)Address;
}

static inline RPM_EBS_U32
RpmUsbDiagStateActive (
  const RPM_USB_DIAG_DXE_STATE *State
  )
{
  return ((State != NULL) && (State->Magic == RPM_USB_DIAG_DXE_MAGIC) &&
          (State->Version == RPM_USB_DIAG_DXE_VERSION) &&
          (State->Enabled != 0u)) ? 1u : 0u;
}

static inline void
RpmUsbDiagDxeInit (
  RPM_USB_DIAG_DXE_STATE *State
  )
{
  if (State == NULL) { return; }
  RpmEbsZero ((RPM_EBS_U8 *)State, (RPM_EBS_U32)sizeof (*State));
  State->Magic = RPM_USB_DIAG_DXE_MAGIC;
  State->Version = RPM_USB_DIAG_DXE_VERSION;
}

static inline void
RpmUsbDiagDxeClearCallback (
  RPM_USB_DIAG_DXE_STATE *State
  )
{
  if (State == NULL) { return; }
  RpmEbsZero ((RPM_EBS_U8 *)&State->Callback,
              (RPM_EBS_U32)sizeof (State->Callback));
}

static inline void
RpmUsbDiagDxeResetAttempt (
  RPM_USB_DIAG_DXE_STATE *State
  )
{
  if (!RpmUsbDiagStateActive (State)) { return; }
  RpmUsbDiagDxeClearCallback (State);
}

static inline void
RpmUsbDiagDxeRejectImage (
  RPM_USB_DIAG_DXE_STATE *State
  )
{
  if (State == NULL) { return; }
  State->ImageSeen++;
  State->ImageValid = 0u;
  State->Failure = RPM_USB_DIAG_FAIL_IMAGE_IDENTITY;
  if (State->Image.Valid != 0u) {
    State->Image.Valid = 0u;
  }
}

static inline void
RpmUsbDiagDxeObserveImage (
  RPM_USB_DIAG_DXE_STATE     *State,
  const RPM_EBS_IMAGE_RECORD *Image
  )
{
  if ((State == NULL) || (Image == NULL) || (Image->Valid == 0u)) { return; }
  if ((State->ImageValid != 0u) &&
      ((State->Image.Handle != Image->Handle) ||
       (State->Image.ImageBase != Image->ImageBase))) {
    State->ImageSeen++;
    State->ImageValid = 0u;
    State->Failure = RPM_USB_DIAG_FAIL_CALLBACK_DUPLICATE;
    return;
  }
  State->Image = *Image;
  State->ImageSeen++;
  State->ImageValid = 1u;
  State->LoadSerial = Image->LoadSerial;
  State->Failure = RPM_USB_DIAG_FAIL_NONE;
  RpmUsbDiagDxeClearCallback (State);
}

static inline void
RpmUsbDiagDxeInvalidateImage (
  RPM_USB_DIAG_DXE_STATE *State,
  RPM_EBS_U64             Handle,
  RPM_EBS_U64             ImageBase
  )
{
  if (State == NULL) { return; }
  if ((State->ImageValid != 0u) &&
      ((State->Image.Handle == Handle) || (State->Image.ImageBase == ImageBase))) {
    State->ImageValid = 0u;
    State->Image.Valid = 0u;
    State->Failure = RPM_USB_DIAG_FAIL_IMAGE_UNLOADED;
    RpmUsbDiagDxeClearCallback (State);
  }
}

static inline RPM_EBS_U32
RpmUsbDiagDxeValidateImage (
  const RPM_USB_DIAG_DXE_STATE *State
  )
{
  const RPM_EBS_U8 *Loaded;
  if ((State == NULL) || (State->ImageValid == 0u) ||
      (State->Image.Valid == 0u)) {
    return 0u;
  }
  Loaded = (const RPM_EBS_U8 *)(uintptr_t)State->Image.ImageBase;
  return RpmEbsImageRecordValidate (
           &State->Image, State->Image.Handle, State->Image.ImageBase,
           State->Image.ImageSize, State->Image.EntryPoint, Loaded
           );
}

static inline void
RpmUsbDiagDxeReadEvents (
  RPM_EBS_U64 Base,
  RPM_EBS_U64 Out[RPM_USB_DIAG_EVENT_COUNT]
  )
{
  Out[0] = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_EVENT_EBS_OFFSET);
  Out[1] = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_EVENT_TOGGLE_OFFSET);
  Out[2] = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_EVENT_START_OFFSET);
  Out[3] = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_EVENT_TIMER_OFFSET);
}

static inline RPM_EBS_U32
RpmUsbDiagDxeIsTargetCallback (
  const RPM_USB_DIAG_DXE_STATE *State,
  RPM_EBS_U64                   Callback
  )
{
  if (!RpmUsbDiagStateActive (State) || (State->ImageValid == 0u)) {
    return 0u;
  }
  return (Callback == (State->Image.ImageBase + RPM_USB_DIAG_EBS_CALLBACK_RVA))
         ? 1u : 0u;
}

static inline void
RpmUsbDiagDxeCallbackEnter (
  RPM_USB_DIAG_DXE_STATE *State
  )
{
  if (!RpmUsbDiagStateActive (State)) { return; }
  if (State->Callback.EnterCount != 0u) {
    State->Callback.State = RPM_USB_DIAG_CALLBACK_INVALID;
    State->Callback.Failure = RPM_USB_DIAG_FAIL_CALLBACK_DUPLICATE;
    State->Failure = RPM_USB_DIAG_FAIL_CALLBACK_DUPLICATE;
    return;
  }
  State->Callback.EnterCount = 1u;
  State->Callback.ReturnCount = 0u;
  State->Callback.State = RPM_USB_DIAG_CALLBACK_ENTERED;
  State->Callback.Flags = 0u;
  State->Callback.Failure = RPM_USB_DIAG_FAIL_NONE;
  if (RpmUsbDiagDxeValidateImage (State) == 0u) {
    State->Callback.State = RPM_USB_DIAG_CALLBACK_INVALID;
    State->Callback.Failure = RPM_USB_DIAG_FAIL_IMAGE_CHANGED;
    State->Failure = RPM_USB_DIAG_FAIL_IMAGE_CHANGED;
    return;
  }
  State->Callback.Flags |= RPM_USB_DIAG_CALLBACK_FLAG_IDENTITY_VERIFIED;
  RpmUsbDiagDxeReadEvents (State->Image.ImageBase, State->Callback.EventBefore);
  State->Callback.Flags |= RPM_USB_DIAG_CALLBACK_FLAG_BEFORE_CAPTURED;
}

static inline void
RpmUsbDiagDxeCallbackReturn (
  RPM_USB_DIAG_DXE_STATE *State
  )
{
  if (!RpmUsbDiagStateActive (State)) { return; }
  if ((State->Callback.State != RPM_USB_DIAG_CALLBACK_ENTERED) ||
      (State->Callback.EnterCount != 1u)) {
    State->Callback.State = RPM_USB_DIAG_CALLBACK_INVALID;
    State->Callback.Failure = RPM_USB_DIAG_FAIL_CALLBACK_MISSING;
    State->Failure = RPM_USB_DIAG_FAIL_CALLBACK_MISSING;
    return;
  }
  if (RpmUsbDiagDxeValidateImage (State) == 0u) {
    State->Callback.State = RPM_USB_DIAG_CALLBACK_INVALID;
    State->Callback.Failure = RPM_USB_DIAG_FAIL_IMAGE_CHANGED;
    State->Failure = RPM_USB_DIAG_FAIL_IMAGE_CHANGED;
    return;
  }
  RpmUsbDiagDxeReadEvents (State->Image.ImageBase, State->Callback.EventAfter);
  State->Callback.Flags |= RPM_USB_DIAG_CALLBACK_FLAG_AFTER_CAPTURED;
  State->Callback.ReturnCount = 1u;
  State->Callback.State = RPM_USB_DIAG_CALLBACK_RETURNED;
}

/* Read the fixed UsbConfigDxe static object fields from a validated image
   range.  The caller must have verified the image identity and lifetime. */
static inline RPM_EBS_U32
RpmUsbDiagCapturePhase (
  const RPM_EBS_IMAGE_RECORD *Image,
  RPM_USB_DIAG_PHASE         *Phase,
  RPM_EBS_U32                 ExtraFlags
  )
{
  RPM_EBS_U64 Base;
  RPM_EBS_U64 Size;
  RPM_EBS_U64 Root;
  RPM_EBS_U64 Client;
  RPM_EBS_U32 Index;
  RPM_EBS_U64 Offsets[RPM_USB_DIAG_EVENT_COUNT];
  RPM_EBS_U64 Values[RPM_USB_DIAG_EVENT_COUNT];

  if ((Phase == NULL) || (Image == NULL) || (Image->Valid == 0u)) {
    return 0u;
  }
  Base = Image->ImageBase;
  Size = Image->ImageSize;
  if ((Base == 0u) || (Size < 0x12000u) || (Base > (~(RPM_EBS_U64)0) - Size)) {
    return 0u;
  }
  /* Every static read must remain entirely inside the loaded image. */
  if ((RPM_USB_DIAG_EVENT_TIMER_OFFSET + sizeof (RPM_EBS_U64) > Size) ||
      (RPM_USB_DIAG_ROOT_OFFSET + RPM_USB_DIAG_CORE_MODE_OFFSET + 8u > Size) ||
      (RPM_USB_DIAG_CLIENT_OFFSET + RPM_USB_DIAG_CORE_MODE_OFFSET + 8u > Size)) {
    return 0u;
  }
  RpmEbsZero ((RPM_EBS_U8 *)Phase, (RPM_EBS_U32)sizeof (*Phase));
  Root = Base + RPM_USB_DIAG_ROOT_OFFSET;
  Client = Base + RPM_USB_DIAG_CLIENT_OFFSET;
  Offsets[0] = RPM_USB_DIAG_EVENT_EBS_OFFSET;
  Offsets[1] = RPM_USB_DIAG_EVENT_TOGGLE_OFFSET;
  Offsets[2] = RPM_USB_DIAG_EVENT_START_OFFSET;
  Offsets[3] = RPM_USB_DIAG_EVENT_TIMER_OFFSET;
  for (Index = 0u; Index < RPM_USB_DIAG_EVENT_COUNT; ++Index) {
    Values[Index] = RpmUsbDiagRead64 (Base + Offsets[Index]);
  }
  Phase->State = RPM_USB_DIAG_STATE_OBSERVED;
  Phase->Flags = RPM_USB_DIAG_PHASE_FLAG_IDENTITY_VERIFIED |
                 RPM_USB_DIAG_PHASE_FLAG_RANGE_VALID |
                 RPM_USB_DIAG_PHASE_FLAG_RAW_WORDS_READ | ExtraFlags;
  Phase->Failure = RPM_USB_DIAG_FAIL_NONE;
  Phase->ReadCount = RPM_USB_DIAG_PHASE_READ_COUNT;
  Phase->ImageBase = Base;
  Phase->ImageSize = Size;
  Phase->RootInterface = Root;
  Phase->ClientInterface = Client;
  Phase->RootRevision = RpmUsbDiagRead64 (Root);
  Phase->ClientRevision = RpmUsbDiagRead64 (Client);
  Phase->EventEbs = Values[0];
  Phase->EventToggle = Values[1];
  Phase->EventStart = Values[2];
  Phase->EventTimer = Values[3];
  Phase->Override = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_OVERRIDE_OFFSET);
  Phase->HostOwner = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_HOST_OWNER_OFFSET);
  Phase->DeviceOwner = RpmUsbDiagRead64 (Base + RPM_USB_DIAG_DEVICE_OWNER_OFFSET);
  Phase->RootCoreMode = RpmUsbDiagRead64 (Root + RPM_USB_DIAG_CORE_MODE_OFFSET);
  Phase->ClientCoreMode = RpmUsbDiagRead64 (Client + RPM_USB_DIAG_CORE_MODE_OFFSET);
  return 1u;
}

#endif
