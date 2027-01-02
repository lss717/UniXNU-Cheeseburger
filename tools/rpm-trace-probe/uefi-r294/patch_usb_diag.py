#!/usr/bin/env python3
'''Install the R2.95 read-only USB diagnostic hooks into an isolated DxeCore tree.

The target tree must already contain the R2.72/R2.76 RpmEbs DxeCore plumbing.
This script only copies the new shared headers and patches the existing glue;
it does not modify vendor PEs, invoke a build, or touch a default tree.
'''
from __future__ import annotations

import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DXE = Path("Common/edk2/MdeModulePkg/Core/Dxe")


def normalize(path: Path) -> str:
    return path.read_bytes().decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def rep_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected 1 occurrence, got {count}")
    return text.replace(old, new)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tree", type=Path)
    args = ap.parse_args()
    root = args.tree.resolve()
    dxe = root / DXE
    glue_path = dxe / "rpm_ebs_dxe_glue.h"
    if not glue_path.is_file():
        raise SystemExit(f"missing R2.72 glue: {glue_path}")

    src_headers = [
        ("drivers/DarwinBoot/DarwinBootPkg/Driver/RpmUsbDiag.h", "RpmUsbDiag.h"),
        ("drivers/DarwinBoot/DarwinBootPkg/Driver/RpmUsbDiagDxe.h", "RpmUsbDiagDxe.h"),
        ("drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsImage.h", "RpmEbsImage.h"),
        ("drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCaptureProtocol.h", "RpmEbsCaptureProtocol.h"),
    ]
    for rel, name in src_headers:
        src = REPO / rel
        if not src.is_file():
            raise SystemExit(f"missing source header: {src}")
        shutil.copyfile(src, dxe / name)

    text = normalize(glue_path)
    if "RpmUsbDiagDxe.h" in text:
        raise SystemExit("tree already contains the R2.95 USB diagnostic glue")

    text = rep_once(
        text,
        '#include "RpmGlinkPreEbsHistory.h"\n',
        '#include "RpmGlinkPreEbsHistory.h"\n#include "RpmUsbDiagDxe.h"\n',
        "usb diag include",
    )
    text = rep_once(
        text,
        'STATIC UINT64                      mRpmEbsGlinkHistoryLastCallback = 0;\n',
        'STATIC UINT64                      mRpmEbsGlinkHistoryLastCallback = 0;\n'
        'STATIC RPM_USB_DIAG_DXE_STATE      mRpmUsbDiagState;\n',
        "usb diag state",
    )
    text = rep_once(
        text,
        '  RpmGlinkPreEbsHistoryInitBoot (&mRpmEbsGlinkPreHistory, mRpmEbsBootNonce);\n',
        '  RpmGlinkPreEbsHistoryInitBoot (&mRpmEbsGlinkPreHistory, mRpmEbsBootNonce);\n'
        '  RpmUsbDiagDxeInit (&mRpmUsbDiagState);\n',
        "usb diag init",
    )
    text = rep_once(
        text,
        '  mRpmEbsProtocol.BootNonce = (RPM_EBS_P_U64)mRpmEbsBootNonce;\n',
        '  mRpmEbsProtocol.BootNonce = (RPM_EBS_P_U64)mRpmEbsBootNonce;\n'
        '  mRpmEbsProtocol.UsbDiagAddress = (RPM_EBS_P_U64)(UINTN)&mRpmUsbDiagState;\n',
        "usb diag protocol link",
    )

    text = rep_once(
        text,
        '''  Kind = RpmEbsImageKindForFvGuid ((const RPM_EBS_U8 *)&FvGuid);
  if (Kind == 0u) { return; }
  Slot = RpmEbsImageSlot (Kind);
''',
        '''  Kind = RpmEbsImageKindForFvGuid ((const RPM_EBS_U8 *)&FvGuid);
  if (Kind == 0u) { return; }
  if (Kind == RPM_EBS_IMAGE_KIND_USBCONFIG) {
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
      RpmUsbDiagDxeRejectImage (&mRpmUsbDiagState);
      return;
    }
    RpmUsbDiagDxeObserveImage (&mRpmUsbDiagState, &Built);
    return;
  }
  Slot = RpmEbsImageSlot (Kind);
''',
        "usb config load binding",
    )

    text = rep_once(
        text,
        '''  UINT32  Index;
  if (mRpmEbsEarlyReady == 0u) { return; }
  for (Index = 0u; Index < 3u; Index++) {
''',
        '''  UINT32  Index;
  if (mRpmEbsEarlyReady == 0u) { return; }
  RpmUsbDiagDxeInvalidateImage (
    &mRpmUsbDiagState,
    (RPM_EBS_U64)(UINTN)Handle,
    ImageBase
    );
  for (Index = 0u; Index < 3u; Index++) {
''',
        "usb config unload binding",
    )

    text = rep_once(
        text,
        '''  RpmEbsR239EarlyInit ();
  if ((mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_FAILED) ||''',
        '''  RpmEbsR239EarlyInit ();
  RpmUsbDiagDxeResetAttempt (&mRpmUsbDiagState);
  if ((mRpmEbsProtocol.State == RPM_EBS_PROTOCOL_STATE_FAILED) ||''',
        "usb diag EBS reset",
    )

    text = rep_once(
        text,
        '''  if (NotifyFunction == NULL) { return; }
  if (mRpmEbsActive == 0u) {
    NotifyFunction (Event, NotifyContext);
    return;
  }
  Callback = (UINT64)(UINTN)NotifyFunction;
''',
        '''  if (NotifyFunction == NULL) { return; }
  Callback = (UINT64)(UINTN)NotifyFunction;
  if (RpmUsbDiagDxeIsTargetCallback (&mRpmUsbDiagState, Callback) != 0u) {
    RpmUsbDiagDxeCallbackEnter (&mRpmUsbDiagState);
    NotifyFunction (Event, NotifyContext);
    RpmUsbDiagDxeCallbackReturn (&mRpmUsbDiagState);
    return;
  }
  if (mRpmEbsActive == 0u) {
    NotifyFunction (Event, NotifyContext);
    return;
  }
''',
        "usb config callback wrapper",
    )
    glue_path.write_bytes(text.encode("utf-8"))
    print("R295_USB_DIAG_DXE_PATCH_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
