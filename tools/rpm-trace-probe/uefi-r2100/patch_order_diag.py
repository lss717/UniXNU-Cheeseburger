#!/usr/bin/env python3
"""Install the R2.100 unified callback-order diagnostic into an isolated tree.

The target must already contain the R2.72/R2.95 REBS + USB diagnostic glue.
This script copies the current RpmEbsCapture.h and patches only the isolated
DxeCore glue. It does not modify vendor PEs, a default tree, or the REBS
acceptance semantics.
"""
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
        raise SystemExit(f"missing REBS glue: {glue_path}")
    capture_src = REPO / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h"
    if not capture_src.is_file():
        raise SystemExit(f"missing capture header: {capture_src}")
    shutil.copyfile(capture_src, dxe / "RpmEbsCapture.h")

    text = normalize(glue_path)
    if "mRpmEbsOrderDepth" in text:
        raise SystemExit("tree already contains the R2.100 order diagnostic glue")

    text = rep_once(
        text,
        'STATIC UINT32                      mRpmEbsActive = 0;\n',
        'STATIC UINT32                      mRpmEbsActive = 0;\n'
        'STATIC UINT32                      mRpmEbsOrderDepth = 0;\n'
        'STATIC VOID RpmEbsOrderDiagRecordForCallback (UINT32 Kind, UINT32 Depth);\n',
        "order depth state",
    )

    text = rep_once(
        text,
        '''  UINT64  Tick;
  UINT32  Failure;

  if ((mRpmEbsActive != 0u) || (mRpmEbsSealed != 0u) || (mRpmEbsClosed != 0u)) { return; }
''',
        '''  UINT64                       Tick;
  UINT32                       Failure;
  RPM_EBS_ORDER_DIAGNOSTICS    OrderDiagnostics;

  if ((mRpmEbsActive != 0u) || (mRpmEbsSealed != 0u) || (mRpmEbsClosed != 0u)) { return; }
''',
        "BeginEbs locals",
    )

    text = rep_once(
        text,
        '''  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_CAPTURE_INIT;
  mRpmEbsAttempt = 1u;
  Tick = GetPerformanceCounter ();
  if (RpmEbsCaptureBeginAttempt (mRpmEbsRecord, mRpmEbsAttempt, Tick) == 0u) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CAPTURE_BEGIN);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    RpmEbsUpdateRecordSummary ();
    return;
  }
  if (mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NOT_RUN) {
''',
        '''  mRpmEbsProtocol.Stage = RPM_EBS_STAGE_CAPTURE_INIT;
  mRpmEbsAttempt = 1u;
  Tick = GetPerformanceCounter ();
  if (RpmEbsCaptureBeginAttempt (mRpmEbsRecord, mRpmEbsAttempt, Tick) == 0u) {
    RpmEbsSetFailure (RPM_EBS_FAIL_CAPTURE_BEGIN);
    mRpmEbsProtocol.State = RPM_EBS_PROTOCOL_STATE_FAILED;
    RpmEbsUpdateRecordSummary ();
    return;
  }
  RpmEbsOrderDiagInitState (&OrderDiagnostics);
  (VOID)RpmEbsOrderDiagBeginAttempt (&OrderDiagnostics, mRpmEbsAttempt);
  RpmEbsOrderDiagEncode (mRpmEbsRecord, &OrderDiagnostics);
  mRpmEbsOrderDepth = 0u;
  if (mRpmEbsProtocol.Failure == RPM_EBS_FAIL_NOT_RUN) {
''',
        "BeginEbs order state",
    )

    text = rep_once(
        text,
        '''  Success = ((CallbackMask & 0x0fu) == 0x0fu) ? 1u : 0u;
  if (RpmEbsCaptureFinishAttempt (mRpmEbsRecord, mRpmEbsAttempt,
''',
        '''  Success = ((CallbackMask & 0x0fu) == 0x0fu) ? 1u : 0u;
  if (Success != 0u) {
    RpmEbsOrderDiagRecordForCallback (
      RPM_EBS_ORDER_KIND_EBS_SUCCESS,
      mRpmEbsOrderDepth
      );
  }
  if (RpmEbsCaptureFinishAttempt (mRpmEbsRecord, mRpmEbsAttempt,
''',
        "FinishEbs success marker",
    )

    marker = '''VOID
RpmEbsR239InvokeNotify (
  EFI_EVENT         Event,
  EFI_EVENT_NOTIFY  NotifyFunction,
  VOID             *NotifyContext
  )
'''
    if marker not in text:
        raise SystemExit("InvokeNotify marker missing")
    start = text.index(marker)
    end = text.index('\n#endif', start)
    body = '''STATIC
VOID
RpmEbsOrderDiagRecordForCallback (
  UINT32  Kind,
  UINT32  Depth
  )
{
  RPM_EBS_ORDER_DIAGNOSTICS  Diagnostics;

  if ((mRpmEbsRecord == NULL) ||
      (RpmEbsOrderDiagDecode (mRpmEbsRecord, &Diagnostics) == 0u)) {
    return;
  }
  (VOID)RpmEbsOrderDiagRecord (&Diagnostics, mRpmEbsAttempt, Kind, Depth);
  RpmEbsOrderDiagEncode (mRpmEbsRecord, &Diagnostics);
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
  UINT32               Depth;
  UINT32               TrackOrder;

  if (NotifyFunction == NULL) { return; }
  Callback = (UINT64)(UINTN)NotifyFunction;
  TrackOrder = (mRpmEbsActive != 0u) ? 1u : 0u;
  if (RpmUsbDiagDxeIsTargetCallback (&mRpmUsbDiagState, Callback) != 0u) {
    RpmUsbDiagDxeCallbackEnter (&mRpmUsbDiagState);
    if (TrackOrder != 0u) {
      mRpmEbsOrderDepth++;
      Depth = mRpmEbsOrderDepth;
      RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_USB_ENTER, Depth);
    }
    NotifyFunction (Event, NotifyContext);
    if (TrackOrder != 0u) {
      RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_USB_RETURN, Depth);
      mRpmEbsOrderDepth--;
    }
    RpmUsbDiagDxeCallbackReturn (&mRpmUsbDiagState);
    return;
  }
  if (TrackOrder == 0u) {
    NotifyFunction (Event, NotifyContext);
    return;
  }

  mRpmEbsOrderDepth++;
  Depth = mRpmEbsOrderDepth;
  if (Callback == (mRpmEbsImages[1].ImageBase + RPM_EBS_NPA_CALLBACK_RVA)) {
    /* One token belongs to this single callback invocation.  It is initialized
       exactly once, before BEFORE, and remains on this stack frame across the
       original callback so AFTER can revalidate the same allocations. */
    RpmAllocZeroMemory (&NpaToken, sizeof (NpaToken));
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_NPA_BEFORE;
    RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_BEFORE, Callback, &NpaToken);
    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_NPA_ENTER, Depth);
    NotifyFunction (Event, NotifyContext);
    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_NPA_RETURN, Depth);
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_NPA_AFTER;
    RpmEbsNpaBoundary (RPM_EBS_STAGE_NPA_AFTER, Callback, &NpaToken);
    mRpmEbsOrderDepth--;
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
    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_GLINK_ENTER, Depth);
    NotifyFunction (Event, NotifyContext);
    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_GLINK_RETURN, Depth);
    mRpmEbsProtocol.CallbackMask |= RPM_EBS_PROTOCOL_CB_GLINK_AFTER;
    Tick = GetPerformanceCounter ();
    Result = RpmEbsCaptureRecordBoundary (
               mRpmEbsRecord, mRpmEbsAttempt, RPM_EBS_STAGE_GLINK_AFTER,
               Tick, mRpmEbsImages[2].ImageBase, Callback, 1u, NULL
               );
    if (Result == 0u) { RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE); }
    mRpmEbsOrderDepth--;
    return;
  }
  NotifyFunction (Event, NotifyContext);
  mRpmEbsOrderDepth--;
}
'''
    text = text[:start] + body + text[end:]
    glue_path.write_bytes(text.encode("utf-8"))
    print("R2100_ORDER_DIAG_DXE_PATCH_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
