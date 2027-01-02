#!/usr/bin/env python3
"""Install the R2.106 ETR1 tail diagnostic into an isolated EDK2 tree.

Target must already contain the R2.100/R2.295 REBS/order/USB diagnostic glue.
Only DxeCore glue and shared headers are changed; no vendor PE is modified.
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


INVOKE_BODY = r'''STATIC
UINT8
RpmEbsTailTplClass (
  EFI_EVENT  Event
  )
{
  IEVENT  *IEvent;

  if (Event == NULL) { return RPM_EBS_TAIL_TPL_OTHER; }
  IEvent = (IEVENT *) Event;
  if (IEvent->Signature != EVENT_SIGNATURE) { return RPM_EBS_TAIL_TPL_OTHER; }
  if (IEvent->NotifyTpl == TPL_CALLBACK) { return RPM_EBS_TAIL_TPL_CALLBACK; }
  if (IEvent->NotifyTpl == TPL_NOTIFY) { return RPM_EBS_TAIL_TPL_NOTIFY; }
  return RPM_EBS_TAIL_TPL_OTHER;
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
  UINT32               TailKind;
  UINT8                TplClass;

  if (NotifyFunction == NULL) { return; }
  Callback = (UINT64)(UINTN)NotifyFunction;
  TrackOrder = (mRpmEbsActive != 0u) ? 1u : 0u;
  if (RpmUsbDiagDxeIsTargetCallback (&mRpmUsbDiagState, Callback) != 0u) {
    RpmUsbDiagDxeCallbackEnter (&mRpmUsbDiagState);
    if (TrackOrder != 0u) {
      mRpmEbsOrderDepth++;
      Depth = mRpmEbsOrderDepth;
      TplClass = RpmEbsTailTplClass (Event);
      RpmEbsTailDiagNotifyEnter (
        &mRpmEbsTailState, RPM_EBS_TAIL_CB_USB, TplClass
        );
      RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_USB_ENTER, Depth);
    }
    NotifyFunction (Event, NotifyContext);
    if (TrackOrder != 0u) {
      RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_USB_RETURN, Depth);
      RpmEbsTailDiagNotifyExit (&mRpmEbsTailState, RPM_EBS_TAIL_CB_USB);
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
    TailKind = RPM_EBS_TAIL_CB_NPA;
  } else if (Callback == (mRpmEbsImages[2].ImageBase + RPM_EBS_GLINK_ENTRY_RVA)) {
    TailKind = RPM_EBS_TAIL_CB_GLINK;
  } else {
    TailKind = RPM_EBS_TAIL_CB_OTHER;
  }
  TplClass = RpmEbsTailTplClass (Event);
  RpmEbsTailDiagNotifyEnter (&mRpmEbsTailState, TailKind, TplClass);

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
    RpmEbsTailDiagNotifyExit (&mRpmEbsTailState, RPM_EBS_TAIL_CB_NPA);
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
    RpmEbsTailDiagNotifyExit (&mRpmEbsTailState, RPM_EBS_TAIL_CB_GLINK);
    mRpmEbsOrderDepth--;
    return;
  }
  NotifyFunction (Event, NotifyContext);
  RpmEbsTailDiagNotifyExit (&mRpmEbsTailState, RPM_EBS_TAIL_CB_OTHER);
  mRpmEbsOrderDepth--;
}
'''


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tree", type=Path)
    args = ap.parse_args()
    root = args.tree.resolve()
    dxe = root / DXE
    glue_path = dxe / "rpm_ebs_dxe_glue.h"
    if not glue_path.is_file():
        raise SystemExit(f"missing REBS glue: {glue_path}")
    for name in ("RpmEbsCapture.h", "RpmEbsTailDiag.h"):
        src = REPO / "drivers/DarwinBoot/DarwinBootPkg/Driver" / name
        if not src.is_file():
            raise SystemExit(f"missing source header: {src}")
        shutil.copyfile(src, dxe / name)

    text = normalize(glue_path)
    if "mRpmEbsTailState" in text:
        raise SystemExit("tree already contains R2.106 tail glue")
    text = rep_once(
        text,
        '#include "RpmEbsCapture.h"\n',
        '#include "RpmEbsCapture.h"\n#include "RpmEbsTailDiag.h"\n',
        "tail include",
    )
    text = rep_once(
        text,
        "STATIC UINT32                      mRpmEbsOrderDepth = 0;\n",
        "STATIC UINT32                      mRpmEbsOrderDepth = 0;\n"
        "STATIC RPM_EBS_TAIL_DIAG_STATE     mRpmEbsTailState;\n",
        "tail state global",
    )
    text = rep_once(
        text,
        "  mRpmEbsOrderDepth = 0u;\n",
        "  mRpmEbsOrderDepth = 0u;\n"
        "  RpmEbsTailDiagStateInit (&mRpmEbsTailState);\n"
        "  RpmEbsTailDiagStateSetAttempt (&mRpmEbsTailState, mRpmEbsAttempt);\n",
        "BeginEbs tail reset",
    )
    text = rep_once(
        text,
        "  if (Success != 0u) {\n"
        "    RpmEbsOrderDiagRecordForCallback (\n"
        "      RPM_EBS_ORDER_KIND_EBS_SUCCESS,\n"
        "      mRpmEbsOrderDepth\n"
        "      );\n"
        "  }\n",
        "  if (Success != 0u) {\n"
        "    RpmEbsOrderDiagRecordForCallback (\n"
        "      RPM_EBS_ORDER_KIND_EBS_SUCCESS,\n"
        "      mRpmEbsOrderDepth\n"
        "      );\n"
        "    RpmEbsTailDiagEbsSuccess (&mRpmEbsTailState);\n"
        "  }\n",
        "FinishEbs success tail marker",
    )
    text = rep_once(
        text,
        "  RpmEbsR253WriteHeaderDiagnostics ();\n"
        "  RpmEbsR253WriteTrackerDiagnostics ();\n"
        "  if (RpmEbsCaptureSeal (mRpmEbsRecord) == 0u) {\n",
        "  RpmEbsR253WriteHeaderDiagnostics ();\n"
        "  RpmEbsR253WriteTrackerDiagnostics ();\n"
        "  {\n"
        "    RPM_EBS_TAIL_DIAG_RAW  TailRaw;\n"
        "    RpmEbsTailDiagStateSerialize (&mRpmEbsTailState, &TailRaw);\n"
        "    RpmEbsCaptureWriteTailDiag (mRpmEbsRecord, &TailRaw);\n"
        "  }\n"
        "  if (RpmEbsCaptureSeal (mRpmEbsRecord) == 0u) {\n",
        "FinishEbs tail write before seal",
    )

    marker = "VOID\nRpmEbsR239InvokeNotify (\n"
    if text.count(marker) != 1:
        raise SystemExit(f"InvokeNotify marker count={text.count(marker)}")
    start = text.index(marker)
    end = text.index("\n#endif", start)
    text = text[:start] + INVOKE_BODY + text[end:]
    glue_path.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
