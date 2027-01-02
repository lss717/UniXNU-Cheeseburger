#!/usr/bin/env python3
"""Install the R2.110 return-W0 observation into an isolated EDK2 tree.

Target must already contain the R2.106 tail diagnostic in DxeCore.  The
script changes only the DxeCore glue and copies the pure header used by the
capture.  No vendor PE, type-5/type-6 payload or ordinary boot path changes.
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


CAPTURE_HELPER = r'''#if defined(__aarch64__)
__attribute__((naked, noinline))
VOID
RpmEbsCallNotifyCaptureX0 (
  EFI_EVENT_NOTIFY   NotifyFunction __attribute__((unused)),
  EFI_EVENT          Event __attribute__((unused)),
  VOID              *NotifyContext __attribute__((unused)),
  volatile RPM_GLINK_RETURN_W0_CAPTURE *Capture __attribute__((unused))
  )
{
  __asm__ __volatile__ (
    "stp x29, x30, [sp, #-0x20]!\n\t"
    "str x19, [sp, #0x10]\n\t"
    "mov x29, sp\n\t"
    "mov x19, x3\n\t"
    "mov x16, x0\n\t"
    "mov x0, x1\n\t"
    "mov x1, x2\n\t"
    "blr x16\n\t"
    "str w0, [x19]\n\t"
    "mov w8, #1\n\t"
    "str w8, [x19, #4]\n\t"
    "ldr x19, [sp, #0x10]\n\t"
    "ldp x29, x30, [sp], #0x20\n\t"
    "ret\n\t"
    : : : "memory"
  );
}
#else
#error "RpmEbsCallNotifyCaptureX0 requires AArch64"
#endif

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
    for name in ("RpmEbsCapture.h", "RpmEbsTailDiag.h", "RpmGlinkReturnW0.h"):
        src = REPO / "drivers/DarwinBoot/DarwinBootPkg/Driver" / name
        if not src.is_file():
            raise SystemExit(f"missing source header: {src}")
        shutil.copyfile(src, dxe / name)

    text = normalize(glue_path)
    if "RpmGlinkReturnW0.h" in text:
        raise SystemExit("tree already contains R2.110 return-W0 glue")
    text = rep_once(
        text,
        '#include "RpmEbsCapture.h"\n#include "RpmEbsTailDiag.h"\n',
        '#include "RpmEbsCapture.h"\n'
        '#include "RpmEbsTailDiag.h"\n'
        '#include "RpmGlinkReturnW0.h"\n',
        "return-W0 include",
    )
    text = rep_once(
        text,
        "VOID\nRpmEbsR239InvokeNotify (\n",
        CAPTURE_HELPER + "VOID\nRpmEbsR239InvokeNotify (\n",
        "return-W0 helper insertion",
    )
    text = rep_once(
        text,
        "  UINT32               TailKind;\n"
        "  UINT8                TplClass;\n",
        "  UINT32               TailKind;\n"
        "  UINT8                TplClass;\n"
        "  volatile RPM_GLINK_RETURN_W0_CAPTURE W0Capture;\n",
        "return-W0 local",
    )
    text = rep_once(
        text,
        "    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_GLINK_ENTER, Depth);\n"
        "    NotifyFunction (Event, NotifyContext);\n"
        "    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_GLINK_RETURN, Depth);\n",
        "    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_GLINK_ENTER, Depth);\n"
        "    W0Capture.W0 = 0u;\n"
        "    W0Capture.Valid = 0u;\n"
        "    RpmEbsCallNotifyCaptureX0 (\n"
        "      NotifyFunction, Event, NotifyContext, &W0Capture\n"
        "      );\n"
        "    if (W0Capture.Valid != 1u) {\n"
        "      RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE);\n"
        "    }\n"
        "    RpmEbsOrderDiagRecordForCallback (RPM_EBS_ORDER_KIND_GLINK_RETURN, Depth);\n",
        "return-W0 target call",
    )
    text = rep_once(
        text,
        "    if (Result == 0u) { RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE); }\n"
        "    mRpmEbsOrderDepth--;\n"
        "    return;\n"
        "  }\n"
        "  NotifyFunction (Event, NotifyContext);\n",
        "    if (Result == 0u) {\n"
        "      RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE);\n"
        "    } else if (W0Capture.Valid == 1u) {\n"
        "      Tick = GetPerformanceCounter ();\n"
        "      if (RpmGlinkReturnW0Append (\n"
        "            mRpmEbsRecord, mRpmEbsAttempt, Tick,\n"
        "            mRpmEbsImages[2].ImageBase, Callback,\n"
        "            W0Capture.W0, W0Capture.Valid\n"
        "            ) == 0u) {\n"
        "        RpmEbsSetFailure (RPM_EBS_FAIL_CALLBACK_SAMPLE);\n"
        "      }\n"
        "    }\n"
        "    mRpmEbsOrderDepth--;\n"
        "    return;\n"
        "  }\n"
        "  NotifyFunction (Event, NotifyContext);\n",
        "return-W0 event append",
    )
    glue_path.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
