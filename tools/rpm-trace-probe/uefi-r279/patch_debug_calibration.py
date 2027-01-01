#!/usr/bin/env python3
"""Install the R2.76 debug-calibration handoff prototype into an isolated DxeCore tree.

This script refuses to touch an already patched tree and never touches a default
build tree unless explicitly pointed at it by the caller.  The versioned header
defaults to disabled; --enable turns it on only in the copied isolated header.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
CORE = HERE / "rpm_debug_calibration_core.h"
ADAPTER = HERE / "rpm_debug_calibration.h"
RECORD = HERE.parents[2] / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmDebugCalibrationRecord.h"
DXE = Path("Common/edk2/MdeModulePkg/Core/Dxe")
DXE_MAIN = DXE / "DxeMain/DxeMain.c"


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
    ap.add_argument("--enable", action="store_true",
                    help="enable the isolated calibration call in the copied header")
    args = ap.parse_args()
    root = args.tree.resolve()
    dxe = root / DXE
    dmain = root / DXE_MAIN
    if not dmain.is_file():
        raise SystemExit(f"missing DxeMain.c: {dmain}")
    if not CORE.is_file() or not ADAPTER.is_file() or not RECORD.is_file():
        raise SystemExit("missing R2.76 template headers")
    text = normalize(dmain)
    if "rpm_debug_calibration.h" in text:
        raise SystemExit("tree already contains the R2.76 calibration include")

    adapter = normalize(ADAPTER)
    if args.enable:
        old = "#define RPM_DEBUG_CALIBRATION_ENABLE 0"
        new = "#define RPM_DEBUG_CALIBRATION_ENABLE 1"
        if adapter.count(old) != 1:
            raise SystemExit("unexpected RPM_DEBUG_CALIBRATION_ENABLE template")
        adapter = adapter.replace(old, new)

    shutil.copyfile(RECORD, dxe / RECORD.name)
    shutil.copyfile(CORE, dxe / CORE.name)
    (dxe / ADAPTER.name).write_bytes(adapter.encode("utf-8"))

    # Export the already-initialised R2.72 same-boot nonce to the isolated
    # adapter.  No hardware access and no change to the REBS record/tracker.
    api = dxe / "rpm_ebs_dxe_api.h"
    api_text = normalize(api)
    api_text = rep_once(
        api_text,
        "VOID RpmEbsR239EarlyInit (VOID);\n",
        "VOID RpmEbsR239EarlyInit (VOID);\nUINT64 RpmEbsR239BootNonce (VOID);\n",
        "R2.72 boot nonce API",
    )
    api.write_bytes(api_text.encode("utf-8"))
    glue = dxe / "rpm_ebs_dxe_glue.h"
    glue_text = normalize(glue)
    glue_text = rep_once(
        glue_text,
        "VOID\nRpmEbsR239EarlyInit (\n",
        "UINT64\nRpmEbsR239BootNonce (\n  VOID\n  )\n{\n  return mRpmEbsBootNonce;\n}\n\nVOID\nRpmEbsR239EarlyInit (\n",
        "R2.72 boot nonce getter",
    )
    glue.write_bytes(glue_text.encode("utf-8"))

    text = rep_once(
        text,
        '#include "DxeMain.h"\n',
        '#include "DxeMain.h"\n#include "rpm_debug_calibration.h"\n',
        "DxeMain include",
    )
    # R2.72 installs RpmEbsR239EarlyInit after CoreInitializeEventServices.
    # Running calibration after it guarantees that gST/gBS are constructed,
    # the R2.72 boot nonce/REBS/tracker have already been initialised, and no
    # later EarlyInit can clear the calibration record.
    text = rep_once(
        text,
        "  Status = CoreInitializeEventServices ();\n"
        "  ASSERT_EFI_ERROR (Status);\n"
        "  RpmEbsR239EarlyInit ();\n",
        "  Status = CoreInitializeEventServices ();\n"
        "  ASSERT_EFI_ERROR (Status);\n"
        "  RpmEbsR239EarlyInit ();\n"
        "#if RPM_DEBUG_CALIBRATION_ENABLE\n"
        "  RpmDebugCalibrationRun ();\n"
        "#endif\n",
        "post-R2.72 EarlyInit call site",
    )
    dmain.write_bytes(text.encode("utf-8"))
    print("R276_DEBUG_CALIBRATION_PATCH_OK" + (" enabled" if args.enable else " disabled"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
