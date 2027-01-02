#!/usr/bin/env python3
"""Install the default-off R2.122 CLQ1 XNU diagnostic into an isolated tree.

The target must be a separate UniXNU source tree.  This script copies the two
pure host-testable headers, adds one include, and inserts the CLQ1 helper and
prelocal call inside the already-reviewed w1RpmDescDiagPhase() access window.
It does not modify UEFI, vendor PEs, boot args, USB lifecycle or the default
branch, and it does not build or package anything.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
DRIVER = Path("drivers/CheeseburgerInput")
SOURCE_NAME = "NativeCheeseburgerInput.cpp"


def normalize(path: Path) -> str:
    return path.read_bytes().decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")


def rep_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected 1 occurrence, got {count}")
    return text.replace(old, new)


CLQ1_HELPER = r'''static void w1RpmClq1PreLocalLocked(uint64_t nonce)
{
    auto readLocalOps = []() -> uint32_t {
        return __atomic_load_n(&w1RpmLocalRingWriteOps, __ATOMIC_ACQUIRE);
    };
    auto readToc = []() -> cheeseburger_rpm_local_quiescence::TocObservation {
        cheeseburger_rpm_local_quiescence::TocObservation out = {};
        out.Rc = w1RpmReadToc(out.Words, out.Layout);
        return out;
    };
    auto readDesc = [](const cb_smem::RpmLayout &layout, uint32_t localOps)
        -> cheeseburger_rpm_local_quiescence::DescObservation {
        cheeseburger_rpm_local_quiescence::DescObservation out = {};
        out.Sample = w1RpmReadApDescSample(layout, localOps, out.MapOk);
        return out;
    };
    /*
     * No RX-prefix provider has been proven safe.  CaptureC invokes this
     * callback only between the two real AP-descriptor samples when the first
     * sample derives a non-empty aligned queue.  Returning the default
     * observation performs no MMIO and records unavailable, never an
     * observed empty payload.  A stable zero queue is recorded separately as
     * kCFlagRxDerivedZero without setting PrefixObserved.
     */
    auto readPrefix = [](const cheeseburger_rpm_local_quiescence::
                             PrefixReadRequest &)
        -> cheeseburger_rpm_local_quiescence::PrefixObservation {
        cheeseburger_rpm_local_quiescence::PrefixObservation out = {};
        return out;
    };
    cheeseburger_rpm_local_quiescence_io::capturePreLocal(
        nonce,
        static_cast<uint64_t>(mach_absolute_time()),
        readLocalOps, readToc, readDesc, readPrefix);
}

'''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tree", type=Path, help="isolated UniXNU source tree")
    args = parser.parse_args()
    root = args.tree.resolve()
    target_dir = root / DRIVER
    source = target_dir / SOURCE_NAME
    if not source.is_file():
        raise SystemExit(f"missing isolated Native source: {source}")
    if source.resolve() == (REPO / DRIVER / SOURCE_NAME).resolve():
        raise SystemExit("refusing to patch the main working tree; pass an isolated copy")

    # Copy the tested shared headers from the main source tree.  This is only
    # a source copy; no build output or boot image is produced.
    for name in ("CheeseburgerRpmLocalQuiescenceCore.h",
                 "CheeseburgerRpmLocalQuiescenceXnu.h"):
        src = REPO / DRIVER / name
        dst = target_dir / name
        if not src.is_file():
            raise SystemExit(f"missing source header: {src}")
        if dst.resolve() != src.resolve():
            shutil.copyfile(src, dst)

    text = normalize(source)
    if "w1RpmClq1PreLocalLocked" in text:
        raise SystemExit("tree already contains the R2.122 CLQ1 XNU patch")
    if "gRpmDescLayoutKnown" not in text:
        raise SystemExit("target does not contain the reviewed Native descriptor gate")

    text = rep_once(
        text,
        '#include "CheeseburgerRpmTraceBundleXnu.h"\n',
        '#include "CheeseburgerRpmTraceBundleXnu.h"\n'
        '#include "CheeseburgerRpmLocalQuiescenceXnu.h"\n',
        "CLQ1 include",
    )
    text = rep_once(
        text,
        "static bool gRpmDescPostEbsAttempted = false;\n",
        CLQ1_HELPER + "static bool gRpmDescPostEbsAttempted = false;\n",
        "CLQ1 helper insertion",
    )
    # This insertion is inside the existing successful W1RpmAccessScope and
    # gate==Run branch, before the original cached-layout/descriptor path.
    text = rep_once(
        text,
        "            accessOk = true;\n"
        "            if (!gRpmDescLayoutKnown) {\n",
        "            accessOk = true;\n"
        "            if (descExact && strcmp(phase, \"prelocal\") == 0) {\n"
        "                w1RpmClq1PreLocalLocked(nonce);\n"
        "            }\n"
        "            if (!gRpmDescLayoutKnown) {\n",
        "CLQ1 prelocal call insertion",
    )
    source.write_text(text, encoding="utf-8", newline="\n")
    print("R2122_CLQ1_XNU_PATCH_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
