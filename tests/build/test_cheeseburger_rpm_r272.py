from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import cheeseburger_rpm_r244_fvpath_audit as r244  # noqa: E402


def find_compiler() -> list[str] | None:
    if shutil.which("xcrun"):
        return ["xcrun", "clang++"]
    for name in ("clang++", "g++", "c++"):
        found = shutil.which(name)
        if found:
            return [found]
    zig_name = "zig.exe" if os.name == "nt" else "zig"
    local_zig = ROOT.parent / "img" / "wifi-w0-deps" / "ziglang" / zig_name
    if local_zig.is_file():
        return [str(local_zig), "c++"]
    found_zig = shutil.which("zig")
    if found_zig:
        return [found_zig, "c++"]
    return None


def run_cpp(compiler: list[str], source: Path, includes: list[Path],
            module_dir: Path | None = None, *, sanitize: bool = False,
            extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="r272-host-") as td:
        exe = Path(td) / "host-test"
        cmd = [*compiler, "-std=c++17", "-Wall", "-Wextra", "-Werror"]
        if sanitize:
            cmd += ["-O1", "-g", "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer"]
        if extra:
            cmd += extra
        for inc in includes:
            cmd += ["-I", str(inc)]
        cmd += [str(source), "-o", str(exe)]
        cp = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                            timeout=120)
        if cp.returncode != 0:
            return cp
        run_cmd = [str(exe)]
        if module_dir is not None:
            run_cmd.append(str(module_dir))
        return subprocess.run(run_cmd, cwd=ROOT, capture_output=True,
                              text=True, timeout=120)


class R272SourceTests(unittest.TestCase):
    def test_isolated_glue_has_real_early_bind_freeze_and_wrapper_boundaries(self):
        glue = (ROOT / "tools/rpm-trace-probe/uefi-r272/rpm_ebs_dxe_glue.h").read_text(encoding="utf-8")
        patch = (ROOT / "tools/rpm-trace-probe/uefi-r272/patch_dxecore.py").read_text(encoding="utf-8")
        history = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkPreEbsHistory.h").read_text(encoding="utf-8")
        record = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmGlinkHandoffRecord.h").read_text(encoding="utf-8")

        self.assertIn("RpmGlinkPreEbsHistoryInitBoot (&mRpmEbsGlinkPreHistory, mRpmEbsBootNonce);", glue)
        self.assertIn('''#include "RpmGlinkPreEbsHistory.h"''', glue)
        self.assertIn("RpmGlinkPreEbsHistoryBindAndArm (", glue)
        self.assertIn("RpmGlinkPreEbsHistoryInvalidateBinding (", glue)
        self.assertIn("RpmEbsR272GlinkEnterProbe (Callback);", glue)
        self.assertIn("RpmGlinkPreEbsHistoryFreeze (&mRpmEbsGlinkPreHistory, &Identity, Tick);", glue)
        self.assertIn("RpmGlinkPreEbsHistoryImportEnterEx (", glue)
        self.assertIn("RPM_GLINK_PRE_EBS_ORIGIN_DXE_WRAPPER", glue)
        self.assertIn("RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER", glue)
        self.assertIn("mRpmEbsGlinkHistoryImportCalls != 0u", glue)
        self.assertNotIn("RpmGlinkPreEbsHistoryMarkProducerConnected", glue)
        self.assertNotIn("RpmGlinkPreEbsHistoryRecordOpen", glue)
        self.assertNotIn("RpmGlinkPreEbsHistoryRecordClose", glue)

        early = glue.index("RpmEbsR239EarlyInit (")
        bind = glue.index("RpmGlinkPreEbsHistoryBindAndArm (")
        begin = glue.index("RpmEbsR239BeginEbs (")
        glink = glue.index("Callback == (mRpmEbsImages[2].ImageBase + RPM_EBS_GLINK_ENTRY_RVA)")
        freeze_call = glue.index("RpmEbsR272GlinkEnterProbe (Callback);", glink)
        invoke = glue.index("NotifyFunction (Event, NotifyContext);", freeze_call)
        self.assertLess(early, bind)
        self.assertLess(bind, begin)
        self.assertLess(freeze_call, invoke)
        begin_body = glue[begin:glue.index("RpmEbsR253WriteHeaderDiagnostics", begin)]
        self.assertNotIn("RpmGlinkPreEbsHistoryFreeze", begin_body)

        self.assertIn("RpmGlinkPreEbsHistory.h", patch)
        self.assertIn("RpmGlinkHandoffRecord.h", patch)
        self.assertIn("R272_DXE_PATCH_OK", patch)
        self.assertNotIn("GlinkDxe.efi", patch)
        self.assertNotIn("grub", patch.lower())

        self.assertIn("RPM_GLINK_PRE_EBS_PRODUCER_HOST_TEST", history)
        self.assertIn("RpmGlinkPreEbsHistoryMarkProducerConnected", history)
        self.assertIn("History->CoverageComplete = 0u;", history)
        self.assertIn("RPM_GLINK_HANDOFF_FLAG_DXE_WRAPPER_ENTER", record)
        self.assertIn("RPM_GLINK_HANDOFF_BLOCK_WRAPPER_ENTER_ONLY", record)


@unittest.skipUnless(r244.default_fd() is not None and find_compiler() is not None,
                     "R2.72 pinned FD or host C++ compiler unavailable")
class R272HostCompileTests(unittest.TestCase):
    def test_host_history_and_actual_glue_integration(self):
        compiler = find_compiler()
        assert compiler is not None
        fd = r244.default_fd()
        assert fd is not None
        with tempfile.TemporaryDirectory(prefix="r272-modules-") as td:
            module_dir = Path(td)
            r244.extract_fixture_modules(fd, module_dir)
            drivers = ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver"
            stubs = ROOT / "tests/macos/r244_stubs"
            glue_dir = ROOT / "tools/rpm-trace-probe/uefi-r272"

            cp = run_cpp(compiler, ROOT / "tests/macos/cheeseburger_rpm_glink_pre_ebs_history.cpp",
                         [drivers])
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertIn("PASS: R2.71/R2.72 pre-EBS history model", cp.stdout)

            cp = run_cpp(compiler, ROOT / "tests/macos/cheeseburger_rpm_r272_pre_ebs_integration.cpp",
                         [stubs, glue_dir, drivers], module_dir,
                         extra=["-Wno-null-arithmetic", "-Wno-unused-function"])
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertIn("PASS: R2.72 isolated DxeCore pre-EBS wiring", cp.stdout)


if __name__ == "__main__":
    unittest.main()
