from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r253_diag_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r253_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


class RpmR253SourceTests(unittest.TestCase):
    def test_r253_source_contract(self):
        result = audit.audit_source(ROOT)
        self.assertTrue(result["ok"], {
            key: value for key, value in result["checks"].items() if not value
        })

    def test_default_capacity_and_isolated_override_are_separate(self):
        tracker = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmAllocTracker.h").read_text(
            encoding="utf-8")
        glue = (ROOT / "tools/rpm-trace-probe/uefi-r253/rpm_ebs_dxe_glue.h").read_text(
            encoding="utf-8")
        self.assertIn("#define RPM_ALLOC_TRACKER_CAPACITY            128u", tracker)
        self.assertIn("#define RPM_ALLOC_TRACKER_CAPACITY 512u", glue)
        self.assertLess(glue.index("#define RPM_ALLOC_TRACKER_CAPACITY 512u"),
                        glue.index('#include "Hand/Handle.h"'))


@unittest.skipUnless(
    audit.find_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
    "R2.48/R2.53 FD or host C++ compiler is unavailable",
)
class RpmR253HostTests(unittest.TestCase):
    def _modules(self, tmp: Path) -> Path:
        modules = tmp / "modules"
        modules.mkdir()
        fd = audit.find_fd()
        self.assertIsNotNone(fd)
        audit.r244.extract_fixture_modules(fd, modules)
        return modules

    def test_production_r253_diagnostic_suite(self):
        with tempfile.TemporaryDirectory(prefix="r253-host-") as td:
            modules = self._modules(Path(td))
            result = audit.run_host_suite(modules, sanitize=False)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["ok"], result)

    def test_production_r253_diagnostic_suite_asan_ubsan(self):
        with tempfile.TemporaryDirectory(prefix="r253-host-asan-") as td:
            modules = self._modules(Path(td))
            result = audit.run_host_suite(modules, sanitize=True)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["ok"], result)

    def test_r253_glue_to_reader_to_python_validator(self):
        with tempfile.TemporaryDirectory(prefix="r253-reader-") as td:
            tmp = Path(td)
            modules = self._modules(tmp)
            result = audit.run_reader_pipeline_suite(modules, tmp / "pipeline.txt", False)
            self.assertTrue(result.get("ok"), result)


if __name__ == "__main__":
    unittest.main()
