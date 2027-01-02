from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r252_diag_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r252_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


class RpmR252SourceTests(unittest.TestCase):
    def test_diagnostic_source_contract(self):
        result = audit.audit_source(ROOT)
        self.assertTrue(result["ok"], {k: v for k, v in result["checks"].items() if not v})


@unittest.skipUnless(audit.find_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
                     "R2.48/R2.52 FD or host C++ compiler is unavailable")
class RpmR252HostTests(unittest.TestCase):
    def _modules(self, tmp: Path) -> Path:
        modules = tmp / "modules"
        modules.mkdir()
        fd = audit.find_fd()
        self.assertIsNotNone(fd)
        audit.r244.extract_fixture_modules(fd, modules)
        return modules

    def test_production_r252_diag_suite(self):
        with tempfile.TemporaryDirectory(prefix="r252-host-") as td:
            modules = self._modules(Path(td))
            result = audit.run_host_suite(modules, sanitize=False)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["ok"], result)

    def test_production_r252_diag_suite_asan_ubsan(self):
        with tempfile.TemporaryDirectory(prefix="r252-host-asan-") as td:
            modules = self._modules(Path(td))
            result = audit.run_host_suite(modules, sanitize=True)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["ok"], result)

    def test_reader_pipeline_emits_optional_diagnostics(self):
        with tempfile.TemporaryDirectory(prefix="r252-reader-") as td:
            tmp = Path(td)
            modules = self._modules(tmp)
            result = audit.run_reader_pipeline_suite(modules, tmp / "pipeline.txt", False)
            self.assertTrue(result.get("ok"), result)


if __name__ == "__main__":
    unittest.main()
