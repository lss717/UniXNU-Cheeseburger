from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r248_npa_token_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r248_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


class RpmR248SourceTests(unittest.TestCase):
    def test_shared_npa_token_source_contract(self):
        result = audit.audit_source(ROOT)
        self.assertTrue(result["ok"], {k: v for k, v in result["checks"].items() if not v})


@unittest.skipUnless(audit.find_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
                     "R2.48/R2.47 FD or host C++ compiler is unavailable")
class RpmR248HostTests(unittest.TestCase):
    def _run(self, sanitize: bool) -> None:
        with tempfile.TemporaryDirectory(prefix="r248-host-") as td:
            module_dir = Path(td)
            fd = audit.find_fd()
            self.assertIsNotNone(fd)
            audit.r244.extract_fixture_modules(fd, module_dir)
            result = audit.run_host_suite(module_dir, sanitize=sanitize)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["ok"], result)

    def test_production_r248_shared_token_suite(self):
        self._run(False)

    def test_production_r248_shared_token_suite_asan_ubsan(self):
        self._run(True)


if __name__ == "__main__":
    unittest.main()
