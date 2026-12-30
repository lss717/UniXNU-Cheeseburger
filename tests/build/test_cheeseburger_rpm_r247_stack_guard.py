from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r247_stack_guard_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r247_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


class RpmR247SourceTests(unittest.TestCase):
    def test_production_glue_contains_hob_range_and_closed_lifecycle(self):
        result = audit.audit_source(ROOT)
        self.assertTrue(result["ok"], result)


@unittest.skipUnless(audit.find_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
                     "R2.47/R2.41 FD or host C++ compiler is unavailable")
class RpmR247HostTests(unittest.TestCase):
    def test_actual_r247_glue_host_flow(self):
        with tempfile.TemporaryDirectory(prefix="r247-host-") as td:
            module_dir = Path(td)
            audit.r244.extract_fixture_modules(audit.find_fd(), module_dir)
            result = audit.run_host_cpp(module_dir, ROOT, sanitize=False)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["compiled"], result)
            self.assertTrue(result["ok"], result)
            self.assertIn("PASS: R2.47 production glue HOB range/guard", result["stdout"])


if __name__ == "__main__":
    unittest.main()
