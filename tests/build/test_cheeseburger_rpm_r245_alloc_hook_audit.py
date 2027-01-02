from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r245_alloc_hook_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r245_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _fd():
    return audit.find_fd()


@unittest.skipUnless(_fd() is not None, "pinned R2.41 FD is unavailable")
class RpmR245CompiledPeTests(unittest.TestCase):
    def test_actual_r241_dxe_alloc_and_free_hook_code_words(self):
        result = audit.audit_compiled_pe(_fd())
        self.assertTrue(result["ok"], result.get("reason", result))
        self.assertEqual(result["fd_sha256"], audit.R241_FD_SHA)
        self.assertEqual(result["modules"]["DxeCore"]["sha256"], audit.R241_DXECORE_SHA)
        self.assertEqual(result["modules"]["DALSys"]["sha256"], audit.DALSYS_SHA)
        self.assertEqual(result["modules"]["NpaDxe"]["sha256"], audit.NPA_SHA)
        self.assertTrue(all(c["ok"] for c in result["word_checks"]))
        self.assertTrue(all(c["ok"] for c in result["branch_checks"]))
        self.assertEqual(len(result["word_checks"]), 57)
        self.assertEqual(len(result["branch_checks"]), 7)


@unittest.skipUnless(_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
                     "host C++ compiler is unavailable")
class RpmR245HostCppTests(unittest.TestCase):
    def test_actual_alloc_and_free_hook_with_simulated_frames(self):
        with tempfile.TemporaryDirectory(prefix="r245-host-") as td:
            module_dir = Path(td)
            audit.r244.extract_fixture_modules(_fd(), module_dir)
            result = audit.run_host_cpp(module_dir, ROOT)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["compiled"], result)
            self.assertTrue(result["ok"], result)
            self.assertIn("PASS: R2.45 actual AllocHook/FreeHook", result["stdout"])


if __name__ == "__main__":
    unittest.main()
