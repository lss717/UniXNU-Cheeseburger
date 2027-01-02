from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r244_fvpath_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r244_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _fd() -> Path | None:
    return audit.default_fd()


def _edk2() -> Path | None:
    return audit.default_edk2()


@unittest.skipUnless(_fd() is not None, "pinned A-main FD is unavailable")
class RpmR244FdTests(unittest.TestCase):
    def test_real_a_fd_target_and_non_target_identities(self):
        fd = audit.audit_fd(_fd())
        self.assertTrue(fd["fd_matches_pinned_a"])
        self.assertEqual(fd["fd_sha256"], audit.PINNED_A_FD_SHA)
        self.assertTrue(fd["target_checks_ok"])
        for name, spec in audit.TARGETS.items():
            t = fd["targets"][name]
            self.assertTrue(t["found"])
            self.assertEqual(t["guid_hex"], spec["guid_hex"])
            self.assertEqual(t["ffs_section_type_hex"], "0x10")
            self.assertEqual(t["pe"]["raw_bytes"], spec["expected_size"])
            self.assertEqual(t["pe"]["size_of_image"], spec["expected_size"])
            self.assertEqual(t["pe"]["raw_sha256"], spec["expected_sha256"])
            self.assertTrue(t["pe"]["sizes_match"])
            self.assertTrue(t["pe"]["text"]["raw_offset"] == t["pe"]["text"]["virtual_address"])
        self.assertEqual(len(fd["same_size_non_targets"]), 5)
        for name, n in fd["same_size_non_targets"].items():
            self.assertTrue(n["found"], name)
            self.assertTrue(n["c000_size"], name)
            self.assertNotIn(n["guid_hex"], {s["guid_hex"] for s in audit.TARGETS.values()})


@unittest.skipUnless(_edk2() is not None, "pinned EDK2 source checkout is unavailable")
class RpmR244SourceTests(unittest.TestCase):
    def test_actual_dxe_source_chain_and_hook_window(self):
        source = audit.audit_edk2_source(_edk2())
        self.assertTrue(source["available"])
        self.assertEqual(source["git_head"], audit.EDK2_COMMIT)
        for rel in audit.UPSTREAM_FILE_HASHES:
            self.assertTrue(source["files"][rel]["upstream_matches_pinned"], rel)
        self.assertTrue(source["checks"]["dispatcher_calls_loadimage_with_fv_file_path"])
        self.assertTrue(source["checks"]["dispatcher_builds_fv_file_device_path"])
        self.assertTrue(source["checks"]["efi_fv_node_builder_sets_guid"])
        self.assertTrue(source["checks"]["get_file_buffer_reads_full_fv_pe_section"])
        self.assertTrue(source["checks"]["load_image_common_keeps_original_file_path"])
        self.assertTrue(source["checks"]["load_image_common_sets_fhand_source_and_size"])
        self.assertTrue(source["checks"]["load_image_common_uses_image_context_size"])
        self.assertTrue(source["checks"]["hook_after_protect_and_before_done"])
        self.assertTrue(source["checks"]["hook_receives_source_size_image_size_and_path"])
        self.assertTrue(source["checks"]["hook_before_source_and_path_free"])
        self.assertTrue(source["checks"]["source_only_freed_when_fhand_owns_buffer"])
        self.assertTrue(source["checks"]["core_load_image_forwards_source_arguments"])
        self.assertTrue(source["checks"]["dxe_main_exports_core_load_image"])
        self.assertTrue(source["checks_ok"], source["checks"])


@unittest.skipUnless(_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
                     "host C++ compiler is unavailable")
class RpmR244HostCppTests(unittest.TestCase):
    def test_actual_glue_device_path_and_pe_record_fixture(self):
        with tempfile.TemporaryDirectory(prefix="r244-host-") as td:
            module_dir = Path(td)
            audit.extract_fixture_modules(_fd(), module_dir)
            result = audit.run_host_cpp(module_dir, ROOT)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["compiled"], result)
            self.assertTrue(result["ok"], result)
            self.assertIn("PASS: R2.44 actual DxeCore glue", result["stdout"])


if __name__ == "__main__":
    unittest.main()
