from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/cheeseburger_rpm_r246_stack_range_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r246_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _fd():
    return audit.find_fd()


class RpmR246PureTests(unittest.TestCase):
    def test_primary_stack_range_from_exact_mp_hob_and_rejects_other_geometry(self):
        good = audit.derive_primary_stack_range(0x16FFE9000, 0x17000, True)
        self.assertTrue(good["valid"], good)
        self.assertEqual(good["primary_base"], 0x16FFF0000)
        self.assertEqual(good["primary_size"], 0x10000)
        self.assertEqual(good["primary_end"], 0x170000000)

        self.assertFalse(audit.derive_primary_stack_range(0x16FFE9000, 0x17000, False)["valid"])
        self.assertFalse(audit.derive_primary_stack_range(0x16FFE9000, 0x10000, True)["valid"])
        self.assertFalse(audit.derive_primary_stack_range(0x16FFE9000, 0x18000, True)["valid"])
        self.assertFalse(audit.derive_primary_stack_range(0x16FFE9001, 0x17000, True)["valid"])
        self.assertFalse(audit.derive_primary_stack_range((1 << 64) - 0x1000, 0x17000, True)["valid"])

    def test_range_contains_avoids_u64_overflow(self):
        max_u64 = (1 << 64) - 1
        base = max_u64 - 0xFFF
        self.assertTrue(audit._range_contains(base, 0x1000, max_u64 - 7, 8))
        self.assertFalse(audit._range_contains(base, 0x1000, max_u64 - 6, 8))
        self.assertFalse(audit._range_contains(base, 0x1000, max_u64 - 3, 8))
        self.assertFalse(audit._range_contains(0x1000, 0x100, 0x1000, 0x101))
        self.assertEqual(audit._safe_add(max_u64 - 7, 8), None)

    def test_autogen_parser_reads_fixed_pcd_values(self):
        text = "\n".join([
            "#define _PCD_VALUE_PcdCoreCount  8U",
            "#define _PCD_VALUE_PcdCPUCorePrimaryStackSize  0x10000U",
            "#define _PCD_VALUE_PcdFdBaseAddress  0xd0000000ULL",
            "#define _PCD_VALUE_PcdCpuStackGuard  0U",
        ])
        values = audit._parse_autogen_values(text)
        self.assertEqual(values["PcdCoreCount"], 8)
        self.assertEqual(values["PcdCPUCorePrimaryStackSize"], 0x10000)
        self.assertEqual(values["PcdFdBaseAddress"], 0xD0000000)
        self.assertEqual(values["PcdCpuStackGuard"], 0)

    def test_actual_r241_glue_source_is_unprotected_and_requires_repack(self):
        result = audit.audit_glue_source(ROOT / "tools/rpm-trace-probe/uefi-r241/rpm_ebs_dxe_glue.h")
        self.assertTrue(result["uses_2mib_local_anchor_only"])
        self.assertFalse(result["has_hob_stack_range_source"])
        self.assertFalse(result["alloc_hook_checks_closed_or_sealed"])
        self.assertFalse(result["free_hook_checks_closed_or_sealed"])
        self.assertTrue(result["finish_early_returns_when_inactive"])
        self.assertTrue(result["r241_requires_repack_for_stack_range_guard"])
        self.assertTrue(result["r241_requires_repack_for_closure"])


@unittest.skipUnless(_fd() is not None, "pinned R2.41 FD is unavailable")
class RpmR246CompiledTests(unittest.TestCase):
    def test_actual_r241_fd_compiled_pe_pin(self):
        report = audit.build_report(_fd(), audit.find_edk2_root(), Path(tempfile.gettempdir()),
                                    run_cpp=False, sanitize=False)
        self.assertTrue(report["compiled_pe"]["ok"], report["compiled_pe"])
        self.assertEqual(report["compiled_pe"]["fd_sha256"], audit.R241_FD_SHA)
        self.assertTrue(report["production_glue"]["r241_requires_repack_for_stack_range_guard"])
        self.assertTrue(report["production_glue"]["r241_requires_repack_for_closure"])


@unittest.skipUnless(audit.find_edk2_root() is not None, "fixed R2.41 edk2 build tree is unavailable")
class RpmR246Edk2BuildTests(unittest.TestCase):
    def test_actual_prepi_and_dxecore_build_evidence(self):
        root = audit.find_edk2_root()
        self.assertIsNotNone(root)
        result = audit.audit_edk2_tree(root)
        self.assertTrue(result["available"], result)
        self.assertTrue(result["all_required_pcds_ok"], result["pcd_checks"])
        self.assertTrue(result["all_source_checks_ok"], result["source_checks"])
        self.assertTrue(result["artifacts"]["dxecore_efi_matches_r241"])
        self.assertEqual(result["expected_stack_geometry_from_pcd"]["expected_hob_base"], 0x16FFE9000)
        self.assertEqual(result["expected_stack_geometry_from_pcd"]["expected_primary_range"]["primary_base"], 0x16FFF0000)
        if result["disassembly"]["available"]:
            for key in ("entry_primary_0x10000_secondary_0x7000",
                        "prepi_mp_length_csel_0x7000",
                        "earlyinit_stores_sp_plus_8_local",
                        "allochook_uses_2mib_anchor_window"):
                self.assertTrue(result["disassembly"][key], result["disassembly"])


@unittest.skipUnless(_fd() is not None and (shutil.which("xcrun") or shutil.which("clang++")),
                     "host C++ compiler is unavailable")
class RpmR246HostCppTests(unittest.TestCase):
    def test_range_guard_model_and_r241_gap_reproduction(self):
        with tempfile.TemporaryDirectory(prefix="r246-host-") as td:
            module_dir = Path(td)
            audit.r244.extract_fixture_modules(_fd(), module_dir)
            result = audit.run_host_cpp(module_dir, ROOT, sanitize=False)
            self.assertTrue(result["attempted"])
            self.assertTrue(result["compiled"], result)
            self.assertTrue(result["ok"], result)
            self.assertIn("PASS: R2.46 HOB primary range model", result["stdout"])
            self.assertIn("R2.41 production sealed-hook gap reproduced", result["stdout"])


if __name__ == "__main__":
    unittest.main()

