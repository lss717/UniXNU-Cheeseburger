from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r2110_package_audit.py"
SPEC = importlib.util.spec_from_file_location("r2110_package_audit", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

RUN = next((path for path in (
    WORKSPACE / "img/ab-runs/r2110-return-w0-20270102",
    Path("/Users/lss/ios16/r2110-return-w0x-20270102"),
    Path("/Users/lss/ios16/r2110-return-w0-20270102"),
) if path.is_dir()), WORKSPACE / "img/ab-runs/r2110-return-w0-20270102")


class R2110PackageAuditTests(unittest.TestCase):
    def test_required_tokens_and_forbidden_experiments(self):
        good = [
            "cb-usbdiag=1", "cb-rebs=1", "cb-rpm-bundle=1",
            "cufsroot=1", "offline-scaler-cpu=1",
        ]
        checks = MOD.token_checks(good)
        self.assertTrue(checks["cb_usbdiag_once"])
        self.assertTrue(checks["cb_rebs_once"])
        self.assertTrue(checks["cb_rpm_bundle_once"])
        self.assertTrue(checks["cufsroot_once"])
        self.assertTrue(checks["offline_scaler_once"])
        self.assertTrue(checks["no_forbidden_experiment_args"])
        self.assertFalse(MOD.token_checks(good[:-1])["offline_scaler_once"])
        self.assertFalse(MOD.token_checks(good + ["cufsroot=1"])["cufsroot_once"])
        for token in ("cb-dbgcal=1", "w1=0", "cb-rpm-desc=1",
                      "cb-gpu-a2b30=1", "cb-bt-b3=1", "cb-tp=1"):
            bad = MOD.token_checks(good + [token])
            self.assertFalse(bad["no_forbidden_experiment_args"], token)
            self.assertIn(token, bad["forbidden_args"])

    def test_wrapper_machine_words_and_invoke_call_count(self):
        lines = [
            "8bb0: a9be7bfd stp x29, x30, [sp, #-0x20]!",
            "8bb4: f9000bf3 str x19, [sp, #0x10]",
            "8bb8: 910003fd mov x29, sp",
            "8bbc: aa0303f3 mov x19, x3",
            "8bc0: aa0003f0 mov x16, x0",
            "8bc4: aa0103e0 mov x0, x1",
            "8bc8: aa0203e1 mov x1, x2",
            "8bcc: d63f0200 blr x16",
            "8bd0: b9000260 str w0, [x19]",
            "8bd4: 52800028 mov w8, #0x1",
            "8bd8: b9000668 str w8, [x19, #0x4]",
            "8bdc: f9400bf3 ldr x19, [sp, #0x10]",
            "8be0: a8c27bfd ldp x29, x30, [sp], #0x20",
            "8be4: d65f03c0 ret",
        ]
        checks = MOD.wrapper_disasm_checks("\n".join(lines))
        self.assertTrue(all(checks.values()), checks)
        self.assertFalse(MOD.wrapper_disasm_checks(
            "\n".join(lines[:8] + [lines[9], lines[8]] + lines[10:]))[
                "wrapper_store_w0_first_after_blr"])
        invoke = MOD.invoke_disasm_checks(
            "9524: 97fffda3 bl 0x8bb0\n96a8: 94000585 bl 0xacc0\n")
        self.assertTrue(invoke["single_wrapper_call"])
        self.assertTrue(invoke["single_append_call"])
        self.assertFalse(MOD.invoke_disasm_checks(
            "9524: 97fffda3 bl 0x8bb0\n9528: 97fffdfe bl 0x8bb0")[
                "single_wrapper_call"])

    def test_append_disassembly_contract(self):
        text = (
            "ad38: 290c17e5 stp w5, w5, [sp, #0x60]\n"
            "ad40: f2aae60a movk x10, #0x5730, lsl #16\n"
            "ad44: f2eae60a movk x10, #0x5730, lsl #48\n"
            "ad64: 528020c2 mov w2, #0x106\n"
            "ad68: 52a20003 mov w3, #0x10000000\n"
            "ad3c: b200c3ea mov x10, #0x101010101010101\n"
        )
        self.assertTrue(all(MOD.append_disasm_checks(text).values()))

    @unittest.skipUnless(RUN.is_dir() and shutil.which("mcopy"),
                         "R2.110 archive or mtools is unavailable")
    def test_actual_r2110_archive_audit(self):
        result = MOD.audit(RUN, fallback=MOD.find_fallback(RUN))
        self.assertEqual(result["status"],
                         "offline_package_verified_pending_single_ram_boot",
                         [key for key, value in result["checks"].items() if not value])
        self.assertEqual(result["image"]["sha256"], MOD.EXPECTED_IMAGE_SHA256)


if __name__ == "__main__":
    unittest.main()
