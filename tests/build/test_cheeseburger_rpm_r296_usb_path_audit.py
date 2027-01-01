from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
SCRIPT = ROOT / "scripts/cheeseburger_rpm_r296_usb_path_audit.py"
SPEC = importlib.util.spec_from_file_location("r296_usb_path", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class R296UsbPathAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = [MOD.DEFAULT_A_FD, MOD.DEFAULT_R292, MOD.DEFAULT_ARCHIVE,
                 MOD.DEFAULT_R264]
        if not all(path.exists() for path in paths):
            raise unittest.SkipTest("local R2.96 evidence archive is unavailable")
        cls.report = MOD.build_report(*paths)

    def test_residual_start_slot_is_not_upgraded_to_live_event(self):
        rec = self.report["r295b_same_boot_record"]
        self.assertTrue(rec["callback_complete"])
        self.assertTrue(rec["slots_cleared_bits"][0])
        self.assertTrue(rec["slots_cleared_bits"][1])
        self.assertTrue(rec["slots_cleared_bits"][3])
        self.assertFalse(rec["slots_cleared_bits"][2])
        self.assertEqual(rec["start_slot_before"], rec["start_slot_after"])
        self.assertEqual(self.report["decisions"]["start_slot_nonzero_is_live_event"], "unknown")
        self.assertFalse(self.report["decisions"]["r3_or_production_authorized"])

    def test_start_guid_is_static_only_and_cross_boot_is_rejected(self):
        scan = self.report["a_main_identity_scan"]
        self.assertEqual(scan["ffs_module_count"], 81)
        self.assertTrue(scan["only_usbconfig_has_full_guid"])
        self.assertFalse(self.report["cross_boot_check"]["same_boot"])
        self.assertEqual(self.report["decisions"]["ap_fifo_unique_writer"], "unknown")
        self.assertEqual(self.report["decisions"]["npa_pending_or_waiter_after_ebs_for_r295b"], "unknown")


if __name__ == "__main__":
    unittest.main()