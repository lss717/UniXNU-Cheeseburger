from pathlib import Path
import importlib.util, json, sys, unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r241_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r241_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _a_fd(): return (WORKSPACE / audit.A_FD_REL).is_file()
def _assets(): return (WORKSPACE / audit.RUN_REL / "cheeseburger-r241-A-rebs.img").is_file()


@unittest.skipUnless(_a_fd(), "A-main FD is unavailable")
class RpmR241ReplayTests(unittest.TestCase):
    def test_actual_six_c000_modules_and_apriori_order(self):
        fd = (WORKSPACE / audit.A_FD_REL).read_bytes()
        r = audit.replay_actual_fd(fd)
        self.assertEqual(r["apriori_subset_order"], ["PartitionDxe", "GlinkDxe", "SPI", "UsbKbDxe"])
        before = r["orders"]["apriori_subset"]["before_r241"]
        after = r["orders"]["apriori_subset"]["r241_guid_filter"]
        self.assertFalse(before["slot_valid"])
        self.assertEqual(before["first_failure"], 20)
        self.assertEqual(before["final_failure"], 6)
        self.assertTrue(after["slot_valid"])
        self.assertEqual(after["first_failure"], 0)
        self.assertEqual(after["final_failure"], 0)

    def test_all_permutations_and_replace_unload_fail_closed(self):
        fd = (WORKSPACE / audit.A_FD_REL).read_bytes()
        r = audit.replay_actual_fd(fd)
        p = r["permutations_all_six"]
        self.assertEqual(p["total"], 720)
        self.assertGreater(p["before_r241_glink_cleared"], 0)
        self.assertGreater(p["before_r241_fail20"], 0)
        self.assertEqual(p["r241_glink_valid"], 720)
        self.assertEqual(p["r241_fail20"], 0)
        rep = r["replacement_tamper"]
        self.assertEqual(rep["spi_pe_under_glink_guid"]["first_failure"], 20)
        self.assertEqual(rep["glink_pe_tampered"]["first_failure"], 20)
        self.assertFalse(rep["glink_pe_tampered"]["slot_valid"])
        self.assertEqual(rep["glink_body_under_spi_guid"]["first_failure"], 6)
        unload = r["unload_reload"]
        self.assertFalse(unload["stale_old_handle_after_unload"])
        self.assertFalse(unload["old_record_after_new_load"])
        self.assertTrue(unload["new_handle_and_serial_valid"])


@unittest.skipUnless(_assets(), "R2.41 artifacts are unavailable")
class RpmR241ArtifactTests(unittest.TestCase):
    def test_r240_reboot_evidence_and_final_preflight(self):
        r = audit.audit(WORKSPACE, ROOT)
        self.assertTrue(r["all_checks"], json.dumps({k: v for k, v in r.items() if k in ("prior_r240_reboot_evidence", "source", "fd", "boot", "payload", "adt", "disassembly")}, indent=1))
        prior = r["prior_r240_reboot_evidence"]
        self.assertTrue(prior["fd_matches_r240"])
        self.assertTrue(prior["matches_expected_r240_failure_evidence"])
        self.assertEqual(prior["parsed"]["status"]["fail"], 20)
        self.assertEqual(prior["parsed"]["status"]["dfail"], 22)
        self.assertEqual(r["fd"]["dxecore_sha256"], audit.R241_DXE_SHA)
        self.assertTrue(r["fd"]["glink_spi_usbkb_same_as_a"])
        self.assertEqual(r["payload"]["args_bytes_with_nul"], 993)
        self.assertEqual(r["adt"]["capture_placeholder"]["length"], 4608)
        self.assertEqual(r["adt"]["status_placeholder"]["length"], 96)
        self.assertTrue(r["adt"]["capture_placeholder"]["all_zero"])
        self.assertTrue(r["adt"]["status_placeholder"]["all_zero"])


if __name__ == "__main__":
    unittest.main()
