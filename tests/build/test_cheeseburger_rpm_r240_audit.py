from pathlib import Path
import copy, importlib.util, json, sys, unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r240_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r240_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)


def _assets():
    return (WORKSPACE / audit.RUN_REL / "cheeseburger-r240-A-rebs.img").is_file()


class RpmR240ModelTests(unittest.TestCase):
    @unittest.skipUnless((WORKSPACE / audit.A_FD_REL).is_file(), "A-main FD is unavailable")
    def test_real_a_entry_words_and_runtime_hash_split(self):
        fd = (WORKSPACE / audit.A_FD_REL).read_bytes()
        inner, mods = audit.extract_inner(fd)
        r = audit.adversarial_real_a_model(inner, mods)
        self.assertEqual(r["npa_entry_bytes"], "fd7bbfa9")
        self.assertEqual(r["npa_entry_word_le"], "0xa9bf7bfd")
        self.assertEqual(r["old_bug_constant"], "0xfd7bbfa9")
        self.assertFalse(r["old_constant_would_match"])
        self.assertEqual(r["glink_entry_word_le"], "0x14000ded")
        self.assertTrue(r["runtime_whole_differs_from_file"])
        self.assertTrue(r["runtime_text_same"])
        self.assertTrue(r["tampered_text_differs"])

    def test_status_and_protocol_constants_are_versioned(self):
        capture = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCapture.h").read_text()
        protocol = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsCaptureProtocol.h").read_text()
        status = (ROOT / "drivers/DarwinBoot/DarwinBootPkg/Driver/RpmEbsStatus.h").read_text()
        self.assertIn("RPM_EBS_GLINK_ENTRY_RVA", capture)
        self.assertIn("RPM_EBS_CAPTURE_PROTOCOL_VERSION     2u", protocol)
        self.assertIn("RPM_EBS_PROTOCOL_STATE_SEALED", protocol)
        self.assertIn("RPM_EBS_STATUS_SIZE       96u", status)
        self.assertIn('"unixnu,rpm-ebs-status-v1"', status)


@unittest.skipUnless(_assets(), "R2.40 diagnostic artifacts are unavailable")
class RpmR240ArtifactTests(unittest.TestCase):
    def test_preflight_checks(self):
        r = audit.audit(WORKSPACE, ROOT)
        self.assertTrue(r["all_checks"], json.dumps({k: v for k, v in r.items() if k in ("boot", "payload", "adt", "fd", "disassembly")}, indent=1))
        self.assertEqual(r["fd"]["modules"], 81)
        self.assertTrue(r["fd"]["same_guid_order"])
        self.assertTrue(r["fd"]["npa_unchanged"] and r["fd"]["glink_unchanged"] and r["fd"]["dalsys_unchanged"])
        self.assertEqual(r["fd"]["dxecore_sha256"], audit.EXPECTED["dxecore"])
        self.assertTrue(r["disassembly"]["npa_correct_compare"])
        self.assertTrue(r["disassembly"]["old_compare_absent"])
        self.assertEqual(r["payload"]["args_bytes_with_nul"], 993)
        self.assertEqual(r["payload"]["debug_log"], {"debug": 1, "sinks": 2, "serial": 1})
        self.assertEqual(r["adt"]["capture_placeholder"]["length"], 4608)
        self.assertEqual(r["adt"]["status_placeholder"]["length"], 96)
        self.assertTrue(r["adt"]["capture_placeholder"]["all_zero"])
        self.assertTrue(r["adt"]["status_placeholder"]["all_zero"])
        self.assertGreaterEqual(r["boot"]["template_margin"], 0)
        self.assertEqual(r["fallback"]["sha256"], audit.EXPECTED["fallback"])


if __name__ == "__main__":
    unittest.main()
