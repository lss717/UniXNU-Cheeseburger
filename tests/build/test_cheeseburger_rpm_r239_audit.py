from pathlib import Path
import importlib.util, json, sys, unittest

ROOT = Path(__file__).resolve().parents[2]
WORKSPACE = ROOT.parent
MODULE = ROOT / "scripts/cheeseburger_rpm_r239_audit.py"
SPEC = importlib.util.spec_from_file_location("rpm_r239_audit", MODULE)
audit = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = audit
SPEC.loader.exec_module(audit)

def _assets():
    return (WORKSPACE / audit.RUN_REL / "cheeseburger-r239-A-rebs.img").is_file()

@unittest.skipUnless(_assets(), "R2.39 diagnostic artifacts are unavailable")
class RpmR239AuditTests(unittest.TestCase):
    def test_preflight_checks(self):
        r = audit.audit(WORKSPACE, ROOT)
        self.assertTrue(r["all_checks"], json.dumps({k: v for k, v in r.items() if k in ("boot", "payload", "adt", "fd")}, indent=1))
        self.assertEqual(r["fd"]["modules"], 81)
        self.assertTrue(r["fd"]["same_guid_order"])
        self.assertTrue(r["fd"]["npa_unchanged"] and r["fd"]["glink_unchanged"])
        self.assertEqual(r["fd"]["dxecore_sha256"], audit.EXPECTED["dxecore"])
        self.assertTrue(r["dxecore_signatures"]["protocol_guid"])
        self.assertTrue(r["payload"]["has_cb_rebs"] and r["payload"]["has_cufsroot"] and r["payload"]["has_offline_scaler"])
        self.assertEqual(r["adt"]["placeholder"]["length"], 4608)
        self.assertTrue(r["adt"]["placeholder"]["all_zero"])
        self.assertEqual(r["adt"]["unixnu_log"], {"debug": 1, "sinks": 2, "serial": 1})
        self.assertEqual(r["fallback"]["sha256"], audit.EXPECTED["fallback"])

if __name__ == "__main__":
    unittest.main()
