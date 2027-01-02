from pathlib import Path
import importlib.util
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
SCRIPT = ROOT / 'scripts/cheeseburger_rpm_r295_package_audit.py'
SPEC = importlib.util.spec_from_file_location('r295_package_audit', SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
class R295PackageAuditTests(unittest.TestCase):
    def test_good_tokens(self):
        c = MOD.token_checks(['cb-usbdiag=1', 'cufsroot=1', 'offline-scaler-cpu=1', 'gpu-addon=1'])
        self.assertTrue(c['cb_usbdiag_once'])
        self.assertTrue(c['cufsroot_once'])
        self.assertTrue(c['offline_scaler_once'])
        self.assertTrue(c['no_forbidden_experiment_args'])
        self.assertTrue(all(isinstance(v, bool) for k, v in c.items() if k != 'forbidden_args'))

    def test_missing_and_duplicate_diagnostic_tokens_fail(self):
        c = MOD.token_checks(['cufsroot=1', 'cufsroot=1', 'offline-scaler-cpu=1'])
        self.assertFalse(c['cb_usbdiag_once'])
        self.assertFalse(c['cufsroot_once'])
        self.assertTrue(c['offline_scaler_once'])

    def test_other_experiment_switches_are_forbidden(self):
        for token in ('cb-rebs=1', 'cb-dbgcal=1', 'w1=0', 'cb-gpu-a2b30=1',
                      'cb-rpm-toc=1', 'cb-tp=1'):
            c = MOD.token_checks(['cb-usbdiag=1', 'cufsroot=1',
                                  'offline-scaler-cpu=1', token])
            self.assertFalse(c['no_forbidden_experiment_args'], token)
            self.assertIn(token, c['forbidden_args'])


if __name__ == '__main__':
    unittest.main()
