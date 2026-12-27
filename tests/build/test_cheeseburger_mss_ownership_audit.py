from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_mss_ownership_audit as audit


class CheeseburgerMssOwnershipAuditTests(unittest.TestCase):
    def test_unknown_ownership_is_never_promoted_to_share_permission(self):
        self.assertEqual(audit.classify(True, False), ('unknown', False))
        self.assertEqual(audit.classify(False, True), ('unknown', False))
        self.assertEqual(audit.classify(True, True), ('hlos_only', True))

        report = audit.collect(None, None, None)
        self.assertEqual(report['ownership'], 'unknown')
        self.assertFalse(report['confirmed_hlos_only'])
        self.assertFalse(report['share_reclaim_allowed'])
        self.assertIn('DTB reservation is not ownership', report['blockers'])
        self.assertIn('pmap-valid=0 is not ownership', report['blockers'])

    def test_dtb_and_metadata_evidence_remain_non_ownership_evidence(self):
        dtb = ROOT.parent / 'img/wifi-fpd/pvt1-al-appended.dtb'
        summary = ROOT.parent / 'img/ab-runs/a5-mss-plan-56b62f3b-20261227-210831/on-device-20261227-212736/summary.json'
        a4 = ROOT.parent / 'img/ab-runs/a4-auth-200908-6ddda5c3-20261227-1929/on-device-20261227-195722/com.txt'
        if not summary.is_file():
            self.skipTest('A5 summary is not present')
        report = audit.collect(summary, a4 if a4.is_file() else None,
                               dtb if dtb.is_file() else None)
        kinds = {item['kind'] for item in report['evidence']}
        self.assertIn('a5-load-plan-preflight', kinds)
        self.assertIn('share-reclaim-refusal-gate', kinds)
        self.assertEqual(report['ownership'], 'unknown')
        self.assertFalse(report['share_reclaim_allowed'])

        share = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssLoadCore.h').read_text(encoding='utf-8')
        self.assertIn('(confirmedOwnership != ScmOwnership::HlosOnly)', share)
        self.assertIn('ShareReclaimFlow', share)


if __name__ == '__main__':
    unittest.main()
