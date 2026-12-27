from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_mss_ownership_audit as audit


def valid_evidence():
    return {
        'boot_mode': 'cold_boot',
        'sources': ['scm_query'],
        'covered_components': ['modem', 'mba', 'mdt'],
        'owners': {'modem': 'hlos_only', 'mba': 'mss_only', 'mdt': 'hlos_only'},
        'conflicts': [],
        'boot_session_id': 0x16149951,
        'observed_tick': 950,
        'max_age_ticks': 100,
    }


class CheeseburgerMssOwnershipAuditTests(unittest.TestCase):
    def test_classification_is_derived_from_explicit_evidence(self):
        good = audit.classify_evidence(
            valid_evidence(), required_components=audit.COMPONENTS,
            expected_owners=audit.BASELINE_OWNERS,
            expected_boot_session_id=0x16149951, now_tick=1000)
        self.assertEqual(good['ownership'], 'hlos_only')
        self.assertTrue(good['confirmed_hlos_only'])
        self.assertTrue(good['load_flow_ready'])

        evidence = valid_evidence(); evidence['sources'] = []
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'missing-source')

        evidence = valid_evidence(); evidence['sources'] = ['vendor_trace']
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'missing-source')

        evidence = valid_evidence(); evidence['covered_components'] = ['modem']
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'partial-coverage')

        evidence = valid_evidence(); evidence['conflicts'] = ['hlos-vs-mss']
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'ownership-conflict')

        evidence = valid_evidence()
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1101)['evidence_error'], 'stale-evidence')

        evidence['observed_tick'] = 1001
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'stale-evidence')

        evidence = valid_evidence(); evidence['boot_session_id'] = 0x16149952
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'different-boot')

        evidence = valid_evidence(); evidence['owners']['modem'] = 'mss_only'
        self.assertEqual(audit.classify_evidence(evidence, required_components=audit.COMPONENTS,
                         expected_owners=audit.BASELINE_OWNERS, expected_boot_session_id=0x16149951,
                         now_tick=1000)['evidence_error'], 'ownership-mismatch')

        share = audit.classify_evidence(
            valid_evidence(), required_components=('modem',),
            expected_owners={'modem': 'hlos_only'},
            expected_boot_session_id=0x16149951, now_tick=1000)
        self.assertTrue(share['share_reclaim_allowed'])

    def test_current_collect_remains_unknown_and_is_not_hardcoded(self):
        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp)
            (run / 'fastboot-boot.txt').write_text(
                'command=fastboot -s 16149951 boot image.img\nrc=0\n', encoding='utf-8')
            report = audit.collect(None, None, None, run)
        self.assertEqual(report['ownership'], 'unknown')
        self.assertFalse(report['confirmed_hlos_only'])
        self.assertFalse(report['share_reclaim_allowed'])
        self.assertFalse(report['load_flow_ready'])
        self.assertEqual(report['boot_mode_analysis']['fastboot_temporary']['observed_boot_mode']['boot_mode'],
                         'fastboot_temporary')
        self.assertIn('cold_boot', report['boot_mode_analysis'])
        self.assertIn('ssr', report['boot_mode_analysis'])
        self.assertTrue(report['static_audit_exhausted'])
        self.assertTrue(report['acquisition_plan'])
        self.assertIn('do_not_rerun_until', report)

        script = (ROOT / 'scripts/cheeseburger_mss_ownership_audit.py').read_text(encoding='utf-8')
        self.assertNotIn('classify(False, False)', script)
        self.assertIn('classify_evidence(', script)

    def test_both_cpp_flows_share_the_explicit_evidence_gate(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssLoadCore.h').read_text(encoding='utf-8')
        test = (ROOT / 'tests/macos/cheeseburger_mss_load_core.cpp').read_text(encoding='utf-8')
        self.assertEqual(core.count('validateOwnershipEvidence('), 3)
        self.assertIn('bool init(const OwnershipEvidence &evidence, uint64_t nowTick,', core)
        self.assertIn('bool init(const OwnershipEvidence &evidence, ScmMemProtRange modem,', core)
        self.assertNotIn('bool init(ScmMemProtRange modem, ScmMemProtRange mba,', core)
        self.assertNotIn('confirmedOwnership', core)
        for token in ('MissingSource', 'PartialCoverage', 'Conflict', 'Stale',
                      'DifferentBoot', 'OwnershipMismatch', 'validEvidence',
                      'shareEvidence'):
            self.assertIn(token, core + test)


if __name__ == '__main__':
    unittest.main()
