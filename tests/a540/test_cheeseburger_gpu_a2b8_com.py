"""A2b.8 COM bridge checks for evidence-backed QFPROM access proof."""
from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import cpr4_com_bridge as bridge  # noqa: E402
import qfprom_access_proof as proof_mod  # noqa: E402


def _basis(kind):
    return {
        'kind': kind,
        'artifact': 'tests/a540/a2b8-fixture.txt',
        'sha256': 'a' * 64,
        'scope': 'unit-test fixture only; not hardware evidence',
        'reviewed': True,
    }


def reviewed_bundle():
    return {
        'schema': proof_mod.PROOF_SCHEMA,
        'board': 'oneplus,cheeseburger',
        'chip_id': '0x05040001',
        'dtb_fuse_base': '0x00784000',
        'dtb_fuse_size': 4096,
        'mapping_owner': 'synthetic-reviewed-test-owner',
        'access_mode': 'read-only',
        'writes': 0,
        'region_scan': False,
        'rows_requested': [39, 41, 65, 66, 100],
        'mapping_contract': proof_mod.expected_mapping_contract(),
        'runtime_observation': {
            'status': 'observed-once',
            'probe_evidence_sha256': 'b' * 64,
            'image_sha256': 'c' * 64,
            'com_sha256': 'd' * 64,
            'reads': 5,
            'writes': 0,
            'faults': 0,
        },
        'permission_evidence': {
            'runtime_read_observed': True,
            'policy_basis': [_basis('xpu-tz-read-policy')],
            'side_effect_basis': [_basis('read-side-effect-free')],
        },
        'ownership_evidence': {
            'other_xnu_consumers_found': 0,
            'scan_scope': 'synthetic unit-test fixture only',
            'quiescence_basis': [_basis('exclusive-owner')],
        },
    }


class CheeseburgerGpuA2B8ComTests(unittest.TestCase):
    def setUp(self):
        self.observation = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-android-cpr4-observation.json').read_text(
                encoding='utf-8'))
        self.actual = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-a2b7-on-device.json').read_text(
                encoding='utf-8'))
        self.proof = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-a2b8-access-proof.json').read_text(
                encoding='utf-8'))
        self.com = '\n'.join(self.actual['probe']['lines']) + '\n'

    def test_actual_a2b8_bundle_keeps_a2b7_observation_blocked(self):
        report = bridge.bridge_com(self.com, self.observation, self.proof)
        self.assertEqual(report['status'], 'blocked')
        self.assertFalse(report['accepted_for_model'])
        self.assertIsNone(report['model_input'])
        for blocker in (
                'xpu-tz-read-policy-proof-missing',
                'read-side-effect-proof-missing',
                'single-owner-quiescence-proof-missing'):
            self.assertIn(blocker, report['blockers'])
        self.assertEqual(report['fields']['offset_voltage_raw'], [0, 0, 0, 0])
        self.assertEqual(report['fields']['init_voltage_raw'], [7, 4, 5, 4])
        self.assertEqual(report['fields']['fusing_rev'], 2)

    def test_legacy_booleans_are_not_a_proof(self):
        legacy = {
            'board': 'oneplus,cheeseburger',
            'chip_id': '0x05040001',
            'dtb_fuse_base': '0x00784000',
            'dtb_fuse_size': 4096,
            'mapping_owner': 'self-asserted',
            'access_mode': 'read-only',
            'xpu_tz_read_permission_proven': True,
            'single_owner_no_race': True,
            'region_scan': False,
            'rows_requested': [39, 41, 65, 66, 100],
            'writes': 0,
        }
        report = bridge.bridge_com(self.com, self.observation, legacy)
        self.assertEqual(report['status'], 'blocked')
        self.assertIn('access-proof-not-evidence-backed', report['blockers'])
        self.assertIsNone(report['model_input'])

    def test_structurally_complete_reviewed_bundle_can_reach_acceptance(self):
        report = bridge.bridge_com(self.com, self.observation, reviewed_bundle())
        self.assertEqual(report['status'], 'accepted')
        self.assertTrue(report['accepted_for_model'])
        self.assertIsNotNone(report['model_input'])


if __name__ == '__main__':
    unittest.main()
