"""A2b.8 evidence-backed QFPROM access-proof regressions."""
from pathlib import Path
import copy
import hashlib
import json
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import qfprom_access_proof as proof_mod  # noqa: E402


def basis(kind, artifact='tests/a540/a2b8-fixture.txt'):
    return {
        'kind': kind,
        'artifact': artifact,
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
            'policy_basis': [basis('xpu-tz-read-policy')],
            'side_effect_basis': [basis('read-side-effect-free')],
        },
        'ownership_evidence': {
            'other_xnu_consumers_found': 0,
            'scan_scope': 'synthetic unit-test fixture only',
            'quiescence_basis': [basis('exclusive-owner')],
        },
    }


class CheeseburgerGpuA2B8AccessTests(unittest.TestCase):
    def setUp(self):
        self.on_device_path = ROOT / 'tools/a540/evidence/20g81-a2b7-on-device.json'
        self.on_device = json.loads(self.on_device_path.read_text(encoding='utf-8'))
        self.proof_path = ROOT / 'tools/a540/evidence/20g81-a2b8-access-proof.json'
        self.proof = json.loads(self.proof_path.read_text(encoding='utf-8'))
        self.xnu_root = ROOT.parent / '.cache' / 'a2b8-xnu'

    def test_committed_a2b8_bundle_is_auditable_but_blocked(self):
        report = proof_mod.verify_bundle(
            self.proof,
            runtime_evidence_path=self.on_device_path)
        self.assertEqual(report['status'], 'blocked')
        self.assertFalse(report['accepted_for_model'])
        self.assertEqual(report['mapping_contract'], 'verified-source-contract')
        self.assertEqual(report['runtime_observation'], 'observed-once')
        self.assertEqual(report['permission'], 'runtime-observed-only')
        self.assertEqual(report['ownership'], 'unproven')
        self.assertEqual(report['source_digest'], proof_mod.expected_contract_digest())
        self.assertFalse(report['runtime_permission_proof'])
        self.assertFalse(report['runtime_pte_inspected'])
        self.assertEqual(report['blockers'], [
            'xpu-tz-read-policy-proof-missing',
            'read-side-effect-proof-missing',
            'single-owner-quiescence-proof-missing',
        ])
        committed_report = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-a2b8-access-verification.json').read_text(
                encoding='utf-8'))
        self.assertEqual(committed_report['status'], 'blocked')
        self.assertEqual(committed_report['source_recheck'], 'verified')
        self.assertEqual(committed_report['blockers'], report['blockers'])

    def test_committed_bundle_matches_real_xnu_source_when_present(self):
        if not self.xnu_root.is_dir():
            self.skipTest('local a2b8 XNU source cache is not present')
        contract = proof_mod.verify_xnu_mapping_contract(self.xnu_root)
        self.assertEqual(contract, self.proof['mapping_contract'])
        self.assertEqual(contract['xnu_version'], 'xnu-8796.141.3')
        self.assertEqual(contract['xnu_commit'],
                         '1b191cb58250d0705d8a51287127505aa4bc0789')
        self.assertEqual(contract['source_digest'],
                         '0c1ba7643a789e34dd50e2459640a5ee3948a4e568c2092a735c544f46571c29')
        report = proof_mod.verify_bundle(
            self.proof,
            xnu_root=self.xnu_root,
            runtime_evidence_path=self.on_device_path)
        self.assertEqual(report['source_recheck'], 'verified')
        self.assertEqual(proof_mod.derive_bundle(self.xnu_root, self.on_device_path),
                         self.proof)

    def test_source_verifier_rejects_hash_line_and_missing_file_mismatches(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'a.c'
            text = 'first\nsecond token\nthird\n'
            path.write_bytes(text.encode('utf-8'))
            digest = hashlib.sha256(text.encode()).hexdigest()
            files = {'a.c': digest}
            assertions = (('a.c', 2, 'second token'),)
            report = proof_mod.verify_xnu_mapping_contract(root, files, assertions)
            self.assertEqual(report['status'], 'verified')
            self.assertEqual(len(report['assertions']), 1)

            with self.assertRaisesRegex(proof_mod.ProofError, 'assertion mismatch'):
                proof_mod.verify_xnu_mapping_contract(
                    root, files, (('a.c', 2, 'wrong token'),))
            with self.assertRaisesRegex(proof_mod.ProofError, 'hash mismatch'):
                proof_mod.verify_xnu_mapping_contract(
                    root, {'a.c': '0' * 64}, assertions)
            with self.assertRaisesRegex(proof_mod.ProofError, 'missing XNU source file'):
                proof_mod.verify_xnu_mapping_contract(
                    root, {'missing.c': '0' * 64}, ())

    def test_booleans_and_legacy_shape_never_count_as_evidence(self):
        report = proof_mod.verify_bundle({
            'board': 'oneplus,cheeseburger',
            'xpu_tz_read_permission_proven': True,
            'single_owner_no_race': True,
        })
        self.assertEqual(report['status'], 'blocked')
        self.assertEqual(report['blockers'], ['access-proof-not-evidence-backed'])

        bundle = reviewed_bundle()
        bundle['xpu_tz_read_permission_proven'] = True
        report = proof_mod.verify_bundle(bundle)
        self.assertEqual(report['status'], 'blocked')
        self.assertIn('access-proof-not-evidence-backed', report['blockers'])

    def test_malformed_or_self_contradictory_evidence_is_rejected(self):
        cases = []
        bundle = reviewed_bundle()
        bundle['mapping_contract']['source_digest'] = '0' * 64
        cases.append((bundle, 'mapping-contract-digest-mismatch'))
        bundle = reviewed_bundle()
        bundle['mapping_contract']['runtime_pte_inspected'] = True
        cases.append((bundle, 'mapping-contract-claims-runtime-pte'))
        bundle = reviewed_bundle()
        bundle['permission_evidence']['policy_basis'][0]['artifact'] = '/tmp/absolute.txt'
        cases.append((bundle, 'permission-policy-basis-malformed'))
        bundle = reviewed_bundle()
        bundle['permission_evidence']['side_effect_basis'][0]['reviewed'] = False
        cases.append((bundle, 'read-side-effect-basis-malformed'))
        bundle = reviewed_bundle()
        bundle['ownership_evidence']['quiescence_basis'][0]['kind'] = 'runtime-read'
        cases.append((bundle, 'ownership-quiescence-basis-malformed'))
        bundle = reviewed_bundle()
        bundle['ownership_evidence']['other_xnu_consumers_found'] = 1
        cases.append((bundle, 'other-xnu-consumers-unknown-or-present'))
        bundle = reviewed_bundle()
        bundle['runtime_observation']['faults'] = 1
        cases.append((bundle, 'runtime-faults-invalid'))
        for bundle, blocker in cases:
            report = proof_mod.verify_bundle(bundle)
            self.assertEqual(report['status'], 'blocked', blocker)
            self.assertIn(blocker, report['blockers'], blocker)

    def test_runtime_evidence_is_bound_by_raw_hash_and_fault_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / 'bad.json'
            evidence = copy.deepcopy(self.on_device)
            evidence['system']['panic_count'] = 1
            bad.write_text(json.dumps(evidence), encoding='utf-8')
            bundle = copy.deepcopy(self.proof)
            bundle['runtime_observation']['probe_evidence_sha256'] = hashlib.sha256(
                bad.read_bytes()).hexdigest()
            report = proof_mod.verify_bundle(bundle, runtime_evidence_path=bad)
            self.assertEqual(report['status'], 'blocked')
            self.assertTrue(any('runtime-observation-evidence-mismatch' in item
                                for item in report['blockers']))

    def test_reviewed_evidence_can_be_accepted_only_when_all_parts_exist(self):
        report = proof_mod.verify_bundle(reviewed_bundle())
        self.assertEqual(report['status'], 'accepted')
        self.assertTrue(report['accepted_for_model'])
        self.assertEqual(report['permission'], 'proven')
        self.assertEqual(report['ownership'], 'proven')

        bundle = reviewed_bundle()
        bundle['permission_evidence']['policy_basis'] = []
        report = proof_mod.verify_bundle(bundle)
        self.assertEqual(report['status'], 'blocked')
        self.assertIn('xpu-tz-read-policy-proof-missing', report['blockers'])

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(proof_mod.ProofError, 'duplicate key'):
            proof_mod.load_json_no_duplicates(
                '{"schema":"x","schema":"y"}', 'proof')


if __name__ == '__main__':
    unittest.main()
