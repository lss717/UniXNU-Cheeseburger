"""A2b.6 QFPROM read-path audit and masked fuse-capture regressions."""
from pathlib import Path
import copy
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import cpr4_fuse_capture as capture_mod  # noqa: E402
import qfprom_read_path_audit as audit_mod  # noqa: E402
import qfprom_access_proof as proof_mod  # noqa: E402


def put_bits(row: int, low: int, high: int, value: int) -> int:
    width = high - low + 1
    assert 0 <= value < (1 << width)
    mask = ((1 << width) - 1) << low
    return (row & ~mask) | (value << low)


def make_rows(*, rev=2, limitation=0, init=(7, 4, 5, 4),
              offsets=(0, 1, 8, 15), aging=0x89, force=0,
              dirty_unrelated_bits=False):
    row39 = put_bits(0, 48, 50, rev)
    row41 = put_bits(0, 46, 47, limitation)
    row65 = 0
    for index, (low, high) in enumerate(((39, 43), (34, 38), (29, 33), (24, 28))):
        row65 = put_bits(row65, low, high, init[index])
    for index, (low, high) in enumerate(((56, 59), (52, 55), (48, 51), (44, 47))):
        row65 = put_bits(row65, low, high, offsets[index])
    row65 = put_bits(row65, 60, 63, aging & 0x0f)
    row66 = put_bits(0, 0, 3, aging >> 4)
    row100 = put_bits(0, 45, 45, force)
    if dirty_unrelated_bits:
        row39 |= 0x0000ffffffffffff
        row39 |= 0xfff8000000000000
        row65 |= 0x0000000000ffffff
        row100 |= 0x00001fffffffffff
    return {
        '39': f'0x{row39:016x}',
        '41': f'0x{row41:016x}',
        '65': f'0x{row65:016x}',
        '66': f'0x{row66:016x}',
        '100': f'0x{row100:016x}',
    }


def make_basis(kind):
    return {
        'kind': kind,
        'artifact': 'tests/a540/a2b8-fixture.txt',
        'sha256': 'a' * 64,
        'scope': 'unit-test fixture only; not hardware evidence',
        'reviewed': True,
    }


def make_access_proof():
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
            'policy_basis': [make_basis('xpu-tz-read-policy')],
            'side_effect_basis': [make_basis('read-side-effect-free')],
        },
        'ownership_evidence': {
            'other_xnu_consumers_found': 0,
            'scan_scope': 'synthetic unit-test fixture only',
            'quiescence_basis': [make_basis('exclusive-owner')],
        },
    }


def make_capture(**row_kwargs):
    return {
        'schema': 1,
        'access': make_access_proof(),
        'rows': make_rows(**row_kwargs),
    }


class CheeseburgerGpuA2B6Tests(unittest.TestCase):
    def setUp(self):
        self.board = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-board-inventory.json').read_text(encoding='utf-8'))
        self.observation = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-android-cpr4-observation.json').read_text(
                encoding='utf-8'))
        self.audit = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-cpr4-fuse-read-path.json').read_text(
                encoding='utf-8'))

    def test_masked_capture_extracts_only_named_fields_and_accepts_proven_input(self):
        capture = make_capture(dirty_unrelated_bits=True)
        report = capture_mod.qualify_capture(capture, self.observation)
        self.assertEqual(report['status'], 'accepted')
        self.assertTrue(report['accepted_for_model'])
        self.assertEqual(report['blockers'], [])
        self.assertFalse(report['raw_rows_included'])
        fields = report['fields']
        self.assertEqual(fields['fusing_rev'], 2)
        self.assertEqual(fields['limitation'], 0)
        self.assertEqual(fields['init_voltage_raw'], [7, 4, 5, 4])
        self.assertEqual(fields['offset_voltage_raw'], [0, 1, 8, 15])
        self.assertEqual(fields['offset_voltage_uv'], [0, 10000, 0, -70000])
        self.assertEqual(fields['aging_init_quot_diff_raw'], 0x89)
        self.assertEqual(fields['aging_init_quot_diff'], -9)
        self.assertEqual(fields['force_highest_corner'], 0)
        self.assertEqual(fields['fused_closed_loop_adjustment_by_corner_uv'],
                         [0, 0, 0, 0, 0, 10000, 0, -70000])
        self.assertEqual(fields['fused_monotonic_direction'], 'increasing')
        self.assertFalse(report['offset_zero_candidate_matches_log_absence'])
        self.assertEqual(report['model_input']['offset_voltage'], [0, 1, 8, 15])
        self.assertFalse(report['model_input']['aging_measured_quot_diff_present'])
        serialized = json.dumps(report, sort_keys=True)
        self.assertNotIn(capture['rows']['65'], serialized)
        self.assertNotIn('"rows":', serialized)

    def test_zero_candidate_is_cross_check_only(self):
        zero_capture = make_capture(offsets=(0, 0, 0, 0))
        report = capture_mod.qualify_capture(zero_capture, self.observation)
        self.assertTrue(report['accepted_for_model'])
        self.assertTrue(report['offset_zero_candidate_matches_log_absence'])

    def test_signed_magnitude_boundaries(self):
        expected = {0: 0, 1: 10000, 7: 70000, 8: 0, 9: -10000, 15: -70000}
        for raw, value in expected.items():
            self.assertEqual(capture_mod.signed_magnitude(raw, 4, 10000), value)
        self.assertEqual(capture_mod.signed_magnitude(0, 8, 1), 0)
        self.assertEqual(capture_mod.signed_magnitude(127, 8, 1), 127)
        self.assertEqual(capture_mod.signed_magnitude(128, 8, 1), 0)
        self.assertEqual(capture_mod.signed_magnitude(255, 8, 1), -127)

    def test_capture_requires_exact_rows_and_rejects_scan_or_truncation(self):
        capture = make_capture()
        capture['rows']['40'] = '0x0'
        with self.assertRaisesRegex(capture_mod.CaptureError, 'exactly rows'):
            capture_mod.qualify_capture(capture, self.observation)
        capture = make_capture()
        del capture['rows']['100']
        with self.assertRaisesRegex(capture_mod.CaptureError, 'exactly rows'):
            capture_mod.qualify_capture(capture, self.observation)
        capture = make_capture()
        capture['rows']['65'] = '0x10000000000000000'
        with self.assertRaisesRegex(capture_mod.CaptureError, '64-bit'):
            capture_mod.qualify_capture(capture, self.observation)
        duplicate = ('{"rows":{"39":"0x0","39":"0x1","41":"0x0","65":"0x0",'
                     '"66":"0x0","100":"0x0"}}')
        with self.assertRaisesRegex(capture_mod.CaptureError, 'duplicate key'):
            capture_mod.load_json_no_duplicates(duplicate, 'capture')

    def test_access_proof_blocks_unverified_capture(self):
        cases = [
            ('board', 'other-board', 'wrong-board'),
            ('chip_id', '0x05040000', 'wrong-chip-id'),
            ('dtb_fuse_base', '0x00780000', 'wrong-fuse-base'),
            ('dtb_fuse_size', 8192, 'wrong-fuse-size'),
            ('access_mode', 'read-write', 'access-mode-not-read-only'),
            ('region_scan', True, 'region-scan-prohibited'),
            ('rows_requested', [39, 41, 65, 66], 'rows-requested-not-exact-five'),
            ('writes', 1, 'writes-not-zero'),
        ]
        for key, value, blocker in cases:
            capture = make_capture()
            capture['access'][key] = value
            report = capture_mod.qualify_capture(capture, self.observation)
            self.assertEqual(report['status'], 'blocked', key)
            self.assertIn(blocker, report['blockers'], key)
            self.assertIsNone(report['model_input'], key)

        mutations = [
            (lambda p: p['mapping_contract'].__setitem__('source_digest', '0' * 64),
             'mapping-contract-digest-mismatch'),
            (lambda p: p['permission_evidence'].__setitem__('policy_basis', []),
             'xpu-tz-read-policy-proof-missing'),
            (lambda p: p['permission_evidence'].__setitem__('side_effect_basis', []),
             'read-side-effect-proof-missing'),
            (lambda p: p['ownership_evidence'].__setitem__('quiescence_basis', []),
             'single-owner-quiescence-proof-missing'),
            (lambda p: p['permission_evidence'].__setitem__('runtime_read_observed', False),
             'runtime-read-not-observed'),
            (lambda p: p['ownership_evidence'].__setitem__('other_xnu_consumers_found', 1),
             'other-xnu-consumers-unknown-or-present'),
        ]
        for mutate, blocker in mutations:
            capture = make_capture()
            mutate(capture['access'])
            report = capture_mod.qualify_capture(capture, self.observation)
            self.assertEqual(report['status'], 'blocked', blocker)
            self.assertIn(blocker, report['blockers'], blocker)
            self.assertIsNone(report['model_input'], blocker)

        capture = make_capture()
        capture['access'] = {
            'board': 'oneplus,cheeseburger',
            'xpu_tz_read_permission_proven': True,
            'single_owner_no_race': True,
        }
        report = capture_mod.qualify_capture(capture, self.observation)
        self.assertEqual(report['status'], 'blocked')
        self.assertIn('access-proof-not-evidence-backed', report['blockers'])
        self.assertIsNone(report['model_input'])

        capture = make_capture()
        del capture['access']
        report = capture_mod.qualify_capture(capture, self.observation)
        self.assertEqual(report['status'], 'blocked')
        self.assertIn('access-proof-missing', report['blockers'])
        self.assertIsNone(report['model_input'])


    def test_android_observation_cross_checks_are_required(self):
        for kwargs, blocker in (
                ({'rev': 1}, 'cross-check-fusing-revision'),
                ({'init': (6, 4, 5, 4)}, 'cross-check-init-voltage'),
                ({'force': 1}, 'cross-check-force-highest')):
            report = capture_mod.qualify_capture(make_capture(**kwargs), self.observation)
            self.assertEqual(report['status'], 'blocked')
            self.assertIn(blocker, report['blockers'])
            self.assertIsNone(report['model_input'])

    def test_committed_read_path_audit_stays_blocked_and_grounded(self):
        self.assertFalse(self.audit['qualification']['hardware_read_allowed'])
        self.assertTrue(self.audit['qualification']['default_off_probe_implemented'])
        self.assertFalse(self.audit['qualification']['probe_execution_authorized'])
        blockers = self.audit['qualification']['blockers']
        self.assertEqual(len(blockers), 4)
        self.assertIn('msm8998-xnu-qfprom-mapping-attributes-unverified', blockers)
        self.assertIn('msm8998-el1-xpu-tz-read-permission-unverified', blockers)
        self.assertIn('msm8998-single-owner-and-race-freedom-unverified', blockers)
        self.assertIn('no-masked-five-row-capture-from-20g81-hardware', blockers)
        self.assertEqual(self.audit['board']['fuse_base'], '0x00784000')
        self.assertEqual(self.audit['board']['fuse_size'], 4096)
        self.assertEqual(self.audit['hakios_reference']['corrected_fuse_base'], '0x00784000')
        self.assertFalse(self.audit['hakios_reference']['msm8998_permission_proof'])
        self.assertEqual(self.audit['android_log_cross_check']['nonzero_gfx_offset_lines'], 0)
        self.assertEqual(self.audit['android_log_cross_check']['classification'],
                         'candidate-zero-from-log-absence')
        self.assertFalse(self.audit['android_log_cross_check']['accepted_as_hardware_value'])
        dtb_users = self.audit['dtb_region_users']
        self.assertTrue(dtb_users['shared_by_multiple_linux_subsystems'])
        self.assertEqual(dtb_users['named_fuse_or_qfprom_consumers'], 7)
        self.assertEqual(len(dtb_users['overlapping_nodes']), 8)
        paths = {item['path'] for item in dtb_users['overlapping_nodes']}
        self.assertIn('/soc/cpr4-ctrl@5061000', paths)
        self.assertIn('/soc/cprh-ctrl@179c8000', paths)
        self.assertIn('/soc/qcom,cpu-clock-8998@179c0000', paths)
        self.assertIn('/soc/qusb@c012000', paths)
        self.assertIn('/soc/qcom,dp_ctrl@c990000', paths)
        text = (ROOT / 'tools/a540/evidence/20g81-cpr4-fuse-read-path.json').read_text(
            encoding='utf-8')
        self.assertNotIn('E:\\\\', text)
        self.assertNotIn('/Users/', text)

    def test_audit_rejects_wrong_board_or_reserved_overlap(self):
        wrong = copy.deepcopy(self.board)
        wrong['board']['chip_id'] = '0x05040000'
        with self.assertRaisesRegex(audit_mod.AuditError, 'chip id'):
            audit_mod.audit_board(wrong)
        overlap = copy.deepcopy(self.board)
        overlap['board']['reserved_memory'].append({
            'base': '0x00784000', 'size': 4096,
            'path': '/reserved-memory/fuse', 'no_map': True,
        })
        with self.assertRaisesRegex(audit_mod.AuditError, 'overlaps'):
            audit_mod.audit_board(overlap)

    def test_external_source_references_match_when_present(self):
        lineage = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
                   'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb' /
                   'drivers' / 'regulator')
        if (lineage / 'cpr3-mmss-regulator.c').is_file():
            mmss = (lineage / 'cpr3-mmss-regulator.c').read_text(encoding='utf-8')
            util = (lineage / 'cpr3-util.c').read_text(encoding='utf-8')
            facts = audit_mod.audit_lineage(mmss, util)
            self.assertTrue(facts['fields_verified'])
            self.assertTrue(facts['reader_verified'])
        hakios = ROOT / '.cache' / 'a540' / 'hakios' / 'drivers' / 'gpu' / 'hakios.adreno.c'
        if hakios.is_file():
            facts = audit_mod.audit_hakios(hakios.read_text(encoding='utf-8'))
            self.assertTrue(facts['tokens_verified'])
            self.assertTrue(facts['hash_matches_pin'])


    def test_documentation_and_no_probe_boundary(self):
        doc = (ROOT / 'tools/a540/A540-GPU-A2B6-QFPROM-READ-PATH.md').read_text(
            encoding='utf-8')
        flat = ' '.join(doc.replace('`', '').split())
        for token in (
                '0x00784000', '0x00784fff', '0x00784000..0x00784fff',
                'ml_io_map', '0x4000', 'candidate-zero-from-log-absence',
                'hardware_read_allowed=false', 'No hardware probe',
                'raw fuse rows', '39', '41', '65', '66', '100',
                'writes=0', 'xpu_tz_read_permission_proven=true'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B6-QFPROM-READ-PATH.md',
                      (ROOT / 'tools/a540/README.md').read_text(encoding='utf-8'))
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('cb-gpu-a2b6', native)
        capture_source = (ROOT / 'tools/a540/cpr4_fuse_capture.py').read_text(
            encoding='utf-8')
        for forbidden in ('subprocess', 'fastboot', 'adb ', 'socket',
                          'ml_io_map', 'IODeviceMemory', 'readMmio', 'writeMmio'):
            self.assertNotIn(forbidden, capture_source)
        audit_source = (ROOT / 'tools/a540/qfprom_read_path_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('subprocess', 'fastboot', 'adb ', 'socket', 'IODeviceMemory'):
            self.assertNotIn(forbidden, audit_source)

if __name__ == '__main__':
    unittest.main()
