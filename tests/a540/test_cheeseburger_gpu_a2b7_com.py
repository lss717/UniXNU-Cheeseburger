"""Offline CB-GA2B7 COM-to-capture bridge regressions."""
from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import cpr4_com_bridge as bridge  # noqa: E402
import qfprom_access_proof as proof_mod  # noqa: E402


def com_lines(*, rev='2', lim='0', force='0', base='784000', size='1000',
              init='7/4/5/4', offset_raw='0/1/8/f',
              offset_uv='0/10000/0/-70000', aging_raw='89', aging_diff='-9',
              summary_writes='0', done_writes='0', summary_reads='5',
              done_reads='5', summary_zero='0'):
    return [
        'CB-GA2B7 stage=gate source=bootarg arg=1 result=open',
        'CB-GA2B7 stage=board ok=1 result=ok',
        f'CB-GA2B7 stage=resource source=dtb-digest base={base} size={size} rows=5 result=ok',
        f'CB-GA2B7 stage=fuse rev={rev} lim={lim} force={force} result=ok',
        f'CB-GA2B7 stage=init raw={init}',
        f'CB-GA2B7 stage=offset raw={offset_raw} uv={offset_uv}',
        f'CB-GA2B7 stage=aging raw={aging_raw} diff={aging_diff}',
        f'CB-GA2B7 stage=summary result=ok reads={summary_reads} writes={summary_writes} zero={summary_zero}',
        f'CB-GA2B7 stage=done result=ok reads={done_reads} writes={done_writes}',
    ]


def evidence_item(kind):
    return {
        'kind': kind,
        'artifact': 'tests/a540/a2b8-fixture.txt',
        'sha256': 'a' * 64,
        'scope': 'unit-test fixture only; not hardware evidence',
        'reviewed': True,
    }


def access_proof():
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
            'policy_basis': [evidence_item('xpu-tz-read-policy')],
            'side_effect_basis': [evidence_item('read-side-effect-free')],
        },
        'ownership_evidence': {
            'other_xnu_consumers_found': 0,
            'scan_scope': 'synthetic unit-test fixture only',
            'quiescence_basis': [evidence_item('exclusive-owner')],
        },
    }

class CheeseburgerGpuA2B7ComTests(unittest.TestCase):
    def setUp(self):
        self.observation = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-android-cpr4-observation.json').read_text(
                encoding='utf-8'))

    def test_successful_com_is_parsed_but_keeps_access_unknown(self):
        report = bridge.bridge_com('\n'.join(com_lines()) + '\n', self.observation)
        self.assertEqual(report['status'], 'blocked')
        self.assertEqual(report['blockers'], ['access-proof-missing'])
        self.assertEqual(report['source_mode'], 'decoded-fields')
        self.assertFalse(report['accepted_for_model'])
        self.assertIsNone(report['model_input'])
        self.assertFalse(report['raw_rows_included'])
        fields = report['fields']
        self.assertEqual(fields['offset_voltage_raw'], [0, 1, 8, 15])
        self.assertEqual(fields['offset_voltage_uv'], [0, 10000, 0, -70000])
        self.assertEqual(fields['aging_init_quot_diff_raw'], 0x89)
        self.assertEqual(fields['aging_init_quot_diff'], -9)
        self.assertEqual(fields['fused_closed_loop_adjustment_by_corner_uv'],
                         [0, 0, 0, 0, 0, 10000, 0, -70000])
        self.assertTrue(report['observed_gate']['offset_zero'] is False)
        text = json.dumps(report, sort_keys=True)
        self.assertNotIn('"rows":', text)
        self.assertNotIn('stage=offset', text)

    def test_explicit_external_proof_can_feed_validator_without_com_fabrication(self):
        text = '\n'.join(com_lines(offset_raw='0/0/0/0',
                                   offset_uv='0/0/0/0',
                                   summary_zero='1')) + '\n'
        report = bridge.bridge_com(text, self.observation, access_proof())
        self.assertEqual(report['status'], 'accepted')
        self.assertTrue(report['accepted_for_model'])
        self.assertIsNotNone(report['model_input'])
        self.assertEqual(report['model_input']['offset_voltage'], [0, 0, 0, 0])

    def test_truncation_duplicates_and_cross_boot_are_rejected(self):
        lines = com_lines()
        for modified, marker in (
                (lines[:7] + lines[8:], 'truncated-or-extra-stages'),
                (lines[:5] + [lines[5]] + lines[5:], 'duplicate-stage'),
                (lines + ['CB-GA2B7 ' + lines[0][9:]], 'cross-boot-or-duplicate-sequence'),
                (lines[:-1], 'truncated-or-extra-stages'),
                (lines + [lines[-1]], 'duplicate-stage')):
            report = bridge.bridge_com('\n'.join(modified), self.observation)
            self.assertEqual(report['status'], 'blocked')
            self.assertTrue(any(marker in item for item in report['blockers']),
                            (marker, report['blockers']))
            self.assertIsNone(report['model_input'])

    def test_probe_skip_is_reported_without_capture(self):
        report = bridge.bridge_com('\n'.join([
            'CB-GA2B7 stage=gate source=bootarg arg=1 result=open',
            'CB-GA2B7 stage=gate result=skip reason=resource-node-missing',
            'CB-GA2B7 stage=done result=skip reads=0 writes=0',
        ]), self.observation)
        self.assertEqual(report['status'], 'blocked')
        self.assertTrue(any('probe-skipped' in item for item in report['blockers']))
        self.assertIsNone(report['model_input'])

    def test_radix_and_cross_checks_are_strict(self):
        cases = [
            (com_lines(rev='0x2'), 'expected decimal'),
            (com_lines(base='0x784000'), 'expected hex without 0x'),
            (com_lines(offset_raw='0/0/0/10', offset_uv='0/0/0/-70000'), 'offset-raw-range'),
            (com_lines(offset_uv='0/-10000/0/70000'), 'offset-uv-decode-mismatch'),
            (com_lines(aging_raw='89', aging_diff='137'), 'aging-diff-decode-mismatch'),
        ]
        for lines, marker in cases:
            report = bridge.bridge_com('\n'.join(lines), self.observation)
            self.assertEqual(report['status'], 'blocked')
            self.assertTrue(any(marker in item for item in report['blockers']),
                            (marker, report['blockers']))

    def test_counter_and_zero_flag_are_checked(self):
        cases = [
            (com_lines(summary_writes='1'), 'summary-counter-mismatch'),
            (com_lines(done_writes='1'), 'done-counter-mismatch'),
            (com_lines(summary_reads='4'), 'summary-counter-mismatch'),
            (com_lines(done_reads='4'), 'done-counter-mismatch'),
            (com_lines(summary_zero='1'), 'zero-flag-mismatch'),
        ]
        for lines, marker in cases:
            report = bridge.bridge_com('\n'.join(lines), self.observation)
            self.assertEqual(report['status'], 'blocked')
            self.assertTrue(any(marker in item for item in report['blockers']),
                            (marker, report['blockers']))

    def test_recorded_a2b7_on_device_observation_keeps_proof_unknown(self):
        report = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-a2b7-on-device.json').read_text(
                encoding='utf-8'))
        fields = report['probe']['fields']
        self.assertEqual(fields['fusing_rev'], 2)
        self.assertEqual(fields['limitation'], 0)
        self.assertEqual(fields['init_voltage_raw'], [7, 4, 5, 4])
        self.assertEqual(fields['offset_voltage_raw'], [0, 0, 0, 0])
        self.assertEqual(fields['offset_voltage_uv'], [0, 0, 0, 0])
        self.assertEqual(fields['aging_init_quot_diff_raw'], 0)
        self.assertEqual(fields['force_highest_corner'], 0)
        self.assertEqual(report['probe']['reads'], 5)
        self.assertEqual(report['probe']['writes'], 0)
        self.assertEqual(report['probe']['bridge_status'], 'blocked')
        self.assertEqual(report['probe']['bridge_blockers'],
                         ['access-proof-missing'])
        self.assertIsNone(report['probe']['model_input'])
        self.assertFalse(report['probe']['access_proof_known'])
        self.assertFalse(report['probe']['owner_proof_known'])
        self.assertTrue(report['system']['heartbeat_contiguous'])
        self.assertEqual(report['system']['panic_count'], 0)
        self.assertEqual(report['system']['kernel_trap_count'], 0)
        self.assertEqual(report['system']['kernel_data_abort_count'], 0)

    def test_noise_and_capture_prefix_are_ignored_but_duplicate_keys_rejected(self):
        text = 'unrelated line\n[0.1] ' + '\nprefix text\n'.join(com_lines()) + '\n'
        report = bridge.bridge_com(text, self.observation)
        self.assertEqual(report['blockers'], ['access-proof-missing'])
        bad = '\n'.join(com_lines()).replace('stage=fuse rev=2', 'stage=fuse rev=2 rev=2', 1)
        report = bridge.bridge_com(bad, self.observation)
        self.assertEqual(report['status'], 'blocked')
        self.assertTrue(any('duplicate or invalid key' in item
                            for item in report['blockers']))


if __name__ == '__main__':
    unittest.main()
