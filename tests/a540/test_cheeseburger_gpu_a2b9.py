"""GPU-A2b.9 offline offset experiment and power-lease boundary checks."""
from pathlib import Path
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b9_offset_experiment as experiment  # noqa: E402
import cpr4_fuse_capture as capture_mod  # noqa: E402


EVIDENCE = ROOT / 'tools/a540/evidence'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')


class CheeseburgerGpuA2B9OffsetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a2b7 = json.loads((EVIDENCE / '20g81-a2b7-on-device.json').read_text(
            encoding='utf-8'))
        cls.android = json.loads((EVIDENCE / '20g81-android-cpr4-observation.json').read_text(
            encoding='utf-8'))
        cls.board = json.loads((EVIDENCE / '20g81-board-inventory.json').read_text(
            encoding='utf-8'))
        if LINEAGE.is_dir():
            cls.source_audit = experiment.verify_lineage_sources(LINEAGE)
        else:
            cls.source_audit = {
                'commit': experiment.LINEAGE_COMMIT,
                'status': 'not-run-no-local-lineage-source',
                'files': [],
                'facts_verified': 0,
            }
        cls.report = json.loads((EVIDENCE / '20g81-a2b9-offset-experiment.json').read_text(
            encoding='utf-8'))

    def test_actual_a2b7_com_remains_blocked_and_experiment_is_quarantined(self):
        report = self.report
        self.assertTrue(report['experimental_only'])
        self.assertEqual(report['authorization_effect'], 'none')
        self.assertFalse(report['hardware_access'])
        self.assertFalse(report['write_permit'])
        self.assertFalse(report['model_input_authorized'])
        source = report['source_a2b7']
        self.assertEqual(source['bridge_status'], 'blocked')
        self.assertIsNone(source['bridge_model_input'])
        self.assertEqual(source['bridge_blockers'], ['access-proof-missing'])
        self.assertEqual(source['observed_fields']['fusing_rev'], 2)
        self.assertEqual(source['observed_fields']['init_voltage_raw'], [7, 4, 5, 4])
        self.assertEqual(source['observed_fields']['offset_voltage_raw'], [0, 0, 0, 0])
        self.assertIn('partial readback', source['partial_readback_note'])
        self.assertIn('do not prove', source['row65_note'])

        # Feeding experimental output into the formal capture contract is
        # rejected; it has no authority to become a model input.
        capture = {
            'schema': 1,
            'decoded_fields': {
                'fusing_rev': 2,
                'limitation': 0,
                'init_voltage_raw': [7, 4, 5, 4],
                'offset_voltage_raw': [0, 0, 0, 0],
                'aging_init_quot_diff_raw': 0,
                'force_highest_corner': 0,
            },
            'access': report,
        }
        result = capture_mod.qualify_capture(capture, self.android)
        self.assertEqual(result['status'], 'blocked')
        self.assertIn('access-proof-not-evidence-backed', result['blockers'])
        self.assertIsNone(result['model_input'])

    def test_android_open_loop_points_and_predictions_match(self):
        cross = self.report['android_cross_check']
        self.assertEqual(cross['fuse_corner_generator_voltage_uv'],
                         [586000, 668000, 802000, 964000])
        self.assertEqual(cross['reproduced_fuse_corner_generator_voltage_uv'],
                         [586000, 668000, 802000, 964000])
        self.assertEqual(cross['opp_180mhz_uv'], 648000)
        self.assertEqual(cross['opp_710mhz_uv'], 964000)
        self.assertTrue(cross['matches'])
        initial = self.report['initial_prediction']
        self.assertEqual(initial['gfx_corner'], 2)
        self.assertEqual(initial['frequency_hz'], 257000000)
        self.assertEqual(initial['open_loop_uv'], 660000)
        self.assertEqual(initial['status'], 'model-prediction-only')
        self.assertFalse(initial['measured_rail_voltage'])
        self.assertFalse(initial['pm8005_target_authorized'])

    def test_missing_and_zero_offsets_differ_only_in_coverage(self):
        scenarios = self.report['scenarios']
        missing = scenarios['missing_offset']
        zero = scenarios['observed_zero']
        self.assertFalse(missing['offset_voltage_present'])
        self.assertIsNone(missing['offset_voltage_raw'])
        self.assertIsNone(missing['offset_voltage_uv'])
        self.assertFalse(missing['target_quotients_covered'])
        self.assertEqual(missing['coverage'], 'open-loop-voltage-only')
        self.assertEqual(missing['fused_monotonic_direction'], 'not-applied-missing-offset')
        self.assertTrue(zero['offset_voltage_present'])
        self.assertEqual(zero['offset_voltage_raw'], [0, 0, 0, 0])
        self.assertTrue(zero['target_quotients_covered'])
        self.assertEqual(zero['coverage'], 'open-loop-and-target-quotients')
        self.assertEqual(zero['fused_monotonic_direction'], 'decreasing')

        for i in range(8):
            self.assertEqual(missing['levels'][i]['open_loop_uv'],
                             zero['levels'][i]['open_loop_uv'])
            self.assertEqual(missing['levels'][i]['target_quotients_final'],
                             zero['levels'][i]['target_quotients_final'])
            self.assertEqual(missing['level_differences_vs_observed_zero'][i]
                             ['target_quotient_deltas'], {})
        expected = self.android['reference_target_quotients'][
            'target_quotients_after_explicit_adjustment']
        self.assertEqual([level['target_quotients_final'] for level in zero['levels']],
                         expected)

    def test_nonzero_perturbations_affect_target_quotients_not_open_loop(self):
        scenarios = self.report['scenarios']
        plus = scenarios['perturb_plus']
        neg = scenarios['perturb_negative']
        self.assertEqual(plus['fused_monotonic_direction'], 'increasing')
        self.assertEqual(neg['fused_monotonic_direction'], 'decreasing')
        self.assertTrue(plus['target_quotients_covered'])
        self.assertTrue(neg['target_quotients_covered'])

        plus_delta = plus['level_differences_vs_observed_zero']
        self.assertEqual(plus_delta[4]['target_quotient_deltas'],
                         {'4': 23, '5': 25, '10': 21, '12': 22, '13': 18})
        self.assertEqual([d['target_quotient_deltas'] for d in plus_delta],
                         [{}, {}, {}, {}, plus_delta[4]['target_quotient_deltas'], {}, {}, {}])
        self.assertEqual(plus['fused_closed_loop_adjustment_by_corner_uv'],
                         [0, 0, 0, 0, 10000, 0, 0, 0])

        neg_delta = neg['level_differences_vs_observed_zero']
        self.assertEqual(neg_delta[6]['target_quotient_deltas'],
                         {'10': -15, '12': -29, '13': -52})
        self.assertEqual(neg_delta[7]['target_quotient_deltas'],
                         {'10': -151, '12': -154, '13': -129})
        self.assertEqual(neg['fused_closed_loop_adjustment_by_corner_uv'],
                         [0, 0, 0, 0, 0, 0, 0, -70000])
        for scenario in (plus, neg):
            self.assertTrue(all(d['open_loop_delta_uv'] == 0
                                for d in scenario['level_differences_vs_observed_zero']))
            self.assertTrue(all(d['floor_delta_uv'] == 0 and d['ceiling_delta_uv'] == 0
                                for d in scenario['level_differences_vs_observed_zero']))
            self.assertTrue(all(d['mem_acc_selector_delta'] == 0
                                for d in scenario['level_differences_vs_observed_zero']))

    def test_closed_loop_enable_and_aging_are_not_offset_controlled(self):
        zero = self.report['scenarios']['observed_zero']
        self.assertEqual(zero['closed_loop'], {
            'cpr_allowed_hw': True,
            'cpr_allowed_sw': True,
            'interpolation_allowed': True,
            'linux_driver_default_mode': 'closed-loop',
            'offset_affects_enable': False,
        })
        self.assertEqual(zero['aging_allowed'], False)
        self.assertEqual(zero['aging_covered'], True)
        self.assertEqual(zero['aging_adjustment_uv'], 0)
        self.assertEqual(self.report['aging_policy']
                         ['allow_aging_voltage_adjustment'], 0)
        self.assertEqual(self.report['offset_effects']['open_loop_voltage'], 'none')
        self.assertEqual(self.report['offset_effects']['actual_runtime_mode'],
                         'unknown-not-observed')
        self.assertEqual(self.report['offset_effects']['linux_driver_default_mode'],
                         'closed-loop')
        self.assertEqual(zero['calibration_complete'], False)
        self.assertEqual(zero['write_permit'], False)

    def test_lineage_source_facts_and_dtb_flags_are_pinned(self):
        audit = self.report['source_audit']
        self.assertEqual(audit['commit'], experiment.LINEAGE_COMMIT)
        self.assertEqual(audit['status'], 'verified')
        self.assertEqual(len(audit['files']), len(experiment.LINEAGE_FILES))
        self.assertEqual(audit['facts_verified'], len(experiment.LINEAGE_FACTS))
        cpr = self.board['board']['gfx_power']['cpr4']
        self.assertTrue(cpr['cpr_enable_present'])
        self.assertFalse(cpr['hw_closed_loop_property_present'])
        self.assertEqual(cpr['aging_allow_voltage_adjustment'], 0)
        self.assertEqual(cpr['aging_allow_open_loop_voltage_adjustment'], 1)
        self.assertEqual(self.board['board']['kgsl']['regulator_names'],
                         ['vddcx', 'vdd'])
        self.assertEqual(self.board['board']['power_domains']['gpu_gx']['supplier']
                         ['label'], 'gdsc_gpu_gx')
        if LINEAGE.is_dir():
            self.assertEqual(self.source_audit,
                             experiment.verify_lineage_sources(LINEAGE))

    def test_power_lease_core_reuses_mx_and_stays_offline(self):
        header = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h').read_text(
            encoding='utf-8')
        for token in ('#include "CheeseburgerRpmMxCore.h"', 'MxVoteManager',
                      'MxClient::Gpu', 'MxSet::Active', 'MxKey::Level', 'MxKey::Enable',
                      'pm8005_set_voltage', 'gfx_mem_acc_set_selector',
                      'retained_mask', 'RetainedUnknown',
                      'rollback-gfx-corner-failed', 'mx-withdraw-unknown'):
            self.assertIn(token, header)
        for forbidden in ('IODeviceMemory', 'writeMmio(', 'readMmio(', 'spmiWrite',
                          'buildMxRequest(', 'fastboot', 'subprocess'):
            self.assertNotIn(forbidden, header)
        host = (ROOT / 'tests/macos/cheeseburger_gpu_power_lease_core.cpp').read_text(
            encoding='utf-8')
        for token in ('external_consumer_state_known', 'ack-timeout',
                      'rollback-gfx-corner-failed', 'mx.transport.writes.empty()',
                      'mx-acquire-rejected-after-apply', 'observeBaseline',
                      'invalidateBaseline'):
            self.assertIn(token, host)
        script = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_power_lease_core', 'CheeseburgerGpuPowerLeaseCore.h')",
                      script)
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('CheeseburgerGpuPowerLeaseCore.h', components)
        doc = (ROOT / 'tools/a540/A540-GPU-A2B9-OFFSET-AND-POWER-LEASE.md').read_text(
            encoding='utf-8')
        normalized_doc = ' '.join(doc.split())
        for token in ('586000', '668000', '802000', '964000', '660 mV',
                      'PM8005 S1', 'gfx_mem_acc', 'rwmx/id0', 'retained_mask',
                      'no justified hardware write permit'):
            self.assertIn(token, normalized_doc)

    def test_experiment_has_no_hardware_path(self):
        source = (ROOT / 'tools/a540/a2b9_offset_experiment.py').read_text(
            encoding='utf-8')
        for forbidden in ('subprocess', 'fastboot', 'adb ', 'socket', '/dev/mem',
                          'IODeviceMemory', 'writeMmio(', 'spmiWrite', 'rpmKvp'):
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
