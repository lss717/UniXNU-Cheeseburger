"""Offline CPR4 dmesg import, model-boundary and A2b.5 regression checks."""
from pathlib import Path
import copy
import hashlib
import json
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import parse_android_cpr4_dmesg as parser  # noqa: E402


def sample_text(*, rev=2, limitation='none', opens=(586000, 668000, 802000, 964000),
                opp180=648000, opp710=964000, force_log=False, mode='closed-loop'):
    lines = [
        '[ 0.400000] cpr3_msm8996_mmss_read_fuse_data: gfx_corner: '
        f'CPR fusing revision = {rev}',
        '[ 0.400001] cpr3_msm8996_mmss_read_fuse_data: gfx_corner: '
        f'CPR limitation = {limitation}',
    ]
    for index, value in enumerate(opens):
        lines.append(
            '[ 0.400002] cpr3_msm8996_mmss_calculate_open_loop_voltages: '
            f'gfx_corner: fuse_corner[{index}] open-loop= {value} uV')
    lines.append('[ 0.400003] cpr3_regulator_init_ctrl: gfx: '
                 f'Default CPR mode = {mode}')
    lines.append('[ 0.400004] gfx3d_clk_src: set OPP pair(180000000 Hz: '
                 f'{opp180} uV)')
    lines.append('[ 0.400005] gfx3d_clk_src: set OPP pair(710000000 Hz: '
                 f'{opp710} uV)')
    if force_log:
        lines.append('[ 0.400006] cpr3_msm8996_mmss_read_fuse_data: gfx_corner: '
                     'Fusing requires all operation at the highest corner')
    return '\n'.join(lines) + '\n'


class CheeseburgerGpuA2B5Tests(unittest.TestCase):
    def setUp(self):
        self.dtb = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-board-inventory.json').read_text(encoding='utf-8'))
        self.cpr = self.dtb['board']['gfx_power']['cpr4']
        self.evidence = json.loads(
            (ROOT / 'tools/a540/evidence/20g81-android-cpr4-observation.json').read_text(
                encoding='utf-8'))

    def test_actual_android_dmesg_evidence_reproduces_exactly(self):
        source = ROOT.parent / 'img/android-dmesg-ramoops.txt'
        if not source.is_file():
            self.skipTest('workspace android dmesg capture not present')
        raw = source.read_bytes()
        self.assertEqual(len(raw), 126253)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         'e9a1651fef88ce220d297c07c2b674149305ddb79469ba2041511c14396681c1')
        report = parser.build_report(
            raw.decode('utf-8'), 'img/android-dmesg-ramoops.txt', self.cpr, raw)
        self.assertEqual(report, self.evidence)

        observed = report['observed']
        self.assertEqual(observed['fusing_revision'], 2)
        self.assertEqual(observed['limitation_label'], 'none')
        self.assertEqual(observed['limitation_value'], 0)
        self.assertEqual(observed['fuse_corner_generator_voltage_uv'],
                         [586000, 668000, 802000, 964000])
        self.assertEqual(observed['reconstructed_init_voltage_raw'], [7, 4, 5, 4])
        self.assertTrue(observed['force_highest_corner_present'])
        self.assertEqual(observed['force_highest_corner'], 0)
        self.assertEqual(observed['force_highest_evidence'], 'opp-180-below-710')
        self.assertEqual(observed['opp_pairs_uv'],
                         {'180000000': 648000, '710000000': 964000})
        self.assertEqual(observed['default_cpr_mode'], 'closed-loop')

        plan = report['reference_voltage_plan']
        self.assertTrue(plan['interpolation_allowed'])
        self.assertTrue(plan['cpr_allowed_hw'])
        self.assertEqual(plan['fuse_corner_post_dtb_adjustment_uv'],
                         [646000, 668000, 802000, 964000])
        self.assertEqual([x['open_loop_uv'] for x in plan['levels']],
                         [648000, 660000, 668000, 724000, 804000, 872000, 932000, 964000])
        self.assertEqual([x['floor_uv'] for x in plan['levels']],
                         [608000, 620000, 628000, 684000, 764000, 832000, 884000, 916000])
        self.assertEqual(plan['initial_pwrlevel'], {
            'pwrlevel': 6, 'frequency_hz': 257000000, 'gfx_corner': 2,
            'open_loop_uv': 660000, 'mem_acc_selector': 1, 'mem_acc_mask': 1,
        })
        self.assertEqual(plan['cross_checks'], {
            'opp_180_expected_uv': 648000, 'opp_180_observed_uv': 648000,
            'opp_710_expected_uv': 964000, 'opp_710_observed_uv': 964000,
        })
        self.assertFalse(report['target_quotients_covered'])
        self.assertTrue(report['aging_policy_covered'])
        self.assertTrue(report['aging_covered'])
        self.assertFalse(report['calibration_complete'])
        self.assertFalse(report['actual_rail_voltage_measured'])
        self.assertFalse(report['write_permit'])

        targets = report['reference_target_quotients']
        self.assertEqual(targets['status'], 'partial')
        self.assertEqual(targets['coverage'], 'explicit-dt-adjustment-only')
        self.assertEqual(targets['fuse_combo'], 2)
        self.assertFalse(targets['target_quotients_final_verified'])
        self.assertIsNone(targets['target_quotients_final'])
        self.assertFalse(targets['offset_voltage_fuses_present'])
        self.assertEqual(targets['target_quotients_after_explicit_adjustment'], [
            [0, 0, 0, 0, 544, 588, 0, 0, 0, 0, 0, 0, 0, 0, 294, 0],
            [0, 0, 0, 0, 557, 597, 0, 0, 0, 0, 0, 0, 0, 0, 294, 0],
            [0, 0, 0, 0, 694, 736, 0, 0, 0, 0, 0, 0, 0, 0, 345, 0],
            [0, 0, 0, 0, 781, 825, 0, 0, 0, 0, 0, 0, 0, 0, 412, 0],
            [0, 0, 0, 0, 964, 1013, 0, 0, 0, 0, 1143, 0, 1138, 1055, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1368, 0, 1353, 1221, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1491, 0, 1453, 1276, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1627, 0, 1578, 1353, 0, 0],
        ])
        aging = targets['aging_policy']
        self.assertFalse(aging['allow_aging_voltage_adjustment'])
        self.assertTrue(aging['allow_aging_open_loop_voltage_adjustment'])
        self.assertFalse(aging['effective_aging_required'])
        self.assertFalse(aging['aging_adjustment_applied'])
        self.assertEqual(aging['aging_ro_scaling_factor'], 1620)
        self.assertEqual(aging['aging_max_adjustment_uv'], 15000)

    def test_target_quotient_reference_is_signed_truncating_and_policy_aware(self):
        self.assertEqual(parser.cpr3_quot_adjustment(2377, 90000), 213)
        self.assertEqual(parser.cpr3_quot_adjustment(-2377, 90000), -213)
        self.assertEqual(parser.cpr3_quot_adjustment(2377, -90000), -213)
        self.assertEqual(parser.cpr3_quot_adjustment(-2377, -90000), 213)
        self.assertEqual(parser.cpr3_quot_adjustment(2377, 38000), 90)

        enabled = copy.deepcopy(self.cpr)
        enabled['aging_allow_voltage_adjustment'] = 1
        enabled_report = parser.build_report(
            sample_text(), 'synthetic-aging-enabled', enabled, b'\n')
        targets = enabled_report['reference_target_quotients']
        self.assertTrue(targets['aging_policy']['effective_aging_required'])
        self.assertFalse(targets['aging_policy']['aging_adjustment_applied'])
        self.assertFalse(targets['target_quotients_covered'])
        self.assertFalse(enabled_report['aging_covered'])
        self.assertFalse(enabled_report['calibration_complete'])

        broken = copy.deepcopy(self.cpr)
        broken['fused_closed_loop_voltage_adjustment_map'] = [0, 0, 0, 0, 1, 2, 3, 3]
        with self.assertRaisesRegex(parser.ObservationError, 'fused closed-loop map'):
            parser.reference_target_quotients(
                parser.parse_cpr4_observation(sample_text(), broken),
                broken,
                parser.reference_voltage_plan(
                    parser.parse_cpr4_observation(sample_text(), broken), broken))

    def test_parser_requires_explicit_fields_and_rejects_ambiguity(self):
        base = sample_text()
        obs = parser.parse_cpr4_observation(base, self.cpr)
        self.assertTrue(obs['force_highest_corner_present'])
        self.assertEqual(obs['force_highest_corner'], 0)

        with self.assertRaises(parser.ObservationError):
            parser.parse_cpr4_observation(base.replace(
                'CPR limitation = none\n', ''), self.cpr)
        with self.assertRaises(parser.ObservationError):
            parser.parse_cpr4_observation(base.replace(
                'gfx_corner: fuse_corner[2] open-loop= 802000 uV\n', ''), self.cpr)
        with self.assertRaises(parser.ObservationError):
            parser.parse_cpr4_observation(base.replace(
                'fuse_corner[2] open-loop= 802000 uV',
                'fuse_corner[2] open-loop= 802500 uV'), self.cpr)
        with self.assertRaises(parser.ObservationError):
            parser.parse_cpr4_observation(base.replace(
                'CPR limitation = none', 'CPR limitation = mystery'), self.cpr)

        # Equal endpoints without the nonzero info log must remain unknown,
        # not silently defaulted to force_highest_corner=0.
        ambiguous = sample_text(opp180=964000, opp710=964000)
        obs = parser.parse_cpr4_observation(ambiguous, self.cpr)
        self.assertFalse(obs['force_highest_corner_present'])
        self.assertIsNone(obs['force_highest_corner'])
        plan = parser.build_report(ambiguous, 'synthetic', self.cpr, ambiguous.encode())
        self.assertEqual(plan['reference_voltage_plan']['status'], 'blocked')
        self.assertEqual(plan['reference_voltage_plan']['coverage'], 'missing-fields')

        # An explicit force-highest log with equal endpoints is proven; a log
        # that contradicts unequal endpoints is rejected.
        forced = sample_text(opp180=964000, opp710=964000, force_log=True)
        obs = parser.parse_cpr4_observation(forced, self.cpr)
        self.assertTrue(obs['force_highest_corner_present'])
        self.assertEqual(obs['force_highest_corner'], 1)
        self.assertEqual(obs['force_highest_evidence'], 'nonzero-info-log')
        with self.assertRaises(parser.ObservationError):
            parser.parse_cpr4_observation(sample_text(force_log=True), self.cpr)

        unsupported = sample_text(limitation='unsupported chip')
        obs = parser.parse_cpr4_observation(unsupported, self.cpr)
        self.assertEqual(obs['limitation_value'], 2)
        plan = parser.build_report(unsupported, 'synthetic', self.cpr, unsupported.encode())
        self.assertEqual(plan['reference_voltage_plan']['status'], 'blocked')
        self.assertEqual(plan['reference_voltage_plan']['coverage'], 'unsupported-chip')
        self.assertFalse(plan['calibration_complete'])

        no_interp = sample_text(limitation='CPR disabled and no interpolation')
        obs = parser.parse_cpr4_observation(no_interp, self.cpr)
        self.assertEqual(obs['limitation_value'], 3)
        plan = parser.build_report(no_interp, 'synthetic', self.cpr, no_interp.encode())
        self.assertFalse(plan['reference_voltage_plan']['interpolation_allowed'])
        self.assertFalse(plan['reference_voltage_plan']['cpr_allowed_hw'])
        self.assertEqual(plan['reference_voltage_plan']['levels'][1]['open_loop_uv'],
                         668000)
        self.assertFalse(plan['calibration_complete'])
    def test_cpr4_model_fields_limitation_force_and_coverage_contract(self):
        supply = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuSupplyCore.h').read_text(
            encoding='utf-8')
        for token in (
                'kCprLimitationField = {41U, 46U, 47U}',
                'kCprForceHighestCornerField = {100U, 45U, 45U}',
                'kCprOffsetVoltageFields',
                'kCprAgingInitQuotDiffField',
                'bool limitation_present;',
                'bool force_highest_corner_present;',
                'Cpr4CalibrationStatus::FuseFieldsMissing',
                'Cpr4CalibrationStatus::InvalidLimitation',
                'Cpr4CalibrationStatus::InvalidForceHighestCorner',
                'Cpr4CalibrationStatus::UnsupportedChip',
                'computeCpr4Offline(const Cpr4FuseWords &fuses)',
                'computeCpr4OfflineWithDtbPolicy',
                'cpr_allowed_hw',
                'dt_allow_voltage_interpolation',
                'if (fuses.force_highest_corner != 0U)',
                'original[i] == 0x0fU ? i + 1U : safe',
                'voltage_source_level',
                'quotient_source_level',
                'mem_acc_selector = kCpr4MemAccVoltage[i]',
                'kCpr4TargetQuotients', 'kCpr4RoScalingFactors',
                'kCpr4ClosedLoopVoltageAdjustmentByComboUv',
                'kCpr4FusedClosedLoopVoltageAdjustmentMap',
                'cpr3QuotAdjustment', 'cpr3VoltageAdjustment',
                'cpr3EnforceIncreasingQuotients',
                'cpr3EnforceDecreasingQuotients',
                'offset_voltage_present', 'aging_init_quot_diff_present',
                'aging_measured_quot_diff_present',
                'result.target_quotients_covered =',
                'result.aging_covered =', 'result.calibration_complete = false',
                'Cpr4CalibrationCoverage::OpenLoopVoltageOnly',
                'Cpr4CalibrationCoverage::OpenLoopAndTargetQuotients'):
            self.assertIn(token, supply)
        self.assertNotIn('computeCpr4Offline(const Cpr4FuseWords &fuses,\n', supply)
        for forbidden in ('mapPhysical(', 'IOMemoryMap', 'readMmio(', 'writeMmio(',
                          'IODeviceMemory', 'spmiRead', 'spmiWrite'):
            self.assertNotIn(forbidden, supply)

    def test_no_new_hardware_fuse_probe_was_added(self):
        drivers = ROOT / 'drivers/CheeseburgerInput'
        names = {p.name for p in drivers.iterdir() if p.is_file()}
        self.assertFalse(any('A2B5' in name or 'Fuse' in name for name in names))
        native = (drivers / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertNotIn('cb-gpu-a2b5', native)
        adapter = (drivers / 'CheeseburgerGpuA2B4.h').read_text(encoding='utf-8')
        self.assertNotIn('0x00784000', adapter)
        self.assertNotIn('kCpr4FuseBase', adapter)
        self.assertNotIn('fuse_base', adapter)
        self.assertEqual((drivers / 'CheeseburgerGpuA2B4Core.h').read_text(
            encoding='utf-8').count('0x00784000'), 0)
        parser_source = (ROOT / 'tools/a540/parse_android_cpr4_dmesg.py').read_text(
            encoding='utf-8')
        for forbidden in ('subprocess', 'fastboot', 'adb ', 'socket', '/dev/mem',
                          'MMIO'):
            self.assertNotIn(forbidden, parser_source)

    def test_correction_and_read_path_audit_documentation(self):
        doc = (ROOT / 'tools/a540/A540-GPU-A2B5-CPR4-CALIBRATION.md').read_text(
            encoding='utf-8')
        flat = ' '.join(doc.replace('`', '').split())
        for token in (
                'e9a1651fef88ce220d297c07c2b674149305ddb79469ba2041511c14396681c1',
                '586000', '668000', '802000', '964000',
                '[7, 4, 5, 4]', '648000', '964000', '257 MHz', '660000',
                'limitation', 'force_highest_corner', '0x0F', '0x0E',
                'mem-acc', 'cpr3_map_fuse_base', 'devm_ioremap',
                'readq_relaxed', '0x00784000', 'no hardware probe',
                'target quotients', 'aging', 'calibration_complete=false',
                'write permit'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B5-CPR4-CALIBRATION.md',
                      (ROOT / 'tools/a540/README.md').read_text(encoding='utf-8'))
        a2b4 = (ROOT / 'tools/a540/A540-GPU-A2B4-PM8005-SNAPSHOT-CPR4.md').read_text(
            encoding='utf-8')
        self.assertIn('A2b.5 erratum', a2b4)
        self.assertIn('1120 mV >= 1088 mV', a2b4)
        self.assertIn('board_config_compatible', a2b4)

    def test_host_source_contains_actual_and_partial_binning_regressions(self):
        host = (ROOT / 'tests/macos/cheeseburger_gpu_supply_core.cpp').read_text(
            encoding='utf-8')
        for token in (
                'kCprLimitationField', 'kCprForceHighestCornerField',
                'Cpr4CalibrationStatus::UnsupportedChip',
                'Cpr4CalibrationStatus::FuseFieldsMissing',
                'force_highest_corner = 1U',
                'quotient_source_level == 2U',
                'quotient_source_level == 4U',
                'expected_observed_open',
                'r.level[0].open_loop_uv == 648000U',
                'r.level[7].open_loop_uv == 964000U',
                'r.initial_open_loop_uv == 660000U',
                'observed.fusing_rev = 2U',
                'observed.init_voltage[0] = 7U',
                'expected_observed_quotients', 'with_offsets.target_quotients_covered',
                'aging_missing', 'aged.target_quotients_covered',
                'cpr3QuotAdjustment', 'target_quotients_covered',
                'aging_covered', 'calibration_complete'):
            self.assertIn(token, host)


if __name__ == '__main__':
    unittest.main()