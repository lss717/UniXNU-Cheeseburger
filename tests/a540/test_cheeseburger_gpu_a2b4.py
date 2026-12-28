"""Static, source and evidence checks for GPU-A2b.4 PM8005 snapshot/CPR4."""
from pathlib import Path
import json
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


def code_lines(text):
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('//'))


def log_formats(text):
    result = []
    for match in re.finditer(r'IOLog\((.*?)\);', text, re.S):
        body = match.group(1)
        i = 0
        parts = []
        while i < len(body):
            while i < len(body) and body[i].isspace():
                i += 1
            if i >= len(body) or body[i] != '"':
                break
            i += 1
            buf = []
            while i < len(body):
                ch = body[i]
                if ch == '\\':
                    buf.append(body[i:i + 2])
                    i += 2
                    continue
                if ch == '"':
                    i += 1
                    break
                buf.append(ch)
                i += 1
            parts.append(''.join(buf))
        if parts:
            raw = ''.join(parts).replace('\\n', '\n').replace('\\t', '\t')
            result.append(raw)
    return result


def worst_length(fmt):
    def repl(match):
        token = match.group(0)
        if token == '%%':
            return '%'
        if token.endswith('s'):
            return 's' * 32
        if token == '%llx':
            return 'f' * 16
        if token == '%llu':
            return '9' * 20
        if token == '%08x':
            return 'f' * 8
        if token == '%03x':
            return 'f' * 3
        if token == '%04x':
            return 'f' * 4
        if token == '%02x':
            return 'f' * 2
        if token.endswith('x'):
            return 'f' * 8
        return '9' * 10
    return len(re.sub(r'%%|%(?:0[0-9]+)?(?:ll)?[uxXs]', repl, fmt))


class CheeseburgerGpuA2B4Tests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2B4Core.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2B4.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')
        self.supply = read('drivers/CheeseburgerInput/CheeseburgerGpuSupplyCore.h')
        self.evidence = json.loads(read('tools/a540/evidence/20g81-board-inventory.json'))
    def test_default_off_after_pmic_init_and_exclusive_gate(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2B4Core.h', 'CheeseburgerGpuA2B4.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA2B4', component['runtime_identifiers'])
        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        self.assertNotIn('cb-gpu-a2b4=1', board['payload']['kernel_args'])
        self.assertIn('#include "CheeseburgerGpuA2B4.h"', self.native)
        pmic_init = self.native.index('hardwareReady = pmic_.init(')
        keys_log = self.native.index('CB-IN keys init arb=')
        call4 = self.native.index('cheeseburger_gpu_a2b4_io::runGpuA2B4Once(pmic_);')
        call3 = self.native.index('cheeseburger_gpu_a2b3_io::runGpuA2B3Once(pmic_);')
        self.assertLess(pmic_init, keys_log)
        self.assertLess(keys_log, call4)
        self.assertLess(keys_log, call3)
        start = self.native.index('extern "C" void native_cheeseburger_input_start')
        start_text = self.native[start:]
        self.assertIn('if (!a2b3_selected)', start_text)
        self.assertIn('if (!a2b4_selected)', start_text)
        self.assertIn('"cb-gpu-a2b4"', start_text)
        self.assertIn('cheeseburger_gpu_a2b_io::runGpuA2BOnce();', start_text)

        for token in ('ConflictW1', 'ConflictA1', 'ConflictA2A',
                      'ConflictA2A1', 'ConflictA2A2', 'ConflictA2A3',
                      'ConflictA2B', 'ConflictA2B3', 'kFts426Type = 0x1cU',
                      'kFts426Subtype = 0x0aU', 'fts426IdentityStatus',
                      'IdentityMatchStatus::WrongType',
                      'IdentityMatchStatus::WrongSubtype',
                      'kPm8005VoltageLsb = 0x40U', 'kPm8005VoltageMsb = 0x41U',
                      'kPm8005Mode = 0x45U', 'kPm8005Enable = 0x46U',
                      'kPm8005StepCtrl = 0x61U',
                      'kPm8005UpperLimitLsb = 0x68U',
                      'kPm8005UpperLimitMsb = 0x69U',
                      'kFtsmps426StepUv = 4000U',
                      'kPm8005Pvt1MinUv = 516000U',
                      'kPm8005Pvt1MaxUv = 1088000U',
                      'decodePm8005Voltage', 'decodePm8005Mode',
                      'decodePm8005Enable', 'decodePm8005Step',
                      'evaluatePm8005Config', 'configObserverCommandWrites',
                      'pmicPeripheralWrites',
                      'totalObserverCommandWrites'):
            self.assertIn(token, self.core)

    def test_adapter_reads_only_whitelist_after_exact_identity_and_never_writes(self):
        code = code_lines(self.adapter)
        self.assertIn('IOLockLock(pmic.lock_)', code)
        self.assertIn('IOLockUnlock(pmic.lock_)', code)
        lock = code.index('IOLockLock(pmic.lock_)')
        unlock = code.index('IOLockUnlock(pmic.lock_)')
        locked = code[lock:unlock]
        self.assertIn('readMmio(', locked)
        for forbidden in ('spmiReadAt(', 'spmiReadPairAt(', 'spmiWriteAtRaw(',
                          'spmiWriteAtLocked(', 'writeMmio(', 'IOLog('):
            self.assertNotIn(forbidden, locked)
        self.assertEqual(code.count('pmic.spmiReadPairAt('), 2)
        self.assertEqual(code.count('pmic.spmiReadAt('), 5)
        self.assertEqual(code.count('pmic.spmiWrite'), 0)
        for token in ('kQpnpTypeRegister', 'kQpnpSubtypeRegister',
                      'kPm8005VoltageLsb', 'kPm8005UpperLimitLsb',
                      'kPm8005Mode', 'kPm8005Enable', 'kPm8005StepCtrl',
                      'kFts426Type', 'id_status != IdentityMatchStatus::Ok',
                      'mapPhysical(', 'observer_address', 'kSpmiV3ChannelBytes',
                      'pmicwr=0', 'obswr='):
            self.assertIn(token, code)
        type_gate = code.index('identity.type_read == ReadOutcome::Ok')
        config_gate = code.index('pmic.spmiReadPairAt(')
        self.assertLess(type_gate, config_gate)
        self.assertLess(code.index('if (id_status != IdentityMatchStatus::Ok)'),
                        config_gate)
    def test_short_logs_and_full_snapshot_output(self):
        formats = [fmt for fmt in log_formats(self.adapter)
                   if fmt.startswith('CB-GA2B4')]
        self.assertTrue(formats)
        for fmt in formats:
            self.assertLessEqual(worst_length(fmt), 160, fmt)
            self.assertEqual(fmt.count('\n'), 1, fmt)
            self.assertTrue(fmt.endswith('\n'), fmt)
        joined = '\n'.join(formats)
        for token in (
                'CB-GA2B4 stage=gate source=bootarg',
                'CB-GA2B4 board ok=',
                'CB-GA2B4 pmic arb=',
                'CB-GA2B4 map result=',
                'CB-GA2B4 id result=',
                'CB-GA2B4 cfg set rd=',
                'CB-GA2B4 cfg mode rd=',
                'CB-GA2B4 cfg en rd=',
                'CB-GA2B4 cfg uls rd=',
                'CB-GA2B4 cfg step rd=',
                'CB-GA2B4 cfg summary result=',
                'sw=%u setb=%u setle=%u ulsb=%u hw=%u compat=%u',
                'CB-GA2B4 writes obswr=',
                'CB-GA2B4 stage=done result='):
            self.assertIn(token, joined)

    def test_pair_read_primitive_is_bounded_and_single_byte_path_unchanged(self):
        pmic = read('drivers/CheeseburgerInput/CheeseburgerPmic.h')
        core = read('drivers/CheeseburgerInput/CheeseburgerPmicCore.h')
        self.assertIn('bool spmiReadAt(', pmic)
        self.assertIn('bool spmiReadPairAt(', pmic)
        self.assertIn('spmiExtReadLCommandBytes(offset, 2U)', pmic)
        pair_start = pmic.index('bool spmiReadPairAt(')
        pair_end = pmic.index('\n    // One SPMI extended write.', pair_start)
        pair = pmic[pair_start:pair_end]
        self.assertEqual(pair.count('IOLockLock(lock_)'), 1)
        self.assertEqual(pair.count('IOLockUnlock(lock_)'), 2)
        self.assertEqual(pair.count('writeMmio('), 1)
        self.assertIn('raw >> 8U', pair)
        self.assertIn('spmiExtReadLCommandBytes', core)
        self.assertIn('length == 0U || length > 4U', core)
        host = read('tests/macos/cheeseburger_pmic_core.cpp')
        self.assertIn('spmiExtReadLCommandBytes(0x40U, 2U) == 0x08000401U', host)

    def test_cpr4_offline_model_matches_dtb_and_source_regression(self):
        for token in ('kCpr4VoltageStepUv = 4000U',
                      'kCpr4AllowVoltageInterpolation = true',
                      'kCpr4ScaledOpenLoopAsCeiling = true',
                      'kCpr4FloorToCeilingMaxRangePresent = true',
                      'kCpr4VoltageCeilingByComboUv',
                      'kCpr4FuseAdjustmentByComboUv',
                      'kCpr4FloorToCeilingMaxRangeUv',
                      'cpr3Interpolate', 'cpr3RoundUpVoltage',
                      'computeCpr4Offline', 'Cpr4OfflineResult',
                      'partial_binning_override', 'mem_acc_encoded_mask',
                      'limitation_present', 'force_highest_corner_present',
                      'quotient_source_level', 'computeCpr4Offline(const Cpr4FuseWords &fuses)',
                      'Cpr4CalibrationStatus::FuseFieldsMissing',
                      'Cpr4CalibrationStatus::UnsupportedChip',
                      'Cpr4CalibrationStatus::InvalidLimitation',
                      'Cpr4CalibrationStatus::InvalidForceHighestCorner',
                      'Cpr4CalibrationCoverage::OpenLoopVoltageOnly',
                      'target_quotients_covered', 'aging_covered',
                      'calibration_complete'):
            self.assertIn(token, self.supply)
        host = read('tests/macos/cheeseburger_gpu_supply_core.cpp')
        for token in ('expected_open', 'expected_floor', 'expected_rev0_open',
                      'expected_no_interp_open', 'expected_pb_open',
                      'initial_open_loop_uv == 616000U',
                      'initial_mem_acc_mask == 1U',
                      'Cpr4CalibrationStatus::FuseWordsMissing',
                      'Cpr4CalibrationStatus::InvalidFusingRevision',
                      'Cpr4CalibrationStatus::InvalidFuseValue'):
            self.assertIn(token, host)
    def test_dtb_evidence_pins_interpolation_tables_and_limits(self):
        cpr = self.evidence['board']['gfx_power']['cpr4']
        self.assertEqual(cpr['voltage_step_uv'], 4000)
        self.assertTrue(cpr['allow_voltage_interpolation'])
        self.assertTrue(cpr['scaled_open_loop_voltage_as_ceiling'])
        self.assertEqual(cpr['voltage_floor_uv'],
                         [516000, 516000, 532000, 584000, 632000, 672000, 712000, 756000])
        self.assertEqual(cpr['floor_to_ceiling_max_range_uv'],
                         [40000, 40000, 40000, 40000, 40000, 40000, 50000, 50000])
        self.assertEqual(cpr['voltage_ceiling_by_combo_uv'][0],
                         [716000, 716000, 772000, 880000, 908000, 948000, 1016000, 1088000])
        self.assertEqual(cpr['voltage_ceiling_by_combo_uv'][1],
                         [724000, 724000, 772000, 832000, 916000, 968000, 1024000, 1088000])
        self.assertEqual(cpr['open_loop_voltage_fuse_adjustment_by_combo_uv'][0],
                         [60000, 0, 0, 0])
        self.assertEqual(cpr['mem_acc_voltage'], [1, 1, 1, 2, 2, 2, 2, 2])
        self.assertEqual(cpr['mem_acc_supply']['corner_acc_map'], [1, 0])

    def test_build_wiring_and_documentation(self):
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2b4_core', 'CheeseburgerGpuA2B4Core.h')", build)
        for name in ('CheeseburgerGpuA2B4Core.h', 'CheeseburgerGpuA2B4.h'):
            self.assertIn(f"ROOT / 'drivers/CheeseburgerInput/{name}'", build)
        host = read('tests/macos/cheeseburger_gpu_a2b4_core.cpp')
        for token in ('WrongType', 'WrongSubtype', 'VoltageOutOfBoardRange',
                      'InvalidVoltageStep', 'LimitsInconsistent',
                      'UpperLimitBelowBoardMax', 'byte-swapped',
                      'board_config_compatible', 'set_in_board', 'set_le_uls',
                      'uls_covers_board', 'pmicPeripheralWrites'):
            self.assertIn(token, host)
        doc = read('tools/a540/A540-GPU-A2B4-PM8005-SNAPSHOT-CPR4.md')
        flat = ' '.join(doc.replace('`', '').split())
        for token in ('FDT #3', 'qcom,allow-voltage-interpolation',
                      '0x1c', '0x0a', '0x40', '0x41', '0x45', '0x46',
                      '0x68', '0x69', '0x61', '4 mV', 'pmicwr=0',
                      'qcom,cpr-scaled-open-loop-voltage-as-ceiling',
                      '516000', '1088000', 'CPR4', 'mem-acc',
                      '4/8 fuse', 'no write', 'A2b.5 erratum',
                      'set_in_board', 'set_le_uls', 'uls_covers_board',
                      'board_config_compatible'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B4-PM8005-SNAPSHOT-CPR4.md', read('tools/a540/README.md'))


if __name__ == '__main__':
    unittest.main()