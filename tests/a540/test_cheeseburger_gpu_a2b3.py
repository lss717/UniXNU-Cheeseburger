"""Static and evidence checks for GPU-A2b.3 PM8005 S1 visibility."""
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
        if token == '%02x':
            return 'f' * 2
        if token.endswith('x'):
            return 'f' * 8
        return '9' * 10
    return len(re.sub(r'%%|%(?:0[0-9]+)?(?:ll)?[uxXs]', repl, fmt))


class CheeseburgerGpuA2B3Tests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2B3Core.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2B3.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')
        self.evidence = json.loads(read('tools/a540/evidence/20g81-board-inventory.json'))

    def test_default_off_after_pmic_init_and_old_probe_suppression(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2B3Core.h', 'CheeseburgerGpuA2B3.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA2B3', component['runtime_identifiers'])
        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        self.assertNotIn('cb-gpu-a2b3=1', board['payload']['kernel_args'])
        self.assertIn('#include "CheeseburgerGpuA2B3.h"', self.native)
        pmic_init = self.native.index('hardwareReady = pmic_.init(')
        call = self.native.index('cheeseburger_gpu_a2b3_io::runGpuA2B3Once(pmic_);')
        keys_log = self.native.index('CB-IN keys init arb=')
        self.assertLess(pmic_init, keys_log)
        self.assertLess(keys_log, call)
        start = self.native.index('extern "C" void native_cheeseburger_input_start')
        start_text = self.native[start:]
        self.assertIn('if (!a2b3_selected)', start_text)
        self.assertIn('cb-gpu-a2b3', start_text)
        self.assertIn('cheeseburger_gpu_a2b_io::runGpuA2BOnce();', start_text)
        self.assertLess(start_text.index('if (!a2b3_selected)'),
                        start_text.index('cheeseburger_gpu_a2b_io::runGpuA2BOnce();'))
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2b3_core', 'CheeseburgerGpuA2B3Core.h')", build)
        for name in ('CheeseburgerGpuA2B3Core.h', 'CheeseburgerGpuA2B3.h'):
            self.assertIn(f"ROOT / 'drivers/CheeseburgerInput/{name}'", build)

    def test_gate_mapping_and_identity_contract(self):
        for token in ('kPm8005Sid = 5U', 'kPm8005S1Base = 0x1400U',
                      'kPm8005S1Ppid = 0x514U', 'kSpmiExpectedEe = 0U',
                      'kSpmiReservedApid = 0x1ffU', 'kQpnpTypeRegister = 0x04U',
                      'kQpnpSubtypeRegister = 0x05U', 'spmiArbIsV3',
                      'spmiV3ObserverAddress', 'analyzePm8005Mapping',
                      'MappingStatus::DuplicateMapping', 'MappingStatus::ReservedApid',
                      'MappingStatus::ForeignOwner', 'MappingStatus::OwnerInvalid',
                      'MappingStatus::InvalidMap', 'MappingStatus::NoMapping',
                      'ConflictW1', 'ConflictA2B', 'wrong-board', 'arb-version',
                      'identityStatus', 'IdentityStatus::TypeTimeout',
                      'IdentityStatus::SubtypeTimeout', 'observerCommandWrites',
                      'pmicPeripheralWrites'):
            self.assertIn(token, self.core)
        host = read('tests/macos/cheeseburger_gpu_a2b3_core.cpp')
        for token in ('ConflictW1', 'ConflictA2B', 'wrong-board', 'ForeignOwner',
                      'DuplicateMapping', 'ReservedApid', 'NoMapping', 'TypeTimeout',
                      'SubtypeTimeout', 'pmicPeripheralWrites', '0x00051400U',
                      'spmiV3ObserverAddress'):
            self.assertIn(token, host)

    def test_adapter_uses_existing_owner_lock_without_recursive_read_or_pmic_write(self):
        code = code_lines(self.adapter)
        self.assertIn('pmic.core_', code)
        self.assertIn('pmic.cnfg_', code)
        self.assertIn('IOLockLock(pmic.lock_)', code)
        self.assertIn('IOLockUnlock(pmic.lock_)', code)
        lock = code.index('IOLockLock(pmic.lock_)')
        unlock = code.index('IOLockUnlock(pmic.lock_)')
        locked = code[lock:unlock]
        self.assertIn('readMmio(', locked)
        for forbidden in ('spmiReadAt(', 'readRegister(', 'spmiWriteAtRaw(',
                          'spmiWriteAtLocked('):
            self.assertNotIn(forbidden, locked)
        after = code[unlock:]
        self.assertIn('pmic.spmiReadAt(', after)
        self.assertEqual(code.count('pmic.spmiReadAt('), 2)
        for forbidden in ('writeMmio(', 'spmiWriteAtRaw(', 'spmiWriteAtLocked(',
                          'writeRegister(', 'pmic.obsMap_', 'pmic.channel_',
                          'pmic.rwChannel_', 'findApid('):
            self.assertNotIn(forbidden, code)
        self.assertNotIn('pmic.spmiWrite', code)
        self.assertIn('mapPhysical(observer_address', code)
        self.assertIn('cheeseburger_pmic::SpmiLane lane = {};', code)
        self.assertIn('kSpmiV3ChannelBytes', code)
        self.assertIn('kQpnpTypeRegister', code)
        self.assertIn('kQpnpSubtypeRegister', code)
        self.assertIn('pmicwr=0', code)
        self.assertIn('obswr=', code)

    def test_short_logs_and_full_coverage(self):
        formats = [fmt for fmt in log_formats(self.adapter)
                   if fmt.startswith('CB-GA2B3')]
        self.assertTrue(formats)
        for fmt in formats:
            self.assertLessEqual(worst_length(fmt), 160, fmt)
            self.assertEqual(fmt.count('\n'), 1, fmt)
            self.assertTrue(fmt.endswith('\n'), fmt)
        joined = '\n'.join(formats)
        for token in ('CB-GA2B3 stage=gate source=bootarg', 'CB-GA2B3 board ok=',
                      'CB-GA2B3 pmic arb=', 'CB-GA2B3 map result=',
                      'CB-GA2B3 map raw=', 'CB-GA2B3 id result=',
                      'CB-GA2B3 id writes obswr=', 'CB-GA2B3 stage=done result='):
            self.assertIn(token, joined)
        code = code_lines(self.adapter)
        for token in ('cb-gpu-a2b3', 'pmic-unmapped', 'observer-map'):
            self.assertIn(token, code)
        for token in ('w1-conflict', 'a1-conflict', 'a2a-conflict',
                      'a2a1-conflict', 'a2a2-conflict', 'a2a3-conflict',
                      'a2b-conflict'):
            self.assertIn(token, self.core)

    def test_board_evidence_pins_spmi_identity_and_source(self):
        pm8005 = self.evidence['board']['gfx_power']['cpr4']['pm8005_s1']
        self.assertEqual(pm8005['spmi']['sid'], 5)
        self.assertEqual(pm8005['spmi']['usid'], 0)
        self.assertEqual(pm8005['spmi']['ppid'], '0x514')
        self.assertEqual(pm8005['spmi']['ee'], 0)
        self.assertEqual(pm8005['spmi']['reserved_chan'], 511)
        self.assertFalse(pm8005['spmi']['force_type_present'])
        self.assertEqual(pm8005['spmi']['type_register'], '0x04')
        self.assertEqual(pm8005['spmi']['subtype_register'], '0x05')
        self.assertIn('SID 5/PPID 0x514', ' '.join(self.evidence['board']['gfx_power']['blockers']))
        doc = read('tools/a540/A540-GPU-A2B3-PM8005-VISIBILITY.md')
        flat = ' '.join(doc.replace('`', '').split())
        for token in ('FDT #3', 'qcom,ee = <0>', 'PPID 0x514', 'findApid',
                      'spmi-pmic-arb.c:1061-1073', 'QPNP_COMMON_REG_TYPE = 0x04',
                      'QPNP_COMMON_REG_SUBTYPE = 0x05', 'obswr', 'pmicwr=0',
                      'no recursive locked read', 'after pmic_.init()',
                      'OwnerBoot', 'HistoricalAck', 'SoftwareCache', 'VoltageReadback',
                      'unknown-baseline', 'no partial multi-key submission'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B3-PM8005-VISIBILITY.md', read('tools/a540/README.md'))

    def test_mx_hardening_tokens_in_static_test(self):
        mx = read('tests/a540/test_cheeseburger_gpu_a2b2.py')
        for token in ('MxBaselineSource', 'HistoricalAck', 'SoftwareCache',
                      'VoltageReadback', 'multi-key', 'baseline-unknown',
                      'MxCellState', 'buildMxRequest'):
            self.assertIn(token, mx)


if __name__ == '__main__':
    unittest.main()
