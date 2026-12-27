"""Static wiring and safety checks for the A2b.7 five-row QFPROM probe."""
from pathlib import Path
import json
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


def without_comments(text: str) -> str:
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('//'))


class CheeseburgerGpuA2B7Tests(unittest.TestCase):
    def test_component_and_build_registration(self):
        components = tomllib.loads((ROOT / 'components.toml').read_text(encoding='utf-8'))
        component = next(item for item in components['component']
                         if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2B7Core.h', 'CheeseburgerGpuA2B7.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA2B7', component['runtime_identifiers'])
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(
            encoding='utf-8'))
        self.assertNotIn('cb-gpu-a2b7=1', board['payload']['kernel_args'])
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2b7_core', 'CheeseburgerGpuA2B7Core.h')", build)
        verify = (ROOT / 'scripts/verify-cheeseburger-boot.py').read_text(encoding='utf-8')
        for token in ('--a2b7-resource', 'verify_adt_gate', 'verify_command_line',
                      'a2b7_gate_replay'):
            self.assertIn(token, verify)
        resource = (ROOT / 'scripts/a2b7-adt-resource.py').read_text(encoding='utf-8')
        for token in ('derive_from_dtb', 'VENDOR_DTB_SHA256', 'inject_into_board',
                      'verify_adt_gate', 'driver matching'):
            self.assertIn(token, resource)

    def test_native_wiring_is_default_off_and_mutually_exclusive(self):
        native = (INPUT / 'NativeCheeseburgerInput.cpp').read_text(encoding='utf-8')
        self.assertIn('#include "CheeseburgerGpuA2B7.h"', native)
        self.assertEqual(native.count('cheeseburger_gpu_a2b7_io::runGpuA2B7Once();'), 1)
        self.assertIn('PE_parse_boot_argn(\n                    "cb-gpu-a2b7"', native)
        self.assertGreater(native.index('cheeseburger_gpu_a2b7_io::runGpuA2B7Once();'),
                           native.index('hardwareReady = pmic_.init'))
        self.assertIn('} else if (a2b4_selected) {', native)
        self.assertIn('cheeseburger_gpu_a2b4_io::runGpuA2B4Once(pmic_);', native)
        self.assertIn('if (!a2b3_selected) {', native)
        self.assertIn('if (!a2b4_selected) {', native)
        self.assertIn('if (!a2b7_selected) {', native)
        early = native[native.index('void native_cheeseburger_input_start'):]
        for call in ('cheeseburger_gpu_a2b_io::runGpuA2BOnce();',
                     'cheeseburger_gpu_a2a3_io::runGpuA2A3Once();',
                     'cheeseburger_gpu_a2a2_io::runGpuA2A2Once();',
                     'cheeseburger_gpu_a2a1_io::runGpuA2A1Once();',
                     'cheeseburger_gpu_a2_io::runGpuA2AOnce();',
                     'cheeseburger_gpu_a1_io::runGpuA1Once();'):
            self.assertIn(call, early)

    def test_adapter_is_one_shot_read_only_five_row_only(self):
        source = (INPUT / 'CheeseburgerGpuA2B7.h').read_text(encoding='utf-8')
        code = without_comments(source)
        self.assertIn('/chosen/unixnu-gpu-qfprom-a2b7', code)
        self.assertIn('readResourceNode()', code)
        self.assertIn('validateResourceNode(properties)', code)
        self.assertNotIn('/soc/cpr4-ctrl@5061000', code)
        self.assertEqual(code.count('IODeviceMemory::withRange('), 1)
        self.assertIn('kIOMapAnywhere | kIOMapReadOnly | kIOMapInhibitCache', code)
        self.assertIn('static cheeseburger_gpu_a1::OnceGate once = {false};', code)
        self.assertIn('if (!once.tryEnter()) return;', code)
        self.assertEqual(code.count('readFuse64('), 6)
        for assignment in (
                'rows.row39 = readFuse64(',
                'rows.row41 = readFuse64(',
                'rows.row65 = readFuse64(',
                'rows.row66 = readFuse64(',
                'rows.row100 = readFuse64('):
            self.assertEqual(code.count(assignment), 1)
        self.assertNotIn('for (', code)
        self.assertNotIn('while (', code)
        self.assertNotIn('IOSleep(', code)
        self.assertNotIn('IODelay(', code)
        lowered = code.lower()
        for forbidden in ('writegcc', 'writestate', 'spmiwrite', 'writemmio',
                          'writel(', 'writeq(', 'ml_io_map', 'rpm', 'kgsl',
                          'smmu', 'zap', 'gpucc', 'gdsc', 'smc', 'thread_'):
            self.assertNotIn(forbidden, lowered)
        logs = re.findall(r'IOLog\((.*?)\);', code, re.S)
        self.assertGreaterEqual(len(logs), 8)
        joined_logs = '\n'.join(logs)
        for raw_name in ('rows.', 'row39', 'row41', 'row65', 'row66', 'row100'):
            self.assertNotIn(raw_name, joined_logs)
        for token in ('"cb-gpu-a2b7"', '"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"',
                      '"cb-gpu-a2a1"', '"cb-gpu-a2a2"', '"cb-gpu-a2a3"',
                      '"cb-gpu-a2b"', '"cb-gpu-a2b3"', '"cb-gpu-a2b4"'):
            self.assertIn(token, code)
        for token in ('stage=fuse', 'stage=init', 'stage=offset', 'stage=aging',
                      'stage=summary', 'writes=0', 'reads=%u'):
            self.assertIn(token, code)

    def test_core_contract_and_host_regressions_are_present(self):
        core = (INPUT / 'CheeseburgerGpuA2B7Core.h').read_text(encoding='utf-8')
        for token in ('kFuseBase = 0x00784000ULL', 'kFuseSize = 0x00001000U',
                      'kFuseRowCount = 5U', 'kFuseRows[kFuseRowCount] = {39U, 41U, 65U, 66U, 100U}',
                      'kReadCount = kFuseRowCount', 'kWriteCount = 0U',
                      'kCpr4Compatible', 'kResourceNodeName',
                      'unixnu-gpu-qfprom-a2b7', 'kSourcePath',
                      '"/soc/cpr4-ctrl@5061000"', 'kPinnedVendorDtbSha256',
                      'validateResourceNode', 'DriverMatchPropertyPresent',
                      'MissingResourceNode', 'a2b7Gate', 'ConflictA2B4',
                      'fuseReadPlanValid', 'evaluateFuseRows',
                      'offset_zero_candidate'):
            self.assertIn(token, core)
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b7_core.cpp').read_text(
            encoding='utf-8')
        for token in ('kReadCount == 5U', 'kWriteCount == 0U',
                      'a2b7Gate(inputs) == GateDecision::Disabled',
                      'ConflictA2B4', 'resource-node-missing', 'signedMagnitude',
                      'validateResourceNode(resource)',
                      'ResourceGateStatus::BadSourceCompatible',
                      'FusingRevisionMismatch', 'LimitationMismatch',
                      'InitVoltageMismatch', 'ForceHighestMismatch',
                      'offset_zero_candidate'):
            self.assertIn(token, host)

    def test_documentation_and_evidence_boundary(self):
        doc = (ROOT / 'tools/a540/A540-GPU-A2B7-QFPROM-READ-PROBE.md').read_text(
            encoding='utf-8')
        flat = ' '.join(doc.replace('`', '').split())
        for token in ('default-off', 'cb-gpu-a2b7', '0x00784000',
                      'rows 39, 41, 65, 66 and 100', 'five 64-bit reads',
                      'writes=0', 'kIOMapReadOnly', 'kIOMapInhibitCache',
                      'no hardware execution', 'explicit user authorization',
                      'not a write path', 'raw fuse rows',
                      '/chosen/unixnu-gpu-qfprom-a2b7', 'driver matching',
                      'unixnu,dtb-sha256', 'missing-resource-node',
                      'cpr4_com_bridge.py', 'access-proof-missing',
                      'cross-boot', 'volatile load', 'global hardware exclusivity',
                      'old package', 'reads=5 writes=0 zero=1',
                      'access-proof-missing', 'HB=2..4231',
                      '6,101 UXNL1 frames', 'no flash, erase'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B7-QFPROM-READ-PROBE.md',
                      (ROOT / 'tools/a540/README.md').read_text(encoding='utf-8'))
        audit = json.loads((ROOT / 'tools/a540/evidence/20g81-cpr4-fuse-read-path.json').read_text(
            encoding='utf-8'))
        self.assertEqual(
            audit['dtb_region_users']['named_fuse_or_qfprom_consumers'], 7)
        self.assertFalse(audit['qualification']['hardware_read_allowed'])


if __name__ == '__main__':
    unittest.main()
