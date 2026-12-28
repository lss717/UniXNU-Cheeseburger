"""Checks for the default-off GPU-A2a.1 bounded GCC BIMC_GFX experiment."""
from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
INPUT = ROOT / 'drivers/CheeseburgerInput'


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


def code_lines(text):
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('//'))


class CheeseburgerGpuA2A1Tests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A1Core.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A1.h')
        self.a2core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2Core.h')
        self.a2adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')

    def test_default_off_and_conflict_gate(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2A1Core.h', 'CheeseburgerGpuA2A1.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA21', component['runtime_identifiers'])

        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        args = ' '.join(board['payload']['kernel_args'])
        self.assertNotIn('cb-gpu-a2a1=1', args)
        self.assertNotIn('cb-gpu-a2a=1', args)

        self.assertIn('"cb-gpu-a2a1"', self.adapter)
        self.assertIn('if (!requested_present || requested != 1U) return;', self.adapter)
        for token in ('"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"'):
            self.assertIn(token, self.adapter)
        self.assertIn('a2a1Gate(', self.adapter)
        for token in ('ConflictW1', 'ConflictA1', 'ConflictA2A', 'w1-conflict',
                      'a1-conflict', 'a2a-conflict'):
            self.assertIn(token, self.core)
        self.assertIn('once.tryEnter()', self.adapter)
        self.assertIn('LogPolicyState::Enabled', self.adapter)
        self.assertIn('boardIdentityMatches', self.adapter)
        self.assertIn('pinnedResourcePlanValid', self.adapter)

    def test_adapter_scope_only_gcc_bimc_gfx_register(self):
        code = code_lines(self.adapter)
        self.assertEqual(code.count('IODeviceMemory::withRange('), 1)
        self.assertIn('mapGccRwWindow(res.gcc_base, res.gcc_bytes)', code)
        self.assertNotIn('kIOMapReadOnly', code)
        self.assertNotIn('kIOMapWrite', code)
        self.assertIn('kIOMapInhibitCache', code)
        self.assertEqual(code.count('readGccState32(gcc, res.bimc_gfx_offset)'), 4)
        self.assertEqual(code.count('readGccState32('), 5)   # 4 calls + definition
        self.assertEqual(code.count('writeGccState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertEqual(code.count('writeGccState32('), 3)  # 2 calls + definition
        self.assertNotIn('writeMmio(', code)
        for forbidden in ('0x0506', '0x0504', '0x05000000', '0x05040000', '0x71004',
                          '0x71010', 'rpm', 'kgsl', 'smmu', 'zap', 'gfx3d', 'gdsc',
                          'subsystem_get'):
            self.assertNotIn(forbidden, code.lower())
        # At most two writes, both only to the pinned BIMC_GFX offset.
        self.assertIn('writes_max=2', code)
        self.assertIn('release=clear-own-bit', code)
        self.assertIn('baseline=off-required', code)
        self.assertIn('IODelay(m.enable_polls == 0U ? res.enable_pre_delay_us',
                      code)
        self.assertIn('IODelay(res.poll_delay_us)', code)

    def test_core_state_machine_contract(self):
        for token in ('kGccBimcGfxOffset = 0x00046040U',
                      'kBimcEnableBit = 1U << 0U',
                      'kBimcStatusShift = 28U',
                      'kBimcStatusOn = 0x0U', 'kBimcStatusOnNoC = 0x2U',
                      'kBimcStatusOff = 0x8U',
                      'kEnablePreDelayUs = 5U', 'kPollDelayUs = 1U',
                      'kMaxEnablePolls = 500U', 'kMaxReleasePolls = 500U',
                      'classifyBaseline', 'classifyEnableObservation',
                      'classifyReleaseObservation', 'enableWriteValue',
                      'releaseWriteValue', 'BaselineClass::AlreadyHeld',
                      'already-held', 'baseline-conflict-on', 'baseline-unknown',
                      'enable-timeout', 'enable-bit-lost', 'enable-poll-invalid',
                      'release-read-invalid', 'release-write-not-stuck',
                      'release-not-stuck', 'restored-off', 'released-still-on',
                      'uncertain-invalid', 'machineResult'):
            self.assertIn(token, self.core)
        # The release write value must be derived from a fresh read, not the
        # original baseline; the API only accepts a current observation.
        self.assertIn('releaseWriteValue(uint32_t current_raw)', self.core)
        self.assertIn('return current_raw & ~kBimcEnableBit;', self.core)

    def test_host_regression_covers_boundaries(self):
        host = read('tests/macos/cheeseburger_gpu_a2a1_core.cpp')
        for token in ('ReadBaseline', 'WriteEnable', 'PollEnable', 'ReadRelease',
                      'WriteRelease', 'PollRelease', 'kMaxEnablePolls',
                      'kMaxReleasePolls', 'already-held', 'baseline-conflict-on',
                      'baseline-unknown', 'enable-timeout', 'enable-bit-lost',
                      'release-read-invalid', 'release-write-not-stuck',
                      'released-still-on', 'uncertain-invalid', 'restored-off',
                      'm.release_value != m.baseline_raw', '0x00004001U',
                      '0x80000000U', '0x80000001U', '0xffffffffU'):
            self.assertIn(token, host)

    def test_wiring_build_and_native_order(self):
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2a1_core', 'CheeseburgerGpuA2A1Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A1Core.h'", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A1.h'", build)
        self.assertIn('#include "CheeseburgerGpuA2A1.h"', self.native)
        self.assertIn('cheeseburger_gpu_a2a1_io::runGpuA2A1Once();', self.native)
        a2a1 = self.native.index('cheeseburger_gpu_a2a1_io::runGpuA2A1Once();')
        a2a = self.native.index('cheeseburger_gpu_a2_io::runGpuA2AOnce();')
        a1 = self.native.index('cheeseburger_gpu_a1_io::runGpuA1Once();')
        self.assertLess(a2a1, a2a)
        self.assertLess(a2a, a1)
        # A2a remains the zero-write probe and keeps its own gate.
        self.assertIn('gpuA2aGate(', self.a2adapter)
        self.assertIn('kCurrentWriteContract', self.a2adapter)
        self.assertIn('runGpuA2AOnce', self.a2adapter)
        self.assertNotIn('writeGccState32', self.a2adapter)

    def test_documentation_and_readme(self):
        doc = read('tools/a540/A540-GPU-A2A1-BIMC-GFX-CLOCK.md')
        flat = ' '.join(doc.split())
        for token in ('GCC_BIMC_GFX_CBCR', '0x00046040', 'GCC_GPU_CFG_AHB_CBCR',
                      'GCC_GPU_BIMC_GFX_CBCR', 'HALT_CHECK_MAX_LOOPS', 'HALT',
                      'no_halt_check_on_disable', 'toggle_memory', 'has_sibling',
                      'check_enable_bit', 'mem_clk', 'pwrrail', 'axi',
                      'gcc_bimc_gfx_clk', 'gcc_gpu_cfg_ahb_clk',
                      'gcc_gpu_bimc_gfx_clk', '0x80000000', 'enables',
                      'result=tested', 'writes=2', 'released-still-on',
                      'does not authorize device access', 'Never retry'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2A1-BIMC-GFX-CLOCK.md', read('tools/a540/README.md'))

    def test_a2a_diagnostic_does_not_report_unproven_zero_as_measured(self):
        self.assertIn('evidenceStateName(plan.owner)', self.a2adapter)
        self.assertIn('evidenceStateName(plan.upstream)', self.a2adapter)
        self.assertIn('evidenceStateName(plan.rollback)', self.a2adapter)
        self.assertNotIn('owner=%u', self.a2adapter)
        self.assertNotIn('vdd_dig=%u', self.a2adapter)
        self.assertNotIn('rollback=%u', self.a2adapter)
        self.assertIn('stage=admission', self.a2adapter)
        self.assertIn('stage=blockers', self.a2adapter)
        self.assertIn('holder_basis=register-observation', self.a2adapter)


if __name__ == '__main__':
    unittest.main()