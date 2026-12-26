"""Checks for the GPU-A2b read-only GX/GFX3D state probe under a held CX."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


def code_lines(text):
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('//'))


class CheeseburgerGpuA2BTests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2BCore.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2B.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')

    def test_default_off_conflicts_and_wiring(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2BCore.h', 'CheeseburgerGpuA2B.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA2B', component['runtime_identifiers'])

        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        args = ' '.join(board['payload']['kernel_args'])
        self.assertNotIn('cb-gpu-a2b=1', args)

        self.assertIn('"cb-gpu-a2b"', self.adapter)
        self.assertIn('if (!requested_present || requested != 1U) return;', self.adapter)
        for token in ('"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"', '"cb-gpu-a2a1"',
                      '"cb-gpu-a2a2"', '"cb-gpu-a2a3"'):
            self.assertIn(token, self.adapter)
        self.assertIn('a2bGate(', self.adapter)
        for token in ('ConflictW1', 'ConflictA1', 'ConflictA2A', 'ConflictA2A1',
                      'ConflictA2A2', 'ConflictA2A3'):
            self.assertIn(token, self.core)
        self.assertIn('once.tryEnter()', self.adapter)
        self.assertIn('LogPolicyState::Enabled', self.adapter)
        self.assertIn('boardIdentityMatches', self.adapter)
        self.assertIn('#include "CheeseburgerGpuA2B.h"', self.native)
        self.assertIn('cheeseburger_gpu_a2b_io::runGpuA2BOnce();', self.native)
        a2b = self.native.index('cheeseburger_gpu_a2b_io::runGpuA2BOnce();')
        a2a3 = self.native.index('cheeseburger_gpu_a2a3_io::runGpuA2A3Once();')
        self.assertLess(a2b, a2a3)

    def test_only_a2a3_writes_and_gx_read_only(self):
        code = code_lines(self.adapter)
        # Reuses the exact A2a.3 write set: BIMC 2 + CX GDSCR 2.
        self.assertEqual(code.count('writeState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertEqual(code.count('writeState32(gpucc, res.cx_gdscr_offset'), 2)
        self.assertEqual(code.count('writeState32('), 5)
        for token in ('writeState32(gpucc, kGpuccGxGdscrOffset',
                      'writeState32(gpucc, kGpuccGfx3dCmdRcgrOffset',
                      'writeState32(gpucc, kGpuccGfx3dCbcrOffset',
                      'writeState32(gpucc, res.cx_hw_ctrl_offset',
                      'GX_DOMAIN_MISC', 'kGpuccGxDomainMiscOffset',
                      'kGpuccGxBcrOffset'):
            self.assertNotIn(token, code)
        # GX reads: three registers at pre, on and post.
        self.assertIn('readGxSample(gpucc)', code)
        self.assertIn('gx_pre = readGxSample(gpucc);', code)
        self.assertIn('gx_on = readGxSample(gpucc);', code)
        self.assertIn('gx_post = readGxSample(gpucc);', code)
        self.assertIn('gx_probed = true;', code)
        self.assertIn('cx.feedback_valid', code)
        self.assertIn('(cx.feedback_raw & kCxPwrOnMask) != 0U', code)
        self.assertIn('kGpuccGxGdscrOffset = 0x00001094U', self.core)
        self.assertIn('kGpuccGfx3dCmdRcgrOffset = 0x00001070U', self.core)
        self.assertIn('kGpuccGfx3dCbcrOffset = 0x00001098U', self.core)
        self.assertIn('gxFirstBlocker', self.core)
        self.assertIn('gx-sw-collapsed', self.core)

    def test_spin_and_no_iodelay(self):
        code = code_lines(self.adapter)
        self.assertNotIn('IODelay(', code)
        self.assertNotIn('IOPause(', code)
        self.assertIn('spinForUs(', code)
        self.assertIn('mach_absolute_time()', code)

    def test_host_regression_covers_decoders_and_blockers(self):
        host = read('tests/macos/cheeseburger_gpu_a2b_core.cpp')
        for token in ('gx-sw-collapsed', 'gx-hw-control', 'gx-sw-override',
                      'gx-requested-no-feedback', 'gx-pwr-on', 'gx-pwr-on-collapsed',
                      'gx-gdscr-invalid', 'gfx3dClockName', '0x00001094U',
                      '0x00001070U', '0x00001098U', 'ConflictA2A3'):
            self.assertIn(token, host)

    def test_document_records_gx_dependency_chain(self):
        doc = read('tools/a540/A540-GPU-A2B-GX-FIRST-BLOCKER.md')
        flat = ' '.join(doc.split())
        for token in ('A2b', 'CB-GA2B', 'cb-gpu-a2b', 'gdsc_gpu_gx',
                      '0x05066094', '0x05065070', '0x05065098', '0x05065130',
                      '0x05066090', 'SW_COLLAPSE', 'HW_CONTROL', 'SW_OVERRIDE',
                      'PWR_ON', 'parent-supply', 'gfx_vreg', 'gfx_corner',
                      'CPR4', 'vdd_gpucc', 'vdd_mx', 'vdd_gpu_mx', 'pm8998_s9_level',
                      'core_root_clk', 'gfx3d_clk_src', 'force-enable-root-clk',
                      'retain-periph', 'reset-aon', 'GMEM_CLAMP_IO', 'GMEM_RESET',
                      'enable_gfx_crc', 'kgsl_pwrctrl', 'vddcx', 'vdd',
                      'first blocker', 'gx-sw-collapsed', 'read-only',
                      'not a write permit'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B-GX-FIRST-BLOCKER.md', read('tools/a540/README.md'))
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2b_core', 'CheeseburgerGpuA2BCore.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B.h'", build)


if __name__ == '__main__':
    unittest.main()