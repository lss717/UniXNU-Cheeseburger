"""Checks for the GPU-A2a.3 single reversible CX request experiment."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


def code_lines(text):
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('//'))


class CheeseburgerGpuA2A3Tests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A3Core.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A3.h')
        self.a2core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A2Core.h')
        self.a2adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A2.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')

    def test_default_off_conflicts_and_wiring(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2A3Core.h', 'CheeseburgerGpuA2A3.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA23', component['runtime_identifiers'])

        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        args = ' '.join(board['payload']['kernel_args'])
        self.assertNotIn('cb-gpu-a2a3=1', args)

        self.assertIn('"cb-gpu-a2a3"', self.adapter)
        self.assertIn('if (!requested_present || requested != 1U) return;', self.adapter)
        for token in ('"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"', '"cb-gpu-a2a1"', '"cb-gpu-a2a2"'):
            self.assertIn(token, self.adapter)
        self.assertIn('a3Gate(', self.adapter)
        for token in ('ConflictW1', 'ConflictA1', 'ConflictA2A', 'ConflictA2A1', 'ConflictA2A2'):
            self.assertIn(token, self.core)
        self.assertIn('once.tryEnter()', self.adapter)
        self.assertIn('LogPolicyState::Enabled', self.adapter)
        self.assertIn('boardIdentityMatches', self.adapter)

        self.assertIn('#include "CheeseburgerGpuA2A3.h"', self.native)
        self.assertIn('cheeseburger_gpu_a2a3_io::runGpuA2A3Once();', self.native)
        a3 = self.native.index('cheeseburger_gpu_a2a3_io::runGpuA2A3Once();')
        a2 = self.native.index('cheeseburger_gpu_a2a2_io::runGpuA2A2Once();')
        a2a1 = self.native.index('cheeseburger_gpu_a2a1_io::runGpuA2A1Once();')
        self.assertLess(a3, a2)
        self.assertLess(a2, a2a1)

    def test_write_scope_is_only_bimc_gfx_and_cx_gdscr_bit0(self):
        code = code_lines(self.adapter)
        self.assertEqual(code.count('writeState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertEqual(code.count('writeState32(gpucc, res.cx_gdscr_offset'), 2)
        self.assertEqual(code.count('writeState32('), 5)  # 4 calls + definition
        self.assertNotIn('writeState32(gcc, res.gpu_cfg_ahb_offset', code)
        self.assertNotIn('writeState32(gcc, res.gpu_bimc_gfx_offset', code)
        self.assertNotIn('writeState32(gpucc, res.cx_hw_ctrl_offset', code)
        self.assertNotIn('writeState32(gpucc, res.cxo_cbcr_offset', code)
        self.assertIn('return gdscr_raw & ~kCxSwCollapseMask;', self.core)
        self.assertIn('return gdscr_raw | kCxSwCollapseMask;', self.core)
        self.assertIn('cxRequestValue(gdscr_re)', code)
        self.assertIn('cxWithdrawValue(gdscr_w)', code)
        self.assertNotIn('0x05066004', code)
        self.assertNotIn('0x05066008', code)

    def test_deadline_first_and_deferred_logging(self):
        code = code_lines(self.adapter)
        self.assertIn('sum.enable_late_on = true;', code)
        self.assertIn('"enable-late-on"', code)
        self.assertIn('eus > res.enable_deadline_us', code)
        self.assertIn('late_on=%u', code)
        self.assertIn('enable_delay_start_us', code)
        self.assertIn('enable_delay_end_us', code)
        self.assertIn('enable_first_read_us', code)
        self.assertIn('const uint64_t t_hold = mach_absolute_time();', code)
        hold_pos = code.index('const uint64_t t_hold = mach_absolute_time();')
        rel_pos = code.index('total_us = elapsedUs(t0);')
        self.assertNotIn('IOLog(', code[hold_pos:rel_pos])
        self.assertIn('cx-concurrent-change-before-write', code)
        self.assertIn('cxReqFeedbackObserved(cx, fraw, fus)', code)
        # No IODelay/IOPause in the A2a.3 adapter: bounded mach_absolute_time spin.
        self.assertNotIn('IODelay(', code)
        self.assertNotIn('IOPause(', code)
        for token in ('spinForUs(', 'ticksUs(', 'mach_absolute_time()', 'kSpinMaxItersPreDelay',
                      'kSpinMaxItersShort', 'kSpinMaxItersSettle', 'kSpinSettleMaxUs',
                      'timer-frozen', 'spin-overshoot', 'hold-late-before-cx-write',
                      'hold-lost-before-cx-write', 'cx-timer-frozen', 'cx-spin-overshoot',
                      'cx-settle-wait-short', 'cx-settle-timer-frozen', 'cx-settle-overshoot',
                      'stage=result', 'release_late=%u', 'hold_us=%llu', 'cx_fb_us=%llu',
                      'cx_settle_us=%llu'):
            self.assertIn(token, code)
        self.assertIn('const uint64_t t_cx = mach_absolute_time();', code)
        self.assertIn('const uint64_t t_rel = mach_absolute_time();', code)

    def test_a2a2_late_on_and_withdraw_state_fixes(self):
        for token in ('enable_late_on', 'enable-late-on', 'cx-late-on',
                      'enum class CxWithdrawState', 'NotRequested', 'Confirmed',
                      'Uncertain', 'withdrawn-confirmed', 'withdraw-uncertain',
                      'retained', 'cx-domain', 'evaluateCxWriteAdmission',
                      'cxReqClockReleaseAllowed'):
            self.assertIn(token, self.a2core)
        self.assertIn('cx-concurrent-change-before-write', self.adapter)
        self.assertIn('evaluateCxWriteAdmission(sum)', self.adapter)
        self.assertIn('late_on', self.a2adapter)
        self.assertIn('enable-late-on', self.a2adapter)

    def test_host_regression_covers_real_sample_races_and_counts(self):
        host = read('tests/macos/cheeseburger_gpu_a2a3_core.cpp')
        for token in ('20329', '20086', '20089', 'enable-late-on', 'cx-late-on',
                      'hold-late-before-cx-write', 'timer-frozen', 'cx-enable-timeout',
                      'cx-settle-wait-short', 'kEnableDeadlineUs',
                      'kCxFeedbackDeadlineUs', 'cx-concurrent-change-before-write',
                      'cx-hw-control', 'cx-sw-override', 'cx-withdraw-not-stuck',
                      'cx-settle-sentinel', 'cx-feedback-sentinel',
                      'retainedResources', 'bimc_writes == 2U', 'cx_writes == 2U',
                      'cx_writes == 0U', 'STEP_BIMC_ENABLE', 'STEP_CX_REQUEST',
                      'STEP_CX_WITHDRAW', 'STEP_BIMC_RELEASE',
                      'STEP_BIMC_RETAINED', 'withdraw_state == CxWithdrawState::Uncertain'):
            self.assertIn(token, host)

    def test_document_and_build_wiring(self):
        doc = read('tools/a540/A540-GPU-A2A3-CX-SINGLE-REQUEST.md')
        flat = ' '.join(doc.split())
        for token in ('A2a.3', 'CB-GA23', 'cb-gpu-a2a3', '0x00046040', '0x05066004',
                      '0x05066008', 'SW_COLLAPSE', 'HW_CONTROL', 'SW_OVERRIDE',
                      'PWR_ON', 'late-on', '2000 us', '20329', 'enable-late-on',
                      'cx-late-on', 'withdraw-uncertain', 'withdrawn-confirmed',
                      'not-requested', 'retained', 'no-status-check-on-disable',
                      '100 us', 'TIMEOUT_US', 'BIMC 2', 'CX 2', 'evaluateCxWriteAdmission',
                      'evaluateCxPrereq', 'cxReqClockReleaseAllowed', 'gdsc.c'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2A3-CX-SINGLE-REQUEST.md', read('tools/a540/README.md'))
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2a3_core', 'CheeseburgerGpuA2A3Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A3.h'", build)


if __name__ == '__main__':
    unittest.main()