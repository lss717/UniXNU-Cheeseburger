"""Checks for the GPU-A2a.2 one-transaction CX prerequisite diagnostic."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


def code_lines(text):
    return '\n'.join(line for line in text.splitlines()
                     if not line.lstrip().startswith('//'))


class CheeseburgerGpuA2A2Tests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A2Core.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2A2.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')

    def test_default_off_and_probe_conflicts(self):
        components = tomllib.loads(read('components.toml'))['component']
        component = next(item for item in components if item['id'] == 'CheeseburgerInput')
        for name in ('CheeseburgerGpuA2A2Core.h', 'CheeseburgerGpuA2A2.h'):
            self.assertIn(name, component['source_files'])
        self.assertIn('CB-GA22', component['runtime_identifiers'])

        board = tomllib.loads(read('devices/cheeseburger/board.toml'))
        args = ' '.join(board['payload']['kernel_args'])
        for arg in ('cb-gpu-a2a2=1', 'cb-gpu-a2a1=1', 'cb-gpu-a2a=1'):
            self.assertNotIn(arg, args)

        self.assertIn('"cb-gpu-a2a2"', self.adapter)
        self.assertIn('if (!requested_present || requested != 1U) return;', self.adapter)
        for token in ('"w1"', '"cb-gpu-a1"', '"cb-gpu-a2a"', '"cb-gpu-a2a1"'):
            self.assertIn(token, self.adapter)
        self.assertIn('a2a2Gate(', self.adapter)
        for token in ('ConflictW1', 'ConflictA1', 'ConflictA2A', 'ConflictA2A1'):
            self.assertIn(token, self.core)
        self.assertIn('once.tryEnter()', self.adapter)
        self.assertIn('LogPolicyState::Enabled', self.adapter)
        self.assertIn('boardIdentityMatches', self.adapter)
        self.assertIn('pinnedResourcePlanValid', self.adapter)

    def test_adapter_writes_only_bimc_gfx_and_reads_cx_read_only(self):
        code = code_lines(self.adapter)
        # GCC writable window (1) and GPUCC read-only window (1).
        self.assertEqual(code.count('mapWindow(res.gcc_base, res.gcc_bytes, false)'), 1)
        self.assertEqual(code.count('mapWindow(res.gpucc_base, res.gpucc_bytes, true)'), 2)
        # Only two write call sites, both gcc bimc_gfx.
        self.assertEqual(code.count('writeState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertEqual(code.count('writeState32('), 3)  # 2 calls + definition
        self.assertNotIn('writeState32(gpucc', code)
        self.assertNotIn('writeState32(gcc, res.gpu_cfg_ahb_offset', code)
        self.assertNotIn('writeState32(gcc, res.gpu_bimc_gfx_offset', code)
        # The only read-only window is GPUCC; the GCC window is writable.
        self.assertIn('mapWindow(res.gcc_base, res.gcc_bytes, false)', code)
        self.assertIn('mapWindow(res.gpucc_base, res.gpucc_bytes, true)', code)
        self.assertIn('read_only ? kIOMapReadOnly : 0U', code)
        # The CX registers are only read through the gated helper.
        self.assertIn('out.cx_gdscr = readState32(gpucc, res.cx_gdscr_offset);', code)
        self.assertIn('out.cx_hw_ctrl = readState32(gpucc, res.cx_hw_ctrl_offset);', code)
        for forbidden in ('0x05066004', '0x05066008', '0x05065000', 'subsystem_get',
                          'IOService::start(', 'thread_', 'rpm', 'kgsl', 'smmu', 'zap'):
            self.assertNotIn(forbidden, code.lower())

    def test_poll_loop_is_bounded_and_logs_only_summary(self):
        code = code_lines(self.adapter)
        self.assertIn('mach_absolute_time()', code)
        self.assertIn('absolutetime_to_nanoseconds(', code)
        self.assertIn('elapsedUs(', code)
        self.assertIn('res.enable_deadline_us', code)
        self.assertIn('res.release_deadline_us', code)
        self.assertIn('res.max_enable_polls', code)
        self.assertIn('res.max_release_polls', code)
        # No IOLog inside the enable poll loop (between polling start and the
        # assignment of the elapsed measurement).
        start = code.index('const uint64_t t_hold = mach_absolute_time();')
        end = code.index('sum.enable_polls = epolls;')
        self.assertNotIn('IOLog(', code[start:end])
        start = code.index('const uint64_t r0 = mach_absolute_time();')
        end = code.index('sum.release_polls = rpolls;')
        self.assertNotIn('IOLog(', code[start:end])
        # Deadline-first late-on semantics and the timing record.
        self.assertIn('enable-late-on', code)
        self.assertIn('late_on=%u', code)
        self.assertIn('enable_delay_start_us', code)
        self.assertIn('enable_delay_end_us', code)
        self.assertIn('enable_first_read_us', code)
        self.assertIn('enable_late_on', code)
        self.assertIn('delay_start_us=%llu delay_end_us=%llu', code)
        # Fixed-size summary + elapsed_us are emitted after the rollback.
        self.assertIn('stage=summary result=%s', code)
        self.assertIn('elapsed_us=%llu', code)
        self.assertIn('logSummary(sum, result);', code)
        # Re-read immediately before the enable write detects a controller change.
        self.assertIn('enable-recheck', code)
        self.assertIn('recheck != sum.before.bimc_gfx', code)
        self.assertIn('concurrent-change-before-enable', code)
        # Release is computed from a fresh read, never the baseline snapshot.
        self.assertIn('releaseWriteValue(rel_read)', code)
        self.assertIn('const uint32_t rel_read = readState32(gcc, res.bimc_gfx_offset);', code)

    def test_core_prerequisite_blinders_and_cx_model(self):
        for token in ('evaluateCxPrereq', 'gpucc-access-off', 'gpu-bimc-gfx-off',
                      'cxo-off', 'bimc-gfx-not-on', 'cx-read-not-performed',
                      'cx-hw-control', 'cx-sw-override', 'cx-pwr-on',
                      'cx-sw-collapse-clear', 'cx-hw-feedback-on', 'cx-sentinel',
                      'cx-before-not-off-collapsed', 'bimc-gfx-not-restored',
                      'gpucc-map-failed', 'evidence =',
                      'CxRequestMachine', 'cxReqBegin', 'cxReqRequestWritten',
                      'cxReqFeedbackObserved', 'cxReqWithdrawObserved',
                      'cxReqWithdrawWritten', 'cxReqSettled',
                      'cxReqClockReleaseAllowed',
                      'cx-enable-timeout', 'cx-withdraw-not-stuck',
                      'blocked-hw-control', 'released-still-on', 'restored-off',
                      'withdraw-not-stuck', 'uncertain-invalid'):
            self.assertIn(token, self.core)

    def test_host_regression_covers_external_holder_timeout_rollback(self):
        host = read('tests/macos/cheeseburger_gpu_a2a2_core.cpp')
        for token in ('A2a.2', 'evaluateCxPrereq', 'cx-hw-control', 'cx-sw-override',
                      'cx-pwr-on', 'cx-sw-collapse-clear', 'cx-hw-feedback-on',
                      'cx-sentinel', 'cx-before-not-off-collapsed',
                      'bimc-gfx-not-restored', 'cxReqClockReleaseAllowed',
                      'cx-enable-timeout', 'cx-feedback-sentinel',
                      'cx-withdraw-not-stuck', 'released-still-on',
                      'kMaxCxFeedbackPolls', 'kCxFeedbackDeadlineUs',
                      'kCxWithdrawSettleUs', 'kEnableDeadlineUs', 'kReleaseDeadlineUs'):
            self.assertIn(token, host)

    def test_wiring_build_and_native_order(self):
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2a2_core', 'CheeseburgerGpuA2A2Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A2Core.h'", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2A2.h'", build)
        self.assertIn('#include "CheeseburgerGpuA2A2.h"', self.native)
        self.assertIn('cheeseburger_gpu_a2a2_io::runGpuA2A2Once();', self.native)
        a2a2 = self.native.index('cheeseburger_gpu_a2a2_io::runGpuA2A2Once();')
        a2a1 = self.native.index('cheeseburger_gpu_a2a1_io::runGpuA2A1Once();')
        a2a = self.native.index('cheeseburger_gpu_a2_io::runGpuA2AOnce();')
        a1 = self.native.index('cheeseburger_gpu_a1_io::runGpuA1Once();')
        self.assertLess(a2a2, a2a1)
        self.assertLess(a2a1, a2a)
        self.assertLess(a2a, a1)

    def test_document_records_owner_upstream_rollback_and_read_only_cx(self):
        doc = read('tools/a540/A540-GPU-A2A2-CX-PREREQ.md')
        flat = ' '.join(doc.split())
        for token in ('gdsc_gpu_cx', 'gdsc.c', 'clock-gpu-8998.c', 'clock-gcc-8998.c',
                      'kgsl-3d0', 'vddcx-supply', 'arm,smmu-kgsl', 'vdd-supply',
                      'regulator_get', 'vdd_dig', 'FMAX', 'vdd_class', 'CXO',
                      'parent-supply', 'no-status-check-on-disable', 'hw_ctrl',
                      '0x05066004', '0x05066008', '0x00046040', 'SW_COLLAPSE',
                      'HW_CONTROL', 'PWR_ON', 'TIMEOUT_US', '100 us',
                      'read-only', 'A2a.2', 'CB-GA22', 'cb-gpu-a2a2',
                      'enable_gfx_crc', '0x80000000'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2A2-CX-PREREQ.md', read('tools/a540/README.md'))

    def test_a2a1_and_a2a_remain_wired(self):
        self.assertIn('cheeseburger_gpu_a2a1_io::runGpuA2A1Once();', self.native)
        self.assertIn('cheeseburger_gpu_a2_io::runGpuA2AOnce();', self.native)
        self.assertIn('CheeseburgerGpuA2A1Core.h', read('components.toml'))
        self.assertIn('CheeseburgerGpuA2Core.h', read('components.toml'))


if __name__ == '__main__':
    unittest.main()