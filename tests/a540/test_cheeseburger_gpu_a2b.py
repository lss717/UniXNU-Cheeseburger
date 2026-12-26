"""Checks for the GPU-A2b read-only GX/GFX3D state probe under a held CX."""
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


def c_iol_log_formats(text):
    """Extract the leading literal format from each IOLog(...) call."""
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
            raw = ''.join(parts)
            raw = (raw.replace('\\n', '\n').replace('\\t', '\t')
                      .replace('\\"', '"').replace('\\\\', '\\'))
            result.append(raw)
    return result


def worst_log_length(fmt):
    def replace(match):
        return {
            '%llu': '9' * 20,
            '%lu': '9' * 20,
            '%u': '9' * 10,
            '%08x': 'f' * 8,
            '%08X': 'F' * 8,
            '%x': 'f' * 8,
            '%s': 's' * 32,
            '%%': '%',
        }[match.group(0)]
    expanded = re.sub(r'%(?:llu|lu|u|08x|08X|x|s|%)', replace, fmt)
    return len(expanded.replace('\\n', '\n'))


class CheeseburgerGpuA2BTests(unittest.TestCase):
    def setUp(self):
        self.core = read('drivers/CheeseburgerInput/CheeseburgerGpuA2BCore.h')
        self.adapter = read('drivers/CheeseburgerInput/CheeseburgerGpuA2B.h')
        self.native = read('drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp')
        self.evidence = json.loads(read('tools/a540/evidence/20g81-board-inventory.json'))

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
        self.assertEqual(code.count('writeState32(gcc, res.bimc_gfx_offset'), 2)
        self.assertEqual(code.count('writeState32(gpucc, res.cx_gdscr_offset'), 2)
        self.assertEqual(code.count('writeState32('), 5)
        for token in ('writeState32(gpucc, kGpuccGxGdscrOffset',
                      'writeState32(gpucc, kGpuccGfx3dCmdRcgrOffset',
                      'writeState32(gpucc, kGpuccGfx3dCbcrOffset',
                      'writeState32(gpucc, kGpuccGxBcrOffset',
                      'writeState32(gpucc, kGpuccGxDomainMiscOffset',
                      'writeState32(gpucc, res.cx_hw_ctrl_offset',
                      'GX_DOMAIN_MISC'):
            self.assertNotIn(token, code)
        for token in ('gxAdmissionBlocker', 'simulateGxPowerCycle', 'GxPrereq',
                      'GxSimFaults', 'GxSimulation', 'GxStep'):
            self.assertNotIn(token, code)
        self.assertIn('readGxSample(gpucc)', code)
        self.assertIn('gx_pre = readGxSample(gpucc);', code)
        self.assertIn('gx_on = readGxSample(gpucc);', code)
        self.assertIn('gx_post = readGxSample(gpucc);', code)
        self.assertIn('gx_probed = true;', code)
        self.assertIn('cx.feedback_valid', code)
        self.assertIn('(cx.feedback_raw & kCxPwrOnMask) != 0U', code)
        self.assertIn('gxFirstBlocker', self.core)
        self.assertIn('gx-sw-collapsed', self.core)

    def test_gpucc_offsets_match_dtb_and_hwio(self):
        for token in (
                'kGpuccCxoCbcrOffset = 0x00001020U',
                'kGpuccCxGdscrOffset = 0x00001004U',
                'kGpuccCxHwCtrlOffset = 0x00001008U',
                'kGpuccGxGdscrOffset = 0x00001094U',
                'kGpuccGfx3dCmdRcgrOffset = 0x00001070U',
                'kGpuccGfx3dCbcrOffset = 0x00001098U',
                'kGpuccGxDomainMiscOffset = 0x00000130U',
                'kGpuccGxBcrOffset = 0x00001090U'):
            self.assertIn(token, self.core)
        self.assertNotIn('kGpuccGxBcrOffset = 0x00006090U', self.core)
        for offset, address in (
                ('kGpuccCxoCbcrOffset', '0x05066020ULL'),
                ('kGpuccCxGdscrOffset', '0x05066004ULL'),
                ('kGpuccCxHwCtrlOffset', '0x05066008ULL'),
                ('kGpuccGfx3dCmdRcgrOffset', '0x05066070ULL'),
                ('kGpuccGxBcrOffset', '0x05066090ULL'),
                ('kGpuccGxGdscrOffset', '0x05066094ULL'),
                ('kGpuccGfx3dCmdRcgrOffset', '0x05066070ULL'),
                ('kGpuccGxGdscrOffset', '0x05066094ULL'),
                ('kGpuccGfx3dCbcrOffset', '0x05066098ULL'),
                ('kGpuccGxDomainMiscOffset', '0x05065130ULL')):
            self.assertIn(f'static_assert(kGpuccBase + {offset} == {address}', self.core)

        power = self.evidence['board']['gfx_power']
        self.assertEqual(power['gpucc_window'],
                         {'base': '0x5065000', 'size': 36864,
                          'aliased_by_gpucc_and_gfxcc': True})
        register_map = {row['name']: row for row in power['gpucc_register_map']}
        expected = {
            'GPUCC_CXO_CBCR': ('0x1020', '0x5066020'),
            'GPUCC_GFX3D_CMD_RCGR': ('0x1070', '0x5066070'),
            'GPU_GX_BCR': ('0x1090', '0x5066090'),
            'GPU_GX_GDSCR': ('0x1094', '0x5066094'),
            'GPUCC_GFX3D_CBCR': ('0x1098', '0x5066098'),
            'GPUCC_GX_DOMAIN_MISC': ('0x130', '0x5065130'),
            'GPU_CX_GDSCR': ('0x1004', '0x5066004'),
            'GPU_CX_HW_CTRL': ('0x1008', '0x5066008'),
        }
        self.assertEqual({name: (row['offset'], row['address'])
                          for name, row in register_map.items()}, expected)
        self.assertEqual(power['hwio_reference']['repository'],
                         'https://github.com/LineageOS/android_kernel_oneplus_msm8998')
        self.assertEqual(power['hwio_reference']['commit'],
                         '9932c9e387c8e9a82f3ce57b2104216c3ae958bb')
        self.assertEqual(power['hwio_reference']['sha256'],
                         '38b29e3327e977d2d8e405ff73d8a856536fd0ef8d9e1c0c44ea32394ac86461')

    def test_gfxcc_fmax_cpr4_and_shared_mx_dependencies(self):
        power = self.evidence['board']['gfx_power']
        self.assertEqual(power['gfxcc_compatible'], ['qcom,gfxcc-8998-v2'])
        speedbin = power['fmax']['gfx3d_speedbin0']
        mx = power['fmax']['mx_speedbin0']
        self.assertEqual(len(speedbin), 9)
        self.assertEqual(speedbin[0], {'frequency_hz': 0, 'gfx_corner': 0, 'mx_level': 0})
        self.assertEqual(speedbin[1], {'frequency_hz': 180000000, 'gfx_corner': 1,
                                       'mx_level': 0x80})
        self.assertEqual(speedbin[-1], {'frequency_hz': 710000000, 'gfx_corner': 8,
                                        'mx_level': 0x180})
        self.assertEqual([row['mx_level'] for row in speedbin],
                         [row['mx_level'] for row in mx])
        self.assertTrue(power['fmax']['table_only_not_a_write_permit'])

        target = power['initial_target']
        self.assertEqual(target['pwrlevel_index'], 6)
        self.assertEqual(target['frequency_hz'], 257000000)
        self.assertEqual(target['fmax_row_index'], 2)
        self.assertEqual(target['gfx_corner'], 2)
        self.assertEqual(target['mx_level'], '0x80')
        self.assertEqual(target['first_nonzero_table_row'],
                         {'frequency_hz': 180000000, 'gfx_corner': 1, 'mx_level': '0x80'})

        cpr = power['cpr4']
        self.assertEqual(cpr['corners'], 8)
        self.assertEqual(cpr['fuse_corners'], 4)
        self.assertEqual(cpr['corner_fmax_map'], [1, 3, 5, 8])
        self.assertEqual(cpr['mem_acc_voltage'], [1, 1, 1, 2, 2, 2, 2, 2])
        self.assertEqual(cpr['target_quotients_bytes'], 512)
        self.assertEqual(cpr['ro_scaling_factor_bytes'], 512)
        self.assertTrue(cpr['calibration']['fuse_driven'])
        self.assertTrue(cpr['calibration']['requires_device_fuse_read_and_controller_programming'])
        self.assertFalse(cpr['calibration']['actual_runtime_voltage_derivable_from_dtb'])
        self.assertEqual(cpr['pm8005_s1']['transport'], 'spmi')
        self.assertEqual(cpr['pm8005_s1']['compatible'], ['qcom,qpnp-regulator'])
        self.assertEqual(cpr['pm8005_s1']['reg_base'], '0x1400')
        self.assertEqual(cpr['pm8005_s1']['enable_time_us'], 500)
        self.assertEqual(cpr['mem_acc_supply']['label'], 'gfx_mem_acc_corner')
        self.assertEqual(cpr['mem_acc_supply']['corner_acc_map'], [1, 0])
        self.assertEqual(cpr['mem_acc_supply']['mmio'][0]['base'], '0x1fcf004')

        shared = power['shared_mx']
        self.assertEqual(shared['label'], 'pm8998_s9_level')
        self.assertEqual(shared['transport'], 'rpm-smd')
        self.assertEqual(shared['resource_name'], 'rwmx')
        self.assertEqual(shared['resource_id'], 0)
        self.assertEqual(shared['regulator_type'], 1)
        self.assertEqual((shared['min_level'], shared['max_level']), (16, 384))
        self.assertEqual(shared['aliases'], ['vdd_mx', 'vdd_gpu_mx'])
        self.assertTrue(shared['shared'] and shared['must_use_single_owner'])
        self.assertEqual(len(power['blockers']), 4)
        joined = ' '.join(power['dependency_summary'])
        for token in ('gfx_corner', 'pm8005_s1', 'gfx_mem_acc_corner',
                      'pm8998_s9_level', 'rwmx', 'vdd_gpucc', 'vdd_mx'):
            self.assertIn(token, joined)

    def test_spin_and_no_iodelay(self):
        code = code_lines(self.adapter)
        self.assertNotIn('IODelay(', code)
        self.assertNotIn('IOPause(', code)
        self.assertIn('spinForUs(', code)
        self.assertIn('mach_absolute_time()', code)

    def test_short_logs_unread_and_no_hold_period_logging(self):
        formats = [fmt for fmt in c_iol_log_formats(self.adapter)
                   if fmt.startswith('CB-GA2B')]
        self.assertTrue(formats)
        for fmt in formats:
            self.assertLessEqual(worst_log_length(fmt), 160, fmt)
            self.assertEqual(fmt.count('\n'), 1, fmt)
            self.assertTrue(fmt.endswith('\n'), fmt)
        joined = '\n'.join(formats)
        for token in ('CB-GA2B gxpre v=1 gdscr=', 'CB-GA2B gxpre v=0 result=not-read',
                      'CB-GA2B gxon v=1 gdscr=', 'CB-GA2B gxon v=0 result=not-read',
                      'CB-GA2B gxpost v=1 gdscr=', 'CB-GA2B gxpost v=0 result=not-read',
                      'CB-GA2B gxresult probed=', 'CB-GA2B cxreq fb_valid=',
                      'CB-GA2B cxwithdraw cx_writes=', 'CB-GA2B stage=done result='):
            self.assertIn(token, joined)
        for old in ('pre[gdscr=', 'on[gdscr=', 'post[gdscr='):
            self.assertNotIn(old, self.adapter)
        cxreq = next(fmt for fmt in formats if 'CB-GA2B cxreq fb_valid=' in fmt)
        withdraw = next(fmt for fmt in formats if 'CB-GA2B cxwithdraw cx_writes=' in fmt)
        done = next(fmt for fmt in formats if 'CB-GA2B stage=done result=' in fmt)
        self.assertIn('on_hw=', cxreq)
        self.assertNotIn('on_hw=', withdraw)
        self.assertNotIn('on_hw=', done)

        start = self.adapter.index('const uint64_t t_hold =')
        end = self.adapter.index('// ---- release BIMC_GFX only')
        self.assertNotIn('IOLog(', self.adapter[start:end])
        self.assertIn('gxGdscrProbeWaitFieldsConfigured', self.core)

    def test_host_regression_covers_decoders_blockers_and_simulator(self):
        host = read('tests/macos/cheeseburger_gpu_a2b_core.cpp')
        for token in ('gx-sw-collapsed', 'gx-hw-control', 'gx-sw-override',
                      'gx-requested-no-feedback', 'gx-pwr-on', 'gx-pwr-on-collapsed',
                      'gx-gdscr-invalid', 'gfx3dClockName', '0x00001094U',
                      '0x00001070U', '0x00001098U', '0x00001090U', 'ConflictA2A3',
                      'gxGdscrProbeWaitFieldsConfigured', 'simulateGxPowerCycle',
                      'GxStep::AssertGxBlockReset', 'GxStep::AssertAonReset',
                      'GxStep::ClearGmemClamp', 'GxStep::ReleaseSharedMxVote',
                      'GxSimOutcome::DisableRefusedRetained',
                      'GxSimOutcome::DisableTimeoutRetained', 'gxSampleStateName'):
            self.assertIn(token, host)
        for token in ('kGxBlockResetMask', 'kGxGmemClampMask', 'kGxGmemResetMask',
                      'kGdscDefaultTimeoutUs', 'gxAdmissionBlocker',
                      'gxBlockerCode', 'gxStepName'):
            self.assertIn(token, self.core)

    def test_document_records_gx_dependency_chain_and_next_blocker(self):
        doc = read('tools/a540/A540-GPU-A2B-GX-FIRST-BLOCKER.md')
        flat = ' '.join(doc.split())
        for token in ('A2b', 'A2b.1', 'CB-GA2B', 'cb-gpu-a2b', 'gdsc_gpu_gx',
                      '0x05066094', '0x05066070', '0x05066098', '0x05065130',
                      '0x05066090', '0x05066004', '0x05066008', '0x05066020',
                      'GPU_GX_BCR', '0x1090', 'BLK_ARES', 'SW_COLLAPSE', 'HW_CONTROL',
                      'SW_OVERRIDE', 'PWR_ON', 'parent-supply', 'gfx_vreg', 'gfx_corner',
                      'CPR4', 'qcom,cpr4-msm8998-v2-mmss-regulator', 'pm8005_s1',
                      'qcom,qpnp-regulator', 'gfx_mem_acc_corner', 'vdd_gpucc',
                      'vdd_mx', 'vdd_gpu_mx', 'pm8998_s9_level', 'rwmx', 'rpm-smd',
                      '257000000', '180000000', 'corner 2', 'MX 0x80',
                      'core_root_clk', 'gfx3d_clk_src', 'force-enable-root-clk',
                      'retain-periph', 'reset-aon', 'GMEM_CLAMP_IO', 'GMEM_RESET',
                      'enable_gfx_crc', 'kgsl_pwrctrl', 'vddcx', 'vdd',
                      'first blocker', 'gx-sw-collapsed', 'read-only',
                      'not a write permit', 'single shared owner', 'no new GX writes'):
            self.assertIn(token, flat)
        self.assertIn('A540-GPU-A2B-GX-FIRST-BLOCKER.md', read('tools/a540/README.md'))
        build = read('scripts/build-cheeseburger-input.py')
        self.assertIn("('cheeseburger_gpu_a2b_core', 'CheeseburgerGpuA2BCore.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B.h'", build)


if __name__ == '__main__':
    unittest.main()
