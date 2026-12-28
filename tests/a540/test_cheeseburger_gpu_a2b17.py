from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b17_rail_read_and_rpm_transport_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b17-rail-rpm-design.json'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')
VENDOR_DTB = ROOT.parent / 'img' / 'vendor-kernel.dtb'
MAIN_NATIVE = ROOT.parent / 'UniXNU' / 'drivers' / 'CheeseburgerInput' / 'NativeCheeseburgerInput.cpp'


class CheeseburgerGpuA2B17Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_evidence_is_offline_non_authorizing_and_image_free(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'],
                         'offline-no-safe-rail-read-and-rpm-transport-design')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['new_diagnostic_image'])
        self.assertFalse(self.report['next_minimal_experiment']['pm8005_write_ready'])

    def test_same_value_noop_counts_are_pinned_without_claiming_rail_effect(self):
        noop = self.report['same_value_noop']
        self.assertEqual(noop['provider_bus_writes'], 0)
        self.assertEqual(noop['provider_write_bytes_attempted'], 0)
        self.assertFalse(noop['provider_own_voltage'])
        self.assertEqual(noop['lease_ready_bus_writes'], 1)
        self.assertEqual(noop['lease_ready_write_kind'], 'enable-only')
        self.assertEqual(noop['lease_release_total_bus_writes'], 2)
        self.assertEqual(noop['lease_release_write_kinds'], ['enable', 'disable'])
        self.assertEqual(noop['voltage_pair_writes'], 0)
        self.assertIn('no bus transaction', noop['interpretation']['bus_completion'])
        self.assertIn('not measured', noop['interpretation']['actual_rail_state'])

    def test_no_platform_proven_pm8005_voltage_or_pgood_source(self):
        rail = self.report['rail_read_paths']
        s1 = rail['pm8005_s1_fts426']
        self.assertFalse(s1['vreg_ok_or_pgood_in_driver'])
        self.assertFalse(s1['vreg_ok_or_pgood_in_pvt1_dtb'])
        self.assertFalse(s1['silicon_hidden_status_bit_absence_proven'])
        self.assertFalse(s1['usable_read_only_source'])
        vadc = rail['vadc']
        self.assertFalse(vadc['pm8005_has_vadc'])
        self.assertFalse(vadc['s1_channel_found'])
        self.assertFalse(vadc['gpu_rail_channel_found'])
        self.assertTrue(vadc['read_requires_config_or_conversion'])
        self.assertEqual(vadc['vph_pwr_system_channel']['label'], 'vph_pwr')
        self.assertEqual(vadc['vph_pwr_system_channel']['reg'], 0x83)
        rradc = rail['rradc']
        self.assertFalse(rradc['s1_channel_found'])
        self.assertFalse(rradc['gpu_rail_channel_found'])
        self.assertNotIn('gpu', ' '.join(rradc['static_channels']).lower())
        self.assertIn('usbin_v', rradc['static_channels'])
        self.assertFalse(rail['pgood_semantics']['available_for_s1'])
        self.assertIn('millivolt', rail['pgood_semantics']['cannot_prove'].lower())

    def test_xnu_adc_path_scope_and_board_s4_disabled(self):
        board = self.report['board']
        self.assertEqual(board['pm8005']['s1']['name'], 'pm8005_s1')
        self.assertEqual(board['pm8005']['s1']['status'], 'okay')
        self.assertEqual(board['pm8005']['s4']['status'], 'disabled')
        self.assertFalse(board['pm8005']['has_vadc_or_rradc'])
        self.assertFalse(board['pm8005']['s1_has_interrupt_or_pgood_binding'])
        channels = {c['label']: c for c in board['pm8998_vadc']['channels']}
        self.assertIn('vph_pwr', channels)
        self.assertNotIn('gpu_rail', channels)
        xnu = self.report['rail_read_paths']['xnu_existing_adc_path']
        self.assertEqual(xnu['runtime'], 'PmicButtons::readUsbInVoltage()')
        self.assertIn('USBIN_V only', xnu['scope'])
        self.assertFalse(xnu['s1_or_gpu_channel'])
        self.assertEqual(self.report['xnu_and_firmware']['uefi_handoff']['handoff_state'],
                         'unknown')

    def test_w1_mainline_call_sites_and_design_are_single_owner(self):
        design = self.report['w1_rpm_transport_design']
        main = design['main_review']
        self.assertEqual(main['commit'], audit.MAIN_REVIEW_COMMIT)
        self.assertEqual(main['sha256'], audit.MAIN_NATIVE_SHA256)
        self.assertFalse(main['shared_owner_wired'])
        self.assertFalse(main['authoritative_mx_baseline_present'])
        self.assertGreaterEqual(len(main['direct_rx_tail_writes']), 3)
        self.assertGreaterEqual(len(main['direct_tx_head_writes']), 2)
        self.assertGreaterEqual(len(main['direct_irq_writes']), 2)
        self.assertGreaterEqual(len(main['direct_ring_maps']), 5)
        self.assertIn('w1RpmOpen', main['function_lines'])
        self.assertIn('w1RpmRequestPoll', main['function_lines'])
        self.assertIn('w1RpmVote', main['function_lines'])
        self.assertTrue(any('mbaStartMode' in x['text'] for x in main['entry_calls']))
        self.assertTrue(design['design_only'])
        self.assertFalse(design['applied_in_gpu_branch'])
        self.assertFalse(design['hardware_access'])
        rx = {item['frame']: item for item in design['rx_dispatch']}
        self.assertIn('cmd=0 VERSION', rx)
        self.assertIn('cmd=9 final chunk', rx)
        self.assertIn('never deliver to GPU', rx['cmd=0 VERSION']['effect'])
        self.assertIn('no assumed 384 baseline', ' '.join(design['baseline_plan']))

    def test_replay_external_inputs_when_present(self):
        if not (LINEAGE.is_dir() and VENDOR_DTB.is_file()):
            self.skipTest('external pinned inputs unavailable')
        self.assertEqual(audit.verify_lineage_sources(LINEAGE),
                         self.report['lineage_sources'])
        self.assertEqual(audit.verify_board(VENDOR_DTB), self.report['board'])
        if (MAIN_NATIVE.is_file() and
                audit.sha256_file(MAIN_NATIVE) == audit.MAIN_NATIVE_SHA256):
            self.assertEqual(audit.verify_main_w1_source(MAIN_NATIVE),
                             self.report['w1_rpm_transport_design']['main_review'])

    def test_no_second_reader_or_new_wiring_was_added(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for forbidden in ('RpmSingleReaderChannel', 'MxVoteManager', 'SharedRpmOwner',
                          'writePm8005S1VoltagePair', 'CheeseburgerSharedRpmOwnerCore.h'):
            self.assertNotIn(forbidden, native)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2b17_core', 'CheeseburgerPmic8005ProviderCore.h')",
                      build)
        design = (ROOT / 'tools/a540/A540-GPU-A2B17-RAIL-READ-AND-RPM-TRANSPORT.md').read_text(
            encoding='utf-8')
        for token in ('one owner, one transport, no second reader',
                      'RX dispatch contract', 'Baseline plan', 'Handoff and rollback sequence',
                      'No mainline or Wi-Fi file is changed'):
            self.assertIn(token, design)

    def test_audit_rejects_recomputed_evidence_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            provider = tmp / 'drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h'
            provider.write_bytes(provider.read_bytes() + b'\n')
            hashes = audit.verify_repo_sources(tmp)
            self.assertNotEqual(
                hashes['drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h'],
                self.report['repo_files']
                ['drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h'])

    def test_audit_tool_has_no_execution_path(self):
        source = (ROOT / 'tools/a540/a2b17_rail_read_and_rpm_transport_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('import subprocess', 'import socket', 'import ctypes',
                          'from ctypes', 'os.system', 'subprocess.',
                          'fastboot -s', '/dev/mem'):
            self.assertNotIn(forbidden, source)
        for token in ('import argparse', 'import hashlib', 'import json'):
            self.assertIn(token, source)


if __name__ == '__main__':
    unittest.main()
