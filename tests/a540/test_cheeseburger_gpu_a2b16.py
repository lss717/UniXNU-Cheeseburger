"""GPU-A2b.16 combined pre-write gate and external-consumer audit tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b16_external_consumer_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b16-external-consumer.json'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')
VENDOR_DTB = ROOT.parent / 'img' / 'vendor-kernel.dtb'
ANDROID_DMESG = ROOT.parent / 'img' / 'android-dmesg-ramoops.txt'
VENDOR_UEFI = ROOT.parent / 'img' / 'wifi-fpd' / 'MSM8998PKG_UEFI-al.fd'


class CheeseburgerGpuA2B16Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_evidence_is_offline_reproducible_and_non_authorizing(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'],
                         'offline-interface-correction-and-external-consumer-audit')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['production_write_path'])
        self.assertFalse(self.report['rail_observability']
                         ['new_diagnostic_image_justified'])

    def test_board_chain_uses_semantic_supply_cells_and_is_one_rooted_chain(self):
        board = self.report['board_chain']
        self.assertEqual(board['pvt1_index'], 3)
        self.assertEqual(board['pm8005_s1']['regulator_name'], 'pm8005_s1')
        self.assertEqual(board['pm8005_s1']['phandle'], '0xd0')
        direct = board['pm8005_s1']['direct_supply_consumers']
        self.assertEqual([(c['path'], c['property']) for c in direct],
                         [('/soc/cpr4-ctrl@5061000', 'vdd-supply')])
        corner = board['cpr4_gfx_corner']
        self.assertEqual(corner['phandle'], '0x2c')
        self.assertTrue(corner['controller_output_bridge']
                        ['not_a_star_supply_lookup'])
        self.assertEqual([(c['path'], c['property']) for c in
                          corner['direct_supply_consumers']],
                         [('/soc/qcom,gdsc@5066094', 'parent-supply'),
                          ('/soc/qcom,gfxcc@5065000', 'vdd_gpucc-supply'),
                          ('/soc/qcom,msm-thermal', 'vdd-gfx-supply')])
        self.assertEqual([(c['path'], c['property']) for c in
                          board['gdsc_gpu_gx']['direct_supply_consumers']],
                         [('/soc/qcom,kgsl-3d0@5000000', 'vdd-supply')])
        self.assertEqual(board['mem_acc']['phandle'], '0xd1')
        self.assertEqual([(c['path'], c['property']) for c in
                          board['mem_acc']['direct_supply_consumers']],
                         [('/soc/cpr4-ctrl@5061000', 'mem-acc-supply')])
        self.assertEqual(board['classification']['firmware_handoff'], 'unknown')

    def test_interface_correction_reports_real_executability(self):
        i = self.report['interface_correction']
        self.assertFalse(i['a2b15_s1_preconditions_include_rpm_owner'])
        self.assertTrue(i['a2b15_gx_preconditions_include_rpm_owner'])
        self.assertTrue(i['a2b13_s1_emit_gate_includes_rpm_owner'])
        self.assertFalse(i['s1_hardware_rpm_dependency_proven'])
        self.assertEqual(i['s1_current_impl_additional_interlock'],
                         'rpm-owner-or-w1-conflict')
        self.assertFalse(i['actual_a2b14_reaches_a2b13_emitter'])
        missing = i['synthetic_local_s1_ready_rpm_missing']
        self.assertTrue(missing['a2b15_non_rpm_gate_ready'])
        self.assertEqual(missing['a2b13_bottom_gate'], 'Blocked/RpmOwnerBlocked')
        self.assertEqual(missing['emit_calls'], 0)
        self.assertFalse(missing['authorizes_write'])
        complete = i['synthetic_all_gates_complete']
        self.assertTrue(complete['host_injected_callback_only'])
        self.assertFalse(complete['production_write_permit'])

    def test_linux_xnu_and_uefi_evidence_are_separated(self):
        systems = self.report['system_audit']
        linux = systems['linux_android']
        self.assertEqual(linux['static_sources']['commit'], audit.LINEAGE_COMMIT)
        self.assertEqual(linux['static_sources']['facts_verified'],
                         len(audit.LINEAGE_FACTS))
        self.assertEqual(linux['runtime_classification']['cpr4_gfx_corner'],
                         'observed-in-historical-Android-dmesg')
        self.assertIn('attempted-and-deferred',
                      linux['runtime_classification']['msm_thermal_vdd_gfx'])
        xnu = systems['xnu_current']
        self.assertFalse(xnu['production_pm8005_write_callback'])
        self.assertEqual(xnu['runtime_gpu_supply_consumers_found'], [])
        self.assertIn('IOLock', xnu['shared_lock_scope'])
        uefi = systems['uefi_handoff']
        self.assertEqual(uefi['firmware_handoff_state'], 'unknown')
        self.assertFalse(uefi['unixnu_dxe']['gpu_or_pm8005_consumer_found'])
        self.assertTrue(uefi['vendor_uefi']['ascii_scan_is_not_proof'])

    def test_rail_is_setpoint_not_measurement_and_no_new_probe_is_justified(self):
        rail = self.report['rail_observability']
        self.assertTrue(rail['software_setpoint_observed'])
        self.assertTrue(rail['software_enable_bit_observed'])
        self.assertFalse(rail['actual_rail_voltage_measured'])
        self.assertFalse(rail['rail_power_good_feedback_available'])
        self.assertFalse(rail['new_observable_information_found'])
        self.assertFalse(rail['new_diagnostic_image_justified'])
        why = ' '.join(rail['why'])
        self.assertIn('cached COMMON2 setpoint', why)
        self.assertIn('corner selector', why)
        self.assertIn('no PM8005 S1 rail-measurement channel', why)

    def test_replay_with_external_inputs_when_present(self):
        if not (LINEAGE.is_dir() and VENDOR_DTB.is_file()):
            self.skipTest('external pinned inputs unavailable')
        lineage = audit.verify_lineage_sources(LINEAGE)
        self.assertEqual(lineage, self.report['lineage_sources'])
        board = audit.verify_board(VENDOR_DTB)
        self.assertEqual(board, self.report['board_chain'])
        if ANDROID_DMESG.is_file():
            mobile = audit.verify_android_dmesg(ANDROID_DMESG)
            self.assertEqual(mobile,
                             self.report['system_audit']['linux_android']
                             ['historical_dmesg'])
        if VENDOR_UEFI.is_file():
            self.assertEqual(
                audit.inspect_vendor_uefi(VENDOR_UEFI),
                self.report['system_audit']['uefi_handoff']['vendor_uefi'])

    def test_core_and_host_tests_cover_both_layers_without_production_wiring(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h').read_text(
            encoding='utf-8')
        for token in ('evaluateA2b16S1Gate', 'attemptA2b16InjectedEmit',
                      's1_hardware_requires_rpm_owner = false;',
                      's1_current_impl_requires_rpm_owner = true;',
                      'authorizes_write = false;', 'runtime_write_permit = false;'):
            self.assertIn(token, core)
        for forbidden in ('writeMmio(', 'readMmio(', 'spmiWrite', 'IODeviceMemory',
                          'IOMemoryMap', 'RpmTransport', 'fastboot', '/dev/mem'):
            self.assertNotIn(forbidden, core)
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b16_core.cpp').read_text(
            encoding='utf-8')
        for token in ('RpmOwnerBlocked', 'Pm8005SpmiWriteOutcome::Blocked',
                      'emit_calls == 0U', 'w1_raw_diagnostic_selected',
                      'PrewriteBlockerExternalUnknown', 'kPrewriteBlockerOwnerChanged',
                      'kPrewriteBlockerBaselineDrift', 'kPrewriteBlockerRereadTimeout',
                      'SharedLockNotHeld', 'DedicatedLaneMissing',
                      'Pm8005SpmiWriteOutcome::Completed',
                      'PASS: GPU-A2b.16 combined PM8005 prewrite and SPMI gate regressions'):
            self.assertIn(token, host)
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('CheeseburgerGpuA2B16Core.h', native)
        self.assertNotIn('CheeseburgerPmic8005SpmiWriteCore.h', native)
        self.assertNotIn('writePm8005S1VoltagePair', native)

    def test_component_and_host_build_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerGpuA2B16Core.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2b16_core', 'CheeseburgerGpuA2B16Core.h')",
                      build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h'",
                      build)

    def test_audit_rejects_recomputed_evidence_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            core = tmp / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h'
            core.write_bytes(core.read_bytes() + b'\n')
            hashes = audit.verify_repo_sources(tmp)
            self.assertNotEqual(
                hashes['drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h'],
                self.report['repo_files']
                ['drivers/CheeseburgerInput/CheeseburgerGpuA2B16Core.h'])

    def test_audit_tool_has_no_execution_path(self):
        source = (ROOT / 'tools/a540/a2b16_external_consumer_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('import subprocess', 'import socket', 'import ctypes',
                          'from ctypes', 'os.system', 'subprocess.',
                          'fastboot -s', '/dev/mem'):
            self.assertNotIn(forbidden, source)
        for token in ('import argparse', 'import hashlib', 'import json'):
            self.assertIn(token, source)


if __name__ == '__main__':
    unittest.main()
