"""GPU-A2b.15 owner semantics, A2b.14 replay and read-only prewrite tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b15_owner_prewrite_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b15-owner-prewrite.json'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')
VENDOR_DTB = ROOT.parent / 'img' / 'vendor-kernel.dtb'
RAW_COM = (ROOT.parent / 'img/ab-runs/gpu-a2b14-readonly-a673ac19-20261227-2120/' /
           'on-device-20261227-213709/com.txt')


class CheeseburgerGpuA2B15OwnerPrewriteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_evidence_is_reproducible_offline_and_non_authorizing(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'],
                         'offline-owner-semantics-and-readonly-prewrite')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['production_write_path'])
        self.assertFalse(self.report['prewrite_decision']['authorizes_write'])
        self.assertFalse(self.report['prewrite_decision']['s1_preconditions_met'])
        self.assertFalse(self.report['prewrite_decision']['gx_preconditions_met'])
        source = self.report['on_device_source']
        self.assertEqual(source['record_count'], 18)
        self.assertEqual(tuple(r['kind'] for r in source['records']),
                         audit.KIND_ORDER)

    def test_version_evidence_and_owner_branch_are_separated(self):
        source = self.report['on_device_source']
        self.assertEqual(source['arb_version'], '0x30000000')
        self.assertEqual(source['features'], 3)
        self.assertIn('CB-IN keys init arb=30000000 feat=3', source['version_line'])
        compact = json.loads((ROOT / 'tools/a540/evidence/20g81-a2b14-on-device.json')
                             .read_text(encoding='utf-8'))
        self.assertEqual(source['com_sha256'],
                         compact['capture']['com_txt']['sha256'])
        owner = self.report['owner_semantics']
        self.assertEqual(owner['branch'], 'v3')
        self.assertIn('pmic_arb_v3', owner['version_dispatch'])
        self.assertEqual(owner['v3_ops']['ppid_to_apid'], 'pmic_arb_ppid_to_apid_v2')
        self.assertEqual(owner['v3_ops']['mode'], 'pmic_arb_mode_v1_v3')
        self.assertFalse(owner['v5_contrast']['applies_to_board'])
        self.assertIn('983-1004', owner['v5_contrast']['lines'])
        self.assertEqual(owner['raw_owner_value'], '0x00000000')
        self.assertEqual(owner['derived_write_owner'], 0)
        self.assertEqual(owner['derived_irq_owner'], 0)
        self.assertIn('912-916', owner['derivation_basis'])
        self.assertFalse(owner['read_owner_known'])
        self.assertFalse(owner['global_exclusive_owner_known'])
        self.assertEqual(self.report['source_audit']['facts_verified'],
                         len(audit.LINEAGE_FACTS))

    def test_board_and_source_checks_reproduce_when_inputs_are_present(self):
        if LINEAGE.is_dir():
            self.assertEqual(audit.verify_lineage_sources(LINEAGE),
                             self.report['source_audit'])
        if VENDOR_DTB.is_file():
            self.assertEqual(audit.verify_board(VENDOR_DTB),
                             self.report['board_fdt'])
        if RAW_COM.is_file():
            compact = json.loads((ROOT / 'tools/a540/evidence/20g81-a2b14-on-device.json')
                                 .read_text(encoding='utf-8'))
            source = audit.parse_a2b14_source(
                RAW_COM, compact['capture']['com_txt']['sha256'])
            self.assertEqual(source, self.report['on_device_source'])
            rebuilt = audit.build_report(ROOT, LINEAGE, source, VENDOR_DTB)
            self.assertEqual(rebuilt['owner_semantics'],
                             self.report['owner_semantics'])
            self.assertEqual(rebuilt['prewrite_decision'],
                             self.report['prewrite_decision'])

    def test_local_owner_is_verified_but_external_consumers_and_rail_are_not(self):
        decision = self.report['prewrite_decision']
        self.assertTrue(decision['local_owner_verified'])
        self.assertTrue(decision['shared_lock_lane_ready'])
        self.assertTrue(decision['baseline_internal_ok'])
        self.assertTrue(decision['baseline_reference_match'])
        self.assertFalse(decision['baseline_drift'])
        binding = decision['provider_binding']
        self.assertTrue(binding['shared_spmi_owner_ready'])
        self.assertTrue(binding['shared_lock_and_lane_ready'])
        self.assertTrue(binding['unique_ppid_514_ee0_mapping'])
        self.assertTrue(binding['fts426_identity_verified'])
        self.assertFalse(binding['external_consumer_state_known'])
        self.assertTrue(decision['software_enable_bit_observed'])
        self.assertFalse(decision['software_enable_bit_set'])
        self.assertFalse(decision['actual_rail_state_known'])
        self.assertFalse(decision['rail_inferred_from_enable'])
        self.assertTrue(decision['w1_zero_observed'])
        self.assertFalse(decision['rpm_global_owner_proven'])
        self.assertFalse(decision['rpm_inferred_from_w1'])
        self.assertEqual(decision['rpm_owner_first_blocker'],
                         'rpm-production-owner-missing')
        self.assertEqual(decision['gx_supply_first_blocker'],
                         'pm8005-s1-provider-missing')
        self.assertEqual(decision['s1_first_blocker'],
                         'external-consumer-state-unknown')

    def test_first_missing_evidence_and_supply_split_are_explicit(self):
        missing = self.report['first_missing_evidence']
        self.assertEqual(missing['s1_independent_experiment'],
                         'external-consumer-state-unknown')
        joined = ' '.join(missing['acquisition'])
        self.assertIn('fresh owner/config/lane reread', joined)
        self.assertIn('measure actual rail state', joined)
        self.assertIn('production write', joined)
        chain = self.report['supply_chain']
        s1 = chain['S1_standalone']
        gx = chain['GX_powerup']
        self.assertFalse(s1['experiment_ready'])
        self.assertFalse(gx['experiment_ready'])
        self.assertEqual(s1['first_missing_evidence'],
                         'external-consumer-state-unknown')
        self.assertIn('fresh pre-write', ' '.join(s1['missing']))
        self.assertIn('shared MX/RPM vote', s1['does_not_require_yet'])
        self.assertIn('current_rpm_first_blocker', gx)
        self.assertEqual(gx['current_rpm_first_blocker'],
                         'rpm-production-owner-missing')
        self.assertIn('CPR4 controller', ' '.join(gx['remaining_missing']))

    def test_read_only_core_has_no_hardware_or_production_write_path(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h').read_text(
            encoding='utf-8')
        for forbidden in ('writeMmio(', 'readMmio(', 'spmiWrite', 'IODeviceMemory',
                          'IOMemoryMap', 'RpmTransport', 'MxVoteManager',
                          'fastboot', '/dev/mem'):
            self.assertNotIn(forbidden, core, forbidden)
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for forbidden in ('CheeseburgerGpuA2B15Core.h', 'CheeseburgerGpuA2B15.h'):
            self.assertNotIn(forbidden, native, forbidden)
        for token in ('authorizes_write = false', 'Pm8005OwnerBinding',
                      'resolveSpmiOwnerSemantics', 'replayA2b14Records',
                      'evaluateA2b15Prewrite', 'assessGpuSupply', 'assessRpmOwner'):
            self.assertIn(token, core)

    def test_host_replay_exercises_provider_and_lease_without_side_effects(self):
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b15_core.cpp').read_text(
            encoding='utf-8')
        for token in ('resolveSpmiOwnerSemantics', 'replayA2b14Records',
                      'evaluateA2b15Prewrite', 'Pm8005S1ProviderCore',
                      'Pm8005ProviderOutcome::BindingBlocked',
                      'Pm8005ProviderOutcome::InvalidBaseline',
                      'SupplyLeaseMachine', 'LeaseState::Blocked',
                      'rpm-w1-raw-diagnostic-selected',
                      'provider.stats().write_transactions == 0U',
                      'transport.submit_calls == 0U',
                      'PASS: GPU-A2b.15 owner semantics and read-only pre-write regressions'):
            self.assertIn(token, host, token)
        for token in ('owner_changed', 'baseline_drift', 'ExternalConsumerState::Unknown',
                      'w1_raw_diagnostic_selected', 'ReadOutcome::Timeout',
                      'fresh_reread_owner_changed'):
            self.assertIn(token, host, token)

    def test_component_and_host_build_wiring_but_no_native_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerGpuA2B15Core.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2b15_core', 'CheeseburgerGpuA2B15Core.h')",
                      build)
        build_test = (ROOT / 'tests/build/test_cheeseburger_input.py').read_text(
            encoding='utf-8')
        self.assertIn("'CheeseburgerGpuA2B15Core.h'", build_test)

    def test_audit_rejects_tampered_sources(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            core = tmp / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B15Core.h'
            core.write_bytes(core.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'A2b.15 source hash mismatch'):
                audit.verify_repo_sources(tmp)

    def test_audit_tool_has_no_execution_path(self):
        source = (ROOT / 'tools/a540/a2b15_owner_prewrite_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('import subprocess', 'import socket', 'import ctypes',
                          'from ctypes', 'os.system', 'subprocess.',
                          'fastboot -s', '/dev/mem'):
            self.assertNotIn(forbidden, source)
        for token in ('import argparse', 'import hashlib', 'import json'):
            self.assertIn(token, source)


if __name__ == '__main__':
    unittest.main()