"""GPU-A2b.12 offline PM8005 S1 provider core and source audit tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b12_pmic8005_provider_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b12-pmic8005-provider.json'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')


class CheeseburgerGpuA2B12Pmic8005ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_repo_evidence_is_reproducible_and_offline(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'], 'offline-provider-core-only')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['kernel_wired'])

    def test_lineage_common2_and_enable_semantics_are_pinned(self):
        self.assertEqual(self.report['source_audit']['commit'], audit.LINEAGE_COMMIT)
        self.assertEqual(self.report['source_audit']['status'], 'verified')
        self.assertEqual(self.report['source_audit']['file'], audit.LINEAGE_FILE)
        self.assertEqual(self.report['source_audit']['facts_verified'],
                         len(audit.LINEAGE_FACTS))
        if LINEAGE.is_dir():
            self.assertEqual(audit.verify_lineage_sources(LINEAGE),
                             self.report['source_audit'])

    def test_provider_is_callback_only_and_has_no_kernel_hardware_path(self):
        header = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h').read_text(
            encoding='utf-8')
        for token in ('struct Pm8005ProviderIo', 'ReadOutcome (*read_voltage_pair)',
                      'Pm8005WriteOutcome (*write_voltage_pair)', 'Pm8005WriteOutcome (*write_enable)',
                      'bool (*wait_us)', 'class Pm8005S1ProviderCore',
                      'Pm8005ProviderOutcome capture', 'Pm8005ProviderOutcome arm',
                      'Pm8005ProviderOutcome setEnabled', 'Pm8005ProviderOutcome setVoltage'):
            self.assertIn(token, header)
        for forbidden in ('IODeviceMemory', 'writeMmio(', 'readMmio(', 'spmiWrite',
                          'IOLockLock', 'IOLockUnlock', 'buildMxRequest('):
            self.assertNotIn(forbidden, header)
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('CheeseburgerPmic8005ProviderCore.h', native)
        self.assertNotIn('Pm8005S1ProviderCore', native)

    def test_provider_semantics_and_safety_cases_are_explicit(self):
        model = self.report['provider_model']
        for key in ('owner_binding_required', 'snapshot_decode_reuses_a2b4',
                    'voltage_write_is_two_byte_le_mv_pair',
                    'enable_write_preserves_low_bits_and_toggles_bit7',
                    'prewrite_read_checks_expected_state', 'readback_verifies_applied_state',
                    'external_enabled_baseline_is_not_disabled',
                    'runtime_failure_latches_fault_no_retry',
                    'write_unknown_preserves_conservative_own_flags'):
            self.assertTrue(model[key], key)
        self.assertEqual(model['enable_time_us'], 500)
        self.assertEqual(self.report['monitored_only_not_written'],
                         ['mode 0x45', 'upper_limit 0x68/0x69', 'step 0x61'])
        host = (ROOT / 'tests/macos/cheeseburger_pmic8005_provider_core.cpp').read_text(
            encoding='utf-8')
        for token in ('Pm8005ProviderOutcome::BindingBlocked',
                      'Pm8005ProviderOutcome::InvalidBaseline',
                      'Pm8005ProviderOutcome::InvalidVoltage',
                      'Pm8005ProviderOutcome::Conflict',
                      'Pm8005ProviderOutcome::WriteRejected',
                      'Pm8005ProviderOutcome::WriteUnknown',
                      'Pm8005ProviderOutcome::ReadbackTimeout',
                      'Pm8005ProviderOutcome::TimingFailed',
                      'fake.writes.empty()', 'fake.waits[0] == 500u',
                      'fake.writes[1].first == 0xbcu',
                      'PASS: GPU-A2b.12 PM8005 S1 provider core regressions'):
            self.assertIn(token, host)

    def test_remaining_integration_gaps_are_not_hidden(self):
        gaps = '\n'.join(self.report['remaining_integration_gaps'])
        self.assertIn('multi-byte SPMI write', gaps)
        self.assertIn('A2b.9 PowerLeaseProvider returns bool', gaps)
        self.assertIn('660 mV remains a model prediction', gaps)
        self.assertIn('no calibrated PM8005 target', gaps)

    def test_component_and_host_test_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerPmic8005ProviderCore.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_pmic8005_provider_core', 'CheeseburgerPmic8005ProviderCore.h')",
                      build)
        build_test = (ROOT / 'tests/build/test_cheeseburger_input.py').read_text(
            encoding='utf-8')
        self.assertIn("'CheeseburgerPmic8005ProviderCore.h'", build_test)

    def test_audit_rejects_tampered_provider_source(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            header = tmp / 'drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h'
            header.write_bytes(header.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'provider file hash mismatch'):
                audit.verify_repo_sources(tmp)

    def test_audit_tool_has_no_execution_path(self):
        source = (ROOT / 'tools/a540/a2b12_pmic8005_provider_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('import subprocess', 'import socket', 'import ctypes',
                          'from ctypes', 'os.system', 'subprocess.',
                          'fastboot -s', '/dev/mem'):
            self.assertNotIn(forbidden, source)
        self.assertIn('import argparse', source)
        self.assertIn('import hashlib', source)
        self.assertIn('import json', source)


if __name__ == '__main__':
    unittest.main()
