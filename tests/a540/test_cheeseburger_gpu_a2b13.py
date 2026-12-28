"""GPU-A2b.13 typed lease/provider integration and SPMI command tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b13_lease_provider_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b13-lease-provider.json'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')


class CheeseburgerGpuA2B13LeaseProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_evidence_is_reproducible_and_offline(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'],
                         'offline-typed-integration-and-command-model')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['kernel_wired'])
        self.assertFalse(self.report['production_pmic_write_entry'])

    def test_lineage_spmi_arbiter_facts_are_pinned(self):
        self.assertEqual(self.report['source_audit']['commit'], audit.LINEAGE_COMMIT)
        self.assertEqual(self.report['source_audit']['file'], audit.LINEAGE_FILE)
        self.assertEqual(self.report['source_audit']['status'], 'verified')
        self.assertEqual(self.report['source_audit']['facts_verified'],
                         len(audit.LINEAGE_FACTS))
        if LINEAGE.is_dir():
            self.assertEqual(audit.verify_lineage_sources(LINEAGE),
                             self.report['source_audit'])

    def test_typed_result_contract_has_required_separate_fields(self):
        contract = self.report['typed_result_contract']
        self.assertEqual(contract['write_effect_values'], ['none', 'applied', 'unknown'])
        self.assertEqual(contract['verification_values'],
                         ['not-required', 'verified', 'failed', 'conflict', 'timing-failed'])
        self.assertEqual(contract['ownership_field'], 'held_by_us')
        self.assertEqual(contract['rollback_permission_field'], 'rollback_safe')
        self.assertTrue(contract['pm8005_typed_integration'])
        self.assertTrue(contract['unknown_and_verify_failures_block_automatic_rollback'])

        adapter = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuPmic8005LeaseAdapter.h').read_text(
            encoding='utf-8')
        for token in ('ProviderOutcome::WriteUnknown', 'ProviderOutcome::VerificationFailed',
                      'ProviderOutcome::TimingFailed', 'ProviderOutcome::NotApplied',
                      'r.held_by_us', 'r.rollback_safe', 'pm8005SetEnabledCallback',
                      'pm8005SetVoltageCallback'):
            self.assertIn(token, adapter)

    def test_lease_separates_pm8005_bits_and_blocks_unsafe_rollback(self):
        lease = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h').read_text(
            encoding='utf-8')
        for token in ('kLeasePm8005EnableBit', 'kLeasePm8005VoltageBit',
                      'acceptAcquireResult', 'acceptReleaseResult',
                      'providerMayAffectResource', 'last_provider_result',
                      'retainAll(providerOutcomeName(result.outcome))'):
            self.assertIn(token, lease)
        for semantics in ('separate_pm8005_enable_and_voltage_bits',
                          'baseline_enabled_is_not_owned_or_disabled',
                          'same_value_voltage_noop_leaves_no_voltage_obligation',
                          'not_applied_provider_fault_does_not_assume_rollback',
                          'restore_failure_retains_enable_and_voltage_and_skips_disable',
                          'downstream_steps_stop_after_unsafe_result'):
            self.assertTrue(self.report['lease_semantics'][semantics], semantics)

    def test_real_two_core_host_regression_covers_required_faults(self):
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b13_lease_provider.cpp').read_text(
            encoding='utf-8')
        for token in ('Pm8005S1ProviderCore', 'pm8005SetEnabledCallback',
                      'Baseline already enabled', 'target equals baseline',
                      'Pm8005WriteOutcome::NotApplied', 'Pm8005WriteOutcome::Unknown',
                      'fail_enable_readback', 'fail_voltage_readback', 'fail_wait_call',
                      'kLeasePm8005EnableBit', 'kLeasePm8005VoltageBit',
                      'last_provider_result', 'assert_stable_retained',
                      'PASS: GPU-A2b.13 lease/provider typed integration regressions'):
            self.assertIn(token, host)

    def test_two_byte_spmi_command_is_single_transaction_only(self):
        model = self.report['spmi_command_model']
        self.assertEqual(model['sid'], 5)
        self.assertEqual(model['ppid'], '0x0514')
        self.assertEqual(model['ee'], 0)
        self.assertEqual(model['offset'], '0x40')
        self.assertEqual(model['length'], 2)
        self.assertEqual(model['extension_opcode'], 'EXT_WRITEL')
        self.assertEqual(model['command_word'], '0x0401')
        self.assertEqual(model['data_layout'], 'lsb | (msb << 8)')
        for key in ('one_emit_per_transaction', 'split_one_byte_writes_rejected',
                    'single_shared_owner_lock_lane_gate', 'rpm_owner_and_w1_mutex_reused'):
            self.assertTrue(model[key], key)

        host = (ROOT / 'tests/macos/cheeseburger_pmic8005_spmi_write_core.cpp').read_text(
            encoding='utf-8')
        for token in ('c.command == 0x401u', 'c.data == 0x02bcu',
                      'encodePm8005S1VoltageWrite(0x40u, 1u',
                      'encodePm8005S1VoltageWrite(0x41u, 1u',
                      'w1_raw_diagnostic_selected', 'other_reader_or_writer_present',
                      'lane.poisoned', 'InvalidCallback',
                      'PASS: GPU-A2b.13 PM8005 SPMI two-byte command regressions'):
            self.assertIn(token, host)

    def test_no_production_write_wiring(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        for token in ('CheeseburgerGpuPmic8005LeaseAdapter.h',
                      'CheeseburgerPmic8005SpmiWriteCore.h', 'Pm8005S1ProviderCore'):
            self.assertNotIn(token, native)
        pmic = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmic.h').read_text(
            encoding='utf-8')
        for token in ('Pmic8005SpmiWriteCore', 'encodePm8005S1VoltageWrite'):
            self.assertNotIn(token, pmic)

    def test_component_and_host_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        for token in ('CheeseburgerGpuProviderResult.h',
                      'CheeseburgerGpuPmic8005LeaseAdapter.h',
                      'CheeseburgerPmic8005SpmiWriteCore.h'):
            self.assertIn(token, components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        for token in ("('cheeseburger_gpu_a2b13_lease_provider', 'CheeseburgerGpuPmic8005LeaseAdapter.h')",
                      "('cheeseburger_pmic8005_spmi_write_core', 'CheeseburgerPmic8005SpmiWriteCore.h')"):
            self.assertIn(token, build)

    def test_audit_rejects_tampered_typed_result_header(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            header = tmp / 'drivers/CheeseburgerInput/CheeseburgerGpuProviderResult.h'
            header.write_bytes(header.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'A2b.13 source hash mismatch'):
                audit.verify_repo_sources(tmp)


if __name__ == '__main__':
    unittest.main()
