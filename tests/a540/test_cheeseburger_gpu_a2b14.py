"""GPU-A2b.14 read-only PM8005 preflight, wiring and COM contract tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b14_readonly_preflight_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b14-readonly-preflight.json'
LINEAGE = (ROOT.parent / 'img' / 'wifi-fpd' / 'lineage-9932c9e3-src' /
           'android_kernel_oneplus_msm8998-9932c9e387c8e9a82f3ce57b2104216c3ae958bb')


class CheeseburgerGpuA2B14ReadOnlyPreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_evidence_is_reproducible_offline_and_non_authorizing(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'],
                         'read-only-kernel-preflight-and-host-replay')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['device_run'])
        self.assertTrue(self.report['kernel_wired'])
        self.assertFalse(self.report['runtime_write_permit'])
        if LINEAGE.is_dir():
            self.assertEqual(audit.build_report(ROOT, LINEAGE), self.report)
        for key, value in self.report['com_parser_self_test'].items():
            self.assertTrue(value, key)

    def test_lineage_spmi_v3_contract_is_pinned(self):
        self.assertEqual(self.report['source_audit']['commit'], audit.LINEAGE_COMMIT)
        self.assertEqual(self.report['source_audit']['status'], 'verified')
        self.assertEqual(self.report['source_audit']['facts_verified'],
                         len(audit.LINEAGE_FACTS))
        if LINEAGE.is_dir():
            self.assertEqual(audit.verify_lineage_sources(LINEAGE),
                             self.report['source_audit'])
        contract = self.report['linux_spmi_contract']
        for key in ('v3_find_apid_aliases_write_owner_and_irq_owner',
                    'v3_mode_v1_v3_sets_read_and_write_permission_bits',
                    'v3_mode_v1_v3_does_not_check_owner',
                    'observer_read_command_is_mmio_not_pmic_write',
                    'hardware_acceptance_not_proven_by_source'):
            self.assertTrue(contract[key], key)
        self.assertIn('separate read-owner',
                      self.report['a2b14_contract']['observable_vs_unknown']['unknown'][1])

    def test_provider_capture_needs_reads_only_while_arm_needs_full_io(self):
        provider = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerPmic8005ProviderCore.h').read_text(
            encoding='utf-8')
        for token in ('bool readsReady() const', 'bool ioReady() const',
                      'return readsReady() && io_.write_voltage_pair != nullptr &&',
                      'if (observation == nullptr || !readsReady())',
                      'Pm8005ProviderOutcome arm(const Pm8005OwnerBinding &binding,'):
            self.assertIn(token, provider)
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b14_core.cpp').read_text(
            encoding='utf-8')
        for token in ('assert(!provider.ioReady());', 'assert(provider.readsReady());',
                      'assert(provider.stats().write_transactions == 0U);',
                      'Pm8005ProviderOutcome::MissingIo',
                      'Pm8005ProviderOutcome::InvalidState'):
            self.assertIn(token, host)

    def test_adapter_binds_exactly_five_read_callbacks_and_no_write_capability(self):
        adapter = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h').read_text(
            encoding='utf-8')
        for token in ('io.read_voltage_pair = readPairCallback<Pmic, kPm8005VoltageLsb>;',
                      'io.read_mode = readByteCallback<Pmic, kPm8005Mode>;',
                      'io.read_enable = readByteCallback<Pmic, kPm8005Enable>;',
                      'io.read_upper_limit_pair = readPairCallback<Pmic, kPm8005UpperLimitLsb>;',
                      'io.read_step = readByteCallback<Pmic, kPm8005StepCtrl>;',
                      'io.write_voltage_pair = nullptr;',
                      'io.write_enable = nullptr;',
                      'io.wait_us = nullptr;',
                      'const Pm8005ProviderOutcome capture = provider.capture(&config);'):
            self.assertIn(token, adapter)
        for forbidden in ('provider.arm(', 'provider.setEnabled(',
                          'provider.setVoltage(', 'restoreVoltage',
                          'spmiWriteAt', 'spmiWriteAtRaw', 'spmiWriteAtLocked',
                          'writeMmio(', 'RpmSingleReaderChannel', 'RpmTransport',
                          'MxVoteManager', 'buildMxRequest(', 'w1Rpm'):
            self.assertNotIn(forbidden, adapter, forbidden)
        self.assertIn('Pm8005S1ProviderCore provider(makeReadOnlyIo(&read_context));', adapter)
        self.assertIn('provider.stats()', adapter)
        self.assertIn('provider_write_transactions', adapter)

    def test_native_wiring_is_default_off_explicit_and_mutually_exclusive(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        gate = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B14Core.h').read_text(
            encoding='utf-8')
        for token in ('#include "CheeseburgerGpuA2B14.h"',
                      'a2b14_requested == 1U;',
                      'if (a2b14_selected) {',
                      'cheeseburger_gpu_a2b14_io::runGpuA2B14Once(pmic_);',
                      'a2b14_guard_selected',
                      'if (!a2b14_guard_selected &&',
                      'if (!a2b14_selected)'):
            self.assertIn(token, native)
        for token in ('if (!inputs.requested_present || inputs.requested_value != 1U)',
                      'if (inputs.w1_present && inputs.w1_value != 0U)',
                      'return GateDecision::ConflictW1;',
                      'return GateDecision::ConflictPriorGpu;'):
            self.assertIn(token, gate)
        # Default-off contract in the real host model.
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b14_core.cpp').read_text(
            encoding='utf-8')
        for token in ('GateDecision::Disabled', 'GateDecision::ConflictW1',
                      'GateDecision::ConflictPriorGpu', 'a2b14Gate(g)'):
            self.assertIn(token, host)

    def test_reader_is_isolated_from_rpm_and_global_exclusive_claim(self):
        adapter = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h').read_text(
            encoding='utf-8')
        for token in ('new_rpm_reader=0 rpm_global=unknown',
                      'read_owner=unknown',
                      'unknown=global-owner,separate-read-owner,rail,write-accept',
                      'obs_cmd=%u pmicwr=0 provider_wr=%u wr_cb=0'):
            self.assertIn(token, adapter)
        for forbidden in ('RpmSingleReaderChannel', 'MxVoteManager',
                          'RpmOwnerEvidence', 'RpmTransport', 'w1RpmOpen',
                          'w1RpmVote', 'IODeviceMemory::withRange(cb_smem::rpmRamBase'):
            self.assertNotIn(forbidden, adapter, forbidden)

    def test_com_parser_distinguishes_observer_commands_from_pmic_writes(self):
        success = audit.verify_a2b14_com(audit.SUCCESS_SAMPLE)
        self.assertEqual(success['result'], 'ok')
        self.assertTrue(success['zero_pmic_write'])
        for replacement in (
                ('pmicwr=0', 'pmicwr=1'),
                ('provider_wr=0', 'provider_wr=1'),
                ('wr_cb=0', 'wr_cb=1'),
                ('obs_cmd=7', 'obs_cmd=6'),
                ('read_owner=unknown', 'read_owner=0')):
            bad = audit.SUCCESS_SAMPLE.replace(*replacement)
            with self.assertRaisesRegex(ValueError, 'PMIC|provider|write callback|observer|ownership',
                                        msg=replacement):
                audit.verify_a2b14_com(bad)

    def test_host_model_covers_gate_mapping_consumer_lane_baseline_and_write_faults(self):
        host = (ROOT / 'tests/macos/cheeseburger_gpu_a2b14_core.cpp').read_text(
            encoding='utf-8')
        for token in ('Pm8005S1ProviderCore', 'ReadOnlyReplay', 'ReadOutcome::Timeout',
                      'KnownConsumerCollision', 'KnownConsumerOwnerMismatch',
                      'KnownLaneBusy', 'KnownLanePoisoned', 'LaneNotClean',
                      'LaneUnavailable', 'IdentityMissing', 'CaptureMissing',
                      'ObserverCountMismatch', 'BaselineInvalid', 'BaselineDrift',
                      'PmicPeripheralWriteObserved', 'provider_write_transactions == 0U',
                      'PASS: GPU-A2b.14 read-only preflight/replay regressions'):
            self.assertIn(token, host)

    def test_component_and_host_build_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        for token in ('"CheeseburgerGpuA2B14Core.h"', '"CheeseburgerGpuA2B14.h"',
                      '"CB-GA2B14"'):
            self.assertIn(token, components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_a2b14_core', 'CheeseburgerGpuA2B14Core.h')", build)
        self.assertIn("CheeseburgerGpuA2B14.h", build)
        build_test = (ROOT / 'tests/build/test_cheeseburger_input.py').read_text(
            encoding='utf-8')
        self.assertIn("'CheeseburgerGpuA2B14Core.h'", build_test)
        self.assertIn("'CheeseburgerGpuA2B14.h'", build_test)

    def test_on_device_evidence_is_compact_successful_and_non_authorizing(self):
        evidence = json.loads((ROOT / 'tools/a540/evidence/20g81-a2b14-on-device.json').read_text(
            encoding='utf-8'))
        result = evidence['a2b14']
        self.assertTrue(result['gate_open'] and result['board_pass'])
        self.assertEqual(result['mapping']['result'], 'ok')
        self.assertEqual(result['mapping']['matches'], 1)
        self.assertEqual(result['mapping']['apid'], 1)
        self.assertEqual(result['ownership']['ppid'], '514')
        self.assertEqual(result['ownership']['sid'], 5)
        self.assertEqual(result['ownership']['owner'], 0)
        self.assertEqual(result['ownership']['read_owner'], 'unknown')
        self.assertEqual(result['identity']['result'], 'ok')
        self.assertEqual(result['identity']['type'], '1c')
        self.assertEqual(result['identity']['subtype'], '0a')
        self.assertEqual(result['capture']['result'], 'success')
        self.assertEqual(result['capture']['reads'], 5)
        self.assertEqual(result['probe_lane_before'], [0, 0, 0])
        self.assertEqual(result['probe_lane_after'], [7, 0, 0])
        self.assertEqual(result['baseline'], {
            'internal_ok': 1, 'reference_match': 1, 'drift': 0, 'compatible': 1})
        for key in ('done', 'writes'):
            self.assertEqual(result[key]['obsreads'], 7)
            self.assertEqual(result[key]['obs_cmd'], 7)
            self.assertEqual(result[key]['pmicwr'], 0)
            self.assertEqual(result[key]['provider_wr'], 0)
            self.assertEqual(result[key]['wr_cb'], 0)
        self.assertEqual(result['done']['result'], 'ok')
        self.assertEqual(result['com_parser']['result'], 'ok')
        self.assertTrue(result['probe_lane_after_prefix_interleaved'])
        self.assertEqual(evidence['capture']['gaps'],
                         [{'boot': '0201b642', 'dropped': 167,
                           'expected': 5784, 'seq': 5784}])
        self.assertTrue(evidence['capture']['probe_before_gap'])
        self.assertEqual(evidence['system']['heartbeat_missing_count'], 0)
        self.assertEqual(evidence['system']['stage_non18'], 0)
        self.assertEqual(evidence['system']['err_nonzero'], 0)
        self.assertTrue(all(v == 0 for v in evidence['system']['fault_counts'].values()))
        self.assertFalse(evidence['interpretation']['voltage_or_power_write_permit'])
        self.assertEqual(evidence['image']['sha256'],
                         '529fb9a0dbddb5ed8401bd69dd432c2ea4bc6062f882c60c5c49152bae7b65a4')

    def test_audit_rejects_tampered_adapter(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            adapter = tmp / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B14.h'
            adapter.write_bytes(adapter.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'A2b.14 source hash mismatch'):
                audit.verify_repo_sources(tmp)

    def test_audit_tool_has_no_execution_path(self):
        source = (ROOT / 'tools/a540/a2b14_readonly_preflight_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('import subprocess', 'import socket', 'import ctypes',
                          'from ctypes', 'os.system', 'subprocess.',
                          'fastboot -s', '/dev/mem'):
            self.assertNotIn(forbidden, source)
        for token in ('import argparse', 'import hashlib', 'import json',
                      'verify_a2b14_com'):
            self.assertIn(token, source)


if __name__ == '__main__':
    unittest.main()