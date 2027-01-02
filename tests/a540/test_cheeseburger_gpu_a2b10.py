"""GPU-A2b.10 shared RPM owner audit and admission boundary tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b10_rpm_owner_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b10-rpm-owner-audit.json'


class CheeseburgerGpuA2B10RpmOwnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = json.loads(EVIDENCE.read_text(encoding='utf-8'))
        cls.report = audit.build_report(ROOT)

    def test_evidence_is_reproducible_and_quarantined(self):
        self.assertEqual(self.report, self.expected)
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'],
                         'offline-review-complete-runtime-blocked')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertEqual(self.report['source_facts_verified'],
                         len(audit.SOURCE_FACTS))
        self.assertEqual(set(self.report['pinned_files']), set(audit.PINNED_FILES))

    def test_w1_is_diagnostic_not_shared_owner(self):
        w1 = self.report['main_w1_diagnostic']
        self.assertIn('diagnostic only', w1['role'])
        self.assertTrue(w1['direct_ring_mapping'])
        self.assertTrue(w1['manual_tx_head_write'])
        self.assertTrue(w1['manual_rx_tail_write'])
        self.assertTrue(w1['ring_irq_write'])
        self.assertFalse(w1['uses_mx_vote_manager'])
        self.assertFalse(w1['uses_single_reader_channel'])
        self.assertTrue(w1['sends_rwcx_vlvl_384'])
        self.assertTrue(w1['sends_rwmx_vlvl_384'])
        self.assertTrue(w1['sends_rwcx_ma_100'])
        self.assertTrue(w1['sends_rwcx_swen_1'])
        self.assertTrue(w1['sends_rwmx_swen_1'])
        self.assertTrue(w1['reply_parser_uses_shared_judge'])
        self.assertFalse(w1['reply_parser_lenient_for_shared_owner'])
        self.assertTrue(w1['reply_parser_requires_exact_frame_length'])
        self.assertFalse(w1['reply_parser_sets_answered_before_message_match'])
        self.assertTrue(w1['vote_requires_matched_and_no_error'])
        self.assertFalse(w1['has_authoritative_baseline'])
        self.assertFalse(w1['has_withdrawal_or_restore'])
        self.assertIn('not GPU gfx3d_clk_src', w1['mss_clock_scope'])

    def test_w1_and_mx_boundary_are_incompatible_as_runtime_owners(self):
        compat = self.report['compatibility']
        self.assertTrue(compat['wire_packet_layout_matches'])
        for key in ('same_transport_owner', 'same_baseline_semantics',
                    'same_rollback_semantics', 'same_clock_target',
                    'safe_to_reuse_w1_vote', 'safe_to_run_w1_and_mx_together'):
            self.assertFalse(compat[key], key)

    def test_numeric_values_are_not_promoted_to_baseline_or_permit(self):
        numeric = self.report['numeric_boundaries']
        self.assertFalse(numeric['w1_384_is_current_baseline'])
        self.assertFalse(numeric['w1_384_is_gpu_target'])
        self.assertFalse(numeric['model_257mhz_660mv_is_measurement_or_permit'])

    def test_owner_gate_is_default_deny_and_wired_into_lease(self):
        core = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerRpmOwnerCore.h').read_text(
            encoding='utf-8')
        for token in ('production_owner_ready', 'global_single_reader_proven',
                      'global_single_writer_proven', 'transport_bound_to_owner',
                      'rx_dispatch_owner_ready', 'queues_quiescent',
                      'w1_raw_diagnostic_selected', 'w1_raw_ring_touched',
                      'other_reader_or_writer_present',
                      'rpm-w1-raw-diagnostic-selected'):
            self.assertIn(token, core)
        for forbidden in ('RpmTransport', 'RpmSingleReaderChannel', 'IODeviceMemory',
                          'writeMmio(', 'readMmio(', 'spmiWrite', 'buildMxRequest('):
            self.assertNotIn(forbidden, core)

        lease = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuPowerLeaseCore.h').read_text(
            encoding='utf-8')
        self.assertIn('#include "CheeseburgerRpmOwnerCore.h"', lease)
        self.assertIn('RpmOwnerEvidence rpm_owner;', lease)
        self.assertIn('const RpmOwnerAssessment rpm_owner = assessRpmOwner(baseline_.rpm_owner);',
                      lease)
        self.assertIn('if (!rpmOwnerReady(rpm_owner))', lease)
        self.assertIn('blocker_ = rpmOwnerBlockerName(rpm_owner.first_blocker);', lease)

        host = (ROOT / 'tests/macos/cheeseburger_gpu_power_lease_core.cpp').read_text(
            encoding='utf-8')
        for token in ('rpm-w1-raw-diagnostic-selected',
                      'rpm-w1-raw-state-unreconciled',
                      'rpm-single-reader-unproven',
                      'make_rpm_owner'):
            self.assertIn(token, host)

    def test_owner_core_host_regression_covers_independent_facts(self):
        host = (ROOT / 'tests/macos/cheeseburger_gpu_rpm_owner_core.cpp').read_text(
            encoding='utf-8')
        for token in ('ProductionOwnerMissing', 'OwnerIdentityUnverified',
                      'SingleReaderUnproven', 'SingleWriterUnproven',
                      'TransportBindingUnproven', 'RxDispatchOwnerMissing',
                      'QueuesNotQuiescent', 'W1DiagnosticSelected',
                      'W1StateUnreconciled', 'SecondReaderOrWriter',
                      'PASS: GPU-A2b.10 shared RPM owner admission regressions'):
            self.assertIn(token, host)

    def test_component_and_host_build_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerRpmOwnerCore.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_gpu_rpm_owner_core', 'CheeseburgerRpmOwnerCore.h')",
                      build)
        build_test = (ROOT / 'tests/build/test_cheeseburger_input.py').read_text(
            encoding='utf-8')
        self.assertIn("'CheeseburgerRpmOwnerCore.h'", build_test)

    def test_audit_rejects_tampered_pinned_source(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.PINNED_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            native = tmp / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp'
            native.write_bytes(native.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'pinned source hash mismatch'):
                audit.build_report(tmp)

    def test_audit_tool_has_no_hardware_execution_path(self):
        source = (ROOT / 'tools/a540/a2b10_rpm_owner_audit.py').read_text(
            encoding='utf-8')
        for forbidden in ('import subprocess', 'import socket', 'import ctypes',
                          'from ctypes', 'os.system', 'subprocess.',
                          'fastboot -s', '/dev/mem'):
            self.assertNotIn(forbidden, source)
        # The source-fact strings mention MMIO names for audit matching, but the
        # tool has no execution path to them: only Python stdlib parsing and
        # JSON/file output are imported or called.
        self.assertIn('import argparse', source)
        self.assertIn('import hashlib', source)
        self.assertIn('import json', source)


if __name__ == '__main__':
    unittest.main()
