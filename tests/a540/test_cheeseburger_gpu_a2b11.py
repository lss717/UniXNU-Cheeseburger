"""GPU-A2b.11 one-owner hand-off and offline replay tests."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b11_shared_rpm_owner_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b11-shared-rpm-owner.json'


class CheeseburgerGpuA2B11SharedOwnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = json.loads(EVIDENCE.read_text(encoding='utf-8'))
        cls.report = audit.build_report(ROOT)

    def test_evidence_is_reproducible_and_offline(self):
        self.assertEqual(self.report, self.expected)
        self.assertEqual(self.report['review_base_commit'], audit.REVIEW_BASE_COMMIT)
        self.assertEqual(self.report['status'], 'offline-owner-handoff-and-replay-only')
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['production_owner_ready'])
        self.assertEqual(self.report['offline_replay']['request_values'],
                         [128, 1, 64, 0])
        self.assertEqual(self.report['offline_replay']['fixed_expected_request_frames'], 4)

    def test_owner_has_one_private_channel_and_no_hardware_escape(self):
        header = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerSharedRpmOwnerCore.h').read_text(
            encoding='utf-8')
        self.assertIn('class SharedRpmOwner', header)
        self.assertIn('RpmSingleReaderChannel channel_;', header)
        self.assertEqual(header.count('RpmSingleReaderChannel *acquireMxChannel()'), 1)
        self.assertIn('if (state_ != OwnerState::ProductionArmed || mx_channel_acquired_) return nullptr;',
                      header)
        self.assertIn('mx_channel_acquired_ = true;', header)
        for forbidden in ('IODeviceMemory', 'writeMmio(', 'readMmio(', 'spmiWrite',
                          'buildMxRequest(', 'RpmTransport *transport()',
                          'RpmTransport &transport'):
            self.assertNotIn(forbidden, header)
        # No raw transport is retained as an accessible field or returned.
        self.assertNotIn('RpmTransport *transport_;', header)

    def test_w1_and_second_reader_conflicts_latch_quarantine(self):
        replay = (ROOT / 'tests/macos/cheeseburger_shared_rpm_owner_core.cpp').read_text(
            encoding='utf-8')
        for token in ('selectW1RawDiagnostic', 'noteW1RawRingTouched',
                      'OwnerState::W1RawDiagnostic', 'OwnerState::Quarantined',
                      'other_reader_or_writer_present',
                      'separately constructed RpmSingleReaderChannel objects can still claim'):
            self.assertIn(token, replay)
        header = (ROOT / 'drivers/CheeseburgerInput/CheeseburgerSharedRpmOwnerCore.h').read_text(
            encoding='utf-8')
        self.assertIn('state_ = OwnerState::Quarantined;', header)
        self.assertIn('w1_raw_diagnostic_selected', header)
        self.assertIn('w1_raw_ring_touched', header)

    def test_replay_uses_fixed_independent_four_frame_vectors(self):
        replay = (ROOT / 'tests/macos/cheeseburger_shared_rpm_owner_core.cpp').read_text(
            encoding='utf-8')
        self.assertEqual(replay.count('0x00010009u'), 4)
        for value in ('128u', '1u', '64u', '0u'):
            self.assertIn(value, replay)
        self.assertIn('std::array<std::array<uint32_t, kRpmRequestWordCount>, 4> expected',
                      replay)
        self.assertIn('next_index == 4u', replay)
        self.assertIn('PASS: GPU-A2b.11 shared RPM owner hand-off/replay regressions', replay)

    def test_core_is_not_wired_to_the_kernel_runtime(self):
        native = (ROOT / 'drivers/CheeseburgerInput/NativeCheeseburgerInput.cpp').read_text(
            encoding='utf-8')
        self.assertNotIn('CheeseburgerSharedRpmOwnerCore.h', native)
        self.assertNotIn('SharedRpmOwner', native)
        self.assertNotIn('MxVoteManager', native)

    def test_component_and_host_test_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        self.assertIn('"CheeseburgerSharedRpmOwnerCore.h"', components)
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        self.assertIn("('cheeseburger_shared_rpm_owner_core', 'CheeseburgerSharedRpmOwnerCore.h')",
                      build)
        build_test = (ROOT / 'tests/build/test_cheeseburger_input.py').read_text(
            encoding='utf-8')
        self.assertIn("'CheeseburgerSharedRpmOwnerCore.h'", build_test)

    def test_audit_rejects_tampered_owner_core(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.PINNED_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            header = tmp / 'drivers/CheeseburgerInput/CheeseburgerSharedRpmOwnerCore.h'
            header.write_bytes(header.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'pinned source hash mismatch'):
                audit.build_report(tmp)

    def test_audit_tool_has_no_execution_path(self):
        source = (ROOT / 'tools/a540/a2b11_shared_rpm_owner_audit.py').read_text(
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
