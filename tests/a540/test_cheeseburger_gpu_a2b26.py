from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'a540'))
import a2b26_rpm_handoff_audit as audit  # noqa: E402

EVIDENCE = ROOT / 'tools/a540/evidence/20g81-a2b26-rpm-handoff-audit.json'


class CheeseburgerGpuA2B26Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads(EVIDENCE.read_text(encoding='utf-8'))

    def test_evidence_is_reproducible_and_non_authorizing(self):
        self.assertEqual(audit.verify_repo_sources(ROOT), self.report['repo_files'])
        self.assertFalse(self.report['hardware_access'])
        self.assertFalse(self.report['runtime_write_permit'])
        self.assertFalse(self.report['gates']['predecessor_handoff_proven'])
        self.assertFalse(self.report['gates']['firmware_global_exclusion_proven'])
        self.assertTrue(self.report['gates']['xnu_single_owner_claim_ready'])

    def test_xbl_tz_and_uefi_evidence_separates_static_from_execution(self):
        a = self.report['boot_artifacts']
        self.assertEqual(a['xbl']['rpm_image_loaded_string'], [21964])
        self.assertEqual(a['xbl']['rpm_msg_ram_map_strings'], [661722])
        self.assertEqual(a['xbl']['rpm_buffer_addr_strings'], [48153, 56900])
        self.assertTrue(a['tz']['possible_secure_world_rpm_client'])
        self.assertTrue(a['tz']['same_code_region'])
        self.assertEqual(len(a['tz']['rpm_requests']['code_refs']), 1)
        self.assertGreaterEqual(len(a['tz']['rpm_edge']['code_refs']), 2)
        req = a['tz']['rpm_requests']['code_refs'][0]
        edge = a['tz']['rpm_edge']['code_refs'][0]
        self.assertLessEqual(abs(req['add_pc'] - edge['add_pc']), 0x1000)
        self.assertEqual(a['abl']['match_counts']['rpm_requests'], 0)
        self.assertIn('not ownership', a['vendor_uefi']['classification'])

    def test_historical_logs_are_marked_non_current(self):
        logs = self.report['historical_logs']
        self.assertFalse(logs['android_dmesg']['same_boot'])
        self.assertTrue(logs['android_dmesg']['rpm_requests_lines'])
        self.assertFalse(logs['a2b23_handshake']['same_boot'])
        self.assertTrue(logs['a2b23_handshake']['peer_ack_observed'])
        self.assertIn('VERSION/OPEN', logs['a2b23_handshake']['classification'])

    def test_uefi_capture_and_xnu_replay_are_passive(self):
        c = self.report['capture_sources']
        self.assertTrue(c['inject_capture_removed'])
        self.assertTrue(c['darwinboot_capture_present'])
        self.assertTrue(c['darwinboot_gate_tokens'])
        self.assertTrue(c['board_placeholder_present'])
        self.assertTrue(c['xnu_parser_present'])
        self.assertTrue(c['xnu_parser_has_no_hardware_access'])
        self.assertTrue(c['native_gate_present'])
        self.assertTrue(c['runtime_never_promotes_gates'])
        self.assertIn('local', self.report['xnu']['scope'])

    def test_replay_with_external_firmware_when_present(self):
        project = ROOT.parent
        if not (project / audit.A7_REL / 'xbl.elf').is_file():
            self.skipTest('external pinned firmware unavailable')
        artifacts = audit.inspect_boot_artifacts(project)
        self.assertEqual(artifacts, self.report['boot_artifacts'])
        logs = audit.inspect_historical_logs(project)
        self.assertEqual(logs, self.report['historical_logs'])
        report = audit.build_report(ROOT, project)
        self.assertEqual(report['gates'], self.report['gates'])
        self.assertFalse(report['gates']['predecessor_handoff_proven'])
        self.assertFalse(report['gates']['firmware_global_exclusion_proven'])

    def test_audit_rejects_source_drift(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for rel in audit.REPO_FILES:
                src = ROOT / rel
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            core = tmp / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h'
            core.write_bytes(core.read_bytes() + b'\n')
            self.assertNotEqual(audit.verify_repo_sources(tmp),
                                self.report['repo_files'])

    def test_component_and_host_build_wiring(self):
        components = (ROOT / 'components.toml').read_text(encoding='utf-8')
        build = (ROOT / 'scripts/build-cheeseburger-input.py').read_text(encoding='utf-8')
        for token in ('"CheeseburgerGpuA2B26Core.h"', '"CheeseburgerGpuA2B26.h"'):
            self.assertIn(token, components)
        self.assertIn("('cheeseburger_gpu_a2b26_core', 'CheeseburgerGpuA2B26Core.h')", build)
        self.assertIn("ROOT / 'drivers/CheeseburgerInput/CheeseburgerGpuA2B26Core.h'", build)


if __name__ == '__main__':
    unittest.main()
