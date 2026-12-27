from copy import deepcopy
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests/build'))

import cheeseburger_mss_plan_audit as plan_audit
import cheeseburger_mss_rehearsal_audit as rehearsal_audit
import test_cheeseburger_mss_plan as fixtures

MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h'
RESCUE = ROOT.parent / 'img/ab-runs/a3-inspect-923d3616-20261227-1715/offline-rescue-200908'


def actual_plan():
    manifest = plan_audit.parse_manifest_header(MANIFEST)
    return plan_audit.audit_plan(
        fixtures.synthetic_mdt(manifest), manifest, require_digest=False)


class CheeseburgerMssRehearsalAuditTests(unittest.TestCase):
    def test_plan_rehearsal_success_uses_one_largest_segment_window(self):
        plan = actual_plan()
        sizes = {entry['file']: entry['filesz']
                 for entry in plan['entries'] if entry['action'] == 'copy'}

        def read(name):
            return bytes([len(name) & 0xff]) * sizes[name]

        result = rehearsal_audit.rehearse_plan(plan['entries'], read)
        self.assertTrue(result['ok'])
        self.assertEqual(result['window_bytes'], 31154176)
        self.assertEqual(result['summary'], {
            'segments': 28, 'file_segments': 25, 'zero_segments': 3,
            'file_bytes': 56674141, 'mem_bytes': 116483561,
            'tail_zero_bytes': 59809420, 'gap_bytes': 956951,
            'span_bytes': 117440512, 'assigned_bytes': 116483561,
            'gap_writes': 0, 'largest_segment_bytes': 31154176,
        })
        self.assertEqual(len(result['segments']), 28)
        self.assertEqual(result['segments'][0]['target_offset'], 0)
        self.assertEqual(result['segments'][0]['tail_verified'], True)
        self.assertEqual(result['segments'][13]['program_header_index'], 15)
        self.assertEqual(result['segments'][13]['action'], 'zero')

    def test_short_read_and_digest_mismatch_fail_at_first_segment(self):
        plan = actual_plan()
        first = next(entry for entry in plan['entries'] if entry['action'] == 'copy')
        sizes = {entry['file']: entry['filesz']
                 for entry in plan['entries'] if entry['action'] == 'copy'}

        def short(name):
            n = sizes[name]
            return b'x' * (n - 1 if name == first['file'] else n)

        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(plan['entries'], short)
        self.assertEqual(caught.exception.code, 'short-read')
        self.assertEqual(caught.exception.ph, first['index'])

        expected = {entry['index']: '0' * 64 for entry in plan['entries'] if entry['action'] == 'copy'}
        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(
                plan['entries'], lambda name: b'x' * sizes[name],
                expected_by_ph=expected)
        self.assertEqual(caught.exception.code, 'digest-mismatch')
        self.assertEqual(caught.exception.ph, first['index'])

    def test_bounds_overlap_gap_and_window_errors(self):
        plan = actual_plan()
        sizes = {entry['file']: entry['filesz']
                 for entry in plan['entries'] if entry['action'] == 'copy'}
        read = lambda name: b'x' * sizes[name]

        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(plan['entries'], read, window_bytes=1024)
        self.assertEqual(caught.exception.code, 'window-bounds')

        entries = deepcopy(plan['entries'])
        entries[2]['paddr'] = rehearsal_audit.TARGET_END
        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(entries, read)
        self.assertEqual(caught.exception.code, 'target-bounds')

        entries = deepcopy(plan['entries'])
        entries[3]['paddr'] = entries[2]['paddr']
        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(entries, read)
        self.assertEqual(caught.exception.code, 'segment-overlap')

        entries = deepcopy(plan['entries'])
        entries[3]['paddr'] += 4
        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(entries, read)
        self.assertEqual(caught.exception.code, 'gap-mismatch')

    def test_missing_tail_or_zero_fill_is_rejected(self):
        plan = actual_plan()
        sizes = {entry['file']: entry['filesz']
                 for entry in plan['entries'] if entry['action'] == 'copy'}
        read = lambda name: b'x' * sizes[name]
        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(plan['entries'], read, zero_tail=False)
        self.assertEqual(caught.exception.code, 'tail-zero')

        entries = deepcopy(plan['entries'])
        first = entries[2]
        first['action'] = 'zero'
        first['file'] = None
        first['filesz'] = 0
        first['tail_zero'] = first['memsz']
        with self.assertRaises(rehearsal_audit.RehearsalError) as caught:
            rehearsal_audit.rehearse_plan(entries, read, fill_zero_segments=False)
        self.assertEqual(caught.exception.code, 'zero-bytes')

    def test_real_200908_rescue_reference_matches_all_layers(self):
        nonhlos = RESCUE / 'NON-HLOS.bin'
        manifest_json = RESCUE / 'modem-load-manifest-200908.json'
        if not nonhlos.is_file() or not manifest_json.is_file():
            self.skipTest('external audited 200908 rescue image is not present')
        report = rehearsal_audit.audit_reference(nonhlos, manifest_json, MANIFEST)
        self.assertTrue(report['ok'])
        self.assertEqual(report['manifest_rows'], 25)
        self.assertEqual(report['profile_layout']['program_headers'], 30)
        self.assertEqual(report['profile_layout']['loadable_segments'], 28)
        self.assertEqual(report['rehearsal']['summary']['span_bytes'], 117440512)


if __name__ == '__main__':
    unittest.main()
