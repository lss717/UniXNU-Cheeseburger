from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'tests/build'))

import cheeseburger_mss_plan_audit as plan_audit
import cheeseburger_mss_rehearsal_log_audit as log_audit
import test_cheeseburger_mss_plan as fixtures

MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h'


def synthetic_lines():
    manifest = plan_audit.parse_manifest_header(MANIFEST)
    plan = plan_audit.audit_plan(fixtures.synthetic_mdt(manifest), manifest,
                                 require_digest=False)
    loadable = [entry for entry in plan['entries'] if entry['loadable']]
    lines = []
    for ordinal, entry in enumerate(loadable, 1):
        action = entry['action']
        suffix = entry['file'] or '-'
        lines.append(
            f"t={1000000 + ordinal} CheeseburgerUfs: CUFSMODRHY seg={ordinal:02d} "
            f"ph={entry['index']:02d} {action} file={suffix} "
            f"off={entry['paddr'] - 0x8d000000:x} fs={entry['filesz']} "
            f"ms={entry['memsz']} tz={entry['tail_zero']} gp={entry['gap']} ok=1")
        digest = 'zero' if action == 'zero' else f'{ordinal:064x}'
        lines.append(
            f"t={1000000 + ordinal} CheeseburgerUfs: CUFSMODRHY seg={ordinal:02d} "
            f"ph={entry['index']:02d} sha256={digest} hash=1 dst=1 zero=1 "
            f"clusters={0 if action == 'zero' else ordinal} "
            f"us={0 if action == 'zero' else 1000} ok=1")
    lines.append(
        't=2000000 CheeseburgerUfs: CUFSMODRHY done ok=1 stage=0 reason=ok cleanup=1 '
        'segs=28 files=25 zero=3 failed-ph=0 name=no')
    lines.append(
        't=2000000 CheeseburgerUfs: CUFSMODRHY bytes file=56674141 mem=116483561 '
        'tail=59809420 gaps=956951 span=117440512')
    lines.append(
        't=2000000 CheeseburgerUfs: CUFSMODRHY res peak=31236160 win=31154176 '
        'reads=3496 blocks=13985 us=1813203')
    return lines


class CheeseburgerMssLogAuditTests(unittest.TestCase):
    def test_28_segment_replay_and_capture_drops_are_separate(self):
        lines = synthetic_lines()
        report = log_audit.audit_lines(lines)
        self.assertEqual(report['status'], 'observed_pass')
        self.assertTrue(report['observed_pass'])
        self.assertEqual(len(report['pairs']), 28)
        self.assertTrue(report['observed']['cleanup_observed'])
        self.assertLessEqual(report['max_observed_line_length'], 220)
        self.assertGreaterEqual(report['margin'], 32)

        dropped = log_audit.audit_lines(lines, dropped_frames=409, gap_events=2)
        self.assertEqual(dropped['status'], 'observed_pass')
        self.assertEqual(dropped['capture']['dropped_frames'], 409)
        self.assertEqual(dropped['capture']['gap_events'], 2)
        self.assertEqual(dropped['truncation']['count'], 0)

    def test_missing_digest_line_is_missing_not_truncated_or_inferred(self):
        lines = synthetic_lines()
        lines = [line for line in lines if 'seg=08 ph=09 sha256=' not in line]
        report = log_audit.audit_lines(lines)
        self.assertEqual(report['status'], 'incomplete_log_missing_lines')
        self.assertEqual(report['missing']['digest'], [8])
        self.assertEqual(report['truncation']['count'], 0)
        self.assertEqual(report['inferred'], [])
        self.assertEqual(len(report['pairs']), 27)

    def test_truncated_line_is_reported_as_truncation_not_frame_drop(self):
        lines = synthetic_lines()
        for index, line in enumerate(lines):
            if 'seg=08 ph=09 sha256=' in line:
                extra = ' trailing-fields-that-would-overflow' * 5
                lines[index] = (line + extra)[:252]
                break
        report = log_audit.audit_lines(lines, dropped_frames=0)
        self.assertEqual(report['status'], 'incomplete_log_truncated')
        self.assertEqual(report['truncation']['count'], 1)
        self.assertEqual(report['truncation']['segments'], [8])
        self.assertEqual(report['capture']['dropped_frames'], 0)
        self.assertEqual(report['inferred'], [])

    def test_failure_done_is_observed_failure_with_reason_and_cleanup(self):
        lines = synthetic_lines()
        lines = [line for line in lines if 'CUFSMODRHY done ' not in line]
        lines.append(
            't=2000000 CheeseburgerUfs: CUFSMODRHY done ok=0 stage=7 '
            'reason=b00b01-mismatch cleanup=1 segs=0 files=0 zero=0 '
            'failed-ph=0 name=no')
        report = log_audit.audit_lines(lines)
        self.assertEqual(report['status'], 'failed')
        self.assertTrue(report['failed'])
        self.assertEqual(report['observed']['done']['reason'], 'b00b01-mismatch')
        self.assertEqual(report['observed']['done']['cleanup'], 1)

    def test_legacy_a6b_capture_is_not_promoted_to_complete_log(self):
        base = ROOT.parent / 'img/ab-runs/a6b-mss-rehearsal-ac0919bf-20261227-2301/on-device-20261227-231136'
        jsonl = base / 'com.txt.jsonl'
        if not jsonl.is_file():
            self.skipTest('A6b capture is not present on this host')
        report = log_audit.audit_lines(log_audit.reconstruct_jsonl(jsonl),
                                       dropped_frames=409, gap_events=2)
        self.assertEqual(report['status'], 'incomplete_log_truncated')
        self.assertFalse(report['observed_pass'])
        self.assertGreater(report['truncation']['count'], 0)
        self.assertEqual(report['inferred'], [])


if __name__ == '__main__':
    unittest.main()
