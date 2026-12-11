"""Keep GitHub Actions manual-only for this fork."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class WorkflowTriggerTests(unittest.TestCase):
    def test_no_workflow_runs_on_push_pull_request_or_schedule(self):
        files = sorted((ROOT / '.github/workflows').glob('*.yml'))
        files += sorted((ROOT / 'examples/device/.github/workflows').glob('*.yml'))
        self.assertTrue(files)
        for path in files:
            text = path.read_text(encoding='utf-8')
            header = text.split('permissions:', 1)[0]
            with self.subTest(path=path.relative_to(ROOT)):
                for trigger in ('push:', 'pull_request:', 'schedule:'):
                    self.assertNotIn(trigger, header)


if __name__ == '__main__':
    unittest.main()
