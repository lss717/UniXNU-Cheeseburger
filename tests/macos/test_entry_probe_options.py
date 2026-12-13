import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.cli import parser  # noqa: E402
from unixnu.payload import entry_probe_mode  # noqa: E402


class EntryProbeOptionTests(unittest.TestCase):
    def test_no_reset_flag_is_exposed_and_overrides_board_delay(self):
        args = parser().parse_args(['payload', '--entry-probe-no-reset'])
        self.assertIs(args.entry_probe_no_reset, True)
        self.assertEqual(entry_probe_mode({
            'entry_probe_reset_delay': 6,
            'entry_probe_no_reset': True,
        }), ['--no-reset'])

    def test_reset_after_address_is_exposed_for_exact_post_mmu_checkpoints(self):
        args = parser().parse_args([
            'payload', '--entry-probe-reset-after-address', '0xfffffff0073d7354',
        ])
        self.assertEqual(args.entry_probe_reset_after_address, 0xfffffff0073d7354)

    def test_reset_delay_remains_the_default_probe_mode(self):
        self.assertEqual(entry_probe_mode({'entry_probe_reset_delay': 6}),
                         ['--reset-delay', '6'])
        self.assertEqual(entry_probe_mode({}), ['--no-reset'])


if __name__ == '__main__':
    unittest.main()