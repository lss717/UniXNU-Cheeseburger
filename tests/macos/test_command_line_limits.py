import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.command_line import (  # noqa: E402
    DARWINBOOT_COMMAND_LINE_BYTES, CommandLineError, check_args,
    compact_ufs_nonce, validate_entries,
)

class CommandLineLimitTests(unittest.TestCase):
    def test_darwinboot_boundary_counts_nul(self):
        self.assertEqual(DARWINBOOT_COMMAND_LINE_BYTES, 1024)
        self.assertEqual(len(check_args(['a' * 1023])), 1023)
        with self.assertRaisesRegex(CommandLineError, 'plus NUL'):
            check_args(['a' * 1024])

    def test_compact_ufs_nonce_is_one_argument(self):
        nonce = '668f2993f5c22c0535f8891978d7a01b'
        self.assertEqual(compact_ufs_nonce(f'cpus=1 cufs={nonce}'), nonce)
        self.assertIsNone(compact_ufs_nonce('cpus=1'))

    def test_split_and_duplicate_ufs_arguments_are_rejected(self):
        nonce = '668f2993f5c22c0535f8891978d7a01b'
        with self.assertRaisesRegex(CommandLineError, 'compact cufs'):
            compact_ufs_nonce(f'cheeseburger-ufs-challenge=1 cheeseburger-ufs-nonce={nonce}')
        with self.assertRaisesRegex(CommandLineError, 'only once'):
            compact_ufs_nonce(f'cufs={nonce} cufs={nonce}')

    def test_entry_validation_reports_exact_bytes(self):
        nonce = '668f2993f5c22c0535f8891978d7a01b'
        base = 'a' * (1023 - len(' cufs=' + nonce))
        document = {'entry': [{'id': 'xnu', 'type': 'xnu', 'args': base + ' cufs=' + nonce}]}
        result = validate_entries(document)
        self.assertEqual(result[0]['bytes_without_nul'], 1023)
        self.assertEqual(result[0]['bytes_with_nul'], 1024)
        document['entry'][0]['args'] += ' x'
        with self.assertRaisesRegex(CommandLineError, 'plus NUL'):
            validate_entries(document)

if __name__ == '__main__':
    unittest.main()
