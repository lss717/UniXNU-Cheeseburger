"""Regression checks for UFS desktop payloads and reused boot images."""
import sys
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.command_line import CommandLineError, validate_entries
from unixnu.payload import kernel_arguments
from unixnu.util import Error


class CheeseburgerBootArgsTests(unittest.TestCase):
    def setUp(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.ctx = SimpleNamespace(name='cheeseburger', board=board, args=SimpleNamespace())

    def merged(self, *extra):
        self.ctx.args.kernel_arg = extra
        return kernel_arguments(self.ctx)[1]

    def test_defaults_and_legacy_cli(self):
        required = ('cufsroot=1', 'offline-scaler-cpu=1')
        default = self.merged()
        self.assertIn('rd=md0-ufs', default.split())
        self.assertIn('offline-legacy-gop=1', default.split())
        for arg in required:
            self.assertEqual(default.split().count(arg), 1)
        self.assertEqual(default, self.merged(*required))
        self.assertLessEqual(len(self.merged('cufs=' + 'a' * 32).encode('ascii')) + 1, 1024)
        override = self.merged('sheng-vsync=30').split()
        self.assertIn('sheng-vsync=30', override)
        self.assertNotIn('vsync=60', override)

    def test_reject_omissions_conflicts_and_duplicates(self):
        defaults = self.ctx.board['payload']['kernel_args']
        for key in ('cufsroot', 'offline-scaler-cpu'):
            required = key + '=1'
            for values in ((key,), (key + '=0',), (required, required), (required, key + '=0')):
                with self.subTest(values=values), self.assertRaisesRegex(Error, required):
                    self.merged(*values)
            defaults.remove(required)
            with self.assertRaisesRegex(Error, required):
                self.merged()
            defaults.append(required)

    def test_reused_payload_checks_every_xnu_entry(self):
        stale = 'rd=md0-ufs offline-legacy-gop=1'
        doc = {'entry': [{'type': 'xnu', 'args': self.merged()}, {'type': 'action'},
                         {'type': 'xnu', 'args': stale}]}
        with self.assertRaisesRegex(CommandLineError, 'entry 2: .*cufsroot=1.*offline-scaler-cpu=1'):
            validate_entries(doc, cheeseburger=True)
        self.assertEqual(len(validate_entries(doc)), 2)
        doc['entry'][2]['args'] = self.merged() + ' cufsroot=0'
        with self.assertRaisesRegex(CommandLineError, 'entry 2: .*cufsroot=1'):
            validate_entries(doc, cheeseburger=True)

    def test_physical_limit_includes_spaces_and_nul(self):
        line = self.merged().ljust(1023)
        doc = {'entry': [{'type': 'xnu', 'args': line}]}
        self.assertEqual(validate_entries(doc, cheeseburger=True)[0]['bytes_with_nul'], 1024)
        doc['entry'][0]['args'] += ' '
        with self.assertRaisesRegex(CommandLineError, 'NUL'):
            validate_entries(doc, 2048, cheeseburger=True)

    def test_other_profiles(self):
        self.ctx.board['payload']['kernel_args'] = ['rd=md0', 'offline-legacy-gop=1']
        self.merged()
        self.ctx.board['payload']['kernel_args'] = ['rd=md0-ufs', 'cufsroot=1']
        self.merged()
        self.ctx.name = 'other'
        self.merged('offline-legacy-gop=1', 'cufsroot=0')
