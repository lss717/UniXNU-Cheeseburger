import importlib.util
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.cli import parser  # noqa: E402
from unixnu.payload import entry_probe_mode  # noqa: E402

spec = importlib.util.spec_from_file_location(
    'entry_probe', ROOT / 'scripts/patch-xnu-entry-probe.py')
entry_probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry_probe)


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

    def test_unaligned_text_start_preserves_external_call_target(self):
        cave = 0xfffffff0073d1c04
        callee = 0xfffffff0073ce204
        target = 0xfffffff007464f10
        source = '.text\n.global _start\n_start:\n  bl callee\n  b target\n.ltorg\n'
        with tempfile.TemporaryDirectory() as directory:
            code = entry_probe.assemble(
                source, cave, {'callee': callee, 'target': target}, Path(directory))
        bl = struct.unpack_from('<I', code, 0)[0]
        branch = struct.unpack_from('<I', code, 4)[0]
        self.assertEqual(bl, 0x94000000 | (((callee - cave) // 4) & 0x03ffffff))
        self.assertEqual(branch, 0x14000000 | (((target - (cave + 4)) // 4) & 0x03ffffff))


if __name__ == '__main__':
    unittest.main()
