"""The OnePlus 5 root image must target userdata_ios, not Android's userdata."""
import importlib.util
from pathlib import Path
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))

from unixnu import userdata
from unixnu.util import Error


class UserdataPartitionTests(unittest.TestCase):
    def test_cheeseburger_targets_dedicated_userdata_partition(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertEqual(board['userdata']['partition'], 'userdata_ios')
        self.assertNotEqual(board['userdata']['partition'], 'userdata')

    def test_capacity_comes_from_gpt_or_live_partition_size(self):
        self.assertEqual(userdata.partition_capacity({'first_lba': 10, 'last_lba': 19, 'lba_bytes': 4096}),
                         (40960, 'gpt'))
        self.assertEqual(userdata.partition_capacity({'partition': 'userdata_ios'}, 1234),
                         (1234, 'command-line'))
        with self.assertRaises(Error):
            userdata.partition_capacity({'partition': 'userdata_ios'})

    def test_partition_name_is_validated(self):
        self.assertEqual(userdata.partition_name({'partition': 'userdata_ios'}), 'userdata_ios')
        self.assertEqual(userdata.partition_name({}), 'userdata')
        with self.assertRaises(Error):
            userdata.partition_name({'partition': 'userdata ios'})

    def test_flash_command_uses_configured_partition(self):
        self.assertEqual(userdata.flash_command('userdata_ios', Path('userdata-root.img')),
                         'fastboot flash userdata_ios userdata-root.img')

    def test_flash_helper_parses_named_partition_queries(self):
        spec = importlib.util.spec_from_file_location('flash_userdata', ROOT / 'scripts/flash-userdata.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        output = 'partition-type:userdata_ios: raw\npartition-size:userdata_ios: 0x100000\n'
        self.assertEqual(module.getvar_value(output, 'partition-type:userdata_ios'), 'raw')
        self.assertEqual(module.getvar_value(output, 'partition-size:userdata_ios'), '0x100000')
        self.assertIsNone(module.getvar_value('partition-type:userdata_ios: \n', 'partition-type:userdata_ios'))


if __name__ == '__main__':
    unittest.main()
