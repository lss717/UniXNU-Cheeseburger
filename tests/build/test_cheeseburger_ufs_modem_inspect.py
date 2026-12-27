from pathlib import Path
import re
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp'
PROTOCOL = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerUfsProtocol.h'
MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h'
INSPECT = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemInspect.h'


class CheeseburgerUfsModemInspectTests(unittest.TestCase):
    def test_manifest_carries_program_header_index_and_memsz(self):
        source = MANIFEST.read_text(encoding='ascii')
        self.assertIn('uint32_t program_header_index;', source)
        self.assertIn('uint32_t mem_size;', source)
        entries = re.findall(
            r'"MODEM\.B\d{2}",\s*"MODEM   B\d{2}",\s*(\d+)U,\s*\{[^}]*\},\s*(\d+)U,\s*(\d+)U',
            source, re.S)
        self.assertEqual(len(entries), 25)
        self.assertEqual(entries[0], ('8496', '2', '12288'))
        self.assertEqual(entries[10], ('18860848', '12', '18862080'))
        self.assertEqual(entries[12], ('1188', '14', '1188'))
        self.assertEqual(entries[14], ('15683641', '17', '31154176'))
        self.assertEqual(entries[24], ('429824', '28', '429824'))

    def test_auxiliary_expectations_and_b14_prefix_values_are_fixed(self):
        source = INSPECT.read_text(encoding='ascii')
        for text in (
            '"MBA.MBN", "MBA     MBN", 230056U',
            '"MODEM.MDT", "MODEM   MDT", 8412U',
            '"MODEM.B00", "MODEM   B00", 1012U',
            '"MODEM.B01", "MODEM   B01", 7400U',
            '"WLANMDSP.MBN", "WLANMDSPMBN", 3388504U',
            'kB14ManifestIndex = 12U',
            'kB14ProgramHeaderIndex = 14U',
            'kOfflineB14Size = 1188U',
            'kB14PrefixSize = 1188U',
            'kOfflineMdtPh14Filesz = 1188U',
            'kOfflineMdtPh14Memsz = 1188U',
            '0x85, 0x1d, 0x55, 0x48',
            '0x1a, 0xeb, 0x6a, 0xad',
            '0x1f, 0x11, 0x61, 0xb5',
        ):
            self.assertIn(text, source)
        self.assertNotIn('7f454c46', source.lower())

    def test_inspect_mode_is_default_off_separate_and_threaded_after_root(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_argn("cufsmodeminspect"', source)
        self.assertIn('setProperty("ufs-modem-inspect-requested", modemInspectEnabled_);', source)
        self.assertIn('kModemInspectPeakBufferBytes == 81920U', source)
        self.assertIn('kModemInspectMdtBufferBytes = 16384U', source)
        self.assertIn('kModemInspectB00B01BufferBytes = 16384U', source)
        self.assertIn('kModemInspectMaxStreamBytes =', source)
        self.assertIn('kModemVerifyMaxReads', source)
        self.assertIn('kModemVerifyMaxBlocks', source)

        publish_at = source.index('void CheeseburgerUfs::publishRootWindowsThread')
        publish_end = source.index('\n}\n', publish_at) + 3
        publish_body = source[publish_at:publish_end]
        self.assertLess(publish_body.index('startModemVerifyIfRequested()'),
                        publish_body.index('startModemInspectIfRequested()'))

        start_at = source.index('void CheeseburgerUfs::startModemInspectIfRequested()')
        start_end = source.index('void CheeseburgerUfs::modemInspectThread', start_at)
        start_body = source[start_at:start_end]
        self.assertIn('if (modemVerifyEnabled_)', start_body)
        self.assertIn('reason=strict-selected', start_body)
        self.assertIn('kernel_thread_start(&CheeseburgerUfs::modemInspectThread', start_body)
        self.assertIn('__atomic_exchange_n(&modemInspectStarted_', start_body)

        inspect_at = source.index('bool CheeseburgerUfs::runModemInspect()')
        inspect_end = source.index('void CheeseburgerUfs::startModemInspectIfRequested()', inspect_at)
        body = source[inspect_at:inspect_end]
        for text in (
            'CUFSMODINV start', 'CUFSMODINV meta', 'CUFSMODINV auxmeta',
            'CUFSMODINV unread', 'CUFSMODINV hash', 'CUFSMODINV auxhash',
            'CUFSMODINV b14', 'CUFSMODINV ph i=', 'CUFSMODINV ph14',
            'CUFSMODINV phmap', 'CUFSMODINV concat', 'CUFSMODINV done',
            'fat16_scan_short_name', 'elf32_parse_layout',
            'elf32_program_header', 'kOfflineB14Prefix1188Sha256',
            'mdtConcatOk', 'ph14Filesz', 'ph14Memsz',
        ):
            self.assertIn(text, body)
        for forbidden in ('issueWrite(', 'issueWriteBlocks(', 'issueSynchronizeCache(',
                          'SYNCHRONIZE CACHE', 'kmem', 'SCM', 'scm', 'modem_power'):
            self.assertNotIn(forbidden, body)

    def test_strict_a3_entry_and_manifest_remain_present(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_argn("cufsmodemverify"', source)
        self.assertIn('bool CheeseburgerUfs::runModemVerify()', source)
        self.assertIn('CUFSMODVFY done', source)
        protocol = PROTOCOL.read_text(encoding='utf-8')
        self.assertIn('fat16_scan_short_name', protocol)
        self.assertIn('elf32_parse_layout', protocol)
        self.assertIn('elf32_program_header', protocol)

    def test_inspect_boot_argument_is_not_in_default_kernel_args(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertFalse(any('cufsmodeminspect' in arg for arg in board['payload']['kernel_args']))


if __name__ == '__main__':
    unittest.main()
