from pathlib import Path
import json
import re
import sys
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
DRIVER = ROOT / 'drivers/CheeseburgerUfs/NativeCheeseburgerUfs.cpp'
PROTOCOL = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerUfsProtocol.h'
MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h'
ARCHIVED_MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest201203.h'
GENERATOR = ROOT / 'scripts/cheeseburger_modem_manifest.py'
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_modem_manifest as manifest_generator


class CheeseburgerUfsModemA3Tests(unittest.TestCase):
    def test_fixed_manifest_has_25_unique_files_and_expected_totals(self):
        source = MANIFEST.read_text(encoding='ascii')
        self.assertIn('kFileCount == 25', source)
        self.assertIn('kTotalBytes == 56674141ULL', source)
        self.assertIn('kMaxFileBytes == 18860848U', source)
        self.assertIn(manifest_generator.CANONICAL_MANIFEST_SHA256, source)
        entries = re.findall(
            r'\{\s*"(MODEM\.B\d{2})",\s*"([A-Z0-9 ]{11})",\s*(\d+)U,\s*\{([^}]*)\}',
            source, re.S)
        self.assertEqual(len(entries), 25)
        names = [row[0] for row in entries]
        shorts = [row[1] for row in entries]
        sizes = [int(row[2]) for row in entries]
        self.assertEqual(len(set(names)), 25)
        self.assertEqual(len(set(shorts)), 25)
        self.assertEqual(sum(sizes), 56674141)
        self.assertEqual(max(sizes), 18860848)
        for name, short, _size, digest in entries:
            base, extension = name.split('.')
            self.assertEqual(short, base.upper().ljust(8) + extension.upper().ljust(3))
            values = re.findall(r'0x([0-9a-f]{2})', digest)
            self.assertEqual(len(values), 32)
        self.assertEqual(names[0], 'MODEM.B02')
        self.assertEqual(names[10], 'MODEM.B12')
        self.assertEqual(names[-1], 'MODEM.B28')
        by_name = {row[0]: row for row in entries}
        self.assertEqual(int(by_name['MODEM.B14'][2]), 1188)
        self.assertEqual(int(by_name['MODEM.B17'][2]), 15683641)
        clusters = sum((size + 16383) // 16384 for size in sizes)
        self.assertEqual(clusters, 3474)
        self.assertEqual(clusters + 4, 3478)          # BPB, FAT, root, IMAGE, files
        self.assertEqual(clusters * 4 + 17, 13913)   # data + 17 metadata blocks
        self.assertLessEqual(3478, 4096)
        self.assertLessEqual(13913, 16384)
        self.assertNotIn('7f454c46', source.lower())

    def test_generator_matches_audited_200908_manifest_when_available(self):
        canonical = (ROOT.parent / 'img/ab-runs/a3-inspect-923d3616-20261227-1715'
                     / 'offline-rescue-200908/modem-load-manifest-200908.json')
        if not canonical.is_file():
            self.skipTest('external 200908 rescue manifest is not present on this host')
        document = json.loads(canonical.read_text(encoding='utf-8'))
        rendered = manifest_generator.render_header(
            manifest_generator.extract_requirements(document))
        self.assertEqual(rendered, MANIFEST.read_text(encoding='ascii'))

    def test_historical_201203_manifest_remains_reproducible(self):
        self.assertIn('419f45b577a32858241e786d43428580497cc579c866a130648842e70eda8448',
                      ARCHIVED_MANIFEST.read_text(encoding='ascii'))
        old = ROOT.parent / 'img/ab-runs/wifi-al-persist/modem-load-manifest.json'
        if not old.is_file():
            self.skipTest('external AM manifest is not present on this host')
        document = json.loads(old.read_text(encoding='utf-8'))
        rows = manifest_generator.extract_requirements(document, '201203')
        rendered = manifest_generator.render_header(rows, profile='201203')
        self.assertEqual(rendered, ARCHIVED_MANIFEST.read_text(encoding='ascii'))

    def test_generator_rejects_wrong_manifest_and_bad_short_names(self):
        self.assertEqual(manifest_generator.short_name('MODEM.B02'), 'MODEM   B02')
        with self.assertRaises(manifest_generator.ManifestError):
            manifest_generator.short_name('TOOLONGNAME.B02')
        with self.assertRaises(manifest_generator.ManifestError):
            manifest_generator.short_name('NOEXTENSION')
        with self.assertRaises(manifest_generator.ManifestError):
            manifest_generator.extract_requirements(
                {'firmware': {'MODEM.MDT': {'manifest_sha256': '0' * 64,
                                             'segments': []}}})

    def test_a3_is_default_off_threaded_after_root_publication_and_read_only(self):
        source = DRIVER.read_text(encoding='utf-8')
        self.assertIn('PE_parse_boot_argn("cufsmodemverify"', source)
        self.assertIn('setProperty("ufs-modem-verify-requested", modemVerifyEnabled_);', source)
        self.assertIn('modemCheckPassed_ = runModemPartitionCheck(', source)
        self.assertIn('kModemVerifyFatTablesBytes == 32768U', source)
        self.assertIn('kModemVerifyDirectoryBytes == 16384U', source)
        self.assertIn('kModemVerifyPeakBufferBytes == 18910000ULL', source)
        self.assertIn('kModemVerifyMaxReads = 4096U', source)
        self.assertIn('kModemVerifyMaxBlocks = 16384ULL', source)

        publish_at = source.index('void CheeseburgerUfs::publishRootWindowsThread')
        publish_end = source.index('\n}\n', publish_at) + 3
        publish_body = source[publish_at:publish_end]
        self.assertLess(publish_body.index('publishRootWindows()'),
                        publish_body.index('startModemVerifyIfRequested()'))
        self.assertNotIn('runModemVerify()', publish_body)

        start_at = source.index('void CheeseburgerUfs::startModemVerifyIfRequested()')
        start_end = source.index('void CheeseburgerUfs::modemVerifyThread', start_at)
        start_body = source[start_at:start_end]
        for text in (
            '!rootStorageEnabled_ || !modemCheckEnabled_ || !modemCheckPassed_',
            'kernel_thread_start(&CheeseburgerUfs::modemVerifyThread',
            '__atomic_exchange_n(&modemVerifyStarted_',
        ):
            self.assertIn(text, start_body)

        read_at = source.index('bool CheeseburgerUfs::readModemVerifyBlocks(')
        read_end = source.index('bool CheeseburgerUfs::runModemVerify()', read_at)
        read_body = source[read_at:read_end]
        self.assertIn('issueReadBlocks(lba, blocks, ufs::kModemLun)', read_body)
        self.assertIn('IOLockLock(lock_);', read_body)
        self.assertIn('IOLockUnlock(lock_);', read_body)
        self.assertNotIn('issueWrite', read_body)

        verify_at = source.index('bool CheeseburgerUfs::runModemVerify()')
        verify_end = source.index('void CheeseburgerUfs::startModemVerifyIfRequested()', verify_at)
        verify_body = source[verify_at:verify_end]
        for text in (
            'fat16_parse_modem_bpb', 'fat16_find_unique_short_entry',
            'fat16_table_next_cluster', 'fat16_cluster_count_for_size',
            'SHA256_Init', 'SHA256_Update', 'SHA256_Final',
            'CUFSMODVFY', 'memcmp(fatTables, fatTables + fatBytes, fatBytes)',
            'IOMalloc(kModemVerifyFatTablesBytes)', 'IOMalloc(modem::kMaxFileBytes)',
            'IOFree(staging, modem::kMaxFileBytes)',
        ):
            self.assertIn(text, verify_body)
        for forbidden in ('issueWrite(', 'issueWriteBlocks(', 'issueSynchronizeCache(',
                          'SYNCHRONIZE CACHE', 'kmem', 'SCM', 'scm', 'modem_power'):
            self.assertNotIn(forbidden, verify_body)
        self.assertIn('fat16_table_next_cluster', PROTOCOL.read_text(encoding='utf-8'))

    def test_a3_metadata_failure_detail_is_logged_and_published(self):
        source = DRIVER.read_text(encoding='utf-8')
        protocol = PROTOCOL.read_text(encoding='utf-8')
        self.assertIn('fat16_target_metadata_failure_mask', protocol)
        for text in (
            'CUFSMODVFY detail f=%02u name=%s attr=0x%02x attr-bad=%u size=%u expected-size=%u size-bad=%u cluster=%u cluster-max=%u cluster-bad=%u mask=%u',
            'target-attrs', 'target-size', 'target-cluster',
            'ufs-modem-verify-failed-attributes',
            'ufs-modem-verify-failed-size',
            'ufs-modem-verify-failed-cluster',
            'ufs-modem-verify-expected-size',
            'ufs-modem-verify-cluster-max',
            'ufs-modem-verify-metadata-mask',
        ):
            self.assertIn(text, source)

    def test_a3_boot_argument_is_default_off_and_manifest_is_small_metadata(self):
        board = tomllib.loads((ROOT / 'devices/cheeseburger/board.toml').read_text(encoding='utf-8'))
        self.assertFalse(any('cufsmodemverify' in arg for arg in board['payload']['kernel_args']))
        metadata = MANIFEST.read_text(encoding='ascii')
        self.assertLess(len(metadata), 16000)
        self.assertNotIn('NON-HLOS.bin', metadata)
        self.assertNotIn('MODEM.MDT"', metadata)


if __name__ == '__main__':
    unittest.main()
