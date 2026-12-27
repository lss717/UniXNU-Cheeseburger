from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_mss_auth_profile as profiles


class CheeseburgerMssAuthProfileTests(unittest.TestCase):
    def test_profile_pairs_are_exact_and_mixed_versions_reject(self):
        old = profiles.PROFILES['201203']
        new = profiles.PROFILES['200908']
        self.assertEqual(profiles.identify_bundle(
            old['mba_sha256'], old['mdt_sha256'],
            old['b00_sha256'], old['b01_sha256']), '201203')
        self.assertEqual(profiles.identify_bundle(
            new['mba_sha256'], new['mdt_sha256'],
            new['b00_sha256'], new['b01_sha256']), '200908')
        for mba, mdt, b00, b01 in (
                (old['mba_sha256'], new['mdt_sha256'], None, None),
                (new['mba_sha256'], old['mdt_sha256'], None, None),
                (new['mba_sha256'], new['mdt_sha256'],
                 old['b00_sha256'], new['b01_sha256']),
                (old['mba_sha256'], old['mdt_sha256'],
                 new['b00_sha256'], old['b01_sha256'])):
            with self.assertRaises(profiles.ProfileError) as caught:
                profiles.identify_bundle(mba, mdt, b00, b01)
            self.assertEqual(caught.exception.code, 'mixed-version')
        with self.assertRaises(profiles.ProfileError) as caught:
            profiles.identify_bundle('0' * 64, new['mdt_sha256'])
        self.assertEqual(caught.exception.code, 'unknown-profile')

    def test_split_and_layout_constants_are_version_specific(self):
        old = profiles.PROFILES['201203']
        new = profiles.PROFILES['200908']
        self.assertEqual(old['mba_size'], new['mba_size'])
        self.assertEqual(old['mdt_size'], new['mdt_size'])
        self.assertNotEqual(old['mba_sha256'], new['mba_sha256'])
        self.assertNotEqual(old['mdt_sha256'], new['mdt_sha256'])
        self.assertNotEqual(old['b00_sha256'], new['b00_sha256'])
        self.assertNotEqual(old['b01_sha256'], new['b01_sha256'])
        self.assertEqual(new['sum_filesz'], 56674141)
        self.assertEqual(new['sum_memsz'], 116483561)
        self.assertEqual(new['zero_only_indices'], [15, 19, 29])
        self.assertEqual(new['span_end'] - new['span_start'], 0x07000000)

    def test_scan_embedded_counts_only_exact_occurrences(self):
        result = profiles.scan_embedded(b'xxxxABCDyyyyABCDz', {'blob': b'ABCD'})
        self.assertEqual(result['blob']['occurrences'], 2)
        self.assertEqual(result['blob']['offsets'], ['0x4', '0xc'])

    def test_real_200908_inputs_validate_when_present(self):
        source = (ROOT.parent / 'img/ab-runs/a3-inspect-923d3616-20261227-1715/'
                  'offline-rescue-200908/extracted-200908')
        if not source.is_dir():
            self.skipTest('external 200908 rescue inputs are not present on this host')
        read = lambda name: (source / name).read_bytes()
        report = profiles.validate_bundle(
            '200908', read('MBA.MBN'), read('MODEM.MDT'),
            read('MODEM.B00'), read('MODEM.B01'), require_split=True)
        self.assertEqual(report['layout']['program_headers'], 30)
        self.assertEqual(report['layout']['loadable_segments'], 28)
        self.assertEqual(report['layout']['file_segments'], 25)
        self.assertEqual(report['layout']['zero_only_indices'], [15, 19, 29])
        self.assertTrue(report['split_mdt']['b00_b01_equals_mdt'])
        with self.assertRaises(profiles.ProfileError) as caught:
            profiles.validate_bundle(
                '201203', read('MBA.MBN'), read('MODEM.MDT'),
                read('MODEM.B00'), read('MODEM.B01'), require_split=True)
        self.assertEqual(caught.exception.code, 'profile-mismatch')

    def test_real_legacy_inputs_validate_when_present(self):
        source = ROOT.parent / 'img/wifi-fpd/nonhlos'
        if not source.is_dir():
            self.skipTest('external 201203 inputs are not present on this host')
        read = lambda name: (source / name).read_bytes()
        report = profiles.validate_bundle(
            '201203', read('MBA.MBN'), read('MODEM.MDT'),
            read('MODEM.B00'), read('MODEM.B01'), require_split=True)
        self.assertEqual(report['layout']['loadable_segments'], 28)
        self.assertEqual(report['layout']['sum_filesz'], 56674085)
        self.assertTrue(report['split_mdt']['b00_b01_equals_mdt'])


if __name__ == '__main__':
    unittest.main()
