"""Bind the Cheeseburger early boot-manifest identity to the owner-set digest."""
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.config import load_toml
from unixnu.profiles import merge


class CheeseburgerOwnerManifestTests(unittest.TestCase):
    def test_board_preloads_exact_owner_digest(self):
        board = load_toml(ROOT / 'devices/cheeseburger/board.toml')
        profile = load_toml(ROOT / 'profiles/os/ios-16.6.1-20G81/profile.toml')
        merged = merge(profile, board)
        root_uuid = board['root']['os_volume_uuid']
        cache_uuid = board['root']['systemos_volume_uuid']
        tag = b'UniXNU.cheeseburger.unverified-volume.v1\0'
        root_digest = hashlib.sha384(tag + root_uuid.encode('ascii')).digest()
        cache_digest = hashlib.sha384(tag + cache_uuid.encode('ascii')).digest()
        domain = b'VerifiedRoot.OwnerBootSet.v1\0'
        expected = hashlib.sha384(
            domain + b'\x01' + root_digest + b'\x02' + cache_digest
        ).hexdigest()
        self.assertEqual(merged['adt']['chosen']['bytes']['boot-manifest-hash'], expected)
        self.assertNotEqual(merged['adt']['chosen']['bytes']['boot-manifest-hash'],
                            profile['adt']['chosen']['bytes']['boot-manifest-hash'])


if __name__ == '__main__':
    unittest.main()
