#!/usr/bin/env python3
"""Guard payload addon material pairing before a stale Data mount is possible."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.payload import require_addon_materials
from unixnu.util import Error


class PayloadAddonTests(unittest.TestCase):
    def test_plain_boot_does_not_need_addon_materials(self):
        require_addon_materials(None, None, ['cufsroot=1', 'cpus=8'])

    def test_gpu_boot_refuses_missing_payload_addon(self):
        with self.assertRaisesRegex(Error, 'requires --gpu-addon'):
            require_addon_materials(None, None, ['gpu-addon=1'])

    def test_explicit_disabled_gpu_addon_needs_no_material(self):
        require_addon_materials(None, None, ['gpu-addon=0'])

    def test_addon_requires_owner_trust_even_with_original_trust_cache(self):
        with self.assertRaisesRegex(Error, 'requires --owner-trust-cache'):
            require_addon_materials(Path('addon.bin'), None, ['gpu-addon=1'])

    def test_addon_and_owner_trust_together_are_accepted(self):
        require_addon_materials(Path('addon.bin'), Path('owner-trust.bundle'), ['gpu-addon=1'])


if __name__ == '__main__':
    unittest.main()