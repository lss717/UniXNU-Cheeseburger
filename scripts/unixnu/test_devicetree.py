#!/usr/bin/env python3
"""ADT phandle conversion regressions."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from unixnu.devicetree import FdtNode, hardware_properties, platform_node
from unixnu.util import Error


def cells(*values):
    return struct.pack(f'>{len(values)}I', *values)


def properties(rows):
    return dict(rows)


class DevicetreePhandle(unittest.TestCase):
    def test_fdt_phandle_is_exported_for_xnu_interrupt_lookup(self):
        provider = FdtNode('intc', properties=properties([
            ('phandle', cells(1)),
            ('#interrupt-cells', cells(3)),
            ('interrupt-controller', b''),
            ('interrupt-parent', cells(1)),
            ('interrupts', cells(1, 9, 4)),
        ]))
        output = dict(hardware_properties(provider, {1: provider}))
        self.assertEqual(output['phandle'], struct.pack('<I', 1))
        self.assertEqual(output['AAPL,phandle'], struct.pack('<I', 1))
        self.assertEqual(output['interrupt-parent'], struct.pack('<I', 1))

    def test_linux_phandle_also_exports_the_apple_alias(self):
        provider = FdtNode('intc', properties=properties([
            ('linux,phandle', cells(7)),
            ('#interrupt-cells', cells(3)),
            ('interrupt-controller', b''),
        ]))
        output = dict(hardware_properties(provider, {7: provider}))
        self.assertEqual(output['linux,phandle'], struct.pack('<I', 7))
        self.assertEqual(output['AAPL,phandle'], struct.pack('<I', 7))

    def test_conflicting_phandle_spellings_are_rejected(self):
        provider = FdtNode('intc', properties=properties([
            ('phandle', cells(1)),
            ('linux,phandle', cells(2)),
            ('#interrupt-cells', cells(3)),
            ('interrupt-controller', b''),
        ]))
        with self.assertRaisesRegex(Error, 'must agree and be nonzero'):
            hardware_properties(provider, {1: provider, 2: provider})

    def test_manifest_properties_bytes_are_not_dropped(self):
        value = bytes(range(48)).hex()
        encoded = platform_node('manifest-properties', {'bytes': {'BNCH': value}})
        self.assertIn(b'BNCH', encoded)
        self.assertIn(bytes(range(48)), encoded)

    def test_zero_phandle_is_rejected(self):
        provider = FdtNode('intc', properties=properties([
            ('phandle', cells(0)),
            ('#interrupt-cells', cells(3)),
            ('interrupt-controller', b''),
        ]))
        with self.assertRaisesRegex(Error, 'must agree and be nonzero'):
            hardware_properties(provider, {})


if __name__ == '__main__':
    unittest.main()
