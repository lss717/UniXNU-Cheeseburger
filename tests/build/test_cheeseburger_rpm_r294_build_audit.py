from pathlib import Path
import importlib.util
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/cheeseburger_rpm_r294_build_audit.py'
SPEC = importlib.util.spec_from_file_location('r294_build_audit', SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def fd(guid_order, hashes, size=6291456, inner=6718784, first='a'):
    return {
        'bytes': size,
        'first_0x8000_sha256': first,
        'inner_fv_bytes': inner,
        'module_count': len(guid_order),
        'module_guid_order': list(guid_order),
        'module_pe_sha256': dict(hashes),
    }


class R294BuildAuditTests(unittest.TestCase):
    def test_only_dxecore_change_passes(self):
        order = ['a', MOD.DXE_GUID, 'b']
        off = fd(order, {'a': '1', MOD.DXE_GUID: 'old', 'b': '3'})
        on = fd(order, {'a': '1', MOD.DXE_GUID: 'new', 'b': '3'})
        out = MOD.compare_pair(off, on)
        self.assertTrue(out['only_expected_pe_changed'])
        self.assertEqual(out['changed_pe_guids'], [MOD.DXE_GUID])
        self.assertEqual(out['inner_fv_growth_bytes'], 0)

    def test_unexpected_pe_or_order_change_fails(self):
        order = ['a', MOD.DXE_GUID, 'b']
        off = fd(order, {'a': '1', MOD.DXE_GUID: 'old', 'b': '3'})
        on = fd(order, {'a': 'changed', MOD.DXE_GUID: 'new', 'b': '3'})
        out = MOD.compare_pair(off, on)
        self.assertFalse(out['only_expected_pe_changed'])
        self.assertEqual(out['changed_pe_guids'], ['a', MOD.DXE_GUID])
        reordered = fd(['b', MOD.DXE_GUID, 'a'], {'a': '1', MOD.DXE_GUID: 'new', 'b': '3'})
        self.assertFalse(MOD.compare_pair(off, reordered)['module_order_equal'])

    def test_growth_and_outer_layout_are_reported(self):
        order = ['a', MOD.DXE_GUID]
        off = fd(order, {'a': '1', MOD.DXE_GUID: 'old'}, size=100, inner=200, first='x')
        on = fd(order, {'a': '1', MOD.DXE_GUID: 'new'}, size=101, inner=264, first='y')
        out = MOD.compare_pair(off, on)
        self.assertEqual(out['inner_fv_growth_bytes'], 64)
        self.assertFalse(out['outer_fd_bytes_same'])
        self.assertFalse(out['first_0x8000_equal'])

    def test_real_build_logs_parse_sizes_and_mark_done(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'build.log'
            p.write_text(
                'FVMAIN [99%Full] 6718784 (0x668540) total, 6718776 (0x668538) used, 8 (0x8) free\n'
                'FVMAIN_COMPACT [20%Full] 6258688 (0x5f8000) total, 1309352 (0x13faa8) used, 4949336 (0x4b8558) free\n'
                '- Done -\n', encoding='utf-8')
            out = MOD.r275.parse_build_log(p)
            self.assertTrue(out['done'])
            self.assertEqual(out['fvmain']['free'], 8)
            self.assertEqual(out['fvmain_compact']['free'], 4949336)
            self.assertEqual(out['errors'], [])

    def test_inner_residual_is_not_capacity_false(self):
        text = SCRIPT.read_text(encoding='utf-8')
        self.assertIn('NumBlocks=0', text)
        self.assertIn('inner_residual_8_bytes_is_not_fixed_capacity_failure', text)


if __name__ == '__main__':
    unittest.main()
