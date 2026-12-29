from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))

import cheeseburger_mss_auth_profile as profiles
import cheeseburger_mss_plan_audit as audit
from unixnu.devicetree import node

PROFILE = profiles.PROFILES['200908']
MANIFEST = ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h'


def put32(buf, at, value):
    struct.pack_into('<I', buf, at, value)


def synthetic_mdt(manifest):
    mdt = bytearray(PROFILE['mdt_size'])
    mdt[:7] = b'\x7fELF\x01\x01\x01'
    struct.pack_into('<HHIIIIIHHH', mdt, 16,
                     2, 164, 1, PROFILE['entry'], 52, 0, 0, 52, 32, 30)
    # PH0/PH1 metadata for B00/B01, not loaded.
    put32(mdt, 52 + 0 * 32 + 0, 0)
    put32(mdt, 52 + 0 * 32 + 16, 1012)
    put32(mdt, 52 + 0 * 32 + 24, 0x07000000)
    put32(mdt, 52 + 1 * 32 + 0, 0)
    put32(mdt, 52 + 1 * 32 + 4, 0x1000)
    put32(mdt, 52 + 1 * 32 + 8, 0x94000000)
    put32(mdt, 52 + 1 * 32 + 12, 0x94000000)
    put32(mdt, 52 + 1 * 32 + 16, 7400)
    put32(mdt, 52 + 1 * 32 + 20, 8192)
    put32(mdt, 52 + 1 * 32 + 24, 0x02200000)
    put32(mdt, 52 + 1 * 32 + 28, 0x1000)
    by_index = {item['program_header_index']: item for item in manifest}
    zero = {15: 4096, 19: 30199808, 29: 14057472}
    paddrs = [
        0x8d000000, 0x8d003000, 0x8d010000, 0x8d046000,
        0x8d092000, 0x8d09f000, 0x8d0c0000, 0x8d120000,
        0x8d38f000, 0x8d390000, 0x8d49c000, 0x8e6c0000,
        0x8e707000, 0x8e708000, 0x8e740000, 0x8e7c0000,
        0x90576000, 0x907f8000, 0x924c5000, 0x92500000,
        0x925b0000, 0x93040000, 0x93061000, 0x93200000,
        0x93214000, 0x9321e000, 0x9322f000, 0x93298000,
    ]
    for index in range(2, 30):
        if index in by_index:
            filesz = by_index[index]['size']
            memsz = by_index[index]['mem_size']
        else:
            filesz = 0
            memsz = zero[index]
        align = 0x100000 if index == 2 else 0x1000
        struct.pack_into('<8I', mdt, 52 + index * 32,
                         1, 0, 0, paddrs[index - 2], filesz, memsz,
                         0x08000004, align)
    return bytes(mdt)


class CheeseburgerMssPlanAuditTests(unittest.TestCase):
    def test_manifest_header_contract(self):
        manifest = audit.parse_manifest_header(MANIFEST)
        self.assertEqual(len(manifest), 25)
        self.assertEqual(len({item['program_header_index'] for item in manifest}), 25)
        self.assertEqual(sum(item['size'] for item in manifest), 56674141)
        self.assertEqual(max(item['size'] for item in manifest), 18860848)
        self.assertEqual(manifest[0]['program_header_index'], 2)
        self.assertEqual(manifest[-1]['program_header_index'], 28)

    def test_plan_positive_and_negative(self):
        manifest = audit.parse_manifest_header(MANIFEST)
        mdt = synthetic_mdt(manifest)
        report = audit.audit_plan(mdt, manifest, require_digest=False)
        self.assertEqual(report['summary'], {
            'program_headers': 30, 'loadable_segments': 28,
            'file_segments': 25, 'zero_segments': 3, 'metadata_headers': 2,
            'file_bytes': 56674141, 'mem_bytes': 116483561,
            'tail_zero_bytes': 59809420, 'gap_bytes': 956951,
            'span_bytes': 117440512,
        })
        self.assertEqual(report['entries'][0]['action'], 'meta')
        self.assertEqual(report['entries'][2]['file'], 'MODEM.B02')
        self.assertEqual(report['entries'][15]['action'], 'zero')
        self.assertEqual(report['entries'][29]['tail_zero'], 14057472)

        bad = bytearray(mdt)
        put32(bad, 52 + 16, 1011)
        with self.assertRaises(profiles.ProfileError) as caught:
            audit.audit_plan(bytes(bad), manifest, require_digest=False)
        self.assertEqual(caught.exception.code, 'mdt-metadata')

        bad = bytearray(mdt)
        pos2 = 52 + 2 * 32
        pos3 = 52 + 3 * 32
        a = struct.unpack_from('<I', bad, pos2 + 16)[0]
        b = struct.unpack_from('<I', bad, pos3 + 16)[0]
        put32(bad, pos2 + 16, b)
        put32(bad, pos3 + 16, a)
        with self.assertRaises(ValueError):
            audit.audit_plan(bytes(bad), manifest, require_digest=False)

    def test_fixed_reservations_positive_and_negative(self):
        regions = [
            {'name': 'removed_regions@85800000', 'base': 0x85800000, 'size': 0x03700000},
            {'name': 'pil_adsp_region@8b200000', 'base': 0x8b200000, 'size': 0x01e00000},
            {'name': 'modem_region@8cc00000', 'base': 0x8d000000, 'size': 0x07000000},
            {'name': 'pil_video_region@93c00000', 'base': 0x94000000, 'size': 0x00500000},
        ]
        result = audit.audit_fixed_reservations(regions)
        self.assertEqual(result['target_claim']['name'], 'modem_region@8cc00000')

        overlapping = regions + [
            {'name': 'other_region@8d100000', 'base': 0x8d100000, 'size': 0x1000},
        ]
        with self.assertRaises(ValueError):
            audit.audit_fixed_reservations(overlapping)

        wrong_owner = [dict(r) for r in regions]
        wrong_owner[2]['name'] = 'other_region@8cc00000'
        with self.assertRaises(ValueError):
            audit.audit_fixed_reservations(wrong_owner)

    def test_adt_template_positive_and_negative(self):
        props = [
            ('dram-base', struct.pack('<Q', 0x80000000)),
            ('dram-size', struct.pack('<Q', 0x1fccc0000)),
            ('darwinboot-memory-size', struct.pack('<Q', 0x100000000)),
            ('darwinboot-memory-excluded', bytes(16 * 64)),
            ('darwinboot-memory-outside', bytes(16 * 64)),
        ]
        children = [node('memory-map', [
            ('PackedRAMDisk', bytes(16)),
            ('TrustCache', bytes(16)),
            ('GpuAddon', bytes(16)),
        ])]
        blob = node('device-tree', [], [node('chosen', props, children)])
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'payload-adt.bin'
            path.write_bytes(blob)
            report = audit.audit_adt_template(path)
            self.assertEqual(report['dram_base'], '0x80000000')
            self.assertEqual(report['outside_slots'], 64)

            bad_props = [item for item in props if item[0] != 'darwinboot-memory-outside']
            bad_blob = node('device-tree', [], [node('chosen', bad_props, children)])
            bad_path = Path(temporary) / 'bad-adt.bin'
            bad_path.write_bytes(bad_blob)
            with self.assertRaises(ValueError):
                audit.audit_adt_template(bad_path)


if __name__ == '__main__':
    unittest.main()