import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from cheeseburger_wifi_audit import (
    abl_budget, adt_dram, audit_run, check_modem, fat_free_bytes, fdt_reserved_audit,
    load_segments, modem_summary,
)


def make_fdt(extra_regions=()):
    strings = {}
    string_data = bytearray()
    def string_offset(name):
        if name not in strings:
            strings[name] = len(string_data)
            string_data.extend(name.encode('ascii') + b'\0')
        return strings[name]
    struct_data = bytearray()
    def token(value):
        struct_data.extend(struct.pack('>I', value))
    def begin(name):
        token(1)
        struct_data.extend(name.encode('ascii') + b'\0')
        while len(struct_data) & 3:
            struct_data.append(0)
    def end():
        token(2)
    def prop(name, value):
        token(3)
        struct_data.extend(struct.pack('>II', len(value), string_offset(name)))
        struct_data.extend(value)
        while len(struct_data) & 3:
            struct_data.append(0)
    begin('')
    begin('reserved-memory')
    prop('#address-cells', struct.pack('>I', 2))
    prop('#size-cells', struct.pack('>I', 2))
    for name, base, size, phandle in (
            ('modem_region@8cc00000', 0x8D000000, 0x7000000, 0x8D),
            ('pil_mba_region@94100000', 0x94500000, 0x200000, 0x90),
            *extra_regions):
        begin(name)
        prop('compatible', b'removed-dma-pool\0')
        prop('reg', struct.pack('>QQ', base, size))
        prop('phandle', struct.pack('>I', phandle))
        end()
    end()
    begin('soc')
    begin('qcom,mss@4080000')
    prop('memory-region', struct.pack('>I', 0x8D))
    begin('qcom,mba-mem@0')
    prop('memory-region', struct.pack('>I', 0x90))
    end()
    end()
    end()
    end()
    token(9)
    off_mem = 40
    off_struct = off_mem + 16
    off_strings = off_struct + len(struct_data)
    total = off_strings + len(string_data)
    header = struct.pack('>10I', 0xD00DFEED, total, off_struct, off_strings,
                         off_mem, 17, 16, 0, len(string_data), len(struct_data))
    return header + bytes(16) + bytes(struct_data) + bytes(string_data)


def make_adt(dram_base, dram_size):
    def prop(name, value):
        raw = name.encode('ascii')[:31].ljust(32, b'\0')
        return raw + struct.pack('<I', len(value)) + value + bytes((-len(value)) % 4)
    def node(name, props, children=()):
        prop_count = len(props) + 1
        out = bytearray(struct.pack('<II', prop_count, len(children)))
        out += prop('name', name.encode('ascii') + b'\0')
        for key, value in props.items():
            out += prop(key, value)
        for child in children:
            out += child
        return bytes(out)
    chosen = node('chosen', {
        'dram-base': struct.pack('<Q', dram_base),
        'dram-size': struct.pack('<Q', dram_size),
    })
    return node('device-tree', {}, (chosen,))


class FirmwareAudit(unittest.TestCase):
    def setUp(self):
        self.mdt = bytearray(52 + 4 * 32)
        self.mdt[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<I", self.mdt, 28, 52)
        struct.pack_into("<HH", self.mdt, 42, 32, 4)
        for idx, addr, size in [(2, 0x1000, 4), (3, 0x1010, 0)]:
            struct.pack_into("<8I", self.mdt, 52 + idx * 32,
                             1, 512, 0, addr, size, 16, 5, 0)

    def audit(self, data=b"test"):
        files = {"MODEM.B00": self.mdt[:52], "MODEM.B01": self.mdt[52:],
                 "MODEM.B02": data}
        return check_modem(self.mdt, files.__getitem__, (0x1000, 32))

    def test_zero_fill_without_file(self):
        segments = self.audit()
        self.assertNotIn("file", segments[1])
        self.assertEqual(segments[0]["file"], "MODEM.B02")

    def test_table_truncated(self):
        with self.assertRaises(ValueError):
            load_segments(self.mdt[:-1], split=True)

    def test_inline_truncated(self):
        with self.assertRaises(ValueError):
            load_segments(self.mdt)

    def test_split_truncated(self):
        with self.assertRaises(ValueError):
            self.audit(b"abc")

    def test_bounds_and_overlap(self):
        for addr in (0x1008, 0x1011, 0xfffffff8):
            struct.pack_into("<I", self.mdt, 52 + 3 * 32 + 12, addr)
            with self.assertRaises(ValueError):
                self.audit()

    def test_metadata(self):
        with self.assertRaises(ValueError):
            check_modem(self.mdt, lambda _: b"", (0x1000, 32))

    def test_hash_metadata_and_zero_memsz_are_not_loadable(self):
        mdt = bytearray(52 + 5 * 32)
        mdt[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<I", mdt, 28, 52)
        struct.pack_into("<HH", mdt, 42, 32, 5)
        struct.pack_into("<8I", mdt, 52, 1, 512, 0, 0x80000000, 32, 32, 0x02000000, 4)
        struct.pack_into("<8I", mdt, 84, 0, 0, 0, 0, 0, 0, 0, 0)
        struct.pack_into("<8I", mdt, 116, 1, 512, 0, 0x1000, 4, 16, 5, 0)
        segs = load_segments(mdt, split=True)
        self.assertEqual([s["index"] for s in segs], [2])

    def test_file_set_must_match_zero_fill(self):
        files = {"MODEM.B00": self.mdt[:52], "MODEM.B01": self.mdt[52:],
                 "MODEM.B02": b"test"}
        with self.assertRaises(ValueError):
            check_modem(self.mdt, files.__getitem__, (0x1000, 32),
                        list_files=["MODEM.B00", "MODEM.B01"])

    def test_summary_relocation_gaps_and_cumulative_lengths(self):
        mdt = bytearray(52 + 5 * 32)
        mdt[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<I", mdt, 24, 0x8D000000)
        struct.pack_into("<I", mdt, 28, 52)
        struct.pack_into("<HH", mdt, 42, 32, 5)
        struct.pack_into("<8I", mdt, 52, 0, 0, 0, 0, 0, 0, 0, 0)
        struct.pack_into("<8I", mdt, 84, 0, 0, 0, 0, 0, 0, 0, 0)
        struct.pack_into("<8I", mdt, 116, 1, 512, 0, 0x8D000000, 4, 16, 0x08000005, 0x100000)
        struct.pack_into("<8I", mdt, 148, 1, 512, 0, 0x8D000010, 0, 16, 0x08000006, 0x1000)
        struct.pack_into("<8I", mdt, 180, 1, 512, 0, 0x8D000030, 8, 8, 0x08000004, 0x1000)
        files = {"MODEM.B00": mdt[:52], "MODEM.B01": mdt[52:],
                 "MODEM.B02": b"abcd", "MODEM.B04": b"12345678"}
        segs = check_modem(mdt, files.__getitem__, (0x8D000000, 0x1000),
                           list_files=files.keys())
        summary = modem_summary(mdt, segs, (0x8D000000, 0x1000),
                                bxx_names=files.keys(),
                                bxx_total_bytes=sum(len(v) for v in files.values()))
        self.assertEqual(summary["loadable_count"], 3)
        self.assertEqual(summary["file_segment_count"], 2)
        self.assertEqual(summary["zero_only_indices"], [3])
        self.assertEqual(summary["sum_filesz"], 12)
        self.assertEqual(summary["sum_memsz"], 40)
        self.assertEqual(summary["gap_total"], 16)
        self.assertEqual(summary["span_bytes"], 0x38)
        self.assertEqual(summary["entry_segment_index"], 2)
        self.assertEqual(summary["verify_length_final"], 40)
        self.assertEqual(summary["relocatable_count"], 3)
        with self.assertRaises(ValueError):
            modem_summary(mdt, segs, (0x8D000000, 0x1000), expected={'sum_memsz': 41})

    def test_relation_of_stock_expected_values(self):
        budget = abl_budget(79691776, 0x80000000, 56674085)
        self.assertEqual(budget["max_ramdisk_bytes"], 88076288)
        self.assertEqual(budget["headroom_bytes"], 8384512)
        self.assertEqual(budget["raw_embed_total_payload"], 136365861)
        self.assertEqual(budget["raw_embed_over_bytes"], 48289573)
        self.assertFalse(budget["raw_embed_fits"])
        small = abl_budget(88076288, 0x80000000, 0)
        self.assertTrue(small["within_dram"])
        self.assertTrue(small["raw_embed_fits"])

    def test_adt_dram_properties(self):
        adt = make_adt(0x80000000, 0x1FCCC0000)
        self.assertEqual(adt_dram(adt), (0x80000000, 0x1FCCC0000))

    def test_fdt_reserved_resolution_and_overlap_math(self):
        blob = make_fdt()
        audit = fdt_reserved_audit(blob)
        self.assertEqual(audit["modem"]["base"], 0x8D000000)
        self.assertEqual(audit["modem"]["size"], 0x7000000)
        self.assertEqual(audit["mba"]["base"], 0x94500000)
        self.assertEqual(audit["mba"]["size"], 0x200000)
        self.assertEqual(len(audit["regions"]), 2)

    def test_audit_run_detects_overlap_and_reports_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            (run / 'payload.json').write_text('{"payload_bytes": 79691776, "kernel_args": ""}\n')
            adt = make_adt(0x80000000, 0x1FCCC0000)
            fw = {'MODEM.MDT': {'sum_filesz': 56674085}}
            clean = audit_run(run, make_fdt(), adt, fw, (0x180004000, 0x280004000))
            self.assertEqual(clean['issues'], [])
            self.assertFalse(clean['budget']['raw_embed_fits'])
            self.assertEqual(clean['budget']['raw_embed_over_bytes'], 48289573)
            dirty = audit_run(run, make_fdt((( 'bad_region@8d010000', 0x8D010000, 0x1000, 0xA0),)),
                              adt, fw, (0x180004000, 0x280004000))
            self.assertIn('reserved-memory regions overlap', dirty['issues'])
            self.assertTrue(dirty['reserved_overlaps'])

    def test_fat_free_bytes_counts_free_clusters(self):
        img = bytearray(2048)
        img[510:512] = b"\x55\xaa"
        struct.pack_into("<H", img, 11, 512)
        img[13] = 1
        struct.pack_into("<H", img, 14, 1)
        img[16] = 1
        struct.pack_into("<I", img, 32, 20)
        struct.pack_into("<I", img, 36, 1)
        struct.pack_into("<II", img, 512, 0x0FFFFFF8, 0x0FFFFFFF)
        self.assertEqual(fat_free_bytes(img), 18 * 512)


if __name__ == '__main__':
    unittest.main()
