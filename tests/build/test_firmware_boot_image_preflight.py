"""Offline Android boot-image preflight for the legacy edk2-msm8998 backend."""
import gzip
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu import firmware
from unixnu.util import Error


def make_image(path, firmware_bytes, dtb_bytes, *, kernel_addr=0x10000000, ramdisk_addr=0x20000000,
               ramdisk_size=512, page=2048):
    kernel = gzip.compress(firmware_bytes, mtime=0) + dtb_bytes
    ramdisk = bytes([0x5A]) * ramdisk_size
    header = bytearray(page)
    header[:8] = b'ANDROID!'
    struct.pack_into('<10I', header, 8, len(kernel), kernel_addr, ramdisk_size, ramdisk_addr, 0, 0,
                     0x30000000, page, 1, 0)
    def pad(data):
        return data + bytes((-len(data)) % page)
    Path(path).write_bytes(bytes(header) + pad(kernel) + pad(ramdisk))


class FirmwareBootImagePreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fw = self.root / 'fw.fd'
        self.fw.write_bytes(b'FW' * 128)
        self.dtb = b'\xd0\x0d\xfe\xed' + bytes(60)
        self.ctx = SimpleNamespace(board={'firmware': {
            'size': len(b'FW' * 128), 'fd_base': 0xd0000000,
            'dtb_store': 0xd0007ff8, 'abl_ramdisk_top': 0x85600000,
            'abl_ramdisk_padding': 0x800, 'abl_live_dtb_size': 0x200000,
            'abl_live_dtb_padding': 0x800,
        }})

    def test_non_overlapping_aligned_ramdisk_passes_and_hashes_sections(self):
        image = self.root / 'boot.img'
        make_image(image, self.fw.read_bytes(), self.dtb)
        report = firmware.verify_boot_image(self.ctx, image, self.fw)
        self.assertTrue(report['ok'])
        self.assertEqual(report['ramdisk']['size'], 512)
        self.assertEqual(report['actual_initrd']['start'], 0x855ff600)
        self.assertEqual(report['actual_initrd']['size'], 512)
        self.assertEqual(report['live_dtb']['start'], 0x853fee00)
        self.assertEqual(report['kernel']['sha256'], __import__('hashlib').sha256(image.read_bytes()[2048:2048 + report['kernel']['size']]).hexdigest())
        self.assertTrue((self.root / 'boot-preflight.json').is_file())

    def test_kernel_and_ramdisk_declared_ranges_must_not_overlap(self):
        image = self.root / 'boot.img'
        make_image(image, self.fw.read_bytes(), self.dtb, ramdisk_addr=0x10000000)
        with self.assertRaisesRegex(Error, 'overlaps ramdisk'):
            firmware.verify_boot_image(self.ctx, image, self.fw)

    def test_non_empty_ramdisk_must_be_sector_aligned(self):
        image = self.root / 'boot.img'
        make_image(image, self.fw.read_bytes(), self.dtb, ramdisk_size=513)
        with self.assertRaisesRegex(Error, 'not 512-byte aligned'):
            firmware.verify_boot_image(self.ctx, image, self.fw)

    def test_old_dtb_store_inside_abl_initrd_is_rejected(self):
        image = self.root / 'boot.img'
        self.ctx.board['firmware']['dtb_store'] = 0x83300000
        self.ctx.board['firmware']['abl_ramdisk_top'] = 0x83300000 + 0x800 + 512
        make_image(image, self.fw.read_bytes(), self.dtb)
        with self.assertRaisesRegex(Error, 'firmware-dtb-store overlaps abl-initrd'):
            firmware.verify_boot_image(self.ctx, image, self.fw)

    def test_firmware_fd_must_not_overlap_actual_abl_initrd(self):
        image = self.root / 'boot.img'
        self.ctx.board['firmware']['abl_ramdisk_top'] = 0xd0000000 + 0x800 + 512
        make_image(image, self.fw.read_bytes(), self.dtb)
        with self.assertRaisesRegex(Error, 'firmware-fd overlaps abl-initrd'):
            firmware.verify_boot_image(self.ctx, image, self.fw)

    def test_empty_marker_is_not_treated_as_a_loaded_ramdisk(self):
        image = self.root / 'boot.img'
        make_image(image, self.fw.read_bytes(), self.dtb, ramdisk_addr=0x10000000, ramdisk_size=1)
        report = firmware.verify_boot_image(self.ctx, image, self.fw)
        self.assertTrue(report['ramdisk']['empty_marker'])
        self.assertIsNone(report['actual_initrd'])
        self.assertIsNone(report['live_dtb'])

    def test_kernel_must_carry_the_selected_firmware(self):
        image = self.root / 'boot.img'
        make_image(image, b'OTHER', self.dtb)
        with self.assertRaisesRegex(Error, 'does not carry the selected firmware'):
            firmware.verify_boot_image(self.ctx, image, self.fw)


if __name__ == '__main__':
    unittest.main()
