import struct
import sys
import unittest
import uuid
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from cheeseburger_modem_ufs_audit import (
    AuditError, FatVolume, audit_gpt, audit_nonhlos, fat_sector_to_ufs_lba,
)


def short_name(name):
    if name == ".":
        return b".          "
    if name == "..":
        return b"..         "
    base, _, ext = name.partition(".")
    return base.upper().ljust(8)[:8].encode("ascii") + ext.upper().ljust(3)[:3].encode("ascii")


def make_mdt():
    data = bytearray(52 + 32)
    data[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHIIIIIHHHHHH", data, 16,
                     2, 183, 1, 0x8D000000, 52, 0, 0,
                     52, 32, 1, 0, 0, 0)
    struct.pack_into("<8I", data, 52,
                     1, 52, 0x8D000000, 0x8D000000,
                     0, 0x1000, 5, 0x1000)
    return bytes(data)


def dir_entry(name, attr, cluster, size, high=0):
    raw = bytearray(32)
    raw[:11] = short_name(name)
    raw[11] = attr
    raw[12] = 0
    struct.pack_into("<H", raw, 20, high)
    struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
    struct.pack_into("<I", raw, 28, size)
    return bytes(raw)


def make_fat16(extra_image_entry=None, corrupt_mirror=False, loop=False):
    bps = 512
    spc = 1
    reserved = 1
    fats = 2
    root_entries = 64
    total_sectors = 6000
    fat_sectors = 24
    cluster_bytes = bps * spc
    root_dir_sectors = (root_entries * 32 + bps - 1) // bps
    fat_offset = reserved * bps
    fat_bytes = fat_sectors * bps
    root_offset = (reserved + fats * fat_sectors) * bps
    data_offset = root_offset + root_dir_sectors * bps
    image = bytearray(total_sectors * bps)
    boot = bytearray(512)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", boot, 11, bps)
    boot[13] = spc
    struct.pack_into("<H", boot, 14, reserved)
    boot[16] = fats
    struct.pack_into("<H", boot, 17, root_entries)
    struct.pack_into("<H", boot, 19, 0)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, fat_sectors)
    struct.pack_into("<H", boot, 24, 63)
    struct.pack_into("<H", boot, 26, 255)
    struct.pack_into("<I", boot, 28, 0)
    struct.pack_into("<I", boot, 32, total_sectors)
    struct.pack_into("<H", boot, 48, 0)
    boot[54:62] = b"FAT16   "
    boot[510:512] = b"\x55\xaa"
    image[:512] = boot

    fat = [0] * (fat_sectors * bps // 2)
    fat[0] = 0xFFF8
    fat[1] = 0xFFFF
    next_cluster = 2

    spare_clusters = []

    def alloc_chain(count, fragment=False):
        nonlocal next_cluster
        if fragment and count >= 2:
            clusters = [next_cluster]
            next_cluster += 1
            spare_clusters.append(next_cluster)
            next_cluster += 1
            clusters.extend(range(next_cluster, next_cluster + count - 1))
            next_cluster += count - 1
        else:
            clusters = []
            while len(clusters) < count:
                if spare_clusters:
                    clusters.append(spare_clusters.pop(0))
                else:
                    clusters.append(next_cluster)
                    next_cluster += 1
        for current, following in zip(clusters, clusters[1:]):
            fat[current] = following
        fat[clusters[-1]] = 0xFFFF
        return clusters

    def write_clusters(clusters, payload):
        for index, cluster in enumerate(clusters):
            start = data_offset + (cluster - 2) * cluster_bytes
            chunk = payload[index * cluster_bytes:(index + 1) * cluster_bytes]
            image[start:start + len(chunk)] = chunk

    image_cluster = alloc_chain(1)[0]
    verinfo_cluster = alloc_chain(1)[0]
    test_data = bytes((i * 17 + 3) & 0xFF for i in range(1500))
    test_clusters = alloc_chain(3, fragment=True)
    write_clusters(test_clusters, test_data)
    other_data = bytes((i * 7 + 1) & 0xFF for i in range(600))
    other_clusters = alloc_chain(2)
    write_clusters(other_clusters, other_data)

    version_text = (
        '{"Image_Build_IDs":{"modem":"TEST.MODEM.BUILD"},'
        '"Metabuild_Info":{"Meta_Build_ID":"TEST.META","Time_Stamp":"2020-01-01"},'
        '"Version":"1.0"}\n'
    ).encode("ascii")
    version_clusters = alloc_chain(1)
    write_clusters(version_clusters, version_text)

    mdt = make_mdt()
    b00 = mdt[:52]
    b01 = mdt[52:]
    images = [
        ("TEST.BIN", 0x20, test_clusters[0], len(test_data)),
        ("OTHER.BIN", 0x20, other_clusters[0], len(other_data)),
        ("MODEM.B00", 0x20, alloc_chain(1)[0], len(b00)),
        ("MODEM.B01", 0x20, alloc_chain(1)[0], len(b01)),
        ("MODEM.MDT", 0x20, alloc_chain(1)[0], len(mdt)),
        ("MBA.MBN", 0x20, alloc_chain(1)[0], 4),
        ("WLANMDSP.MBN", 0x20, alloc_chain(1)[0], 4),
    ]
    # Give the small required files real bytes so audit_nonhlos can hash them.
    small_payloads = {
        "MODEM.B00": b00, "MODEM.B01": b01, "MODEM.MDT": mdt,
        "MBA.MBN": b"MBA!", "WLANMDSP.MBN": b"WL!",
    }
    for name, attr, cluster, size in images:
        if name in small_payloads:
            start = data_offset + (cluster - 2) * cluster_bytes
            image[start:start + len(small_payloads[name])] = small_payloads[name]
    if corrupt_mirror:
        fat[test_clusters[0]] = 0xFFFF
        fat[test_clusters[1]] = 0xFFFF
    if loop:
        fat[test_clusters[0]] = test_clusters[0]

    fat_bytes_array = bytearray(fat_sectors * bps)
    for index, value in enumerate(fat):
        struct.pack_into("<H", fat_bytes_array, index * 2, value)
    image[fat_offset:fat_offset + fat_bytes] = fat_bytes_array
    image[fat_offset + fat_bytes:fat_offset + 2 * fat_bytes] = fat_bytes_array
    if corrupt_mirror:
        mutation = fat_offset + fat_bytes + test_clusters[0] * 2
        struct.pack_into("<H", image, mutation, 0xFFFF)

    image_entries = [
        dir_entry(".", 0x10, image_cluster, 0),
        dir_entry("..", 0x10, 0, 0),
    ]
    image_entries += [dir_entry(name, attr, cluster, size)
                      for name, attr, cluster, size in images]
    if extra_image_entry:
        image_entries.append(extra_image_entry)
    image_raw = b"".join(image_entries)
    image_start = data_offset + (image_cluster - 2) * cluster_bytes
    image[image_start:image_start + len(image_raw)] = image_raw

    ver_entries = (
        dir_entry(".", 0x10, verinfo_cluster, 0) +
        dir_entry("..", 0x10, 0, 0) +
        dir_entry("VER_INFO.TXT", 0x20, version_clusters[0], len(version_text))
    )
    ver_start = data_offset + (verinfo_cluster - 2) * cluster_bytes
    image[ver_start:ver_start + len(ver_entries)] = ver_entries

    root_entries_raw = (
        dir_entry("IMAGE", 0x10, image_cluster, 0) +
        dir_entry("VERINFO", 0x10, verinfo_cluster, 0)
    )
    image[root_offset:root_offset + len(root_entries_raw)] = root_entries_raw
    return bytes(image), {
        "data_offset": data_offset,
        "cluster_bytes": cluster_bytes,
        "test_first_cluster": test_clusters[0],
        "test_last_cluster": test_clusters[-1],
        "fat_offset": fat_offset,
        "fat_bytes": fat_bytes,
        "image_cluster": image_cluster,
    }


def make_gpt(partitions, block_size=512, disk_blocks=128, residual_unused=False):
    first_usable = 6
    last_usable = disk_blocks - 2
    entry_count = 4
    entry_size = 128
    entries = bytearray(entry_count * entry_size)
    for index, (name, first_lba, last_lba, type_seed) in enumerate(partitions):
        offset = index * entry_size
        entries[offset:offset + 16] = uuid.UUID(int=type_seed).bytes_le
        entries[offset + 16:offset + 32] = uuid.UUID(int=type_seed + 1000).bytes_le
        struct.pack_into("<QQQ", entries, offset + 32,
                         first_lba, last_lba, 0)
        encoded = name.encode("utf-16le")
        entries[offset + 56:offset + 56 + len(encoded)] = encoded
    if residual_unused:
        unused = (entry_count - 1) * entry_size
        entries[unused + 16:unused + 32] = b"\xa5" * 16
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
    disk_guid = uuid.UUID(int=0x123456789ABCDEF).bytes_le

    def header(my_lba, alternate_lba, entries_lba):
        raw = bytearray(block_size)
        raw[:8] = b"EFI PART"
        struct.pack_into("<IIIIQQQQ16sQIII", raw, 8,
                         0x00010000, 92, 0, 0, my_lba, alternate_lba,
                         first_usable, last_usable, disk_guid, entries_lba,
                         entry_count, entry_size, entries_crc)
        crc = zlib.crc32(raw[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", raw, 16, crc)
        return bytes(raw)

    primary = bytearray(8 * block_size)
    mbr = bytearray(512)
    mbr[446 + 4] = 0xEE
    struct.pack_into("<I", mbr, 446 + 8, 1)
    struct.pack_into("<I", mbr, 446 + 12, disk_blocks - 1)
    mbr[510:512] = b"\x55\xaa"
    primary[:512] = mbr
    primary[block_size:2 * block_size] = header(1, disk_blocks - 1, 2)
    primary[2 * block_size:2 * block_size + len(entries)] = entries

    tail_blocks = 8
    backup = bytearray(tail_blocks * block_size)
    tail_first = disk_blocks - tail_blocks
    backup[(disk_blocks - 2 - tail_first) * block_size:
           (disk_blocks - 2 - tail_first) * block_size + len(entries)] = entries
    backup[-block_size:] = header(disk_blocks - 1, 1, disk_blocks - 2)
    return bytes(primary), bytes(backup)


class SchemeAOfflineAuditTests(unittest.TestCase):
    def test_fat16_fragmented_hashes_and_tree_are_bounded(self):
        image, info = make_fat16()
        volume = FatVolume(image)
        tree = volume.verify_tree()
        self.assertEqual(len(tree["files"]), 8)
        files = {item["path"]: item for item in tree["files"]}
        self.assertEqual(files["IMAGE/TEST.BIN"]["size"], 1500)
        self.assertGreater(files["IMAGE/TEST.BIN"]["cluster_count"], 1)
        self.assertEqual(files["IMAGE/TEST.BIN"]["sha256"],
                         __import__("hashlib").sha256(bytes((i * 17 + 3) & 0xFF
                                                            for i in range(1500))).hexdigest())
        self.assertEqual(volume.read_file("IMAGE/OTHER.BIN")[:8],
                         bytes((i * 7 + 1) & 0xFF for i in range(8)))
        self.assertEqual(volume.metadata()["fat_type"], "FAT16")
        self.assertEqual(volume.metadata()["trailing_missing_sectors"], 0)
        self.assertEqual(info["data_offset"] + 9 * info["cluster_bytes"] <= len(image), True)

    def test_fat_translation_and_unaligned_rejection(self):
        self.assertEqual(fat_sector_to_ufs_lba(100, 0, 512, 4096, 8), (100, 1))
        self.assertEqual(fat_sector_to_ufs_lba(100, 8, 512, 4096, 8), (101, 1))
        self.assertEqual(fat_sector_to_ufs_lba(100, 2, 4096, 4096, 4), (102, 4))
        with self.assertRaises(AuditError):
            fat_sector_to_ufs_lba(100, 1, 512, 4096, 8)

    def test_fat_truncation_out_of_range_loop_and_mirror_faults_reject(self):
        image, info = make_fat16()
        last_end = info["data_offset"] + (info["test_last_cluster"] - 1) * info["cluster_bytes"]
        with self.assertRaises(AuditError):
            FatVolume(image[:last_end - 1]).verify_tree()
        with self.assertRaises(AuditError):
            FatVolume(image[:last_end - info["cluster_bytes"]]).verify_tree()
        with self.assertRaises(AuditError):
            FatVolume(make_fat16(loop=True)[0]).verify_tree()
        with self.assertRaises(AuditError):
            FatVolume(make_fat16(corrupt_mirror=True)[0]).verify_tree()
        out_of_range = bytearray(image)
        for copy in range(2):
            struct.pack_into(
                "<H", out_of_range,
                info["fat_offset"] + copy * info["fat_bytes"] +
                info["test_first_cluster"] * 2, 7000)
        with self.assertRaises(AuditError):
            FatVolume(bytes(out_of_range)).verify_tree()
        bad = bytearray(image)
        bad[510:512] = b"\0\0"
        with self.assertRaises(AuditError):
            FatVolume(bytes(bad))

    def test_fat_duplicate_names_are_reported_but_strict_mode_rejects(self):
        image, _ = make_fat16(extra_image_entry=dir_entry("TEST.BIN", 0x20, 0, 0))
        tree = FatVolume(image).verify_tree()
        self.assertEqual(len(tree["duplicate_names"]), 1)
        self.assertEqual(tree["duplicate_names"][0]["directory"], "IMAGE")
        with self.assertRaises(AuditError):
            FatVolume(image).verify_tree(strict_duplicates=True)
        with self.assertRaises(AuditError):
            FatVolume(image).read_file("IMAGE/TEST.BIN")

    def test_nonhlos_audit_hashes_every_file_and_checks_version(self):
        image, _ = make_fat16()
        report = audit_nonhlos(image, expected_modem_build="TEST.MODEM.BUILD")
        self.assertEqual(report["tree"]["file_count"], 8)
        self.assertEqual(report["tree"]["image_file_count"], 7)
        self.assertEqual(report["tree"]["modem_bxx_file_count"], 2)
        self.assertEqual(report["version"]["modem"], "TEST.MODEM.BUILD")
        self.assertEqual(report["targets"]["MODEM.MDT"]["sha256"],
                         __import__("hashlib").sha256(make_mdt()).hexdigest())
        with self.assertRaises(AuditError):
            audit_nonhlos(image, expected_modem_build="WRONG.VERSION")
        with self.assertRaises(AuditError):
            audit_nonhlos(image, expected_mdt_sha256="0" * 64)

    def test_gpt_unused_entry_residual_bytes_are_ignored_only_when_backup_matches(self):
        primary, backup = make_gpt(
            [("persist", 6, 9, 0x11), ("userdata", 10, 120, 0x22)],
            residual_unused=True)
        report = audit_gpt(primary, backup, block_size=512, expected_disk_blocks=128)
        self.assertEqual(report["primary"]["partition_count"], 2)
        self.assertTrue(report["backup_matches"])
        bad = bytearray(backup)
        bad[6 * 512 + 3 * 128 + 16] ^= 0xFF
        with self.assertRaises(AuditError):
            audit_gpt(primary, bytes(bad), block_size=512, expected_disk_blocks=128)

    def test_gpt_primary_backup_and_invariants(self):
        partitions = [("persist", 6, 9, 0x11), ("userdata", 10, 120, 0x22)]
        primary, backup = make_gpt(partitions)
        report = audit_gpt(primary, backup, block_size=512, expected_disk_blocks=128)
        self.assertEqual(report["primary"]["partition_count"], 2)
        self.assertTrue(report["backup_checked"])
        self.assertTrue(report["backup_matches"])
        self.assertFalse(report["has_modem_partition"])

        bad = bytearray(backup)
        bad[-512 + 24] ^= 1
        with self.assertRaises(AuditError):
            audit_gpt(primary, bytes(bad), block_size=512, expected_disk_blocks=128)
        with self.assertRaises(AuditError):
            audit_gpt(primary, backup, block_size=512, expected_disk_blocks=129)
        with self.assertRaises(AuditError):
            audit_gpt(*make_gpt([("dup", 6, 9, 0x11), ("dup", 10, 120, 0x22)]),
                      block_size=512)
        with self.assertRaises(AuditError):
            audit_gpt(*make_gpt([("one", 6, 50, 0x11), ("two", 50, 120, 0x22)]),
                      block_size=512)


if __name__ == "__main__":
    unittest.main()