import json
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch
import uuid
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from cheeseburger_a0_modem_probe import (
    AdbTransport, BY_NAME_PATHS, CommandResult, MAX_GPT_READ_BLOCKS,
    ProbeError, collect_a0,
)
from cheeseburger_modem_ufs_audit import audit_gpt


BLOCK = 4096
DISK_BLOCKS = 30004
ENTRY_COUNT = 4
ENTRY_SIZE = 128
FIRST_USABLE = 6
LAST_USABLE = 29998
PRIMARY_ENTRIES = 2
BACKUP_ENTRIES = 29999
EXPECTED_MODEM_BYTES = 0x6E00000


def readlink_command(path):
    return (f"if [ -e {path} ]; then readlink -f {path}; "
            "else printf '__MISSING__\\n'; fi")


def make_entries(partitions, residual_unused=False):
    raw = bytearray(ENTRY_COUNT * ENTRY_SIZE)
    for index, (name, first_lba, last_lba, type_seed) in enumerate(partitions):
        at = index * ENTRY_SIZE
        raw[at:at + 16] = uuid.UUID(int=type_seed).bytes_le
        raw[at + 16:at + 32] = uuid.UUID(int=type_seed + 0x1000).bytes_le
        struct.pack_into("<QQQ", raw, at + 32, first_lba, last_lba, 0)
        encoded = name.encode("utf-16le")
        raw[at + 56:at + 56 + len(encoded)] = encoded
    if residual_unused:
        unused = (ENTRY_COUNT - 1) * ENTRY_SIZE
        raw[unused + 16:unused + 32] = b"\xa5" * 16
    return bytes(raw)


def make_header(my_lba, alternate_lba, entries_lba, entries_crc,
                first_usable=FIRST_USABLE, last_usable=LAST_USABLE):
    raw = bytearray(BLOCK)
    raw[:8] = b"EFI PART"
    struct.pack_into(
        "<IIIIQQQQ16sQIII", raw, 8,
        0x00010000, 92, 0, 0, my_lba, alternate_lba,
        first_usable, last_usable,
        uuid.UUID(int=0x123456789ABCDEF).bytes_le,
        entries_lba, ENTRY_COUNT, ENTRY_SIZE, entries_crc)
    struct.pack_into("<I", raw, 16, zlib.crc32(raw[:92]) & 0xFFFFFFFF)
    return bytes(raw)


def make_blocks(partitions, backup_partitions=None, *,
                first_usable=FIRST_USABLE, last_usable=LAST_USABLE,
                residual_unused=False):
    if backup_partitions is None:
        backup_partitions = partitions
    primary_entries = make_entries(partitions, residual_unused)
    backup_entries = make_entries(backup_partitions, residual_unused)
    primary_pad = primary_entries + bytes(BLOCK - len(primary_entries))
    backup_pad = backup_entries + bytes(BLOCK - len(backup_entries))
    primary_crc = zlib.crc32(primary_entries) & 0xFFFFFFFF
    backup_crc = zlib.crc32(backup_entries) & 0xFFFFFFFF
    mbr = bytearray(BLOCK)
    mbr[446 + 4] = 0xEE
    struct.pack_into("<I", mbr, 446 + 8, 1)
    struct.pack_into("<I", mbr, 446 + 12, DISK_BLOCKS - 1)
    mbr[510:512] = b"\x55\xaa"
    return {
        0: bytes(mbr),
        1: make_header(1, DISK_BLOCKS - 1, PRIMARY_ENTRIES, primary_crc,
                       first_usable, last_usable),
        PRIMARY_ENTRIES: primary_pad,
        BACKUP_ENTRIES: backup_pad,
        DISK_BLOCKS - 1: make_header(
            DISK_BLOCKS - 1, 1, BACKUP_ENTRIES, backup_crc,
            first_usable, last_usable),
    }


def make_shell_map():
    scsi_path = ("/sys/devices/platform/soc/1da4000.ufshc/host0/"
                 "target0:0:0/0:0:0:3/block/sda/sda1")
    disk_path = ("/sys/devices/platform/soc/1da4000.ufshc/host0/"
                 "target0:0:0/0:0:0:3/block/sda")
    start_512 = 6 * 8
    size_512 = EXPECTED_MODEM_BYTES // 512
    commands = {}
    for path in BY_NAME_PATHS:
        commands[readlink_command(path)] = "/dev/block/sda1\n"
    commands[readlink_command("/sys/class/block/sda1")] = scsi_path + "\n"
    commands[readlink_command("/sys/class/block/sda")] = disk_path + "\n"
    commands["cat /sys/class/block/sda1/partition"] = "1\n"
    commands["cat /sys/class/block/sda1/start"] = f"{start_512}\n"
    commands["cat /sys/class/block/sda1/size"] = f"{size_512}\n"
    commands["cat /sys/class/block/sda/queue/logical_block_size"] = "4096\n"
    commands["cat /sys/class/block/sda/size"] = f"{DISK_BLOCKS * 8}\n"
    return commands


class MockTransport:
    def __init__(self, blocks, shell_map):
        self.blocks = dict(blocks)
        self.shell_map = dict(shell_map)
        self.commands = []
        self.reads = []

    def shell(self, command):
        self.commands.append(command)
        if command not in self.shell_map:
            return CommandResult(1, b"", b"missing mock command")
        return CommandResult(0, self.shell_map[command].encode("ascii"), b"")

    def read_blocks(self, device, lba, blocks, block_size):
        self.reads.append((device, lba, blocks, block_size))
        if block_size != BLOCK or device != "/dev/block/sda":
            raise AssertionError("unexpected read geometry")
        out = bytearray()
        for current in range(lba, lba + blocks):
            if current not in self.blocks:
                raise AssertionError(f"unexpected read LBA {current}")
            out.extend(self.blocks[current])
        return bytes(out)


class A0ModemProbeTests(unittest.TestCase):
    def fixture(self, partitions=None, backup_partitions=None,
                residual_unused=False, **kwargs):
        if partitions is None:
            partitions = [
                ("modem", 6, 28165, 0x11),
                ("userdata", 28166, 29998, 0x22),
            ]
        blocks = make_blocks(partitions, backup_partitions,
                             residual_unused=residual_unused, **kwargs)
        shell_map = make_shell_map()
        return blocks, shell_map

    def test_valid_modem_reads_only_gpt_metadata(self):
        blocks, shell_map = self.fixture()
        transport = MockTransport(blocks, shell_map)
        report = collect_a0(transport)
        self.assertEqual(report["resolved_partition_device"], "/dev/block/sda1")
        self.assertEqual(report["resolved_disk_device"], "/dev/block/sda")
        self.assertEqual(report["sysfs"]["partition_number"], 1)
        self.assertEqual(report["sysfs"]["scsi_lun"], 3)
        self.assertEqual(report["sysfs"]["start_512"], 48)
        self.assertEqual(report["sysfs"]["size_512"], 225280)
        self.assertEqual(report["sysfs"]["size_bytes"], EXPECTED_MODEM_BYTES)
        self.assertEqual(report["target"]["first_lba"], 6)
        self.assertEqual(report["target"]["last_lba"], 28165)
        self.assertEqual(report["total_disk_bytes_read"], 5 * BLOCK)
        self.assertTrue(report["gpt"]["backup_matches"])
        self.assertTrue(report["checks"]["primary_backup_crc_and_entries_match"])
        self.assertFalse(report["checks"]["filesystem_verified"])
        self.assertFalse(report["checks"]["firmware_body_read"])
        ranges = sorted((read["lba"], read["blocks"]) for read in report["reads"])
        self.assertEqual(ranges, [(0, 1), (1, 1), (2, 1),
                                  (BACKUP_ENTRIES, 1), (DISK_BLOCKS - 1, 1)])
        for read in report["reads"]:
            end = read["lba"] + read["blocks"] - 1
            self.assertTrue(end < FIRST_USABLE or read["lba"] > LAST_USABLE)
        for command in transport.commands:
            self.assertTrue(command.startswith(("if [ -e ", "cat /sys/")), command)
            for forbidden in ("mount", "reboot", "fastboot", "write", " rm "):
                self.assertNotIn(forbidden, command)

    def test_unused_entry_residual_fields_are_ignored_when_backup_matches(self):
        blocks, shell_map = self.fixture(residual_unused=True)
        report = collect_a0(MockTransport(blocks, shell_map))
        self.assertEqual(report["target"]["name"], "modem")
        self.assertTrue(report["gpt"]["backup_matches"])

    def test_missing_disagreeing_or_non_partition_aliases_reject(self):
        blocks, shell_map = self.fixture()
        missing = dict(shell_map)
        missing[readlink_command(BY_NAME_PATHS[1])] = "__MISSING__\n"
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, missing))
        disagree = dict(shell_map)
        disagree[readlink_command(BY_NAME_PATHS[1])] = "/dev/block/sda2\n"
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, disagree))
        whole_disk = dict(shell_map)
        whole_disk[readlink_command(BY_NAME_PATHS[0])] = "/dev/block/sda\n"
        whole_disk[readlink_command(BY_NAME_PATHS[1])] = "/dev/block/sda\n"
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, whole_disk))

    def test_sysfs_path_size_number_and_lba_mismatches_reject(self):
        blocks, shell_map = self.fixture()
        wrong_path = dict(shell_map)
        wrong_path[readlink_command("/sys/class/block/sda1")] = (
            "/sys/devices/platform/soc/1da4000.ufshc/host0/target0:0:0/"
            "0:0:0:3/block/sdb/sdb1\n")
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, wrong_path))
        parent_conflict = dict(shell_map)
        parent_conflict[readlink_command("/sys/class/block/sda1")] = (
            "/sys/devices/platform/soc/1da4000.ufshc/host0/target0:0:0/"
            "0:0:0:4/block/sda/sda1\n")
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, parent_conflict))
        disk_parent_conflict = dict(shell_map)
        disk_parent_conflict[readlink_command("/sys/class/block/sda")] = (
            "/sys/devices/platform/soc/1da4000.ufshc/host0/target0:0:0/"
            "0:0:0:4/block/sda\n")
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, disk_parent_conflict))
        wrong_number = dict(shell_map)
        wrong_number["cat /sys/class/block/sda1/partition"] = "2\n"
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, wrong_number))
        wrong_size = dict(shell_map)
        wrong_size["cat /sys/class/block/sda1/size"] = f"{225280 + 8}\n"
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, wrong_size))
        wrong_start = dict(shell_map)
        wrong_start["cat /sys/class/block/sda1/start"] = f"{7 * 8}\n"
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(blocks, wrong_start))

    def test_bad_table_backup_mismatch_and_bad_backup_header_reject_before_more_reads(self):
        blocks, shell_map = self.fixture()
        bad_entry = dict(blocks)
        bad_entry[PRIMARY_ENTRIES] = bytearray(bad_entry[PRIMARY_ENTRIES])
        bad_entry[PRIMARY_ENTRIES][10] ^= 0x01
        bad_entry[PRIMARY_ENTRIES] = bytes(bad_entry[PRIMARY_ENTRIES])
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(bad_entry, shell_map))

        backup_partitions = [
            ("modem", 6, 28165, 0x11),
            ("userdata", 28166, 29997, 0x22),
        ]
        mismatch = self.fixture(backup_partitions=backup_partitions)
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(*mismatch))

        bad_backup = dict(blocks)
        bad_backup[DISK_BLOCKS - 1] = bytearray(bad_backup[DISK_BLOCKS - 1])
        bad_backup[DISK_BLOCKS - 1][40] ^= 0x01
        bad_backup[DISK_BLOCKS - 1] = bytes(bad_backup[DISK_BLOCKS - 1])
        transport = MockTransport(bad_backup, shell_map)
        with self.assertRaises(ProbeError):
            collect_a0(transport)
        self.assertNotIn(BACKUP_ENTRIES,
                         [lba for _device, lba, _blocks, _size in transport.reads])

    def test_entry_table_overlap_and_missing_modem_reject(self):
        overlap = self.fixture(first_usable=2)
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(*overlap))
        no_modem, shell_map = self.fixture(partitions=[
            ("persist", 6, 28165, 0x11),
            ("userdata", 28166, 29998, 0x22),
        ])
        with self.assertRaises(ProbeError):
            collect_a0(MockTransport(no_modem, shell_map))

    def test_existing_lun0_negative_sample_has_no_modem(self):
        root = Path(__file__).resolve().parents[3]
        head = root / "img" / "sda-gpt-head.bin"
        tail = root / "img" / "ab-runs" / "persistent-channel-20261213" / "gpt-tail.bin"
        if not head.is_file() or not tail.is_file():
            self.skipTest("existing LUN0 GPT captures are not present in this checkout")
        report = audit_gpt(head.read_bytes(), tail.read_bytes(),
                           block_size=4096, expected_disk_blocks=29763584)
        self.assertEqual(report["primary"]["partition_count"], 14)
        self.assertFalse(report["has_modem_partition"])
        self.assertNotIn("modem", [p["name"].casefold()
                                   for p in report["primary"]["partitions"]])

    def test_transport_rejects_bad_serial_timeout_and_non_ufs_read(self):
        with self.assertRaises(ProbeError):
            AdbTransport("-starts-with-option")
        for bad_timeout in (0, -1, 301, float("nan"), float("inf"), True, None):
            with self.assertRaises(ProbeError):
                AdbTransport("RECOVERY-SERIAL", timeout=bad_timeout)
        transport = AdbTransport("RECOVERY-SERIAL")
        with self.assertRaises(ProbeError):
            transport.read_blocks("/tmp/not-a-disk", 0, 1, 4096)
        with self.assertRaises(ProbeError):
            transport.read_blocks("/dev/block/sda", 0, 0, 4096)
        with self.assertRaises(ProbeError):
            transport.read_blocks("/dev/block/sda", 0,
                                  MAX_GPT_READ_BLOCKS + 1, 4096)

    def test_real_transport_parameters_stderr_suppression_and_timeout(self):
        payload = b"\xa5" * (2 * 4096)
        calls = []
        def fake_run(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(argv, 0, payload, b"")
        with patch("cheeseburger_a0_modem_probe.subprocess.run", side_effect=fake_run):
            got = AdbTransport("RECOVERY-SERIAL", adb="/opt/adb",
                               timeout=7.5).read_blocks(
                "/dev/block/sda", 3, 2, 4096)
        self.assertEqual(got, payload)
        self.assertEqual(len(calls), 1)
        argv, kwargs = calls[0]
        self.assertEqual(argv, [
            "/opt/adb", "-s", "RECOVERY-SERIAL", "exec-out",
            "dd if=/dev/block/sda bs=4096 skip=3 count=2 2>/dev/null",
        ])
        self.assertEqual(kwargs["timeout"], 7.5)
        self.assertIs(kwargs["check"], False)
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(kwargs["stderr"], subprocess.PIPE)

        timeout_calls = []
        def fake_timeout(argv, **kwargs):
            timeout_calls.append((argv, kwargs))
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        with patch("cheeseburger_a0_modem_probe.subprocess.run",
                   side_effect=fake_timeout):
            transport = AdbTransport("RECOVERY-SERIAL", timeout=3.25)
            with self.assertRaisesRegex(ProbeError, "timed out"):
                transport.read_blocks("/dev/block/sda", 0, 1, 4096)
            with self.assertRaisesRegex(ProbeError, "timed out"):
                transport.shell("cat /sys/class/block/sda/size")
        self.assertEqual(len(timeout_calls), 2)
        self.assertEqual([call[1]["timeout"] for call in timeout_calls],
                         [3.25, 3.25])

    def test_transport_rejects_short_extra_and_failed_reads_without_truncation(self):
        transport = AdbTransport("RECOVERY-SERIAL", timeout=5)
        expected = 2 * 4096
        cases = [
            (subprocess.CompletedProcess([], 0, b"x" * (expected - 1), b""),
             "short dd read"),
            (subprocess.CompletedProcess([], 0, b"x" * expected + b"2+0 records in\n", b""),
             "oversized dd read"),
            (subprocess.CompletedProcess([], 1, b"x" * expected, b"dd failed"),
             "dd read failed"),
        ]
        for result, message in cases:
            with patch("cheeseburger_a0_modem_probe.subprocess.run",
                       return_value=result):
                with self.assertRaisesRegex(ProbeError, message):
                    transport.read_blocks("/dev/block/sda", 0, 2, 4096)


if __name__ == "__main__":
    unittest.main()
