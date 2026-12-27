"""Read-only A0 modem partition/GPT collector for an authorized recovery ADB session.

The tool never mounts, writes, reboots, starts fastboot, or reads firmware
bodies/neighbouring partitions.  It reads only GPT metadata blocks from the
parent disk and small sysfs attribute strings over the existing ADB session.
"""
from __future__ import annotations

from dataclasses import dataclass
import argparse
import json
import math
import posixpath
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cheeseburger_modem_ufs_audit import AuditError, audit_gpt, decode_gpt_header


BY_NAME_PATHS = (
    "/dev/block/by-name/modem",
    "/dev/block/bootdevice/by-name/modem",
)
EXPECTED_PARTITION_BYTES = 0x6E00000  # 110 MiB from fastboot partition-size
MAX_TEXT_BYTES = 4096
MAX_GPT_ENTRY_BYTES = 16 * 1024
MAX_GPT_READ_BLOCKS = 4
MAX_PRIMARY_ENTRIES_LBA = 2
MAX_BACKUP_TAIL_BLOCKS = 16
MAX_TOTAL_DISK_READ_BYTES = 256 * 1024
DEFAULT_ADB_TIMEOUT_SECONDS = 30.0
MAX_ADB_TIMEOUT_SECONDS = 300.0


class ProbeError(RuntimeError):
    """Raised when A0 evidence is missing, inconsistent or outside bounds."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


class AdbTransport:
    """Read-only transport over an already-authorized adb -s SERIAL session."""

    def __init__(self, serial, adb="adb", timeout=DEFAULT_ADB_TIMEOUT_SECONDS):
        if (not isinstance(serial, str) or
                not re.fullmatch(r"[A-Za-z0-9._:-]+", serial) or
                serial.startswith("-")):
            raise ProbeError("invalid ADB serial")
        if (isinstance(timeout, bool) or
                not isinstance(timeout, (int, float)) or
                not math.isfinite(float(timeout)) or
                timeout <= 0 or timeout > MAX_ADB_TIMEOUT_SECONDS):
            raise ProbeError("invalid ADB command timeout")
        self.serial = serial
        self.adb = adb
        self.timeout = float(timeout)

    def _run(self, command):
        try:
            completed = subprocess.run(
                [self.adb, "-s", self.serial, "exec-out", command],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=False, timeout=self.timeout)
        except subprocess.TimeoutExpired as error:
            raise ProbeError(
                f"adb command timed out after {self.timeout:g}s") from error
        except OSError as error:
            raise ProbeError(f"cannot execute adb: {error}") from error
        return CommandResult(completed.returncode, completed.stdout,
                             completed.stderr)

    def shell(self, command):
        return self._run(command)

    def read_blocks(self, device, lba, blocks, block_size):
        if not re.fullmatch(r"/dev/block/sd[a-z]+", device):
            raise ProbeError("refusing non-UFS disk device read")
        if (not isinstance(lba, int) or not isinstance(blocks, int) or
                not isinstance(block_size, int) or lba < 0 or
                not (1 <= blocks <= MAX_GPT_READ_BLOCKS) or
                block_size not in (512, 1024, 2048, 4096)):
            raise ProbeError("invalid block read geometry")
        # Suppress dd's statistics on the device side.  Some adb exec-out
        # implementations merge stderr into stdout; redirecting only stderr to
        # /dev/null keeps the binary stream clean without truncating any excess
        # bytes or changing dd's exit status.
        command = (f"dd if={device} bs={block_size} skip={lba} "
                   f"count={blocks} 2>/dev/null")
        result = self._run(command)
        if result.returncode != 0:
            raise ProbeError(
                f"dd read failed on {device} lba={lba} "
                f"(status {result.returncode})")
        expected = blocks * block_size
        actual = len(result.stdout)
        if actual < expected:
            raise ProbeError(
                f"short dd read on {device} lba={lba}: {actual} < {expected}")
        if actual > expected:
            raise ProbeError(
                f"oversized dd read on {device} lba={lba}: {actual} > {expected}")
        return result.stdout


def _safe_abs_path(path):
    return (isinstance(path, str) and path.startswith("/") and
            not any(part == ".." for part in path.split("/")) and
            re.fullmatch(r"/[A-Za-z0-9_./:-]+", path) is not None)


def _text_result(transport, command, what, max_bytes=MAX_TEXT_BYTES):
    if not isinstance(command, str) or "\0" in command:
        raise ProbeError("refusing invalid shell command")
    result = transport.shell(command)
    if result.returncode != 0:
        raise ProbeError(f"{what} failed with status {result.returncode}")
    if len(result.stdout) > max_bytes:
        raise ProbeError(f"{what} output exceeds {max_bytes} bytes")
    try:
        text = result.stdout.decode("ascii")
    except UnicodeDecodeError as error:
        raise ProbeError(f"{what} output is not ASCII") from error
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if "\0" in text:
        raise ProbeError(f"{what} output contains NUL")
    return text


def _single_line(transport, command, what):
    text = _text_result(transport, command, what)
    lines = [line.strip() for line in text.split("\n") if line.strip()]
    if len(lines) != 1:
        raise ProbeError(f"{what} did not return one line")
    return lines[0]


def _readlink_if_exists(transport, path, what):
    if not _safe_abs_path(path):
        raise ProbeError(f"unsafe path: {path!r}")
    command = (f"if [ -e {path} ]; then readlink -f {path}; "
               "else printf '__MISSING__\\n'; fi")
    line = _single_line(transport, command, what)
    if line == "__MISSING__":
        return None
    normalized = posixpath.normpath(line)
    if not normalized.startswith("/") or normalized == "/":
        raise ProbeError(f"{what} returned an invalid absolute path")
    return normalized


def _read_sysfs(transport, node, relative):
    if not re.fullmatch(r"sd[a-z]+(?:[0-9]+)?", node):
        raise ProbeError(f"invalid sysfs block node: {node}")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", relative) or ".." in relative.split("/"):
        raise ProbeError(f"invalid sysfs attribute path: {relative}")
    return _single_line(transport, f"cat /sys/class/block/{node}/{relative}",
                        f"sysfs {node}/{relative}")


def _parse_uint(text, what, maximum=(1 << 63) - 1):
    if not re.fullmatch(r"[0-9]+", text):
        raise ProbeError(f"{what} is not a decimal integer")
    value = int(text)
    if value > maximum:
        raise ProbeError(f"{what} is too large")
    return value


def _decode_header(block, what):
    try:
        return decode_gpt_header(block)
    except AuditError as error:
        raise ProbeError(f"{what} header validation failed: {error}") from error


def _entry_geometry(header, block_size, what):
    entry_bytes = header["entry_count"] * header["entry_size"]
    if entry_bytes <= 0 or entry_bytes > MAX_GPT_ENTRY_BYTES:
        raise ProbeError(f"{what} entry table exceeds bounded size")
    entry_blocks = (entry_bytes + block_size - 1) // block_size
    if entry_blocks <= 0 or entry_blocks > MAX_GPT_READ_BLOCKS:
        raise ProbeError(f"{what} entry table exceeds block limit")
    return entry_bytes, entry_blocks


def _read_disk(transport, device, lba, blocks, block_size, purpose,
               reads, state):
    if (not isinstance(lba, int) or not isinstance(blocks, int) or
            lba < 0 or blocks <= 0 or blocks > MAX_GPT_READ_BLOCKS):
        raise ProbeError("block read request outside strict limits")
    data = transport.read_blocks(device, lba, blocks, block_size)
    expected = blocks * block_size
    if len(data) != expected:
        raise ProbeError(f"{purpose} returned {len(data)} bytes, expected {expected}")
    state["total_bytes"] += expected
    if state["total_bytes"] > MAX_TOTAL_DISK_READ_BYTES:
        raise ProbeError("total disk read budget exceeded")
    entry = {
        "purpose": purpose,
        "device": device,
        "lba": lba,
        "blocks": blocks,
        "block_size": block_size,
        "bytes": expected,
    }
    reads.append(entry)
    return data

def _collect_by_name(transport):
    resolved = {}
    for path in BY_NAME_PATHS:
        value = _readlink_if_exists(transport, path, f"by-name {path}")
        if value is None:
            raise ProbeError(f"required by-name path is missing: {path}")
        if not re.fullmatch(r"/dev/block/sd[a-z]+[0-9]+", value):
            raise ProbeError(f"by-name path does not resolve to a UFS partition: {path}")
        resolved[path] = value
    unique = set(resolved.values())
    if len(unique) != 1:
        raise ProbeError("the two by-name/modem aliases disagree")
    return resolved, unique.pop()


def _validate_primary_header(header, disk_blocks, first_lba, last_lba, block_size):
    _entry_bytes, entry_blocks = _entry_geometry(header, block_size, "primary GPT")
    if header["my_lba"] != 1:
        raise ProbeError("primary GPT header is not at LBA 1")
    if header["alternate_lba"] != disk_blocks - 1:
        raise ProbeError("primary GPT alternate LBA disagrees with disk capacity")
    if header["entries_lba"] != MAX_PRIMARY_ENTRIES_LBA:
        raise ProbeError("primary GPT entry table is not at LBA 2")
    if header["entries_lba"] + entry_blocks > header["first_usable_lba"]:
        raise ProbeError("primary GPT entry table overlaps the usable range")
    if not (header["first_usable_lba"] <= first_lba <= last_lba <=
            header["last_usable_lba"]):
        raise ProbeError("target partition is outside the GPT usable range")
    if header["last_usable_lba"] >= header["alternate_lba"]:
        raise ProbeError("GPT usable range reaches the backup header")
    return _entry_bytes, entry_blocks


def _validate_backup_header(header, primary_header, disk_blocks, block_size):
    _entry_bytes, entry_blocks = _entry_geometry(header, block_size, "backup GPT")
    if header["my_lba"] != disk_blocks - 1:
        raise ProbeError("backup GPT header is not at the disk's last LBA")
    if header["alternate_lba"] != 1:
        raise ProbeError("backup GPT alternate LBA is not LBA 1")
    for key in ("first_usable_lba", "last_usable_lba", "entry_count", "entry_size"):
        if header[key] != primary_header[key]:
            raise ProbeError(f"backup GPT {key} differs from primary before table read")
    if header["entries_lba"] <= primary_header["last_usable_lba"]:
        raise ProbeError("backup GPT entry table overlaps the usable range")
    if header["entries_lba"] >= header["my_lba"]:
        raise ProbeError("backup GPT entry table starts after the backup header")
    if header["entries_lba"] + entry_blocks > header["my_lba"]:
        raise ProbeError("backup GPT entry table crosses the backup header")
    tail_blocks = header["my_lba"] - header["entries_lba"] + 1
    if tail_blocks > MAX_BACKUP_TAIL_BLOCKS:
        raise ProbeError("backup GPT tail exceeds the strict read cap")
    return _entry_bytes, entry_blocks, tail_blocks


def _assemble_primary(mbr, header_block, entries, entries_lba, entry_blocks,
                      block_size):
    length = (entries_lba + entry_blocks) * block_size
    if length > MAX_TOTAL_DISK_READ_BYTES:
        raise ProbeError("primary GPT capture exceeds read budget")
    capture = bytearray(length)
    capture[:block_size] = mbr
    capture[block_size:2 * block_size] = header_block
    start = entries_lba * block_size
    capture[start:start + len(entries)] = entries
    return bytes(capture)


def _assemble_backup(header_block, entries, entry_blocks, tail_blocks,
                     block_size):
    capture = bytearray(tail_blocks * block_size)
    capture[:entry_blocks * block_size] = entries
    capture[-block_size:] = header_block
    return bytes(capture)


def collect_a0(transport):
    by_name, partition_device = _collect_by_name(transport)
    part_match = re.fullmatch(r"(sd[a-z]+)([0-9]+)",
                              posixpath.basename(partition_device))
    if part_match is None:
        raise ProbeError("resolved modem device is not a partitioned sd device")
    disk_name, part_suffix = part_match.groups()
    part_name = posixpath.basename(partition_device)
    disk_device = f"/dev/block/{disk_name}"

    part_sysfs = _readlink_if_exists(
        transport, f"/sys/class/block/{part_name}", "partition sysfs node")
    disk_sysfs = _readlink_if_exists(
        transport, f"/sys/class/block/{disk_name}", "disk sysfs node")
    if part_sysfs is None or disk_sysfs is None:
        raise ProbeError("block sysfs node is missing")
    if not part_sysfs.startswith("/sys/") or not disk_sysfs.startswith("/sys/"):
        raise ProbeError("block sysfs node resolves outside /sys")
    if posixpath.dirname(part_sysfs) != disk_sysfs:
        raise ProbeError(
            "partition and disk sysfs realpaths do not share the full parent chain")
    if not disk_sysfs.endswith(f"/block/{disk_name}"):
        raise ProbeError("disk sysfs realpath does not end at the parent disk")
    hctl = re.search(
        r"/([0-9]+):([0-9]+):([0-9]+):([0-9]+)/block/(sd[a-z]+)/(sd[a-z]+[0-9]+)$",
        part_sysfs)
    if (hctl is None or hctl.group(5) != disk_name or
            hctl.group(6) != part_name):
        raise ProbeError("partition sysfs path does not match the parent disk/SCSI address")
    scsi_address = ":".join(hctl.group(1, 2, 3, 4))
    scsi_lun = int(hctl.group(4))

    partition_number = _parse_uint(
        _read_sysfs(transport, part_name, "partition"),
        "sysfs partition number", 4096)
    start_512 = _parse_uint(_read_sysfs(transport, part_name, "start"),
                            "sysfs partition start", (1 << 52) - 1)
    size_512 = _parse_uint(_read_sysfs(transport, part_name, "size"),
                           "sysfs partition size", (1 << 52) - 1)
    logical_block_size = _parse_uint(
        _read_sysfs(transport, disk_name, "queue/logical_block_size"),
        "logical block size", 4096)
    disk_size_512 = _parse_uint(_read_sysfs(transport, disk_name, "size"),
                                "disk size", (1 << 52) - 1)
    if logical_block_size not in (512, 1024, 2048, 4096):
        raise ProbeError("logical block size is not a supported block size")
    if partition_number != int(part_suffix):
        raise ProbeError("sysfs partition number disagrees with the device name")
    start_bytes = start_512 * 512
    size_bytes = size_512 * 512
    disk_bytes = disk_size_512 * 512
    if any(value % logical_block_size for value in
           (start_bytes, size_bytes, disk_bytes)):
        raise ProbeError("sysfs 512-byte geometry is not aligned to the logical block")
    first_lba = start_bytes // logical_block_size
    partition_blocks = size_bytes // logical_block_size
    last_lba = first_lba + partition_blocks - 1
    disk_blocks = disk_bytes // logical_block_size
    if partition_blocks <= 0 or first_lba < 1 or last_lba >= disk_blocks:
        raise ProbeError("sysfs partition range is outside the parent disk")
    if size_bytes != EXPECTED_PARTITION_BYTES:
        raise ProbeError(
            f"modem partition is {size_bytes:#x} bytes, expected {EXPECTED_PARTITION_BYTES:#x}")

    reads = []
    state = {"total_bytes": 0}
    primary_header_block = _read_disk(
        transport, disk_device, 1, 1, logical_block_size,
        "primary-gpt-header", reads, state)
    primary_header = _decode_header(primary_header_block, "primary GPT")
    _, primary_entry_blocks = _validate_primary_header(
        primary_header, disk_blocks, first_lba, last_lba, logical_block_size)

    mbr = _read_disk(transport, disk_device, 0, 1, logical_block_size,
                     "protective-mbr", reads, state)
    primary_entries = _read_disk(
        transport, disk_device, primary_header["entries_lba"],
        primary_entry_blocks, logical_block_size,
        "primary-gpt-entries", reads, state)
    primary_capture = _assemble_primary(
        mbr, primary_header_block, primary_entries,
        primary_header["entries_lba"], primary_entry_blocks,
        logical_block_size)

    backup_header_block = _read_disk(
        transport, disk_device, disk_blocks - 1, 1, logical_block_size,
        "backup-gpt-header", reads, state)
    backup_header = _decode_header(backup_header_block, "backup GPT")
    _, backup_entry_blocks, tail_blocks = _validate_backup_header(
        backup_header, primary_header, disk_blocks, logical_block_size)
    backup_entries = _read_disk(
        transport, disk_device, backup_header["entries_lba"],
        backup_entry_blocks, logical_block_size,
        "backup-gpt-entries", reads, state)
    backup_capture = _assemble_backup(
        backup_header_block, backup_entries, backup_entry_blocks, tail_blocks,
        logical_block_size)

    try:
        gpt = audit_gpt(primary_capture, backup_capture,
                        block_size=logical_block_size,
                        expected_disk_blocks=disk_blocks)
    except AuditError as error:
        raise ProbeError(f"GPT audit failed: {error}") from error
    if not gpt["backup_checked"] or not gpt["backup_matches"]:
        raise ProbeError("primary/backup GPT verification did not complete")

    modem_entries = [item for item in gpt["primary"]["partitions"]
                     if item["name"].casefold() == "modem"]
    if len(modem_entries) != 1:
        raise ProbeError("target LUN does not contain exactly one modem partition")
    target = modem_entries[0]
    if target["index"] != partition_number:
        raise ProbeError("GPT modem partition number disagrees with sysfs")
    if target["first_lba"] != first_lba or target["last_lba"] != last_lba:
        raise ProbeError("GPT modem range disagrees with sysfs start/size")
    if target["blocks"] != partition_blocks:
        raise ProbeError("GPT modem block count disagrees with sysfs")
    for read in reads:
        end = read["lba"] + read["blocks"] - 1
        if not (end < primary_header["first_usable_lba"] or
                read["lba"] > primary_header["last_usable_lba"]):
            raise ProbeError("metadata read crossed the GPT usable range")

    return {
        "schema": 1,
        "kind": "cheeseburger-a0-modem-gpt",
        "transport": "adb-exec-out-read-only",
        "by_name": by_name,
        "resolved_partition_device": partition_device,
        "resolved_disk_device": disk_device,
        "sysfs": {
            "partition_node": f"/sys/class/block/{part_name}",
            "disk_node": f"/sys/class/block/{disk_name}",
            "partition_realpath": part_sysfs,
            "disk_realpath": disk_sysfs,
            "partition_number": partition_number,
            "start_512": start_512,
            "size_512": size_512,
            "start_bytes": start_bytes,
            "size_bytes": size_bytes,
            "first_lba": first_lba,
            "last_lba": last_lba,
            "partition_blocks": partition_blocks,
            "logical_block_size": logical_block_size,
            "disk_size_512": disk_size_512,
            "disk_bytes": disk_bytes,
            "disk_blocks": disk_blocks,
            "scsi_address": scsi_address,
            "scsi_lun": scsi_lun,
        },
        "target": {
            "name": target["name"],
            "index": target["index"],
            "first_lba": target["first_lba"],
            "last_lba": target["last_lba"],
            "blocks": target["blocks"],
            "bytes": target["blocks"] * logical_block_size,
            "type_guid": target["type_guid"],
            "unique_guid": target["unique_guid"],
            "attributes": target["attributes"],
        },
        "gpt": gpt,
        "reads": reads,
        "total_disk_bytes_read": state["total_bytes"],
        "expected_partition_bytes": EXPECTED_PARTITION_BYTES,
        "checks": {
            "two_by_name_aliases_present_and_equal": True,
            "sysfs_partition_number_matches_gpt": True,
            "sysfs_start_size_match_gpt": True,
            "partition_size_is_0x6e00000": True,
            "primary_backup_crc_and_entries_match": True,
            "all_metadata_reads_outside_usable_partitions": True,
            "filesystem_verified": False,
            "firmware_body_read": False,
        },
    }


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True,
                        help="already-authorized recovery ADB serial")
    parser.add_argument("--adb", default="adb",
                        help="adb executable path (no server start/reboot is issued)")
    parser.add_argument("--output", type=Path,
                        help="optional local JSON report path")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        report = collect_a0(AdbTransport(args.serial, args.adb))
    except ProbeError as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 2
    payload = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
        summary = {key: report[key] for key in
                   ("resolved_partition_device", "resolved_disk_device", "sysfs",
                    "target", "total_disk_bytes_read", "checks")}
        print(f"PASS: A0 modem GPT audit wrote {args.output}")
        print(json.dumps(summary, indent=2))
    else:
        print(payload, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())