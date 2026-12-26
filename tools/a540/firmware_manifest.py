#!/usr/bin/env python3
"""Verify the pinned OnePlus 5 OTA and inventory A540 firmware without extracting it.

The OTA's Android block-transfer stream is mapped in memory to a logical ext4
filesystem.  Only the listed /vendor/firmware entries are hashed.  Firmware
bytes are never emitted or committed.
"""
from __future__ import annotations

import argparse
import bisect
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
from typing import Any, BinaryIO, Iterable
import zipfile

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "tools/a540/target_20g81.json"
EXT4_MAGIC = 0xEF53
EXT4_FEATURE_INCOMPAT_64BIT = 0x80
EXT4_EXTENTS_FL = 0x80000


class FirmwareManifestError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise FirmwareManifestError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class NewRange:
    start: int
    end: int
    stream_block: int


class TransferMap:
    """Map logical 4 KiB output blocks to the sequential new.dat stream."""

    def __init__(self, text: str, block_bytes: int = 4096):
        self.block_bytes = block_bytes
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        require(len(lines) >= 4, "vendor.transfer.list: fewer than four header lines")
        require(lines[0] == "4", f"vendor.transfer.list: unsupported version {lines[0]!r}")
        self.new_commands = 0
        self.zero_commands = 0
        self.erase_commands = 0
        self.ranges: list[NewRange] = []
        occupied: list[tuple[int, int, str]] = []
        stream_blocks = 0
        for line_number, line in enumerate(lines[4:], 5):
            parts = line.split()
            require(len(parts) == 2, f"vendor.transfer.list:{line_number}: expected command and ranges")
            command, payload = parts
            try:
                values = [int(item, 10) for item in payload.split(",")]
            except ValueError as error:
                raise FirmwareManifestError(f"vendor.transfer.list:{line_number}: non-integer range") from error
            require(values and values[0] == len(values) - 1 and values[0] % 2 == 0,
                    f"vendor.transfer.list:{line_number}: malformed range count")
            pairs = list(zip(values[1::2], values[2::2]))
            for start, end in pairs:
                require(0 <= start < end, f"vendor.transfer.list:{line_number}: invalid range [{start},{end})")
                occupied.append((start, end, command))
                if command == "new":
                    self.ranges.append(NewRange(start, end, stream_blocks))
                    stream_blocks += end - start
            if command == "new":
                self.new_commands += 1
            elif command == "zero":
                self.zero_commands += 1
            elif command == "erase":
                self.erase_commands += 1
            else:
                raise FirmwareManifestError(f"vendor.transfer.list:{line_number}: unsupported command {command!r}")
        require(self.ranges, "vendor.transfer.list: no new ranges")
        occupied.sort()
        for left, right in zip(occupied, occupied[1:]):
            require(left[1] <= right[0],
                    f"vendor.transfer.list: output ranges overlap: {left} and {right}")
        self.ranges.sort(key=lambda item: item.start)
        self._starts = [item.start for item in self.ranges]
        self.stream_blocks = stream_blocks
        self.logical_blocks = max(item[1] for item in occupied)

    def find(self, block: int) -> NewRange | None:
        index = bisect.bisect_right(self._starts, block) - 1
        if index >= 0:
            item = self.ranges[index]
            if item.start <= block < item.end:
                return item
        return None


class BlockReader:
    def __init__(self, transfer: TransferMap, stream: BinaryIO):
        self.transfer = transfer
        self.stream = stream
        self.block_bytes = transfer.block_bytes

    def read_block(self, block: int) -> bytes:
        require(block >= 0, f"negative logical block {block}")
        item = self.transfer.find(block)
        if item is None:
            return b"\0" * self.block_bytes
        offset = (item.stream_block + block - item.start) * self.block_bytes
        self.stream.seek(offset)
        data = self.stream.read(self.block_bytes)
        require(len(data) == self.block_bytes, f"new.dat: short read at logical block {block}")
        return data


@dataclass
class ParsedSuperblock:
    block_bytes: int
    inodes_count: int
    blocks_count: int
    blocks_per_group: int
    inodes_per_group: int
    inode_size: int
    feature_incompat: int
    desc_size: int


def parse_superblock(raw: bytes, mapped_block_bytes: int) -> ParsedSuperblock:
    require(len(raw) >= 512, "ext4: truncated superblock")
    magic, = struct.unpack_from("<H", raw, 0x38)
    require(magic == EXT4_MAGIC, f"ext4: superblock magic 0x{magic:04x} != 0x{EXT4_MAGIC:04x}")
    inodes_count, blocks_lo = struct.unpack_from("<II", raw, 0x0)
    log_block_size, = struct.unpack_from("<I", raw, 0x18)
    require(log_block_size <= 6, f"ext4: invalid block-size exponent {log_block_size}")
    block_bytes = 1024 << log_block_size
    require(block_bytes == mapped_block_bytes,
            f"ext4: block size {block_bytes} != transfer block size {mapped_block_bytes}")
    blocks_per_group, = struct.unpack_from("<I", raw, 0x20)
    inodes_per_group, = struct.unpack_from("<I", raw, 0x28)
    inode_size, = struct.unpack_from("<H", raw, 0x58)
    feature_incompat, = struct.unpack_from("<I", raw, 0x60)
    require(128 <= inode_size <= block_bytes, f"ext4: invalid inode size {inode_size}")
    blocks_hi = struct.unpack_from("<I", raw, 0x150)[0] if (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT and len(raw) >= 0x154) else 0
    blocks_count = blocks_lo | (blocks_hi << 32)
    desc_size = max(32, struct.unpack_from("<H", raw, 0xFE)[0]) if feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT else 32
    require(blocks_per_group > 0 and inodes_per_group > 0 and blocks_count > 0,
            "ext4: zero superblock geometry")
    return ParsedSuperblock(block_bytes, inodes_count, blocks_count, blocks_per_group, inodes_per_group,
                            inode_size, feature_incompat, desc_size)


@dataclass(frozen=True)
class Extent:
    logical: int
    physical: int
    blocks: int
    initialized: bool


def parse_extent_node(node: bytes, expected_depth: int | None, depth_limit: int = 5) -> tuple[list[Extent], list[int]]:
    require(len(node) >= 12, "ext4 extent: truncated header")
    magic, entries, max_entries, depth, _ = struct.unpack_from("<HHHHI", node, 0)
    require(magic == 0xF30A, f"ext4 extent: bad magic 0x{magic:04x}")
    require(entries <= max_entries and 12 + entries * 12 <= len(node), "ext4 extent: invalid entry count")
    require(depth <= depth_limit, f"ext4 extent: depth {depth} exceeds limit {depth_limit}")
    if expected_depth is not None:
        require(depth == expected_depth, f"ext4 extent: depth {depth} != expected {expected_depth}")
    extents: list[Extent] = []
    children: list[int] = []
    for index in range(entries):
        if depth == 0:
            logical, raw_length, start_hi, start_lo = struct.unpack_from("<IHHI", node, 12 + index * 12)
            uninitialized = raw_length > 32768
            blocks = raw_length - 32768 if uninitialized else raw_length
            require(blocks > 0, f"ext4 extent leaf {index}: zero length")
            extents.append(Extent(logical, (start_hi << 32) | start_lo, blocks, not uninitialized))
        else:
            _, leaf_lo, leaf_hi, _ = struct.unpack_from("<IIHH", node, 12 + index * 12)
            child = (leaf_hi << 32) | leaf_lo
            require(child != 0, f"ext4 extent index {index}: null child")
            children.append(child)
    return extents, children


class Ext4Reader:
    def __init__(self, source: BlockReader):
        self.source = source
        self.block_bytes = source.block_bytes
        self.sb = parse_superblock(self.read_bytes(1024, 1024), self.block_bytes)
        self._extent_cache: dict[int, list[Extent]] = {}

    def read_bytes(self, offset: int, length: int) -> bytes:
        result = bytearray()
        while length:
            block, inner = divmod(offset, self.block_bytes)
            take = min(length, self.block_bytes - inner)
            result.extend(self.source.read_block(block)[inner:inner + take])
            offset += take
            length -= take
        return bytes(result)

    def _inode_table(self, inode: int) -> int:
        group = (inode - 1) // self.sb.inodes_per_group
        gdt_offset = (self.block_bytes if self.block_bytes > 1024 else 2 * self.block_bytes) + group * self.sb.desc_size
        descriptor = self.read_bytes(gdt_offset, self.sb.desc_size)
        low, = struct.unpack_from("<I", descriptor, 0x8)
        high = struct.unpack_from("<I", descriptor, 0x28)[0] if (self.sb.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT and len(descriptor) >= 0x2C) else 0
        return low | (high << 32)

    def read_inode(self, inode: int) -> bytes:
        require(1 <= inode <= self.sb.inodes_count, f"ext4: inode {inode} out of range")
        group = (inode - 1) // self.sb.inodes_per_group
        within = (inode - 1) % self.sb.inodes_per_group
        table = self._inode_table(inode)
        offset = table * self.block_bytes + within * self.sb.inode_size
        raw = self.read_bytes(offset, self.sb.inode_size)
        mode, = struct.unpack_from("<H", raw, 0)
        require((mode & 0xF000) != 0, f"ext4: inode {inode} is unused")
        return raw

    @staticmethod
    def inode_size(raw: bytes) -> int:
        low, = struct.unpack_from("<I", raw, 0x4)
        high, = struct.unpack_from("<I", raw, 0x6C)
        return low | (high << 32)

    @staticmethod
    def inode_mode(raw: bytes) -> int:
        return struct.unpack_from("<H", raw, 0)[0]

    def extents(self, inode: int) -> list[Extent]:
        if inode in self._extent_cache:
            return self._extent_cache[inode]
        raw = self.read_inode(inode)
        flags, = struct.unpack_from("<I", raw, 0x20)
        require(flags & EXT4_EXTENTS_FL, f"ext4 inode {inode}: legacy block map is unsupported")
        node = raw[0x28:0x28 + 60]
        extents: list[Extent] = []
        pending_children: list[tuple[bytes, int | None]] = [(node, None)]
        seen_blocks: set[int] = set()
        while pending_children:
            data, expected = pending_children.pop()
            leaves, children = parse_extent_node(data, expected)
            extents.extend(leaves)
            current_depth, = struct.unpack_from("<H", data, 6)
            if children:
                require(current_depth > 0, "ext4 extent: children at leaf depth")
                for child in children:
                    require(child not in seen_blocks, f"ext4 extent: repeated child block {child}")
                    seen_blocks.add(child)
                    pending_children.append((self.read_bytes(child * self.block_bytes, self.block_bytes), current_depth - 1))
        extents.sort(key=lambda item: item.logical)
        for left, right in zip(extents, extents[1:]):
            require(left.logical + left.blocks <= right.logical,
                    f"ext4 inode {inode}: overlapping or unsorted extents")
        self._extent_cache[inode] = extents
        return extents

    def read_extent_block(self, extent: Extent, logical: int) -> bytes:
        require(extent.logical <= logical < extent.logical + extent.blocks, "ext4: block outside extent")
        if not extent.initialized:
            return b"\0" * self.block_bytes
        return self.source.read_block(extent.physical + logical - extent.logical)

    def directory(self, inode: int) -> dict[str, int]:
        raw = self.read_inode(inode)
        require((self.inode_mode(raw) & 0xF000) == 0x4000, f"ext4 inode {inode}: not a directory")
        size = self.inode_size(raw)
        entries: dict[str, int] = {}
        consumed = 0
        for extent in self.extents(inode):
            for index in range(extent.blocks):
                if consumed >= size:
                    break
                block = self.read_extent_block(extent, extent.logical + index)
                cursor = 0
                while cursor + 8 <= len(block):
                    child, record_length, name_length, file_type = struct.unpack_from("<IHBB", block, cursor)
                    require(record_length >= 8 and record_length % 4 == 0 and cursor + record_length <= len(block),
                            f"ext4 directory inode {inode}: malformed record length {record_length}")
                    if child != 0:
                        require(cursor + 8 + name_length <= cursor + record_length,
                                f"ext4 directory inode {inode}: name crosses record")
                        name = block[cursor + 8:cursor + 8 + name_length].decode("utf-8", "strict")
                        if name not in (".", ".."):
                            require(name not in entries, f"ext4 directory inode {inode}: duplicate name {name!r}")
                            entries[name] = child
                    cursor += record_length
                consumed += len(block)
        require(consumed >= size, f"ext4 directory inode {inode}: extents shorter than directory size")
        return entries

    def lookup(self, path: str) -> int:
        inode = 2
        for part in [item for item in path.strip("/").split("/") if item]:
            entries = self.directory(inode)
            require(part in entries, f"ext4: path component {part!r} not found in {path!r}")
            inode = entries[part]
        return inode

    def file_digest(self, inode: int) -> tuple[int, str, list[Extent]]:
        raw = self.read_inode(inode)
        mode = self.inode_mode(raw) & 0xF000
        require(mode == 0x8000, f"ext4 inode {inode}: not a regular file")
        size = self.inode_size(raw)
        extents = self.extents(inode)
        digest = hashlib.sha256()
        completed = 0
        for extent in extents:
            byte_start = extent.logical * self.block_bytes
            if byte_start != completed:
                require(byte_start < completed, f"ext4 inode {inode}: overlapping file extents")
                raise FirmwareManifestError(f"ext4 inode {inode}: hole at byte {completed:#x} is unsupported")
            for index in range(extent.blocks):
                if completed >= size:
                    break
                block = self.read_extent_block(extent, extent.logical + index)
                take = min(self.block_bytes, size - completed)
                digest.update(block[:take])
                completed += take
        require(completed == size, f"ext4 inode {inode}: extents cover {completed} of {size} bytes")
        return size, digest.hexdigest(), extents


def _copy_zip_member_to_temp(zf: zipfile.ZipFile, member: str, target: BinaryIO) -> int:
    written = 0
    with zf.open(member) as source:
        while True:
            chunk = source.read(4 * 1024 * 1024)
            if not chunk:
                break
            target.write(chunk)
            written += len(chunk)
    return written


def build_manifest(ota: Path, spec: dict[str, Any]) -> dict[str, Any]:
    firmware = spec["firmware"]
    require(ota.name == firmware["ota_filename"],
            f"OTA filename {ota.name!r} differs from the pinned {firmware['ota_filename']!r}")
    require(ota.stat().st_size == firmware["ota_bytes"],
            f"OTA size {ota.stat().st_size} != {firmware['ota_bytes']}")
    digest = sha256_file(ota)
    require(digest == firmware["ota_sha256"], "OTA SHA-256 differs from the pinned Android 10 OTA")
    with zipfile.ZipFile(ota) as zf:
        names = set(zf.namelist())
        require(firmware["transfer_list"] in names and firmware["new_data"] in names,
                "OTA does not contain vendor.transfer.list and vendor.new.dat")
        transfer_text = zf.read(firmware["transfer_list"]).decode("ascii")
        transfer = TransferMap(transfer_text, firmware["logical_block_bytes"])
        info = zf.getinfo(firmware["new_data"])
        require(info.file_size == transfer.stream_blocks * firmware["logical_block_bytes"],
                f"vendor.new.dat size {info.file_size} != mapped stream {transfer.stream_blocks * firmware['logical_block_bytes']}")
        with tempfile.NamedTemporaryFile(prefix="a540-vendor-", suffix=".new.dat", delete=False) as temp:
            temp_path = Path(temp.name)
            written = _copy_zip_member_to_temp(zf, firmware["new_data"], temp)
        require(written == info.file_size, "vendor.new.dat extracted length differs from ZIP directory")
        try:
            with temp_path.open("rb") as stream:
                reader = Ext4Reader(BlockReader(transfer, stream))
                ext4_summary = {"block_bytes": reader.sb.block_bytes, "blocks": reader.sb.blocks_count,
                                "inodes": reader.sb.inodes_count, "inode_size": reader.sb.inode_size,
                                "features_incompat": reader.sb.feature_incompat}
                firmware_dir = reader.lookup("firmware")
                directory_entries = reader.directory(firmware_dir)
                results = []
                for name, expected in firmware["files"].items():
                    require(name in directory_entries, f"/vendor/firmware/{name} is missing")
                    inode = directory_entries[name]
                    size, file_digest, extents = reader.file_digest(inode)
                    require(size == expected["bytes"],
                            f"/vendor/firmware/{name}: size {size} != {expected['bytes']}")
                    require(file_digest == expected["sha256"],
                            f"/vendor/firmware/{name}: SHA-256 {file_digest} != {expected['sha256']}")
                    results.append({"name": name, "bytes": size, "sha256": file_digest, "inode": inode,
                                    "extents": [{"logical": item.logical, "physical": item.physical,
                                                 "blocks": item.blocks, "initialized": item.initialized}
                                                for item in extents]})
        finally:
            temp_path.unlink(missing_ok=True)
    return {
        "schema": 1,
        "input": {"filename": ota.name, "bytes": ota.stat().st_size, "sha256": digest},
        "vendor_image": {"logical_block_bytes": firmware["logical_block_bytes"],
                         "logical_blocks": transfer.logical_blocks,
                         "ext4": ext4_summary,
                         "mapped_new_blocks": transfer.stream_blocks,
                         "new_commands": transfer.new_commands, "zero_commands": transfer.zero_commands,
                         "erase_commands": transfer.erase_commands},
        "files": results,
        "qualification": {"ota_zip_integrity": True, "transfer_list_validated": True,
                          "ext4_inode_and_extent_read": True, "firmware_hashes": True,
                          "firmware_loaded": False, "hardware_access": False},
        "policies": {"proprietary_content_in_report": False, "firmware_bytes_written_to_repo": False},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--ota", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "build/a540/firmware-manifest.json")
    args = parser.parse_args(argv)
    spec = json.loads(args.manifest.read_text())
    try:
        report = build_manifest(args.ota, spec)
    except (FirmwareManifestError, OSError, zipfile.BadZipFile, KeyError, ValueError) as error:
        parser.exit(2, f"FAIL: {error}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: OTA sha256 {report['input']['sha256']}")
    print(f"PASS: transfer map {report['vendor_image']['mapped_new_blocks']} new blocks, "
          f"{report['vendor_image']['logical_blocks']} logical blocks")
    for item in report["files"]:
        print(f"PASS: /vendor/firmware/{item['name']} {item['bytes']} bytes sha256 {item['sha256']}")
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
