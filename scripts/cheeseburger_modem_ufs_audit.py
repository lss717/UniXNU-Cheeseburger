"""Bounded read-only GPT and FAT audit helpers for Cheeseburger scheme A.

This module does not touch UFS or any block device.  It validates captured
bytes and standalone firmware images so the A0/A1 decisions can be tested
without guessing a LUN, partition offset or cluster chain.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import argparse
import hashlib
import json
import re
import struct
import uuid
import zlib
from pathlib import Path

from cheeseburger_wifi_audit import load_segments


class AuditError(ValueError):
    """Reject malformed or out-of-contract input without attempting repair."""


def _u16(data, offset, what):
    if offset < 0 or offset + 2 > len(data):
        raise AuditError(f"{what} is outside the supplied bytes")
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset, what):
    if offset < 0 or offset + 4 > len(data):
        raise AuditError(f"{what} is outside the supplied bytes")
    return struct.unpack_from("<I", data, offset)[0]


def _crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def _guid(raw):
    return str(uuid.UUID(bytes_le=bytes(raw)))


def fat_sector_to_ufs_lba(partition_first_lba, fat_sector, bytes_per_sector,
                          ufs_block_size, sector_count=1):
    """Translate a FAT sector range to block-aligned UFS LBAs.

    A caller must reject a non-aligned request instead of rounding it and
    accidentally reading bytes outside the intended FAT range.
    """
    values = (partition_first_lba, fat_sector, bytes_per_sector,
              ufs_block_size, sector_count)
    if any(not isinstance(v, int) or v < 0 for v in values):
        raise AuditError("negative or non-integer LBA conversion input")
    if bytes_per_sector <= 0 or ufs_block_size <= 0 or sector_count <= 0:
        raise AuditError("zero block geometry")
    byte_start = fat_sector * bytes_per_sector
    byte_length = sector_count * bytes_per_sector
    if byte_start % ufs_block_size or byte_length % ufs_block_size:
        raise AuditError("FAT range is not aligned to the UFS logical block")
    first_lba = partition_first_lba + byte_start // ufs_block_size
    return first_lba, byte_length // ufs_block_size


@dataclass(frozen=True)
class GptEntry:
    index: int
    type_guid: str
    unique_guid: str
    first_lba: int
    last_lba: int
    attributes: int
    name: str


@dataclass(frozen=True)
class FatEntry:
    name: str
    short_name: str
    attributes: int
    first_cluster: int
    size: int
    is_directory: bool


class FatVolume:
    """Strict bounded FAT16/FAT32 reader over an immutable byte view."""

    def __init__(self, data, *, max_file_bytes=128 * 1024 * 1024,
                 max_directory_bytes=4 * 1024 * 1024, max_chain_clusters=131072):
        self.data = memoryview(data).cast("B")
        self.size = len(self.data)
        self.max_file_bytes = int(max_file_bytes)
        self.max_directory_bytes = int(max_directory_bytes)
        self.max_chain_clusters = int(max_chain_clusters)
        self._parse_bpb()

    def _parse_bpb(self):
        d = self.data
        if self.size < 512:
            raise AuditError("FAT image is shorter than a boot sector")
        if bytes(d[510:512]) != b"\x55\xaa":
            raise AuditError("FAT boot signature is missing")
        self.bytes_per_sector = _u16(d, 11, "BPB_BytsPerSec")
        self.sectors_per_cluster = int(d[13])
        self.reserved_sectors = _u16(d, 14, "BPB_RsvdSecCnt")
        self.fat_count = int(d[16])
        self.root_entry_count = _u16(d, 17, "BPB_RootEntCnt")
        total16 = _u16(d, 19, "BPB_TotSec16")
        self.media = int(d[21])
        fat16_sectors = _u16(d, 22, "BPB_FATSz16")
        total32 = _u32(d, 32, "BPB_TotSec32")
        if total16 and total32:
            raise AuditError("both FAT16 and FAT32 total-sector fields are set")
        self.hidden_sectors = _u32(d, 28, "BPB_HiddSec")
        if fat16_sectors:
            fat32_sectors = 0
            self.root_cluster = 0
        else:
            fat32_sectors = _u32(d, 36, "BPB_FATSz32")
            self.root_cluster = _u32(d, 44, "BPB_RootClus")

        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            raise AuditError("unsupported FAT bytes-per-sector")
        if (self.sectors_per_cluster == 0 or
                self.sectors_per_cluster & (self.sectors_per_cluster - 1)):
            raise AuditError("FAT sectors-per-cluster is not a power of two")
        self.cluster_bytes = self.bytes_per_sector * self.sectors_per_cluster
        if self.cluster_bytes > 1024 * 1024:
            raise AuditError("FAT cluster exceeds the bounded parser limit")
        if self.reserved_sectors == 0 or not (1 <= self.fat_count <= 4):
            raise AuditError("invalid FAT reservation or FAT count")
        if self.size % self.bytes_per_sector:
            raise AuditError("FAT source is not sector aligned")
        if self.media not in (0xF0, 0xF8):
            raise AuditError("unexpected FAT media byte")
        self.total_sectors = total16 or total32
        if self.total_sectors == 0:
            raise AuditError("FAT total sector count is zero")

        if fat16_sectors:
            if self.root_entry_count == 0:
                raise AuditError("FAT16 root entry count is zero")
            self.fat_type = 16
            self.fat_size_sectors = fat16_sectors
            self.root_dir_sectors = (
                self.root_entry_count * 32 + self.bytes_per_sector - 1
            ) // self.bytes_per_sector
            self._fixed_root_offset = (
                self.reserved_sectors + self.fat_count * self.fat_size_sectors
            ) * self.bytes_per_sector
        else:
            if self.root_entry_count != 0 or fat32_sectors == 0:
                raise AuditError("FAT32 geometry is inconsistent")
            self.fat_type = 32
            self.fat_size_sectors = fat32_sectors
            self.root_dir_sectors = 0
            self._fixed_root_offset = None
            if self.root_cluster < 2:
                raise AuditError("FAT32 root cluster is invalid")

        self.fat_offset = self.reserved_sectors * self.bytes_per_sector
        self.fat_bytes = self.fat_size_sectors * self.bytes_per_sector
        self.data_offset = (
            self.reserved_sectors
            + self.fat_count * self.fat_size_sectors
            + self.root_dir_sectors
        ) * self.bytes_per_sector
        if self.data_offset > self.size:
            raise AuditError("FAT metadata exceeds the supplied image")
        if self.fat_offset + self.fat_bytes > self.size:
            raise AuditError("FAT mirror exceeds the supplied image")
        if self.fat_type != 32:
            if self._fixed_root_offset + self.root_entry_count * 32 > self.size:
                raise AuditError("fixed FAT root directory exceeds the supplied image")
            self.root_dir_offset = self._fixed_root_offset
        else:
            self.root_dir_offset = None

        self.declared_clusters = (
            self.total_sectors - self.data_offset // self.bytes_per_sector
        ) // self.sectors_per_cluster
        if self.declared_clusters < 1:
            raise AuditError("FAT volume has no data clusters")
        self.fat_entry_capacity = self.fat_bytes // 2 if self.fat_type == 16 else self.fat_bytes // 4
        if self.fat_entry_capacity < self.declared_clusters + 2:
            raise AuditError("FAT table cannot address every declared cluster")
        self.available_bytes = self.size - self.data_offset
        self.available_clusters = self.available_bytes // self.cluster_bytes
        self.trailing_missing_bytes = max(
            0, self.total_sectors * self.bytes_per_sector - self.size
        )
        self.trailing_missing_sectors = (
            self.trailing_missing_bytes // self.bytes_per_sector
        )
        if self.available_clusters < 1:
            raise AuditError("no complete data cluster is present")

    def metadata(self):
        return {
            "fat_type": f"FAT{self.fat_type}",
            "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.sectors_per_cluster,
            "cluster_bytes": self.cluster_bytes,
            "reserved_sectors": self.reserved_sectors,
            "fat_count": self.fat_count,
            "fat_size_sectors": self.fat_size_sectors,
            "root_entry_count": self.root_entry_count,
            "root_cluster": self.root_cluster if self.fat_type == 32 else None,
            "total_sectors": self.total_sectors,
            "declared_clusters": self.declared_clusters,
            "available_clusters": self.available_clusters,
            "data_offset": self.data_offset,
            "source_bytes": self.size,
            "available_sectors": self.size // self.bytes_per_sector,
            "declared_volume_bytes": self.total_sectors * self.bytes_per_sector,
            "trailing_missing_sectors": self.trailing_missing_sectors,
            "trailing_missing_bytes": self.trailing_missing_bytes,
        }

    def _cluster_range(self, cluster):
        if cluster < 2 or cluster >= self.declared_clusters + 2:
            raise AuditError(f"FAT cluster {cluster} is outside declared range")
        if cluster - 2 >= self.available_clusters:
            raise AuditError(f"FAT cluster {cluster} is beyond supplied bytes")
        start = self.data_offset + (cluster - 2) * self.cluster_bytes
        end = start + self.cluster_bytes
        if end > self.size:
            raise AuditError(f"FAT cluster {cluster} extent crosses source end")
        return start, end

    def _fat_raw_at(self, fat_index, offset, width):
        base = self.fat_offset + fat_index * self.fat_bytes + offset
        if base + width > self.size or offset + width > self.fat_bytes:
            raise AuditError("FAT entry is outside its table")
        return bytes(self.data[base:base + width])

    def _fat_entry(self, cluster):
        if cluster < 2 or cluster >= self.declared_clusters + 2:
            raise AuditError(f"FAT entry {cluster} is outside the cluster count")
        if cluster >= self.fat_entry_capacity:
            raise AuditError("FAT entry exceeds table capacity")
        if self.fat_type == 16:
            offset, width = cluster * 2, 2
            values = [struct.unpack("<H", self._fat_raw_at(i, offset, width))[0]
                      for i in range(self.fat_count)]
        else:
            offset, width = cluster * 4, 4
            values = [struct.unpack("<I", self._fat_raw_at(i, offset, width))[0]
                      & 0x0FFFFFFF for i in range(self.fat_count)]
        if any(v != values[0] for v in values[1:]):
            raise AuditError("FAT mirrors disagree at a referenced entry")
        return values[0]

    def _is_eoc(self, value):
        return value >= (0xFFF8 if self.fat_type == 16 else 0x0FFFFFF8)

    def _bad_or_reserved(self, value):
        if self.fat_type == 16:
            return value == 0 or (0xFFF0 <= value < 0xFFF8) or value == 0xFFF7
        return value == 0 or (0x0FFFFFF0 <= value < 0x0FFFFFF8) or value == 0x0FFFFFF7

    def cluster_chain(self, start):
        if start == 0:
            return []
        if start < 2:
            raise AuditError("FAT chain starts below cluster 2")
        chain = []
        seen = set()
        cluster = start
        while True:
            self._cluster_range(cluster)
            if cluster in seen:
                raise AuditError("FAT cluster chain loop")
            seen.add(cluster)
            chain.append(cluster)
            if len(chain) > self.max_chain_clusters:
                raise AuditError("FAT cluster chain exceeds limit")
            value = self._fat_entry(cluster)
            if self._is_eoc(value):
                break
            if self._bad_or_reserved(value):
                raise AuditError(f"FAT chain has bad or reserved entry {value:#x}")
            cluster = value
        return chain

    def _read_cluster(self, cluster):
        start, end = self._cluster_range(cluster)
        return self.data[start:end]

    def _read_chain(self, chain, limit=None):
        if limit is None:
            limit = len(chain) * self.cluster_bytes
        if limit < 0:
            raise AuditError("negative FAT read length")
        if limit > len(chain) * self.cluster_bytes:
            raise AuditError("requested FAT data exceeds its cluster chain")
        out = bytearray()
        remaining = limit
        for cluster in chain:
            if remaining == 0:
                break
            chunk = self._read_cluster(cluster)
            take = min(remaining, len(chunk))
            out.extend(chunk[:take])
            remaining -= take
        if remaining != 0:
            raise AuditError("FAT data chain ended before requested length")
        return bytes(out)

    @staticmethod
    def _lfn_checksum(short11):
        total = 0
        for byte in short11:
            total = (((total & 1) << 7) + (total >> 1) + byte) & 0xFF
        return total

    @classmethod
    def _decode_lfn(cls, records, short11):
        if not records:
            return None
        seqs = []
        for record in records:
            number = record[0] & 0x1F
            if number == 0 or record[0] == 0xE5:
                raise AuditError("invalid LFN sequence")
            seqs.append((number, record))
        seqs.sort(key=lambda item: item[0])
        if [n for n, _ in seqs] != list(range(1, len(seqs) + 1)):
            raise AuditError("non-contiguous LFN sequence")
        if not (records[0][0] & 0x40) or (records[0][0] & 0x1F) != len(records):
            raise AuditError("LFN start marker is inconsistent")
        checksum = cls._lfn_checksum(short11)
        units = []
        for _, record in seqs:
            if record[13] != checksum:
                raise AuditError("LFN checksum differs from short name")
            units.extend(struct.unpack_from("<5H", record, 1))
            units.extend(struct.unpack_from("<6H", record, 14))
            units.extend(struct.unpack_from("<2H", record, 28))
        end = len(units)
        for i, value in enumerate(units):
            if value in (0, 0xFFFF):
                end = i
                break
        if end == 0:
            raise AuditError("empty LFN name")
        try:
            return struct.pack("<" + "H" * end, *units[:end]).decode("utf-16le")
        except UnicodeDecodeError as error:
            raise AuditError("invalid UTF-16 LFN name") from error

    @staticmethod
    def _short_name(entry):
        raw = bytearray(entry[:11])
        if raw[0] == 0x05:
            raw[0] = 0xE5
        base = bytes(raw[:8]).decode("latin-1").split("\0", 1)[0].rstrip(" ")
        ext = bytes(raw[8:11]).decode("latin-1").split("\0", 1)[0].rstrip(" ")
        if not base:
            raise AuditError("empty FAT short name")
        # Preserve the short-name bytes as stored.  The NTRes lowercase
        # bits are a display hint, not the firmware's canonical 8.3 name.
        return base + (("." + ext) if ext else "")

    def _parse_directory(self, raw, duplicates=None):
        entries = []
        name_counts = defaultdict(int)
        lfn_records = []
        ended = False
        for index in range(len(raw) // 32):
            entry = raw[index * 32:(index + 1) * 32]
            first = entry[0]
            if first == 0:
                ended = True
                if lfn_records:
                    raise AuditError("dangling LFN before directory end")
                break
            if first == 0xE5:
                lfn_records.clear()
                continue
            attributes = entry[11]
            if attributes == 0x0F:
                lfn_records.append(entry)
                continue
            if attributes & 0x08:
                lfn_records.clear()
                continue
            short11 = bytes(entry[:11])
            short_name = self._short_name(entry)
            name = self._decode_lfn(lfn_records, short11) if lfn_records else short_name
            lfn_records.clear()
            if short_name in (".", ".."):
                continue
            name_counts[short_name.casefold()] += 1
            if name.casefold() != short_name.casefold():
                name_counts[name.casefold()] += 1
            high = _u16(entry, 20, "FAT directory cluster high")
            low = _u16(entry, 26, "FAT directory cluster low")
            first_cluster = (high << 16) | low
            size = _u32(entry, 28, "FAT directory file size")
            is_directory = bool(attributes & 0x10)
            if is_directory and size != 0:
                raise AuditError("FAT directory has a nonzero file size")
            if size > self.max_file_bytes:
                raise AuditError("FAT file exceeds bounded parser limit")
            entries.append(FatEntry(name, short_name, attributes, first_cluster,
                                    size, is_directory))
        if not ended and lfn_records:
            raise AuditError("unterminated LFN at directory end")
        if duplicates is not None:
            for name, count in sorted(name_counts.items()):
                if count > 1:
                    duplicates.append({"name": name, "count": count})
        return entries

    def root_entries(self):
        if self.fat_type == 32:
            chain = self.cluster_chain(self.root_cluster)
            total = len(chain) * self.cluster_bytes
            if total > self.max_directory_bytes:
                raise AuditError("FAT32 root directory exceeds limit")
            raw = self._read_chain(chain, total)
        else:
            raw = bytes(self.data[self.root_dir_offset:
                                  self.root_dir_offset + self.root_entry_count * 32])
        return self._parse_directory(raw)

    def _directory_children(self, directory):
        chain = self.cluster_chain(directory.first_cluster)
        if not chain:
            raise AuditError("directory has no data cluster")
        total = len(chain) * self.cluster_bytes
        if total > self.max_directory_bytes:
            raise AuditError("subdirectory exceeds bounded parser limit")
        return self._parse_directory(self._read_chain(chain, total))

    def list_dir(self, path=""):
        components = [part for part in path.replace("\\", "/").split("/") if part]
        entries = self.root_entries()
        for component in components:
            matches = [item for item in entries
                       if item.name.casefold() == component.casefold()]
            if len(matches) != 1 or not matches[0].is_directory:
                raise AuditError(f"directory not found or ambiguous: {path}")
            entries = self._directory_children(matches[0])
        return entries

    def _resolve(self, path):
        components = [part for part in path.replace("\\", "/").split("/") if part]
        if not components:
            raise AuditError("empty file path")
        entries = self.root_entries()
        current = None
        for index, component in enumerate(components):
            matches = [item for item in entries
                       if item.name.casefold() == component.casefold()]
            if len(matches) != 1:
                raise AuditError(f"path not found or ambiguous: {path}")
            match = matches[0]
            if index + 1 == len(components):
                return match
            if not match.is_directory:
                raise AuditError(f"non-directory path component: {component}")
            current = match
            entries = self._directory_children(current)
        raise AuditError(f"path not found: {path}")

    def read_file(self, path):
        entry = self._resolve(path)
        if entry.is_directory:
            raise AuditError(f"not a regular file: {path}")
        if entry.size == 0:
            return b""
        chain = self.cluster_chain(entry.first_cluster)
        if entry.size > len(chain) * self.cluster_bytes:
            raise AuditError("file size exceeds its cluster chain")
        return self._read_chain(chain, entry.size)

    def verify_tree(self, compute_hashes=True, strict_duplicates=False):
        used = {}
        files = []
        directories = []
        duplicate_names = []

        def claim(chain, owner):
            for cluster in chain:
                if cluster in used:
                    raise AuditError(
                        f"cross-linked cluster {cluster}: {used[cluster]} and {owner}")
                used[cluster] = owner

        def walk(entries, prefix, depth):
            if depth > 16:
                raise AuditError("directory depth exceeds limit")
            if len(files) + len(directories) > 100000:
                raise AuditError("directory entry count exceeds limit")
            for entry in entries:
                path = prefix + entry.name
                if entry.is_directory:
                    if entry.first_cluster < 2:
                        raise AuditError(f"directory has invalid cluster: {path}")
                    chain = self.cluster_chain(entry.first_cluster)
                    if not chain:
                        raise AuditError(f"directory has empty chain: {path}")
                    claim(chain, path + "/")
                    total = len(chain) * self.cluster_bytes
                    if total > self.max_directory_bytes:
                        raise AuditError(f"directory exceeds limit: {path}")
                    duplicates = []
                    children = self._parse_directory(
                        self._read_chain(chain, total), duplicates)
                    for item in duplicates:
                        duplicate_names.append({"directory": path, **item})
                    directories.append({
                        "path": path,
                        "first_cluster": entry.first_cluster,
                        "cluster_count": len(chain),
                        "entry_count": len(children),
                    })
                    walk(children, path + "/", depth + 1)
                else:
                    if entry.size == 0:
                        chain = (self.cluster_chain(entry.first_cluster)
                                 if entry.first_cluster else [])
                    else:
                        if entry.first_cluster < 2:
                            raise AuditError(f"file has no cluster chain: {path}")
                        chain = self.cluster_chain(entry.first_cluster)
                    if chain:
                        claim(chain, path)
                    if entry.size > len(chain) * self.cluster_bytes:
                        raise AuditError(f"file is truncated by its chain: {path}")
                    digest = None
                    if compute_hashes:
                        digest = hashlib.sha256()
                        remaining = entry.size
                        for cluster in chain:
                            if remaining == 0:
                                break
                            chunk = self._read_cluster(cluster)
                            take = min(remaining, len(chunk))
                            digest.update(chunk[:take])
                            remaining -= take
                        if remaining != 0:
                            raise AuditError(f"short file read: {path}")
                        digest = digest.hexdigest()
                    files.append({
                        "path": path,
                        "short_name": entry.short_name,
                        "size": entry.size,
                        "sha256": digest,
                        "first_cluster": entry.first_cluster,
                        "cluster_count": len(chain),
                        "allocated_bytes": len(chain) * self.cluster_bytes,
                    })

        if self.fat_type == 32:
            root_chain = self.cluster_chain(self.root_cluster)
            claim(root_chain, "/")
            total = len(root_chain) * self.cluster_bytes
            if total > self.max_directory_bytes:
                raise AuditError("FAT32 root directory exceeds limit")
            root_raw = self._read_chain(root_chain, total)
        else:
            root_raw = bytes(self.data[self.root_dir_offset:
                                      self.root_dir_offset + self.root_entry_count * 32])
        root_duplicates = []
        root_entries = self._parse_directory(root_raw, root_duplicates)
        for item in root_duplicates:
            duplicate_names.append({"directory": "/", **item})
        walk(root_entries, "", 0)
        if strict_duplicates and duplicate_names:
            first = duplicate_names[0]
            raise AuditError(
                f"duplicate filename in {first['directory']}: {first['name']}")
        max_cluster = max(used) if used else 0
        return {
            "files": files,
            "directories": directories,
            "duplicate_names": duplicate_names,
            "used_cluster_count": len(used),
            "max_used_cluster": max_cluster,
            "last_used_cluster_end": (
                self.data_offset + (max_cluster - 1) * self.cluster_bytes
                if max_cluster >= 2 else 0
            ),
        }

def _decode_gpt_header(block):
    if len(block) < 92 or bytes(block[:8]) != b"EFI PART":
        raise AuditError("GPT header signature is missing")
    (revision, header_size, stored_crc, reserved, my_lba, alternate_lba,
     first_usable, last_usable, disk_guid, entries_lba, entry_count,
     entry_size, entries_crc) = struct.unpack_from("<IIIIQQQQ16sQIII", block, 8)
    if revision == 0 or header_size < 92 or header_size > len(block):
        raise AuditError("GPT header size/revision is invalid")
    copy = bytearray(block[:header_size])
    copy[16:20] = b"\0\0\0\0"
    if _crc32(copy) != stored_crc:
        raise AuditError("GPT header CRC does not match")
    if my_lba < 1 or alternate_lba < 1 or my_lba == alternate_lba:
        raise AuditError("GPT header LBA relationship is invalid")
    if first_usable < 2 or first_usable > last_usable or last_usable >= max(my_lba, alternate_lba):
        raise AuditError("GPT usable range is invalid")
    if entry_count == 0 or entry_count > 4096 or entry_size < 128 or entry_size % 8:
        raise AuditError("GPT partition entry geometry is invalid")
    return {
        "revision": revision,
        "header_size": header_size,
        "header_crc": stored_crc,
        "my_lba": my_lba,
        "alternate_lba": alternate_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "disk_guid": _guid(disk_guid),
        "entries_lba": entries_lba,
        "entry_count": entry_count,
        "entry_size": entry_size,
        "entries_crc": entries_crc,
    }


def decode_gpt_header(block):
    """Public, read-only validation of one GPT header block."""
    return _decode_gpt_header(block)


def _parse_gpt_entries(entries_bytes, header):
    entry_size = header["entry_size"]
    count = header["entry_count"]
    if len(entries_bytes) < count * entry_size:
        raise AuditError("GPT entry table is shorter than declared")
    if _crc32(entries_bytes[:count * entry_size]) != header["entries_crc"]:
        raise AuditError("GPT partition entry CRC does not match")
    entries = []
    seen_guid = set()
    seen_name = set()
    for index in range(count):
        raw = entries_bytes[index * entry_size:(index + 1) * entry_size]
        type_raw = raw[:16]
        if type_raw == bytes(16):
            # UEFI defines an entry as unused when PartitionTypeGUID is zero.
            # Some vendor GPTs leave stale bytes in the remaining fields of an
            # unused slot; ignore those bytes, but audit_gpt still requires the
            # primary and backup entry tables to be byte-identical.
            continue
        unique_raw = raw[16:32]
        if unique_raw == bytes(16):
            raise AuditError("GPT entry has an empty unique GUID")
        type_guid = _guid(type_raw)
        unique_guid = _guid(unique_raw)
        first_lba, last_lba, attributes = struct.unpack_from("<QQQ", raw, 32)
        name_bytes = raw[56:128]
        try:
            name = name_bytes.decode("utf-16le").split("\0", 1)[0]
        except UnicodeDecodeError as error:
            raise AuditError("GPT partition name is not UTF-16LE") from error
        if not name:
            raise AuditError("GPT partition has an empty name")
        if first_lba > last_lba:
            raise AuditError("GPT partition first LBA exceeds last LBA")
        if first_lba < header["first_usable_lba"] or last_lba > header["last_usable_lba"]:
            raise AuditError("GPT partition lies outside the usable range")
        if unique_guid in seen_guid:
            raise AuditError("GPT unique partition GUID is duplicated")
        if name.casefold() in seen_name:
            raise AuditError("GPT partition name is duplicated")
        seen_guid.add(unique_guid)
        seen_name.add(name.casefold())
        entries.append(GptEntry(index + 1, type_guid, unique_guid,
                                first_lba, last_lba, attributes, name))
    ordered = sorted(entries, key=lambda e: (e.first_lba, e.last_lba))
    for left, right in zip(ordered, ordered[1:]):
        if left.last_lba >= right.first_lba:
            raise AuditError("GPT partitions overlap")
    return entries


def _parse_gpt_region(data, region_first_lba, header_lba, block_size):
    if len(data) % block_size:
        raise AuditError("GPT capture is not block aligned")
    blocks = len(data) // block_size
    if header_lba < region_first_lba or header_lba >= region_first_lba + blocks:
        raise AuditError("GPT header LBA is outside the capture")
    local = header_lba - region_first_lba
    header = _decode_gpt_header(data[local * block_size:(local + 1) * block_size])
    if header["my_lba"] != header_lba:
        raise AuditError("GPT header my_lba does not match its position")
    if header["entries_lba"] < region_first_lba:
        raise AuditError("GPT entry table starts before the capture")
    entry_offset = (header["entries_lba"] - region_first_lba) * block_size
    entry_bytes = header["entry_count"] * header["entry_size"]
    if entry_offset + entry_bytes > len(data):
        raise AuditError("GPT entry table is not fully present")
    entries = _parse_gpt_entries(
        bytes(data[entry_offset:entry_offset + entry_bytes]), header)
    return header, entries, bytes(data[entry_offset:entry_offset + entry_bytes])


def audit_gpt(primary, backup_tail=None, *, block_size=4096,
              expected_disk_blocks=None):
    if block_size not in (512, 1024, 2048, 4096):
        raise AuditError("unsupported GPT block size")
    if len(primary) < 2 * block_size:
        raise AuditError("primary GPT capture is too short")
    if bytes(primary[510:512]) != b"\x55\xaa":
        raise AuditError("protective MBR signature is missing")
    primary_header, primary_entries, primary_raw = _parse_gpt_region(
        primary, 0, 1, block_size)
    disk_blocks = primary_header["alternate_lba"] + 1
    if expected_disk_blocks is not None and disk_blocks != expected_disk_blocks:
        raise AuditError("GPT disk block count differs from expected geometry")
    mbr_type = primary[446 + 4]
    mbr_start = _u32(primary, 446 + 8, "protective MBR start LBA")
    mbr_size = _u32(primary, 446 + 12, "protective MBR size")
    if mbr_type != 0xEE or mbr_start != 1:
        raise AuditError("protective MBR is not GPT 0xEE at LBA 1")
    expected_mbr_size = min(disk_blocks - 1, 0xFFFFFFFF)
    if mbr_size not in (0xFFFFFFFF, expected_mbr_size):
        raise AuditError("protective MBR size disagrees with GPT geometry")

    backup_header = None
    backup_raw = None
    if backup_tail is not None:
        if len(backup_tail) % block_size or len(backup_tail) < 2 * block_size:
            raise AuditError("backup GPT capture is not block aligned or too short")
        tail_blocks = len(backup_tail) // block_size
        probe = _decode_gpt_header(
            backup_tail[(tail_blocks - 1) * block_size:tail_blocks * block_size])
        backup_first = probe["my_lba"] - (tail_blocks - 1)
        backup_header, backup_entries, backup_raw = _parse_gpt_region(
            backup_tail, backup_first, probe["my_lba"], block_size)
        if backup_header["my_lba"] != primary_header["alternate_lba"]:
            raise AuditError("backup GPT header is not at the primary alternate LBA")
        if backup_header["alternate_lba"] != 1:
            raise AuditError("backup GPT alternate LBA is not 1")
        if backup_header["disk_guid"] != primary_header["disk_guid"]:
            raise AuditError("backup GPT disk GUID differs from primary")
        for key in ("first_usable_lba", "last_usable_lba", "entry_count", "entry_size"):
            if backup_header[key] != primary_header[key]:
                raise AuditError(f"backup GPT {key} differs from primary")
        if backup_header["entries_crc"] != primary_header["entries_crc"]:
            raise AuditError("backup GPT entry CRC differs from primary")
        if backup_raw != primary_raw:
            raise AuditError("backup GPT entries differ from primary")

    return {
        "block_size": block_size,
        "disk_blocks": disk_blocks,
        "disk_bytes": disk_blocks * block_size,
        "primary": {
            "header": primary_header,
            "partition_count": len(primary_entries),
            "partitions": [{
                "index": e.index,
                "name": e.name,
                "type_guid": e.type_guid,
                "unique_guid": e.unique_guid,
                "first_lba": e.first_lba,
                "last_lba": e.last_lba,
                "blocks": e.last_lba - e.first_lba + 1,
                "attributes": e.attributes,
            } for e in primary_entries],
        },
        "backup_checked": backup_header is not None,
        "backup_matches": backup_header is not None,
        "has_modem_partition": any(e.name.casefold() == "modem"
                                   for e in primary_entries),
    }


def audit_nonhlos(data, *, expected_mdt_sha256=None, expected_modem_build=None,
                  expected_image_bytes=None, source_name=None):
    data = bytes(data)
    if expected_image_bytes is not None and len(data) != expected_image_bytes:
        raise AuditError("NON-HLOS image length differs from expected value")
    volume = FatVolume(data)
    tree = volume.verify_tree(compute_hashes=True)
    by_path = defaultdict(list)
    for item in tree["files"]:
        by_path[item["path"]].append(item)
    required = ("IMAGE/MODEM.MDT", "IMAGE/MODEM.B00", "IMAGE/MODEM.B01",
                "IMAGE/MBA.MBN", "IMAGE/WLANMDSP.MBN", "VERINFO/VER_INFO.TXT")
    missing = [name for name in required if len(by_path[name]) == 0]
    ambiguous = [name for name in required if len(by_path[name]) != 1]
    if missing:
        raise AuditError(f"required NON-HLOS files missing: {missing}")
    if ambiguous:
        raise AuditError(f"required NON-HLOS files are ambiguous: {ambiguous}")
    file_map = {name: items[0] for name, items in by_path.items()
                if len(items) == 1}
    mdt = volume.read_file("IMAGE/MODEM.MDT")
    b00 = volume.read_file("IMAGE/MODEM.B00")
    b01 = volume.read_file("IMAGE/MODEM.B01")
    if b00 + b01 != mdt:
        raise AuditError("MODEM.MDT is not equal to MODEM.B00 + MODEM.B01")
    if expected_mdt_sha256 and file_map["IMAGE/MODEM.MDT"]["sha256"] != expected_mdt_sha256.lower():
        raise AuditError("MODEM.MDT SHA-256 differs from expected build")
    try:
        version_json = json.loads(volume.read_file("VERINFO/VER_INFO.TXT").decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuditError("VERINFO/VER_INFO.TXT is not valid JSON") from error
    build_ids = version_json.get("Image_Build_IDs", {})
    modem_build = build_ids.get("modem")
    if expected_modem_build and modem_build != expected_modem_build:
        raise AuditError("modem build ID in VERINFO differs from expected version")
    bxx = sorted(path for path in file_map
                 if re.fullmatch(r"IMAGE/MODEM\.B\d\d", path))
    segment = load_segments(mdt, split=True)
    required_bxx = {"IMAGE/MODEM.B00", "IMAGE/MODEM.B01"}
    for item in segment:
        if item["filesz"]:
            required_bxx.add("IMAGE/MODEM.B%02d" % item["index"])
    if set(bxx) != required_bxx:
        missing = sorted(required_bxx - set(bxx))
        extra = sorted(set(bxx) - required_bxx)
        raise AuditError(f"MODEM.Bxx file set mismatch: missing={missing} extra={extra}")
    for item in segment:
        if item["filesz"]:
            path = "IMAGE/MODEM.B%02d" % item["index"]
            if file_map[path]["size"] != item["filesz"]:
                raise AuditError(f"MODEM.Bxx size mismatch: {path}")
    image_files = [item for item in tree["files"] if item["path"].startswith("IMAGE/")]
    return {
        "schema": 1,
        "kind": "cheeseburger-nonhlos-fat",
        "source_name": source_name,
        "image_bytes": len(data),
        "image_sha256": hashlib.sha256(data).hexdigest(),
        "fat": {
            **volume.metadata(),
            "used_cluster_count": tree["used_cluster_count"],
            "max_used_cluster": tree["max_used_cluster"],
            "last_used_cluster_end": tree["last_used_cluster_end"],
            "all_reachable_bytes_within_source": True,
        },
        "tree": {
            "file_count": len(tree["files"]),
            "directory_count": len(tree["directories"]),
            "image_file_count": len(image_files),
            "image_file_bytes": sum(item["size"] for item in image_files),
            "modem_bxx_file_count": len(bxx),
            "modem_bxx_bytes": sum(file_map[p]["size"] for p in bxx),
            "duplicate_name_count": len(tree["duplicate_names"]),
            "duplicate_names": tree["duplicate_names"],
            "directories": tree["directories"],
        },
        "version": {
            "modem": modem_build,
            "metabuild": version_json.get("Metabuild_Info", {}).get("Meta_Build_ID"),
            "timestamp": version_json.get("Metabuild_Info", {}).get("Time_Stamp"),
            "version": version_json.get("Version"),
            "build_ids": build_ids,
        },
        "targets": {
            name: {
                "size": file_map["IMAGE/" + name]["size"],
                "sha256": file_map["IMAGE/" + name]["sha256"],
                "first_cluster": file_map["IMAGE/" + name]["first_cluster"],
                "cluster_count": file_map["IMAGE/" + name]["cluster_count"],
            }
            for name in ("MODEM.MDT", "MBA.MBN", "WLANMDSP.MBN")
        },
        "files": tree["files"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    gpt = sub.add_parser("gpt", help="audit a captured GPT head/backup tail")
    gpt.add_argument("--primary", required=True, type=Path)
    gpt.add_argument("--backup-tail", type=Path)
    gpt.add_argument("--block-size", type=int, default=4096)
    gpt.add_argument("--expected-disk-blocks", type=int)
    gpt.add_argument("--output", type=Path)

    fat = sub.add_parser("fat", help="audit a standalone NON-HLOS FAT image")
    fat.add_argument("--image", required=True, type=Path)
    fat.add_argument("--expected-image-bytes", type=int)
    fat.add_argument("--expected-mdt-sha256")
    fat.add_argument("--expected-modem-build")
    fat.add_argument("--output", type=Path)

    args = parser.parse_args()
    if args.command == "gpt":
        report = audit_gpt(
            Path(args.primary).read_bytes(),
            Path(args.backup_tail).read_bytes() if args.backup_tail else None,
            block_size=args.block_size,
            expected_disk_blocks=args.expected_disk_blocks,
        )
        summary = report
    else:
        report = audit_nonhlos(
            Path(args.image).read_bytes(),
            expected_mdt_sha256=args.expected_mdt_sha256,
            expected_modem_build=args.expected_modem_build,
            expected_image_bytes=args.expected_image_bytes,
            source_name=args.image.name,
        )
        summary = {key: value for key, value in report.items() if key != "files"}

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"PASS: {args.command} audit wrote {args.output}")
        print(json.dumps(summary, indent=2))
    else:
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()