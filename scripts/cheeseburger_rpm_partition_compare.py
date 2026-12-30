#!/usr/bin/env python3
"""Compare locally supplied RPM/RPMBAK backups against package candidates.

This tool is strictly read-only/offline.  It accepts arbitrary local files and
never opens an Android/fastboot device.  It reports exact payload, 4 KiB-padded
and whole-file/partition hashes separately; equality to a package candidate
does not prove which image is running or that RPM cleanup/handoff succeeded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

SECTOR_BYTES = 4096
DEFAULT_EXPECTED_PARTITION_BYTES = 524288
METADATA_KEYS = (
    "OEM_IMAGE_UUID_STRING",
    "QC_IMAGE_VERSION_STRING",
    "IMAGE_VARIANT_STRING",
    "OEM_IMAGE_VERSION_STRING",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pad_to_4k(data: bytes) -> bytes:
    return data + b"\x00" * ((-len(data)) % SECTOR_BYTES)


def _elf_relative_address(raw: bytes, file_offset: int) -> int | None:
    if len(raw) < 52 or raw[:4] != b"\x7fELF" or raw[4] != 1 or raw[5] != 1:
        return None
    try:
        import struct
        phoff = struct.unpack_from("<I", raw, 28)[0]
        phentsize = struct.unpack_from("<H", raw, 42)[0]
        phnum = struct.unpack_from("<H", raw, 44)[0]
        if phentsize != 32:
            return None
        segments = []
        for index in range(phnum):
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _flags, _align =                 struct.unpack_from("<8I", raw, phoff + index * phentsize)
            if p_type == 1:
                segments.append((p_offset, p_filesz, p_vaddr))
        if not segments or file_offset < segments[0][0]:
            return None
        base = min(vaddr for _, _, vaddr in segments)
        for p_offset, p_filesz, p_vaddr in segments:
            if p_offset <= file_offset < p_offset + p_filesz:
                return p_vaddr - base + file_offset - p_offset
    except (ValueError, OverflowError, struct.error):
        return None
    return None


def extract_metadata(raw: bytes) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for key in METADATA_KEYS:
        marker = key.encode("ascii") + b"="
        file_offset = raw.find(marker)
        if file_offset < 0:
            result[key] = {"present": False, "file_offset": None,
                           "relative_address": None, "offset": None, "value": None}
            continue
        end = raw.find(b"\x00", file_offset)
        if end < 0:
            relative = _elf_relative_address(raw, file_offset)
            result[key] = {"present": False, "file_offset": file_offset,
                           "relative_address": relative,
                           "offset": relative if relative is not None else file_offset,
                           "value": None, "error": "unterminated"}
            continue
        text = raw[file_offset:end].decode("ascii", "replace")
        relative = _elf_relative_address(raw, file_offset)
        result[key] = {
            "present": True,
            "file_offset": file_offset,
            "relative_address": relative,
            "offset": relative if relative is not None else file_offset,
            "raw": text,
            "value": text.split("=", 1)[1],
        }
    return result


def _first_mismatch(candidate: bytes, backup: bytes) -> int | None:
    common = min(len(candidate), len(backup))
    for index in range(common):
        if candidate[index] != backup[index]:
            return index
    if len(backup) > len(candidate):
        for index in range(len(candidate), len(backup)):
            if backup[index] != 0:
                return index
    return None


def compare_backup_to_candidate(candidate: bytes, backup: bytes,
                                expected_partition_bytes: int | None) -> dict[str, Any]:
    padded = pad_to_4k(candidate)
    payload_len = len(candidate)
    padded_len = len(padded)
    payload_prefix = backup[:payload_len] if len(backup) >= payload_len else None
    padded_prefix = backup[:padded_len] if len(backup) >= padded_len else None
    payload_match = payload_prefix is not None and payload_prefix == candidate
    padded_prefix_match = padded_prefix is not None and padded_prefix == padded
    trailing = backup[padded_len:] if len(backup) > padded_len else b""
    trailing_all_zero = bool(backup) and not any(trailing) if trailing else True
    expected_length_match = (
        expected_partition_bytes is None or len(backup) == expected_partition_bytes
    )
    # A whole-partition match is valid only when the caller's expected partition
    # size was supplied and the supplied file has exactly that length. Short or
    # overlong zero-padded files are still useful prefixes, but never a complete
    # partition match.
    full_zero_padded_match = (
        expected_length_match and len(backup) >= padded_len and
        padded_prefix_match and trailing_all_zero
    )
    if len(backup) < payload_len:
        length_relation = "shorter_than_payload"
    elif len(backup) == payload_len:
        length_relation = "exact_payload_length"
    elif len(backup) < padded_len:
        length_relation = "between_payload_and_4k_padding"
    elif len(backup) == padded_len:
        length_relation = "exact_4k_padded_length"
    else:
        length_relation = "longer_than_4k_padded"

    mismatch = _first_mismatch(candidate + b"\x00" * max(0, len(backup) - len(candidate)), backup)
    if payload_match and not padded_prefix_match and len(backup) >= padded_len:
        mismatch = _first_mismatch(padded, backup)
    if not payload_match:
        mismatch = _first_mismatch(candidate, backup)

    if len(backup) < payload_len and backup == candidate[:len(backup)]:
        status = "truncated_before_payload_end"
    elif payload_match and full_zero_padded_match:
        status = "payload_and_zero_padded_partition_match"
    elif payload_match and padded_prefix_match and not expected_length_match:
        status = "payload_and_4k_prefix_match_length_mismatch"
    elif payload_match and padded_prefix_match:
        status = "payload_and_4k_prefix_match_tail_differs"
    elif payload_match:
        status = "payload_match_only"
    else:
        status = "payload_mismatch"

    return {
        "partition_bytes": len(backup),
        "expected_partition_bytes": expected_partition_bytes,
        "expected_partition_bytes_match": expected_length_match,
        "partition_full_sha256": sha256_bytes(backup),
        "partition_payload_prefix_sha256": sha256_bytes(payload_prefix) if payload_prefix is not None else None,
        "partition_4k_padded_prefix_sha256": sha256_bytes(padded_prefix) if padded_prefix is not None else None,
        "payload_exact_match": payload_match,
        "padded_4k_prefix_match": padded_prefix_match,
        "zero_padded_full_partition_match": full_zero_padded_match,
        "trailing_bytes_after_4k_padding": max(0, len(backup) - padded_len),
        "trailing_bytes_all_zero": trailing_all_zero,
        "length_relation": length_relation,
        "truncated_before_payload_end": len(backup) < payload_len,
        "truncated_before_4k_padding_end": len(backup) < padded_len,
        "first_mismatch_offset": mismatch,
        "status": status,
    }

def analyze(candidates: dict[str, bytes], rpm_backup: bytes | None,
            rpmbak_backup: bytes | None = None,
            expected_partition_bytes: int | None = DEFAULT_EXPECTED_PARTITION_BYTES) -> dict[str, Any]:
    """Compare local candidate payloads with optional authorized backups.

    With no authorized backup, content identity is left explicitly unknown.
    A candidate-only report is still useful for metadata/hash inspection but
    does not select the live or installed RPM.
    """
    candidate_reports: dict[str, Any] = {}
    for key, raw in candidates.items():
        padded = pad_to_4k(raw)
        candidate_reports[key] = {
            "bytes": len(raw),
            "sha256": sha256_bytes(raw),
            "padded_4k_bytes": len(padded),
            "sha256_4k_padded": sha256_bytes(padded),
            "metadata": extract_metadata(raw),
        }

    partitions: dict[str, Any] = {}
    raw_partitions: dict[str, bytes] = {}
    if rpm_backup is not None:
        raw_partitions["rpm"] = rpm_backup
    if rpmbak_backup is not None:
        raw_partitions["rpmbak"] = rpmbak_backup
    for partition_name, backup in raw_partitions.items():
        comparisons = {
            key: compare_backup_to_candidate(raw, backup, expected_partition_bytes)
            for key, raw in candidates.items()
        }
        payload_matches = [key for key, value in comparisons.items() if value["payload_exact_match"]]
        prefix_matches = [key for key, value in comparisons.items() if value["padded_4k_prefix_match"]]
        zero_padded_matches = [key for key, value in comparisons.items()
                               if value["zero_padded_full_partition_match"]]
        partitions[partition_name] = {
            "bytes": len(backup),
            "sha256_full": sha256_bytes(backup),
            "comparisons": comparisons,
            "payload_matches": payload_matches,
            "padded_4k_prefix_matches": prefix_matches,
            "zero_padded_full_partition_matches": zero_padded_matches,
            "identity_scope": "offline_backup_only",
        }

    cross: dict[str, Any] = {"available": False}
    if rpm_backup is not None and rpmbak_backup is not None:
        first_diff = _first_mismatch(rpm_backup, rpmbak_backup)
        cross = {
            "available": True,
            "same_length": len(rpm_backup) == len(rpmbak_backup),
            "same_bytes": rpm_backup == rpmbak_backup,
            "same_full_sha256": sha256_bytes(rpm_backup) == sha256_bytes(rpmbak_backup),
            "first_difference_or_trailing_nonzero_offset": first_diff,
            "same_candidate_match_sets": (
                set(partitions["rpm"]["payload_matches"]) ==
                set(partitions["rpmbak"]["payload_matches"])
            ),
            "both_bad_or_unknown": (
                not partitions["rpm"]["payload_matches"] and
                not partitions["rpmbak"]["payload_matches"]
            ),
            "same_single_candidate_payload_match": (
                len(partitions["rpm"]["payload_matches"]) == 1 and
                partitions["rpm"]["payload_matches"] ==
                partitions["rpmbak"]["payload_matches"]
            ),
        }

    if not raw_partitions:
        content_status = "unknown_no_authorized_backup"
    else:
        match_sets = [set(value["payload_matches"]) for value in partitions.values()]
        union = sorted(set().union(*match_sets))
        if not union:
            content_status = "no_candidate_payload_match"
        elif len(union) == 1 and all(matches == set(union) for matches in match_sets):
            content_status = "single_candidate_payload_match"
        else:
            content_status = "mixed_or_inconsistent_candidate_payload_match"

    if not raw_partitions:
        primary_backup_relation = "unknown_no_authorized_backup"
    elif rpm_backup is None:
        primary_backup_relation = "primary_not_supplied"
    elif rpmbak_backup is None:
        primary_backup_relation = "backup_not_supplied"
    else:
        rpm_matches = set(partitions["rpm"]["payload_matches"])
        bak_matches = set(partitions["rpmbak"]["payload_matches"])
        both_same_candidate = len(rpm_matches) == 1 and rpm_matches == bak_matches
        if cross["same_bytes"] and both_same_candidate:
            primary_backup_relation = "primary_backup_identical"
        elif both_same_candidate and not cross["same_length"]:
            primary_backup_relation = "same_candidate_payload_but_length_differs"
        elif both_same_candidate and not cross["same_bytes"]:
            primary_backup_relation = "same_candidate_payload_but_tail_or_full_bytes_differ"
        else:
            primary_backup_relation = "primary_backup_mismatch_or_truncated"

    return {
        "schema": 2,
        "kind": "cheeseburger-rpm-partition-compare",
        "scope": "offline read-only comparison of supplied local files; no device access",
        "hash_scopes": {
            "package_payload": "exact candidate file bytes",
            "package_4k_padded": "candidate plus zero bytes to next 4096-byte boundary",
            "partition_payload_prefix": "first candidate-payload bytes of partition dump",
            "partition_4k_padded_prefix": "first 4K-padded candidate length bytes of partition dump",
            "partition_whole": "entire supplied partition dump",
        },
        "candidates": candidate_reports,
        "partitions": partitions,
        "primary_backup_relation": primary_backup_relation,
        "primary_backup": cross,
        "content_status": content_status,
        "runtime_identity": {
            "current_running_rpm": "unknown",
            "same_boot_readback_proven": False,
            "same_boot_handoff_or_exclusivity_proven": False,
            "why": "even a matching authorized backup proves only supplied bytes; it does not identify the currently mapped RPM or prove cleanup/handoff success",
        },
        "notes": [
            "Metadata values are reported for context only and are never used to declare a byte match.",
            "Without an authorized backup, content_status remains unknown_no_authorized_backup.",
            "A whole-partition match requires the supplied partition length to equal expected_partition_bytes.",
            "A primary/backup match proves only that both supplied backups contain the same compared bytes.",
            "Do not infer AP FIFO ownership, predecessor exit, or RPM cleanup success from this comparison.",
        ],
    }

def _parse_candidate_argument(value: str) -> tuple[str, Path]:
    if "=" in value:
        key, path = value.split("=", 1)
        if not key:
            raise argparse.ArgumentTypeError("candidate key must be nonempty")
        return key, Path(path)
    path = Path(value)
    return path.stem, path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", action="append", required=True,
                        help="LABEL=PATH; may be repeated")
    parser.add_argument("--rpm", type=Path, help="local rpm partition/payload backup (optional)")
    parser.add_argument("--rpmbak", type=Path, help="optional local rpmbak backup")
    parser.add_argument("--expected-partition-bytes", type=int, default=DEFAULT_EXPECTED_PARTITION_BYTES)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    candidates = {}
    for value in args.candidate:
        key, path = _parse_candidate_argument(value)
        if key in candidates:
            parser.error(f"duplicate candidate key: {key}")
        candidates[key] = path.read_bytes()
    report = analyze(
        candidates,
        args.rpm.read_bytes() if args.rpm else None,
        args.rpmbak.read_bytes() if args.rpmbak else None,
        expected_partition_bytes=args.expected_partition_bytes,
    )
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        print(text, end="")
    print("content_status:", report["content_status"])
    print("primary_backup_relation:", report["primary_backup_relation"])
    print("runtime_identity:", report["runtime_identity"]["current_running_rpm"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

