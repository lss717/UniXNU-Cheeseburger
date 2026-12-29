#!/usr/bin/env python3
"""Validate same-version Cheeseburger MSS authentication firmware pairs.

The 201203 profile is the original AL input.  The 200908 profile comes from
the audited OEM `cheeseburger_23_O.01_200908_repack.zip` OPS image and is the
only profile accepted by the new w1=35 AL-equivalent diagnostic.  This tool
validates hashes, B00+B01 reconstruction, ELF program headers and all 28
loadable segment boundaries without modifying or copying firmware into Git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

PROFILES = {
    "201203": {
        "name": "201203",
        "tag": 201203,
        "mba_size": 230056,
        "mba_sha256": "1ed9ea23ed10195763ce5547686d62d3619424e37906785741416ef07ef0e66e",
        "mdt_size": 8412,
        "mdt_sha256": "f1c05dbcbf988d447de30ad7dcb620f029bf13c00940cf8908ae87019500aae1",
        "b00_size": 1012,
        "b00_sha256": "e5165000300613d75355ae151f6e0a1ffbe277e62413a1a28a950adfce58ec4c",
        "b01_size": 7400,
        "b01_sha256": "666275778f9742424d4aaaf29e700de4d4739c4197c166a1546e59547a8a4f52",
        "phdr_count": 30,
        "loadable_count": 28,
        "file_segment_count": 25,
        "zero_only_indices": [15, 19, 29],
        "relocatable_count": 28,
        "entry": 0x8D000000,
        "span_start": 0x8D000000,
        "span_end": 0x94000000,
        "align": 0x00100000,
        "sum_filesz": 56674085,
        "sum_memsz": 116479473,
        "sum_zero_fill": 59805388,
        "gap_total": 961039,
        "bxx_file_count": 27,
        "bxx_total_bytes": 56682497,
        "b14_filesz": 1196,
        "b14_memsz": 1196,
        "b17_filesz": 15683577,
        "b17_memsz": 31150080,
    },
    "200908": {
        "name": "200908",
        "tag": 200908,
        "mba_size": 230056,
        "mba_sha256": "1aeb6aad7e5f08d48ce5d5fcef8efd86693a8ef9f718bc68f28b81c006325309",
        "mdt_size": 8412,
        "mdt_sha256": "1f1161b535c3697f87637b21f5b4f6d5f161607909dad357d752eea18cc8ac68",
        "b00_size": 1012,
        "b00_sha256": "1cf9df57e7b0e107b4dcc14c66ba7652ff51a9fa67ffe2c1e615c9ae19e06917",
        "b01_size": 7400,
        "b01_sha256": "7308df54fdcc8d609e6170056f4d0f9823132bd1927e0a53a71704bd35193b83",
        "phdr_count": 30,
        "loadable_count": 28,
        "file_segment_count": 25,
        "zero_only_indices": [15, 19, 29],
        "relocatable_count": 28,
        "entry": 0x8D000000,
        "span_start": 0x8D000000,
        "span_end": 0x94000000,
        "align": 0x00100000,
        "sum_filesz": 56674141,
        "sum_memsz": 116483561,
        "sum_zero_fill": 59809420,
        "gap_total": 956951,
        "bxx_file_count": 27,
        "bxx_total_bytes": 56682553,
        "b14_filesz": 1188,
        "b14_memsz": 1188,
        "b17_filesz": 15683641,
        "b17_memsz": 31154176,
    },
}


class ProfileError(ValueError):
    """A firmware pair is mixed, unknown or structurally invalid."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _matches(kind: str, digest: str) -> list[str]:
    return sorted(name for name, profile in PROFILES.items()
                  if profile[f"{kind}_sha256"] == digest)


def identify_bundle(mba_sha256: str, mdt_sha256: str,
                    b00_sha256: str | None = None,
                    b01_sha256: str | None = None) -> str:
    """Classify complete digests and reject every mixed-version combination."""
    digests = {"mba": mba_sha256, "mdt": mdt_sha256}
    if b00_sha256 is not None or b01_sha256 is not None:
        if b00_sha256 is None or b01_sha256 is None:
            raise ProfileError("partial-split", "B00 and B01 must be supplied together")
        digests["b00"] = b00_sha256
        digests["b01"] = b01_sha256
    identified = {}
    for kind, digest in digests.items():
        matches = _matches(kind, digest)
        if len(matches) != 1:
            raise ProfileError("unknown-profile",
                               f"{kind} SHA-256 is not in the audited profile table: {digest}")
        identified[kind] = matches[0]
    versions = set(identified.values())
    if len(versions) != 1:
        detail = ", ".join(f"{kind}={version}" for kind, version in identified.items())
        raise ProfileError("mixed-version", f"mixed firmware versions rejected: {detail}")
    return next(iter(versions))


def _expect_file(kind: str, data: bytes, profile: dict) -> dict:
    size_key = f"{kind}_size"
    sha_key = f"{kind}_sha256"
    digest = sha256_hex(data)
    if len(data) != profile[size_key] or digest != profile[sha_key]:
        raise ProfileError(f"{kind}-mismatch",
                           f"{kind.upper()} mismatch: size={len(data)} sha256={digest}")
    return {"size": len(data), "sha256": digest}


def validate_mdt_layout(mdt: bytes, profile: dict) -> dict:
    """Validate ELF32 headers, 28 loadable segments and the full 112 MiB span."""
    if len(mdt) != profile["mdt_size"]:
        raise ProfileError("mdt-size", f"MODEM.MDT size {len(mdt)} != {profile['mdt_size']}")
    if len(mdt) < 52 or mdt[:7] != b"\x7fELF\x01\x01\x01":
        raise ProfileError("mdt-elf", "MODEM.MDT is not little-endian ELF32")
    e_type, machine, version, entry, phoff, _shoff, _flags, ehsize, phentsize, phnum = \
        struct.unpack_from("<HHIIIIIHHH", mdt, 16)
    if (e_type, machine, version, entry, phoff, ehsize, phentsize, phnum) != (
            2, 164, 1, profile["entry"], 52, 52, 32, profile["phdr_count"]):
        raise ProfileError("mdt-elf", "MODEM.MDT ELF header does not match the audited profile")
    if phoff + phnum * phentsize > len(mdt):
        raise ProfileError("mdt-phdr-table", "MODEM.MDT program-header table is truncated")

    loadable = []
    zero_indices = []
    file_segments = 0
    relocatable = 0
    sum_filesz = 0
    sum_memsz = 0
    gap_total = 0
    previous_end = None
    for index in range(phnum):
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<8I", mdt, phoff + index * phentsize)
        if index == 0:
            if (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align) != (
                    0, 0, 0, 0, 1012, 0, 0x07000000, 0):
                raise ProfileError("mdt-metadata", "PH0 metadata header differs from the audited profile")
            continue
        if index == 1:
            if (p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align) != (
                    0, 0x1000, 0x94000000, 0x94000000, 7400, 8192, 0x02200000, 0x1000):
                raise ProfileError("mdt-metadata", "PH1 metadata header differs from the audited profile")
            continue
        is_loadable = (p_type == 1 and (p_flags & 0x07000000) != 0x02000000 and
                       p_memsz != 0)
        if not is_loadable:
            continue
        if p_filesz > p_memsz:
            raise ProfileError("mdt-segment", f"filesz > memsz at PH{index}")
        if index != 2 + len(loadable):
            raise ProfileError("mdt-segment", "loadable segments are not PH2..PH29")
        if (p_flags & 0x08000000) == 0:
            raise ProfileError("mdt-segment", f"PH{index} is not relocatable")
        end = p_paddr + p_memsz
        if (end < p_paddr or p_paddr < profile["span_start"] or
                end > profile["span_end"]):
            raise ProfileError("mdt-boundary", f"PH{index} lies outside the audited modem span")
        if previous_end is None:
            if p_paddr != profile["span_start"]:
                raise ProfileError("mdt-boundary", "first loadable segment does not start at 0x8d000000")
        else:
            if p_paddr < previous_end:
                raise ProfileError("mdt-overlap", f"PH{index} overlaps the preceding segment")
            gap_total += p_paddr - previous_end
        if index == 2 and p_align != profile["align"]:
            raise ProfileError("mdt-alignment", "entry segment alignment changed")
        if index == 14 and (p_filesz, p_memsz) != (profile["b14_filesz"], profile["b14_memsz"]):
            raise ProfileError("mdt-b14", "PH14 size differs from the selected profile")
        if index == 17 and (p_filesz, p_memsz) != (profile["b17_filesz"], profile["b17_memsz"]):
            raise ProfileError("mdt-b17", "PH17 size differs from the selected profile")
        if p_filesz == 0:
            zero_indices.append(index)
        else:
            file_segments += 1
        relocatable += 1
        sum_filesz += p_filesz
        sum_memsz += p_memsz
        previous_end = end
        loadable.append({
            "index": index, "paddr": p_paddr, "filesz": p_filesz,
            "memsz": p_memsz, "flags": p_flags, "align": p_align,
        })

    if len(loadable) != profile["loadable_count"]:
        raise ProfileError("mdt-loadable", f"loadable count {len(loadable)} != {profile['loadable_count']}")
    if file_segments != profile["file_segment_count"]:
        raise ProfileError("mdt-files", f"file segment count {file_segments} != {profile['file_segment_count']}")
    if zero_indices != profile["zero_only_indices"]:
        raise ProfileError("mdt-zero-indices", f"zero-only indices {zero_indices} != {profile['zero_only_indices']}")
    if relocatable != profile["relocatable_count"]:
        raise ProfileError("mdt-reloc", f"relocatable count {relocatable} != {profile['relocatable_count']}")
    if previous_end != profile["span_end"]:
        raise ProfileError("mdt-boundary", "last loadable segment does not end at 0x94000000")
    if sum_filesz != profile["sum_filesz"] or sum_memsz != profile["sum_memsz"]:
        raise ProfileError("mdt-summary", "MODEM.MDT filesz/memsz totals differ from the selected profile")
    if sum_memsz - sum_filesz != profile["sum_zero_fill"] or gap_total != profile["gap_total"]:
        raise ProfileError("mdt-summary", "MODEM.MDT zero-fill/gap totals differ from the selected profile")
    if sum_filesz + (sum_memsz - sum_filesz) + gap_total != profile["span_end"] - profile["span_start"]:
        raise ProfileError("mdt-summary", "MODEM.MDT span total does not match the audited 112 MiB region")
    return {
        "elf_type": e_type,
        "machine": machine,
        "entry": entry,
        "phoff": phoff,
        "phentsize": phentsize,
        "phnum": phnum,
        "program_headers": phnum,
        "loadable_segments": len(loadable),
        "file_segments": file_segments,
        "relocatable_segments": relocatable,
        "zero_only_indices": zero_indices,
        "span_start": profile["span_start"],
        "span_end": profile["span_end"],
        "span_bytes": profile["span_end"] - profile["span_start"],
        "sum_filesz": sum_filesz,
        "sum_memsz": sum_memsz,
        "sum_zero_fill": sum_memsz - sum_filesz,
        "gap_total": gap_total,
        "align": profile["align"],
        "b14": {"filesz": profile["b14_filesz"], "memsz": profile["b14_memsz"]},
        "b17": {"filesz": profile["b17_filesz"], "memsz": profile["b17_memsz"]},
        "segments": loadable,
    }


def validate_bundle(profile_name: str, mba: bytes, mdt: bytes,
                    b00: bytes | None = None, b01: bytes | None = None, *,
                    require_split: bool = True) -> dict:
    try:
        profile = PROFILES[profile_name]
    except KeyError as error:
        raise ProfileError("unknown-profile", f"unknown firmware profile {profile_name!r}") from error
    if require_split and (b00 is None or b01 is None):
        raise ProfileError("b00-b01-missing",
                           "strict 200908 authentication input requires MODEM.B00 and MODEM.B01")
    mba_sha = sha256_hex(mba)
    mdt_sha = sha256_hex(mdt)
    b00_sha = sha256_hex(b00) if b00 is not None else None
    b01_sha = sha256_hex(b01) if b01 is not None else None
    detected = identify_bundle(mba_sha, mdt_sha, b00_sha, b01_sha)
    if detected != profile_name:
        raise ProfileError("profile-mismatch",
                           f"requested profile {profile_name}, firmware pair is {detected}")
    mba_report = _expect_file("mba", mba, profile)
    mdt_report = _expect_file("mdt", mdt, profile)
    split_report = None
    if b00 is not None and b01 is not None:
        split_report = {
            "b00": _expect_file("b00", b00, profile),
            "b01": _expect_file("b01", b01, profile),
            "b00_b01_equals_mdt": b00 + b01 == mdt,
        }
        if not split_report["b00_b01_equals_mdt"]:
            raise ProfileError("b00-b01-mismatch", "MODEM.B00 + MODEM.B01 differs from MODEM.MDT")
    layout = validate_mdt_layout(mdt, profile)
    return {
        "schema": 1,
        "kind": "cheeseburger-mss-auth-profile",
        "profile": profile_name,
        "mba": mba_report,
        "mdt": mdt_report,
        "split_mdt": split_report,
        "layout": layout,
        "bxx_file_count": profile["bxx_file_count"],
        "bxx_total_bytes": profile["bxx_total_bytes"],
        "mba_staging_bytes": 0x00100000,
        "mdt_staging_base": 0x94600000,
        "mdt_transfer_bytes": 0x00003000,
        "mba_pool_base": 0x94500000,
        "mba_pool_bytes": 0x00200000,
    }


def scan_embedded(image: bytes, blobs: dict[str, bytes]) -> dict:
    result = {}
    for name, blob in blobs.items():
        offsets = []
        at = 0
        while True:
            at = image.find(blob, at)
            if at < 0:
                break
            offsets.append(at)
            at += 1
        result[name] = {
            "size": len(blob),
            "sha256": sha256_hex(blob),
            "occurrences": len(offsets),
            "offsets": [f"0x{x:x}" for x in offsets],
        }
    return result


def _read(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise ProfileError("read-failed", f"{path}: {error}") from error


def _cmd_validate(args) -> int:
    try:
        report = validate_bundle(args.profile, _read(args.mba), _read(args.mdt),
                                 _read(args.b00) if args.b00 else None,
                                 _read(args.b01) if args.b01 else None,
                                 require_split=args.profile == "200908")
    except ProfileError as error:
        print(f"error: {error.code}: {error}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_scan(args) -> int:
    try:
        blob_paths = {}
        for item in args.blob:
            name, sep, raw_path = item.partition("=")
            if not sep or not name or not raw_path:
                raise ProfileError("bad-blob", f"expected NAME=PATH, got {item!r}")
            blob_paths[name] = Path(raw_path)
        image = _read(args.image)
        blobs = {name: _read(path) for name, path in blob_paths.items()}
    except ProfileError as error:
        print(f"error: {error.code}: {error}", file=sys.stderr)
        return 2
    report = {
        "schema": 1,
        "kind": "cheeseburger-mss-embedded-scan",
        "image": str(args.image),
        "image_bytes": len(image),
        "image_sha256": sha256_hex(image),
        "blobs": scan_embedded(image, blobs),
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    validate = sub.add_parser("validate", help="validate one same-version authentication profile")
    validate.add_argument("--profile", required=True, choices=sorted(PROFILES))
    validate.add_argument("--mba", required=True, type=Path)
    validate.add_argument("--mdt", required=True, type=Path)
    validate.add_argument("--b00", type=Path)
    validate.add_argument("--b01", type=Path)
    validate.add_argument("--output", type=Path)
    validate.set_defaults(func=_cmd_validate)

    scan = sub.add_parser("scan", help="scan an image for exact embedded firmware blobs")
    scan.add_argument("--image", required=True, type=Path)
    scan.add_argument("--blob", action="append", default=[], metavar="NAME=PATH")
    scan.add_argument("--output", type=Path)
    scan.set_defaults(func=_cmd_scan)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
