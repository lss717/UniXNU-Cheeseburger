#!/usr/bin/env python3
"""Generate the fixed Cheeseburger A3 modem file manifest (names/hashes only).

Two audited stock profiles are kept explicit so that firmware versions cannot
be mixed.  The active 200908 profile comes from the OEM
`cheeseburger_23_O.01_200908_repack.zip` OPS `NON-HLOS.bin`.  The historical
201203 profile remains available for reproducing the earlier AM manifest.
Firmware bytes are never copied into the repository.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

ACTIVE_PROFILE = "200908"
MANIFEST_PROFILES = {
    "201203": {
        "canonical_sha256":
            "419f45b577a32858241e786d43428580497cc579c866a130648842e70eda8448",
        "file_count": 25,
        "total_bytes": 56674085,
        "max_file_bytes": 18860848,
        "header_source": "audited AM modem-load-manifest.json",
    },
    "200908": {
        "canonical_sha256":
            "564a5b256090ad427c74125999af718961ae1f7fe7091331f768ebd544823fe0",
        "file_count": 25,
        "total_bytes": 56674141,
        "max_file_bytes": 18860848,
        "header_source":
            "audited cheeseburger_23_O.01_200908 rescue OPS modem image manifest",
    },
}
CANONICAL_MANIFEST_SHA256 = MANIFEST_PROFILES[ACTIVE_PROFILE]["canonical_sha256"]
EXPECTED_FILE_COUNT = MANIFEST_PROFILES[ACTIVE_PROFILE]["file_count"]
EXPECTED_TOTAL_BYTES = MANIFEST_PROFILES[ACTIVE_PROFILE]["total_bytes"]
EXPECTED_MAX_FILE_BYTES = MANIFEST_PROFILES[ACTIVE_PROFILE]["max_file_bytes"]


class ManifestError(ValueError):
    """The audited manifest does not match the selected fixed A3 contract."""


def profile_config(profile: str) -> dict:
    try:
        return MANIFEST_PROFILES[profile]
    except KeyError as error:
        raise ManifestError(f"unknown firmware profile: {profile!r}") from error


def short_name(name: str) -> str:
    upper = name.upper()
    base, dot, extension = upper.partition(".")
    if (not dot or not base or not extension or len(base) > 8 or len(extension) > 3 or
            not re.fullmatch(r"[A-Z0-9_$~!#%&'()@^`{}.-]+", base) or
            not re.fullmatch(r"[A-Z0-9_$~!#%&'()@^`{}.-]+", extension)):
        raise ManifestError(f"target is not a valid 8.3 filename: {name!r}")
    return base.ljust(8) + extension.ljust(3)


def extract_requirements(document: dict, profile: str = ACTIVE_PROFILE) -> list[dict]:
    config = profile_config(profile)
    try:
        firmware = document["firmware"]["MODEM.MDT"]
        declared_sha = firmware["manifest_sha256"]
        segments = firmware["segments"]
    except (KeyError, TypeError) as error:
        raise ManifestError("missing firmware/MODEM.MDT manifest fields") from error
    if declared_sha != config["canonical_sha256"]:
        raise ManifestError(
            f"unexpected canonical segment manifest SHA-256: {declared_sha!r}")
    if not isinstance(segments, list):
        raise ManifestError("segments is not a list")

    rows = []
    seen_names = set()
    seen_short = set()
    for segment in segments:
        if not isinstance(segment, dict) or not segment.get("file"):
            continue
        name = segment["file"]
        size = segment.get("filesz")
        digest = segment.get("sha256")
        program_header_index = segment.get("index")
        mem_size = segment.get("memsz")
        if not isinstance(name, str) or name in seen_names:
            raise ManifestError(f"duplicate or invalid target name: {name!r}")
        if not isinstance(size, int) or size <= 0:
            raise ManifestError(f"invalid size for {name}: {size!r}")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ManifestError(f"invalid SHA-256 for {name}: {digest!r}")
        if (not isinstance(program_header_index, int) or program_header_index < 0 or
                not isinstance(mem_size, int) or mem_size < size):
            raise ManifestError(f"invalid program-header metadata for {name}")
        short = short_name(name)
        if short in seen_short:
            raise ManifestError(f"duplicate 8.3 short name: {short!r}")
        seen_names.add(name)
        seen_short.add(short)
        rows.append({"name": name, "short_name": short,
                     "size": size, "sha256": digest,
                     "program_header_index": program_header_index,
                     "mem_size": mem_size})

    if len(rows) != config["file_count"]:
        raise ManifestError(
            f"expected {config['file_count']} file segments, got {len(rows)}")
    total = sum(row["size"] for row in rows)
    maximum = max(row["size"] for row in rows)
    if total != config["total_bytes"]:
        raise ManifestError(
            f"expected total {config['total_bytes']}, got {total}")
    if maximum != config["max_file_bytes"]:
        raise ManifestError(
            f"expected max file {config['max_file_bytes']}, got {maximum}")
    return rows


def render_header(rows: list[dict], manifest_sha256: str | None = None,
                  profile: str = ACTIVE_PROFILE) -> str:
    config = profile_config(profile)
    expected_sha = config["canonical_sha256"]
    if manifest_sha256 is None:
        manifest_sha256 = expected_sha
    if manifest_sha256 != expected_sha:
        raise ManifestError("manifest SHA-256 does not match selected profile")
    if len(rows) != config["file_count"]:
        raise ManifestError("row count does not match selected profile")
    if sum(row["size"] for row in rows) != config["total_bytes"]:
        raise ManifestError("row total does not match selected profile")
    if max(row["size"] for row in rows) != config["max_file_bytes"]:
        raise ManifestError("row maximum does not match selected profile")
    lines = [
        "// SPDX-License-Identifier: BSD-2-Clause-Patent",
        f"// Generated from the {config['header_source']}.",
        "// Contains file names, lengths and SHA-256 values only; no firmware bytes.",
        "#ifndef CHEESEBURGER_MODEM_MANIFEST_H",
        "#define CHEESEBURGER_MODEM_MANIFEST_H",
        "",
        "#include <stdint.h>",
        "",
        "namespace cheeseburger_ufs_modem_manifest {",
        "",
        "struct FileRequirement {",
        "    const char *name;",
        "    const char *short_name;",
        "    uint32_t size;",
        "    uint8_t sha256[32];",
        "    uint32_t program_header_index;",
        "    uint32_t mem_size;",
        "};",
        "",
        f'static constexpr char kCanonicalManifestSha256[] = "{manifest_sha256}";',
        "",
        "static constexpr FileRequirement kFiles[] = {",
    ]
    for row in rows:
        digest = bytes.fromhex(row["sha256"])
        values = ", ".join(f"0x{value:02x}" for value in digest)
        lines.extend([
            "    {",
            f'        "{row["name"]}", "{row["short_name"]}", {row["size"]}U,',
            f"        {{{values}}},",
            f"        {row['program_header_index']}U, {row['mem_size']}U,",
            "    },",
        ])
    total = sum(row["size"] for row in rows)
    maximum = max(row["size"] for row in rows)
    lines.extend([
        "};",
        "",
        "static constexpr uint32_t kFileCount = sizeof(kFiles) / sizeof(kFiles[0]);",
        f"static constexpr uint64_t kTotalBytes = {total}ULL;",
        f"static constexpr uint32_t kMaxFileBytes = {maximum}U;",
        "",
        f"static_assert(kFileCount == {config['file_count']}, \"modem file count changed\");",
        f"static_assert(kTotalBytes == {config['total_bytes']}ULL, \"modem total bytes changed\");",
        f"static_assert(kMaxFileBytes == {config['max_file_bytes']}U, \"modem max file changed\");",
        "",
        "} // namespace cheeseburger_ufs_modem_manifest",
        "",
        "#endif",
        "",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, type=Path,
                        help="audited modem-load-manifest.json")
    parser.add_argument("--profile", choices=sorted(MANIFEST_PROFILES),
                        default=ACTIVE_PROFILE,
                        help="fixed firmware profile to validate and generate")
    parser.add_argument("--output", type=Path,
                        default=Path("drivers/CheeseburgerUfs/CheeseburgerModemManifest.h"))
    parser.add_argument("--check", action="store_true",
                        help="verify the existing output instead of writing it")
    args = parser.parse_args(argv)
    try:
        document = json.loads(args.input.read_text(encoding="utf-8"))
        rows = extract_requirements(document, args.profile)
        rendered = render_header(rows, profile=args.profile)
    except (OSError, json.JSONDecodeError, ManifestError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.check:
        if not args.output.is_file() or args.output.read_text(encoding="ascii") != rendered:
            print(f"error: {args.output} is not the canonical generated manifest", file=sys.stderr)
            return 1
        print(f"PASS: {len(rows)} modem files, {sum(r['size'] for r in rows)} bytes, max {max(r['size'] for r in rows)}")
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="ascii", newline="\n")
    print(f"wrote {args.output}: {len(rows)} files, {sum(r['size'] for r in rows)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
