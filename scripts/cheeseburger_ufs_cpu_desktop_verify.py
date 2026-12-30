#!/usr/bin/env python3
"""Readback verifier for the Cheeseburger UFS + CPU-desktop boot profile.

This check is opt-in for that profile.  It is intentionally not integrated into
the generic command-line validator, so other boot profiles are not forced to
carry these two arguments.  It reads the effective XNU arguments from the FAT
payload embedded in a packed Android v1 boot image (or from --args-string in
offline tests), and requires exactly one cufsroot=1 and one
offline-scaler-cpu=1 token, no conflicting/duplicate forms, and a NUL-terminated
size within the DarwinBoot limit.
"""
from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import tempfile
import tomllib
import zlib
from pathlib import Path

PAGE = 2048
KERNEL_ADDR = 0x10000000
RAMDISK_ADDR = 0x12000000
TAGS_ADDR = 0x18000000
DEFAULT_CAPACITY = 1024
REQUIRED = (("cufsroot", "1"), ("offline-scaler-cpu", "1"))
PROFILE = "cheeseburger-ufs-cpu-desktop"


def _key(token: str) -> str:
    return token.lstrip("-").split("=", 1)[0].lower()


def evaluate(args_string: str, *, capacity: int = DEFAULT_CAPACITY) -> dict:
    errors: list[str] = []
    if not isinstance(args_string, str):
        raise TypeError("args_string must be a string")
    try:
        encoded = args_string.encode("ascii")
    except UnicodeEncodeError:
        encoded = b""
        errors.append("command line is not ASCII")
    bytes_without_nul = len(encoded)
    bytes_with_nul = bytes_without_nul + 1
    if "\0" in args_string:
        errors.append("command line contains an embedded NUL")
    if capacity < 1:
        errors.append("capacity must be positive")
    elif bytes_with_nul > capacity:
        errors.append(
            f"command line is {bytes_with_nul} bytes including NUL, over {capacity}"
        )
    tokens = args_string.split()
    if not tokens:
        errors.append("command line is empty")

    required_counts: dict[str, list[str]] = {}
    for name, value in REQUIRED:
        expected = f"{name}={value}"
        matches = [token for token in tokens if _key(token) == name]
        required_counts[name] = matches
        if not matches:
            errors.append(f"missing {expected}")
        elif len(matches) != 1:
            errors.append(f"duplicate/ambiguous {name}: {matches}")
        elif matches[0] != expected:
            errors.append(f"conflicting {name}: {matches[0]!r}, expected {expected!r}")

    return {
        "kind": "cheeseburger-ufs-cpu-desktop-readback",
        "profile": PROFILE,
        "ok": not errors,
        "errors": errors,
        "required": {name: f"{name}={value}" for name, value in REQUIRED},
        "required_token_counts": required_counts,
        "command_line_bytes_without_nul": bytes_without_nul,
        "command_line_bytes_with_nul": bytes_with_nul,
        "command_line_capacity_bytes": capacity,
        "command_line_within_limit": capacity > 0 and bytes_with_nul <= capacity,
        "global_validator_changed": False,
    }


def _align(value: int, boundary: int) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def read_args_from_boot(boot: Path) -> str:
    data = boot.read_bytes()
    if len(data) < PAGE or data[:8] != b"ANDROID!":
        raise SystemExit("not an Android boot image")
    fields = struct.unpack_from("<8s10I", data, 0)
    (_, kernel_size, kernel_addr, ramdisk_size, ramdisk_addr,
     second_size, _second_addr, tags_addr, page, version, _os_version) = fields
    if (version, page, kernel_addr, ramdisk_addr, tags_addr, second_size) != (
            1, PAGE, KERNEL_ADDR, RAMDISK_ADDR, TAGS_ADDR, 0):
        raise SystemExit("boot image does not match the OnePlus 5 v1 layout")
    kernel_start = page
    ramdisk_start = kernel_start + _align(kernel_size, page)
    expected = ramdisk_start + _align(ramdisk_size, page)
    if expected != len(data):
        raise SystemExit("boot image has an unexpected size")
    kernel = data[kernel_start:kernel_start + kernel_size]
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        decompressor.decompress(kernel)
    except zlib.error as error:
        raise SystemExit(f"kernel section is not gzip firmware: {error}") from error
    if not decompressor.eof or not decompressor.unused_data:
        raise SystemExit("kernel section lacks gzip firmware plus appended DTB")
    payload = data[ramdisk_start:ramdisk_start + ramdisk_size]

    mcopy = shutil.which("mcopy")
    if mcopy is None:
        raise SystemExit("mcopy is required to read the payload FAT volume")
    with tempfile.TemporaryDirectory(prefix="ufs-cpu-desktop-readback-") as temp:
        directory = Path(temp)
        payload_path = directory / "payload.img"
        config_path = directory / "unixnu.toml"
        payload_path.write_bytes(payload)
        result = subprocess.run(
            [mcopy, "-o", "-i", str(payload_path),
             "::/EFI/UniXNU/unixnu.toml", str(config_path)],
            capture_output=True, text=True)
        if result.returncode:
            raise SystemExit(
                f"cannot read unixnu.toml from payload: "
                f"{result.stderr.strip() or result.stdout.strip()}")
        try:
            document = tomllib.loads(config_path.read_text(encoding="ascii"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
            raise SystemExit(f"invalid unixnu.toml: {error}") from error
    entries = [entry for entry in document.get("entry", [])
               if isinstance(entry, dict) and entry.get("id") == "xnu"]
    if len(entries) != 1:
        raise SystemExit("unixnu.toml has no unique xnu entry")
    args = entries[0].get("args")
    if not isinstance(args, str):
        raise SystemExit("xnu entry args is not a string")
    return args


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--boot", type=Path, help="packed boot image to audit")
    source.add_argument("--args-string", help="raw XNU args for offline unit checks")
    parser.add_argument("--capacity", type=int, default=DEFAULT_CAPACITY)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    line = read_args_from_boot(args.boot) if args.boot else args.args_string
    report = evaluate(line, capacity=args.capacity)
    report["boot"] = str(args.boot) if args.boot else None
    report["args"] = line
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
