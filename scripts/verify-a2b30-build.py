#!/usr/bin/env python3
"""Verify an A2b.30.1 diagnostic build before a boot image is packed."""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
import tomllib
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "a540"))
import a2b29_adt_handoff as adt_tool  # noqa: E402

LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
EXPECTED_40G_SEED_SHA256 = "8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0"
EXPECTED_ADDON_SHA256 = "f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a"
EXPECTED_TRUST_SHA256 = "b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290"
REQUIRED_ARGS = (
    "cufsroot=1",
    "offline-scaler-cpu=1",
    "cb-gpu-a2b30=1",
    "w1=0",
    "sheng-data-persist=2",
    "gpu-addon=1",
)
FORBIDDEN_ARGS = (
    "cb-gpu-a26=1",
    "cb-gpu-a2b24=1",
    "cb-gpu-a2b14=1",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def find_fd_embedded(fd: bytes, darwinboot: bytes) -> dict:
    occurrences = []
    for pos in range(len(fd)):
        if fd.startswith(LZMA_GUID, pos):
            occurrences.append(pos)
    for pos in occurrences:
        start = pos - 4
        if start < 0 or pos + 22 > len(fd):
            continue
        size = int.from_bytes(fd[start:start + 3], "little")
        if size < 24 or start + size > len(fd):
            continue
        data_at = struct.unpack_from("<H", fd, pos + 16)[0]
        if data_at != 24:
            continue
        try:
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,
                                            memlimit=128 << 20)
            expanded = decoder.decompress(fd[start + data_at:start + size],
                                          max_length=64 << 20)
        except lzma.LZMAError:
            continue
        if expanded and decoder.eof and darwinboot in expanded:
            return {
                "lzma_guid_offset": pos,
                "section_offset": start,
                "section_size": size,
                "expanded_size": len(expanded),
                "darwinboot_efi_exact_bytes_embedded": True,
            }
    return {
        "lzma_guid_offsets": occurrences,
        "darwinboot_efi_exact_bytes_embedded": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--payload-kernel", type=Path, required=True)
    parser.add_argument("--payload-adt", type=Path, required=True)
    parser.add_argument("--payload-image", type=Path, required=True)
    parser.add_argument("--payload-json", type=Path, required=True)
    parser.add_argument("--unixnu-toml", type=Path, required=True)
    parser.add_argument("--darwinboot", type=Path, required=True)
    parser.add_argument("--firmware-fd", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    payload_meta = json.loads(args.payload_json.read_text(encoding="utf-8"))
    config = tomllib.loads(args.unixnu_toml.read_text(encoding="utf-8"))
    kernel_bytes = args.kernel.read_bytes()
    payload_kernel_bytes = args.payload_kernel.read_bytes()
    adt_bytes = args.payload_adt.read_bytes()
    payload_image_bytes = args.payload_image.read_bytes()
    darwinboot_bytes = args.darwinboot.read_bytes()
    fd_bytes = args.firmware_fd.read_bytes()

    require(sha256(args.kernel) == payload_meta["kernel_sha256"],
            "base kernel SHA-256 differs from payload.json")
    require(sha256(args.payload_kernel) == payload_meta["payload_kernel_sha256"],
            "payload kernel SHA-256 differs from payload.json")
    require(sha256(args.payload_adt) == payload_meta["adt_sha256"],
            "payload ADT SHA-256 differs from payload.json")
    require(sha256(args.payload_image) == payload_meta["payload_sha256"],
            "payload image SHA-256 differs from payload.json")
    require(payload_meta["data_ramdisk_sha256"] == EXPECTED_40G_SEED_SHA256,
            "Data seed is not the default 40G seed")
    require(payload_meta["gpu_addon_sha256"] == EXPECTED_ADDON_SHA256,
            "existing GPU addon hash differs")
    require(payload_meta["trust_cache_sha256"] == EXPECTED_TRUST_SHA256,
            "owner trust cache hash differs")

    entries = [entry for entry in config.get("entry", []) if entry.get("id") == "xnu"]
    require(len(entries) == 1, "payload config must contain one xnu entry")
    command_line = entries[0].get("args", "")
    command_line_bytes = command_line.encode("utf-8") + b"\x00"
    require(len(command_line_bytes) <= 1024,
            "payload command line exceeds 1024 bytes including NUL")
    for token in REQUIRED_ARGS:
        require(token in command_line.split(), f"missing required boot arg: {token}")
    for token in FORBIDDEN_ARGS:
        require(token not in command_line.split(), f"conflicting boot arg: {token}")

    props = adt_tool.scan_adt_properties(adt_bytes)
    obs = [r for r in props if r["path"] == ("device-tree", "chosen") and
           r["key"] == "unixnu,rpm-boot-observation-v1"]
    require(len(obs) == 1 and obs[0]["length"] == 184,
            "payload ADT must contain one 184-byte observation placeholder")
    obs_value = adt_bytes[obs[0]["value_offset"]:obs[0]["value_offset"] + 184]
    require(not any(obs_value), "payload ADT observation placeholder is not zero")

    def chosen_u32(key: str) -> int:
        found = [r for r in props if r["path"] == ("device-tree", "chosen", "unixnu-log")
                 and r["key"] == key and r["length"] == 4]
        require(len(found) == 1, f"missing unixnu-log {key}")
        return struct.unpack_from("<I", adt_bytes, found[0]["value_offset"])[0]

    require(chosen_u32("debug") == 1 and chosen_u32("serial") == 1 and
            chosen_u32("sinks") == 2,
            "payload ADT logging policy is not debug=1 serial=1 sinks=2")

    require(b"CB-GA2B30" in kernel_bytes, "base kernel lacks CB-GA2B30")
    require(b"CB-GA2B30" in payload_kernel_bytes, "payload kernel lacks CB-GA2B30")
    require(b"cb-gpu-a2b30=1" in darwinboot_bytes,
            "DarwinBoot.efi lacks cb-gpu-a2b30=1")
    require(b"unixnu,rpm-boot-observation-v1" in darwinboot_bytes,
            "DarwinBoot.efi lacks the observation property")
    embedded = find_fd_embedded(fd_bytes, darwinboot_bytes)
    require(embedded["darwinboot_efi_exact_bytes_embedded"],
            "firmware FD does not embed the built DarwinBoot.efi")

    report = {
        "schema": 1,
        "kind": "cheeseburger-gpu-a2b30-build-verification",
        "ok": True,
        "hardware": False,
        "boot_image_packed": False,
        "kernel_sha256": sha256(args.kernel),
        "payload_kernel_sha256": sha256(args.payload_kernel),
        "payload_adt_sha256": sha256(args.payload_adt),
        "payload_image_sha256": sha256(args.payload_image),
        "darwinboot_efi_sha256": sha256(args.darwinboot),
        "firmware_fd_sha256": sha256(args.firmware_fd),
        "command_line_bytes_without_nul": len(command_line_bytes) - 1,
        "command_line_bytes_with_nul": len(command_line_bytes),
        "command_line_limit_bytes": 1024,
        "required_args": list(REQUIRED_ARGS),
        "data_seed_sha256": payload_meta["data_ramdisk_sha256"],
        "gpu_addon_sha256": payload_meta["gpu_addon_sha256"],
        "trust_cache_sha256": payload_meta["trust_cache_sha256"],
        "adt_observation_bytes": 184,
        "adt_observation_zero_placeholder": True,
        "logging": {"debug": 1, "serial": 1, "sinks": 2},
        "kernel_has_cb_ga2b30": True,
        "payload_kernel_has_cb_ga2b30": True,
        "darwinboot_has_cb_gpu_a2b30_arg": True,
        "darwinboot_has_observation_property": True,
        "firmware_embedding": embedded,
        "pending_pack_items": [
            "pack payload.img, payload-kernel.macho, payload-adt.bin and new firmware FD into a boot image",
            "re-run boot-image verification after packing; no flash/boot in this round",
        ],
    }
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    print("PASS: A2b.30.1 build verification; payload/firmware match, no boot image packed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
