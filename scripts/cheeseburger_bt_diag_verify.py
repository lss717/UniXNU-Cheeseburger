#!/usr/bin/env python3
"""Hard readback check for a packaged Cheeseburger Bluetooth diagnostic image.

The check runs on the *packed* boot image (not on build metadata): it extracts
the payload FAT, reads EFI/UniXNU/unixnu.toml and Payloads/kernel.macho.adt and
enforces the B2b/B3a delivery contract:

  - cufsroot=1 and offline-scaler-cpu=1 are present (UFS root + scaler);
  - exactly one cb-bt diagnostic selection is present (one of
    cb-bt-b2=1, cb-bt-b3a=1, cb-bt-b3b=1, cb-bt-b3b2=1, cb-bt-b4-status=1);
  - /chosen/unixnu-log debug=1 and serial=1 (captured COM logs are required);
  - the command line fits the DarwinBoot limit including its NUL;
  - experiment mutual exclusion: no w1=, no cufsmodem* and no cb-gpu-*.

Any failure is fatal (exit 1) and the image must not be delivered/run.
The pure evaluate() function is covered by negative tests in
tests/build/test_cheeseburger_bt_diag_verify.py.
"""
from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zlib
from pathlib import Path

PAGE = 2048
KERNEL_ADDR = 0x10000000
RAMDISK_ADDR = 0x12000000
TAGS_ADDR = 0x18000000
DEFAULT_CAPACITY = 1024


def _parse_adt(data: bytes, at: int = 0) -> tuple[dict, int]:
    if at + 8 > len(data):
        raise ValueError("truncated ADT node")
    property_count, child_count = struct.unpack_from("<II", data, at)
    at += 8
    properties: dict[str, bytes] = {}
    for _ in range(property_count):
        if at + 36 > len(data):
            raise ValueError("truncated ADT property")
        raw_name, size = struct.unpack_from("<32sI", data, at)
        at += 36
        if at + size > len(data):
            raise ValueError("truncated ADT property value")
        properties[raw_name.split(b"\0", 1)[0].decode("ascii", "replace")] = data[at:at + size]
        at += (size + 3) & ~3
    children: dict[str, dict] = {}
    for _ in range(child_count):
        child, at = _parse_adt(data, at)
        name = child["properties"].get("name", b"").split(b"\0", 1)[0].decode("ascii", "replace")
        children[name] = child
    return {"properties": properties, "children": children}, at


def _u32(value: bytes):
    if value is None or len(value) != 4:
        return None
    return struct.unpack("<I", value)[0]


def evaluate(args_string: str, adt: bytes, *, capacity: int = DEFAULT_CAPACITY,
             required_mode: str | None = None) -> dict:
    errors: list[str] = []
    tokens = args_string.split()
    token_set = set(tokens)
    bytes_without_nul = len(args_string.encode("utf-8"))
    bytes_with_nul = bytes_without_nul + 1

    if "\0" in args_string:
        errors.append("command line contains an embedded NUL")
    if bytes_with_nul > capacity:
        errors.append(
            f"command line is {bytes_with_nul} bytes including NUL, over {capacity}")
    if not tokens:
        errors.append("command line is empty")

    if "cufsroot=1" not in token_set:
        errors.append("missing cufsroot=1")
    if "offline-scaler-cpu=1" not in token_set:
        errors.append("missing offline-scaler-cpu=1")

    b2 = "cb-bt-b2=1" in token_set
    b3a = "cb-bt-b3a=1" in token_set
    b3b = "cb-bt-b3b=1" in token_set
    b3b2 = "cb-bt-b3b2=1" in token_set
    b4_status = "cb-bt-b4-status=1" in token_set
    selected = [name for name, on in (("b2", b2), ("b3a", b3a),
                                      ("b3b", b3b), ("b3b2", b3b2),
                                      ("b4-status", b4_status)) if on]
    if len(selected) > 1:
        errors.append("conflicting Bluetooth diagnostics: " + " + ".join(selected))
    elif not selected:
        errors.append("missing Bluetooth diagnostic selection "
                      "(exactly one of cb-bt-b2=1 / cb-bt-b3a=1 / "
                      "cb-bt-b3b=1 / cb-bt-b3b2=1 / cb-bt-b4-status=1)")
    bt_mode = selected[0] if len(selected) == 1 else None
    if required_mode and bt_mode != required_mode:
        errors.append(f"Bluetooth diagnostic mode is {bt_mode!r}, required {required_mode!r}")

    for token in tokens:
        if token.startswith("cb-bt-") and token not in (
                "cb-bt-b2=1", "cb-bt-b3a=1", "cb-bt-b3b=1",
                "cb-bt-b3b2=1", "cb-bt-b4-status=1"):
            errors.append(f"unexpected Bluetooth diagnostic token: {token}")
        if token.startswith("w1="):
            errors.append(f"conflicting experiment token: {token}")
        if token == "cufsmodem" or token.startswith("cufsmodem=") or token.startswith("cufsmodem"):
            errors.append(f"conflicting modem experiment token: {token}")
        if token.startswith("cb-gpu-"):
            errors.append(f"conflicting GPU experiment token: {token}")

    debug = None
    serial = None
    try:
        root, end = _parse_adt(adt)
        if end != len(adt):
            errors.append("ADT has trailing bytes")
        else:
            chosen = root["children"].get("chosen", {})
            log_node = chosen.get("children", {}).get("unixnu-log", {})
            debug = _u32(log_node.get("properties", {}).get("debug"))
            serial = _u32(log_node.get("properties", {}).get("serial"))
            if debug != 1:
                errors.append(f"/chosen/unixnu-log debug must be 1 (got {debug!r})")
            if serial != 1:
                errors.append(f"/chosen/unixnu-log serial must be 1 (got {serial!r})")
    except ValueError as error:
        errors.append(f"cannot parse ADT: {error}")

    return {
        "schema": 1,
        "kind": "cheeseburger-bt-diagnostic-readback",
        "ok": not errors,
        "errors": errors,
        "bt_mode": bt_mode,
        "cufsroot": "cufsroot=1" in token_set,
        "offline_scaler_cpu": "offline-scaler-cpu=1" in token_set,
        "debug": debug,
        "serial": serial,
        "command_line_bytes_without_nul": bytes_without_nul,
        "command_line_bytes_with_nul": bytes_with_nul,
        "command_line_capacity_bytes": capacity,
        "experiment_mutual_exclusion": not any(
            "conflicting experiment token" in e or "conflicting modem experiment token" in e
            or "conflicting GPU experiment token" in e for e in errors),
    }


def extract_boot_parts(boot: Path) -> tuple[bytes, Path]:
    """Return (unixnu.toml bytes, temporary payload path) from a packed boot."""
    data = boot.read_bytes()
    if len(data) < PAGE or data[:8] != b"ANDROID!":
        raise SystemExit("not an Android boot image")
    fields = struct.unpack_from("<8s10I", data, 0)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr = fields[1:5]
    second_size, tags, page, version = fields[5], fields[7], fields[8], fields[9]
    if (version, page, kernel_size, ramdisk_size, kernel_addr, ramdisk_addr,
            tags, second_size) != (1, PAGE, kernel_size, ramdisk_size, KERNEL_ADDR,
                                   RAMDISK_ADDR, TAGS_ADDR, 0):
        raise SystemExit("boot image does not match the OnePlus 5 v1 layout")
    if len(data) != PAGE + (kernel_size + PAGE - 1) // PAGE * PAGE + \
            (ramdisk_size + PAGE - 1) // PAGE * PAGE:
        raise SystemExit("boot image has an unexpected size")
    kernel = data[PAGE:PAGE + kernel_size]
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        decompressor.decompress(kernel)
    except zlib.error as error:
        raise SystemExit(f"kernel section is not gzip firmware: {error}") from error
    if not decompressor.eof or not decompressor.unused_data:
        raise SystemExit("kernel section lacks gzip firmware plus appended DTB")
    ramdisk_start = PAGE + (kernel_size + PAGE - 1) // PAGE * PAGE
    payload = data[ramdisk_start:ramdisk_start + ramdisk_size]
    temporary = tempfile.mkdtemp(prefix="bt-diag-readback-")
    payload_path = Path(temporary) / "payload.img"
    payload_path.write_bytes(payload)
    return payload_path


def read_from_boot(boot: Path) -> tuple[str, bytes]:
    mcopy = shutil.which("mcopy")
    if mcopy is None:
        raise SystemExit("mcopy is required to read the payload FAT volume")
    payload_path = extract_boot_parts(boot)
    directory = payload_path.parent
    config = directory / "unixnu.toml"
    adt = directory / "kernel.macho.adt"
    for remote, local in (
            ("::/EFI/UniXNU/unixnu.toml", config),
            ("::/EFI/UniXNU/Payloads/kernel.macho.adt", adt)):
        result = subprocess.run([mcopy, "-o", "-i", str(payload_path), remote, str(local)],
                                capture_output=True, text=True)
        if result.returncode:
            raise SystemExit(f"cannot read {remote}: {result.stderr.strip() or result.stdout.strip()}")
    document = tomllib.loads(config.read_text(encoding="ascii"))
    entries = [entry for entry in document.get("entry", []) if entry.get("id") == "xnu"]
    if len(entries) != 1:
        raise SystemExit("unixnu.toml has no unique xnu entry")
    return str(entries[0].get("args", "")), adt.read_bytes()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boot", type=Path, help="packed boot image to audit")
    parser.add_argument("--args-string", help="alternative to --boot: raw kernel args")
    parser.add_argument("--adt", type=Path, help="ADT blob for --args-string mode")
    parser.add_argument("--capacity", type=int, default=DEFAULT_CAPACITY)
    parser.add_argument("--require-mode", choices=("b2", "b3a", "b3b", "b3b2", "b4-status"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    if args.args_string is not None:
        if args.adt is None:
            raise SystemExit("--args-string requires --adt")
        args_string = args.args_string
        adt = args.adt.read_bytes()
    elif args.boot is not None:
        args_string, adt = read_from_boot(args.boot)
    else:
        raise SystemExit("either --boot or --args-string/--adt is required")

    report = evaluate(args_string, adt, capacity=args.capacity,
                      required_mode=args.require_mode)
    report["boot"] = str(args.boot) if args.boot else None
    report["args"] = args_string
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
