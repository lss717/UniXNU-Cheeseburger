#!/usr/bin/env python3
"""Verify a packed OnePlus 5 boot image against its payload inputs."""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
import tomllib
import zlib
from pathlib import Path

from unixnu.command_line import DARWINBOOT_COMMAND_LINE_BYTES, validate_entries

PAGE = 2048
KERNEL_ADDR = 0x10000000
RAMDISK_ADDR = 0x12000000
TAGS_ADDR = 0x18000000


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', required=True, type=Path)
    parser.add_argument('--payload-source', type=Path)
    parser.add_argument('--kernel-source', type=Path)
    parser.add_argument('--adt-source', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--command-line-capacity', type=int, default=DARWINBOOT_COMMAND_LINE_BYTES)
    args = parser.parse_args()

    mcopy = shutil.which('mcopy')
    if mcopy is None:
        raise SystemExit('mcopy is required to inspect the payload FAT volume')
    data = args.boot.read_bytes()
    if len(data) < PAGE or data[:8] != b'ANDROID!':
        raise SystemExit('not an Android boot image')
    fields = struct.unpack_from('<8s10I', data, 0)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr = fields[1:5]
    second_size, tags, page, version = fields[5], fields[7], fields[8], fields[9]
    if (version, page, kernel_size, ramdisk_size, kernel_addr, ramdisk_addr, tags, second_size) != (
            1, PAGE, kernel_size, ramdisk_size, KERNEL_ADDR, RAMDISK_ADDR, TAGS_ADDR, 0):
        raise SystemExit('boot image does not match the verified OnePlus 5 v1 layout')
    if len(data) != PAGE + (kernel_size + PAGE - 1) // PAGE * PAGE + (ramdisk_size + PAGE - 1) // PAGE * PAGE:
        raise SystemExit('boot image has an unexpected size')

    kernel = data[PAGE:PAGE + kernel_size]
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        firmware = decompressor.decompress(kernel)
    except zlib.error as error:
        raise SystemExit(f'kernel section is not valid gzip firmware: {error}') from error
    if not decompressor.eof or not decompressor.unused_data:
        raise SystemExit('kernel section lacks firmware gzip plus appended DTB')
    dtb = decompressor.unused_data
    ramdisk_start = PAGE + (kernel_size + PAGE - 1) // PAGE * PAGE
    payload = data[ramdisk_start:ramdisk_start + ramdisk_size]

    if args.payload_source and payload != args.payload_source.read_bytes():
        raise SystemExit('embedded payload differs from --payload-source')
    with tempfile.TemporaryDirectory(prefix='cheeseburger-boot-audit-') as directory:
        directory = Path(directory)
        payload_path = directory / 'payload.img'
        payload_path.write_bytes(payload)
        files = {
            'kernel': directory / 'kernel.macho',
            'adt': directory / 'kernel.macho.adt',
            'config': directory / 'unixnu.toml',
        }
        for remote, local in (
                ('::/EFI/UniXNU/Payloads/kernel.macho', files['kernel']),
                ('::/EFI/UniXNU/Payloads/kernel.macho.adt', files['adt']),
                ('::/EFI/UniXNU/unixnu.toml', files['config'])):
            result = subprocess.run([mcopy, '-o', '-i', str(payload_path), remote, str(local)],
                                    capture_output=True, text=True)
            if result.returncode:
                raise SystemExit(f'cannot read {remote}: {result.stderr.strip() or result.stdout.strip()}')
        embedded_kernel = files['kernel'].read_bytes()
        embedded_adt = files['adt'].read_bytes()
        if args.kernel_source and embedded_kernel != args.kernel_source.read_bytes():
            raise SystemExit('embedded kernel differs from --kernel-source')
        if args.adt_source and embedded_adt != args.adt_source.read_bytes():
            raise SystemExit('embedded ADT differs from --adt-source')
        try:
            config = tomllib.loads(files['config'].read_text(encoding='ascii'))
            command_lines = validate_entries(config, args.command_line_capacity)
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
            raise SystemExit(f'cannot parse embedded unixnu.toml: {error}') from error

    report = {
        'schema_version': 1,
        'boot': str(args.boot),
        'boot_sha256': sha256(data),
        'boot_bytes': len(data),
        'kernel_section_sha256': sha256(kernel),
        'kernel_section_bytes': len(kernel),
        'firmware_sha256': sha256(firmware),
        'firmware_bytes': len(firmware),
        'appended_dtb_bytes': len(dtb),
        'payload_sha256': sha256(payload),
        'payload_bytes': len(payload),
        'payload_matches_source': not args.payload_source or payload == args.payload_source.read_bytes(),
        'embedded_kernel_sha256': sha256(embedded_kernel),
        'kernel_matches_source': not args.kernel_source or embedded_kernel == args.kernel_source.read_bytes(),
        'embedded_adt_sha256': sha256(embedded_adt),
        'adt_matches_source': not args.adt_source or embedded_adt == args.adt_source.read_bytes(),
        'command_line_capacity_bytes': args.command_line_capacity,
        'command_lines': command_lines,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()