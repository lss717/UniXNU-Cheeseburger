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

from unixnu.command_line import DARWINBOOT_COMMAND_LINE_BYTES, CommandLineError, validate_entries
from unixnu.a2b7_adt import verify_adt_gate, verify_command_line

PAGE = 2048
KERNEL_ADDR = 0x10000000
RAMDISK_ADDR = 0x12000000
TAGS_ADDR = 0x18000000


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def valid_trust_caches(data):
    if len(data) < 8:
        return False
    count = struct.unpack_from('<I', data)[0]
    if not 0 < count <= 128:
        return False
    for index in range(count):
        start = struct.unpack_from('<I', data, 4 + index * 4)[0]
        end = (struct.unpack_from('<I', data, 8 + index * 4)[0]
               if index + 1 < count else len(data))
        if (start < 4 + count * 4 or start & 3 or end > len(data) or
                end - start < 24 or struct.unpack_from('<I', data, start)[0] != 2):
            return False
        entries = struct.unpack_from('<I', data, start + 20)[0]
        if end - start != 24 + entries * 24:
            return False
        for entry in range(entries):
            at = start + 24 + entry * 24
            if not 1 <= data[at + 20] <= 4 or (
                    entry and data[at - 24:at - 4] >= data[at:at + 20]):
                return False
    return True


def parse_adt(data, at=0):
    if at + 8 > len(data):
        raise ValueError('truncated ADT node')
    property_count, child_count = struct.unpack_from('<II', data, at)
    at += 8
    properties = {}
    for _ in range(property_count):
        if at + 36 > len(data):
            raise ValueError('truncated ADT property')
        raw_name, size = struct.unpack_from('<32sI', data, at)
        at += 36
        if at + size > len(data):
            raise ValueError('truncated ADT property value')
        properties[raw_name.split(b'\0')[0].decode('ascii')] = data[at:at + size]
        at += (size + 3) & ~3
    children = {}
    for _ in range(child_count):
        child, at = parse_adt(data, at)
        children[child['properties']['name'].split(b'\0')[0].decode('ascii')] = child
    return {'properties': properties, 'children': children}, at


def adt_trust_cache_mapping(blob):
    root, end = parse_adt(blob)
    if end != len(blob):
        return False
    chosen = root['children'].get('chosen', {}).get('children', {})
    memory_map = chosen.get('memory-map', {}).get('properties', {})
    return 'TrustCache' in memory_map


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot', required=True, type=Path)
    parser.add_argument('--payload-source', type=Path)
    parser.add_argument('--kernel-source', type=Path)
    parser.add_argument('--adt-source', type=Path)
    parser.add_argument('--trust-cache-source', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--command-line-capacity', type=int, default=DARWINBOOT_COMMAND_LINE_BYTES)
    parser.add_argument('--a2b7-resource', type=Path)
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
            'trustcache': directory / 'kernel.macho.trustcache',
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
        trust_cache = None
        if args.trust_cache_source:
            result = subprocess.run([mcopy, '-o', '-i', str(payload_path),
                                     '::/EFI/UniXNU/Payloads/kernel.macho.trustcache',
                                     str(files['trustcache'])], capture_output=True, text=True)
            if result.returncode:
                raise SystemExit('embedded payload lacks kernel.macho.trustcache: ' +
                                 (result.stderr.strip() or result.stdout.strip()))
            trust_cache = files['trustcache'].read_bytes()
            if trust_cache != args.trust_cache_source.read_bytes():
                raise SystemExit('embedded trust cache differs from --trust-cache-source')
            if not valid_trust_caches(trust_cache):
                raise SystemExit('embedded trust cache would be rejected by DarwinBoot ValidTrustCaches')
        if args.trust_cache_source and not adt_trust_cache_mapping(embedded_adt):
            raise SystemExit('embedded ADT lacks /chosen/memory-map/TrustCache')
        try:
            config = tomllib.loads(files['config'].read_text(encoding='ascii'))
            command_lines = validate_entries(config, args.command_line_capacity, cheeseburger=True)
        except (UnicodeDecodeError, tomllib.TOMLDecodeError, CommandLineError) as error:
            raise SystemExit(f'cannot parse embedded unixnu.toml: {error}') from error
        a2b7_replay = None
        if args.a2b7_resource:
            try:
                resource = json.loads(args.a2b7_resource.read_text(encoding='utf-8'))
            except (OSError, json.JSONDecodeError) as error:
                raise SystemExit(f'cannot read A2b.7 resource specification: {error}') from error
            adt_replay = verify_adt_gate(embedded_adt, resource)
            command_replay = verify_command_line(config)
            a2b7_replay = {
                'ok': adt_replay['ok'] and command_replay['ok'],
                'adt': adt_replay,
                'command_line': command_replay,
            }
            if not a2b7_replay['ok']:
                blockers = (adt_replay.get('blockers', []) +
                            command_replay.get('blockers', []))
                raise SystemExit('A2b.7 gate replay failed: ' + ', '.join(blockers))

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
        'adt_trust_cache_mapping': adt_trust_cache_mapping(embedded_adt),
        'trust_cache_source_sha256': sha256(args.trust_cache_source.read_bytes()) if args.trust_cache_source else None,
        'embedded_trust_cache_sha256': sha256(trust_cache) if trust_cache is not None else None,
        'trust_cache_matches_source': not args.trust_cache_source or trust_cache == args.trust_cache_source.read_bytes(),
        'trust_cache_valid_for_darwinboot': bool(trust_cache is not None and valid_trust_caches(trust_cache)),
        'command_line_capacity_bytes': args.command_line_capacity,
        'command_lines': command_lines,
        'a2b7_gate_replay': a2b7_replay,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
