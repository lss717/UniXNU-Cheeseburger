#!/usr/bin/env python3
"""Offline audit of the read-only MSS 200908 load plan and boot reservations.

The runtime w1=36 preflight consumes the same constants and checks.  This tool
checks the packed image's appended DTB, the audited MDT program headers and the
25-entry CheeseburgerModemManifest.h mapping before any device boot.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import cheeseburger_mss_auth_profile as profiles
import cheeseburger_wifi_audit as wifi

TARGET_BASE = 0x8D000000
TARGET_SIZE = 0x07000000
TARGET_END = TARGET_BASE + TARGET_SIZE
PAGE = 0x1000
MAX_TABLE_SLOTS = 64
PROFILE_NAME = '200908'


def sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def overlaps(base: int, size: int, other_base: int, other_size: int) -> bool:
    return (size != 0 and other_size != 0 and
            base < other_base + other_size and other_base < base + size)


def extract_boot_inputs(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 2048 or data[:8] != b'ANDROID!':
        raise ValueError('not an Android boot image')
    fields = struct.unpack_from('<8s10I', data, 0)
    kernel_size, _, ramdisk_size, _, second_size, _, _, page, version, _ = fields[1:]
    if version not in (0, 1, 2) or page not in (2048, 4096):
        raise ValueError(f'unsupported Android boot header v{version} page={page}')
    kernel_start = page
    kernel_section = data[kernel_start:kernel_start + kernel_size]
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    firmware = dec.decompress(kernel_section)
    dtb = dec.unused_data
    if not dec.eof or len(dtb) < 40 or dtb[:4] != b'\xd0\x0d\xfe\xed':
        raise ValueError('boot kernel section is not gzip firmware followed by an FDT')
    return {
        'boot_image': str(path),
        'boot_image_sha256': sha256(data),
        'boot_image_bytes': len(data),
        'header_version': version,
        'page_size': page,
        'kernel_section_bytes': kernel_size,
        'ramdisk_bytes': ramdisk_size,
        'firmware_bytes': len(firmware),
        'firmware_sha256': sha256(firmware),
        'appended_dtb_bytes': len(dtb),
        'appended_dtb_sha256': sha256(dtb),
        'dtb': dtb,
    }


def parse_manifest_header(path: Path) -> list[dict]:
    text = path.read_text(encoding='utf-8')
    match = re.search(r'kFiles\[\]\s*=\s*\{(.*?)\n\};', text, re.S)
    if not match:
        raise ValueError(f'kFiles[] not found in {path}')
    body = match.group(1)
    pattern = re.compile(
        r'\{\s*"(MODEM\.B\d+)",\s*"[^"]*",\s*(\d+)U,\s*\{[^}]*\},\s*(\d+)U,\s*(\d+)U,\s*\}',
        re.S)
    files = []
    for name, size, ph_index, mem_size in pattern.findall(body):
        files.append({'name': name, 'size': int(size),
                      'program_header_index': int(ph_index), 'mem_size': int(mem_size)})
    if len(files) != 25:
        raise ValueError(f'expected 25 manifest files, found {len(files)}')
    indices = [item['program_header_index'] for item in files]
    if len(set(indices)) != len(indices):
        raise ValueError('duplicate program_header_index in CheeseburgerModemManifest.h')
    return files


def audit_fixed_reservations(regions: list[dict]) -> dict:
    target_overlaps = [r for r in regions if overlaps(TARGET_BASE, TARGET_SIZE, r['base'], r['size'])]
    if len(target_overlaps) != 1:
        raise ValueError(f'expected exactly one fixed reserved range over the target, got {len(target_overlaps)}')
    modem = target_overlaps[0]
    if modem['name'].split('@', 1)[0] != 'modem_region':
        raise ValueError(f'target is claimed by {modem["name"]}, not modem_region')
    if modem['base'] != TARGET_BASE or modem['size'] != TARGET_SIZE:
        raise ValueError('modem_region does not equal the 112 MiB target')
    fixed_overlaps = []
    for i, a in enumerate(regions):
        for b in regions[i + 1:]:
            if overlaps(a['base'], a['size'], b['base'], b['size']):
                fixed_overlaps.append([a['name'], b['name']])
    if fixed_overlaps:
        raise ValueError(f'fixed reserved regions overlap: {fixed_overlaps}')
    return {
        'target': {'base': TARGET_BASE, 'size': TARGET_SIZE,
                   'start': f'0x{TARGET_BASE:x}', 'end': f'0x{TARGET_END:x}'},
        'target_claim': modem,
        'fixed_regions': regions,
        'other_reserved_overlaps': [],
    }


def audit_plan(mdt: bytes, manifest: list[dict], *, require_digest: bool = True) -> dict:
    profile = profiles.PROFILES[PROFILE_NAME]
    if require_digest and sha256(mdt) != profile['mdt_sha256']:
        raise ValueError('MODEM.MDT SHA-256 is not the audited 200908 profile')
    layout = profiles.validate_mdt_layout(mdt, profile)
    files_by_index = {item['program_header_index']: item for item in manifest}
    entries = []
    matched = set()
    cursor = TARGET_BASE
    previous_end = None
    file_bytes = mem_bytes = tail_zero = gaps = 0
    for index in range(profile['phdr_count']):
        at = 52 + index * 32
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from('<8I', mdt, at)
        entry = {
            'index': index, 'type': p_type, 'offset': p_offset, 'vaddr': p_vaddr,
            'paddr': p_paddr, 'filesz': p_filesz, 'memsz': p_memsz,
            'flags': p_flags, 'align': p_align,
            'action': 'meta', 'loadable': False, 'tail_zero': 0, 'gap': 0,
            'file': None, 'ok': True,
        }
        if index in (0, 1):
            entries.append(entry)
            continue
        entry['loadable'] = True
        if p_paddr < TARGET_BASE or p_paddr + p_memsz > TARGET_END:
            raise ValueError(f'PH{index} target range is outside the 112 MiB span')
        expected_align = profile['align'] if index == 2 else PAGE
        if p_align != expected_align or (p_paddr & (expected_align - 1)):
            raise ValueError(f'PH{index} alignment is not the audited value')
        if previous_end is None:
            if p_paddr != TARGET_BASE:
                raise ValueError('first loadable segment does not start at 0x8d000000')
        else:
            if p_paddr < previous_end:
                raise ValueError(f'PH{index} overlaps the preceding segment')
            gap = p_paddr - previous_end
            entry['gap'] = gap
            gaps += gap
        previous_end = p_paddr + p_memsz
        cursor = previous_end
        if p_filesz > p_memsz:
            raise ValueError(f'PH{index} has filesz > memsz')
        entry['tail_zero'] = p_memsz - p_filesz
        tail_zero += entry['tail_zero']
        if p_filesz == 0:
            entry['action'] = 'zero'
        else:
            requirement = files_by_index.get(index)
            if requirement is None:
                raise ValueError(f'PH{index} has no matching source file in the manifest')
            if requirement['size'] != p_filesz or requirement['mem_size'] != p_memsz:
                raise ValueError(f'PH{index} source size/mem size differs from {requirement["name"]}')
            entry['action'] = 'copy'
            entry['file'] = requirement['name']
            matched.add(index)
        file_bytes += p_filesz
        mem_bytes += p_memsz
        entries.append(entry)
    missing = sorted(set(files_by_index) - matched)
    if missing:
        raise ValueError(f'manifest program headers not consumed: {missing}')
    if cursor != TARGET_END or previous_end != TARGET_END:
        raise ValueError('last loadable segment does not end at 0x94000000')
    if (file_bytes != profile['sum_filesz'] or mem_bytes != profile['sum_memsz'] or
            tail_zero != profile['sum_zero_fill'] or gaps != profile['gap_total']):
        raise ValueError('per-program-header totals differ from the audited profile')
    if file_bytes + tail_zero + gaps != TARGET_SIZE:
        raise ValueError('filesz + tail zero-fill + gaps does not equal 112 MiB')
    summary = {
        'program_headers': len(entries),
        'loadable_segments': sum(1 for e in entries if e['loadable']),
        'file_segments': sum(1 for e in entries if e['action'] == 'copy'),
        'zero_segments': sum(1 for e in entries if e['action'] == 'zero'),
        'metadata_headers': sum(1 for e in entries if e['action'] == 'meta'),
        'file_bytes': file_bytes,
        'mem_bytes': mem_bytes,
        'tail_zero_bytes': tail_zero,
        'gap_bytes': gaps,
        'span_bytes': TARGET_SIZE,
    }
    if (summary['program_headers'], summary['loadable_segments'], summary['file_segments'],
            summary['zero_segments'], summary['metadata_headers']) != (30, 28, 25, 3, 2):
        raise ValueError(f'unexpected program-header summary: {summary}')
    return {'layout': layout, 'summary': summary, 'entries': entries}


def audit_adt_template(path: Path) -> dict:
    root = wifi.parse_adt(path.read_bytes())
    chosen = root['children']['chosen']
    props = chosen['props']
    def u64(name):
        raw = props.get(name)
        if raw is None or len(raw) != 8:
            raise ValueError(f'/chosen/{name} is missing or not 8 bytes')
        return struct.unpack('<Q', raw)[0]
    dram_base = u64('dram-base')
    dram_size = u64('dram-size')
    if dram_base != 0x80000000 or dram_size != 0x1FCCC0000:
        raise ValueError('payload ADT DRAM range differs from the audited board')
    if u64('darwinboot-memory-size') != 0x100000000:
        raise ValueError('payload ADT owned memory size changed')
    excluded = props.get('darwinboot-memory-excluded')
    outside = props.get('darwinboot-memory-outside')
    if excluded is None or len(excluded) != 16 * MAX_TABLE_SLOTS:
        raise ValueError('payload ADT lacks a 64-slot darwinboot-memory-excluded table')
    if outside is None or len(outside) != 16 * MAX_TABLE_SLOTS:
        raise ValueError('payload ADT lacks a 64-slot darwinboot-memory-outside table')
    if any(excluded) or any(outside):
        raise ValueError('payload ADT runtime tables must be zero templates before DarwinBoot fills them')
    memory_map = chosen['children'].get('memory-map')
    if memory_map is None:
        raise ValueError('payload ADT lacks /chosen/memory-map')
    mm = {key: {'bytes': len(value), 'zero': not any(value)}
          for key, value in memory_map['props'].items() if key != 'name'}
    for required in ('PackedRAMDisk', 'TrustCache', 'GpuAddon'):
        if required not in mm or mm[required] != {'bytes': 16, 'zero': True}:
            raise ValueError(f'payload ADT memory-map placeholder {required} is invalid')
    return {
        'adt_sha256': sha256(path.read_bytes()),
        'dram_base': f'0x{dram_base:x}', 'dram_size': f'0x{dram_size:x}',
        'owned_memory_size': f'0x{u64("darwinboot-memory-size"):x}',
        'excluded_slots': len(excluded) // 16, 'outside_slots': len(outside) // 16,
        'memory_map': mm,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--boot-image', required=True, type=Path)
    parser.add_argument('--mdt', required=True, type=Path)
    parser.add_argument('--manifest', default=ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h', type=Path)
    parser.add_argument('--adt', type=Path, help='optional payload-adt.bin to audit as a pre-DarwinBoot template')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        image = extract_boot_inputs(args.boot_image)
        dtb = image.pop('dtb')
        reserved = wifi.fdt_reserved_audit(dtb)
        regions = [{'name': r['name'], 'compatible': r['compatible'],
                    'base': r['base'], 'size': r['size']} for r in reserved['regions']]
        fixed = audit_fixed_reservations(regions)
        manifest = parse_manifest_header(args.manifest)
        mdt = args.mdt.read_bytes()
        plan = audit_plan(mdt, manifest)
        report = {
            'schema': 1,
            'kind': 'cheeseburger-mss-load-plan-audit',
            'ok': True,
            'image': image,
            'fixed_reservations': fixed,
            'modem_region': {'base': reserved['modem']['base'], 'size': reserved['modem']['size']},
            'mba_region': {'base': reserved['mba']['base'], 'size': reserved['mba']['size']},
            'mdt': {'sha256': sha256(mdt), 'bytes': len(mdt)},
            'plan': plan,
        }
        if args.adt:
            report['adt_template'] = audit_adt_template(args.adt)
    except Exception as error:
        print(f'error: {error}', file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())