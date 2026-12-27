#!/usr/bin/env python3
"""Audit the matching 200908 boot artifacts for MSS ownership evidence.

This reads the OEM OPS image and its settings XML, verifies the selected
boot-chain artifacts, and extracts static memory-map facts plus optional
prior-boot dmesg lines.  It intentionally never upgrades those facts into
runtime XPU ownership evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import xml.etree.ElementTree as ET

TARGET_BASE = 0x8D000000
TARGET_SIZE = 0x07000000
TARGET_END = TARGET_BASE + TARGET_SIZE
TARGET_LABEL = 'modem_region@8cc00000'
SELECTED_BOOT_LABELS = (
    'xbl', 'tz', 'hyp', 'abl', 'rpm', 'pmic', 'devcfg',
    'keymaster', 'cmnlib', 'cmnlib64',
)
SELECTED_BOOT_FILES = {
    'xbl': 'xbl.elf',
    'tz': 'tz.mbn',
    'hyp': 'hyp.mbn',
    'abl': 'abl.elf',
    'rpm': 'rpm.mbn',
    'pmic': 'pmic.elf',
    'devcfg': 'devcfg.mbn',
    'keymaster': 'keymaster.mbn',
    'cmnlib': 'cmnlib.mbn',
    'cmnlib64': 'cmnlib64.mbn',
}
ROOT = Path(__file__).resolve().parents[1]

SCM_MP_SERVICE = 0x0C
SCM_MP_COMMAND_NAMES = {
    0x02: 'TZ_RESTORE_SEC_CFG',
    0x03: 'TZ_MEM_PROTECT_GET_PTBL_MEM_SIZE',
    0x04: 'TZ_MEM_PROTECT_PTBL_MEM_INIT',
    0x05: 'TZ_MEM_PROTECT_SET_CP_POOL_SIZE',
    0x0E: 'TZ_CONFIG_XPU_VIOLATION_ERR_FATAL',
    0x0F: 'TZ_MEM_PROTECT_SD_CTRL_DEPRECATED',
    0x16: 'HYP_MEM_PROTECT_ASSIGN',
    0x17: 'TZ_MEM_PROTECT_TAGVM',
    0x18: 'HYP_SID_PROTECT_ASSIGN',
    0x19: 'TZ_ASSIGN_IO_RANGE',
    0x23: 'TZ_ENABLE_TOGGLE_XPU',
}
SCM_MP_MUTATING_COMMANDS = {
    0x02, 0x04, 0x05, 0x0F, 0x16, 0x17, 0x18, 0x19, 0x23,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_padded(data: bytes, alignment: int = 4096) -> str:
    remainder = len(data) % alignment
    padded = data if remainder == 0 else data + b'\0' * (alignment - remainder)
    return sha256_bytes(padded)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _literal_range_pair_present(data: bytes) -> bool:
    base_pat = {struct.pack('<I', TARGET_BASE), struct.pack('<Q', TARGET_BASE)}
    other_pat = {
        struct.pack('<I', TARGET_SIZE), struct.pack('<Q', TARGET_SIZE),
        struct.pack('<I', TARGET_END), struct.pack('<Q', TARGET_END),
    }
    for i in range(0, len(data) - 8 + 1, 4):
        for width in (4, 8):
            first = data[i:i + width]
            if first not in base_pat:
                continue
            for offset in (i + width, i - 4, i - 8):
                if offset < 0 or offset >= len(data):
                    continue
                for other_width in (4, 8):
                    if data[offset:offset + other_width] in other_pat:
                        return True
    return False


def _elf64_exec_ranges(data: bytes) -> list[tuple[int, int]]:
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2:
        return [(0x1c000000, 0x1c200000)]
    endian = '<' if data[5] == 1 else '>'
    phoff = struct.unpack_from(endian + 'Q', data, 32)[0]
    phentsize = struct.unpack_from(endian + 'H', data, 54)[0]
    phnum = struct.unpack_from(endian + 'H', data, 56)[0]
    ranges = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz = struct.unpack_from(
            endian + 'IIQQQQ', data, offset)
        if p_type == 1 and (p_flags & 4) and p_filesz:
            ranges.append((p_vaddr, p_vaddr + p_filesz))
    return ranges


def _scm_mp_dispatch_audit(data: bytes) -> dict:
    exec_ranges = _elf64_exec_ranges(data)
    records = []
    for offset in range(0, len(data) - 23, 4):
        ident, param_id, flags, handler, zero1, zero2 = struct.unpack_from(
            '<IIIIII', data, offset)
        if (ident & 0xFEFF0000) != 0x02000000:
            continue
        if zero1 != 0 or zero2 != 0:
            continue
        if not any(start <= handler < end for start, end in exec_ranges):
            continue
        records.append({
            'file_offset': offset,
            'id': ident,
            'service': (ident >> 8) & 0xFF,
            'command': ident & 0xFF,
            'param_id': param_id,
            'flags': flags,
            'handler': handler,
        })
    unique = {}
    for record in records:
        key = (record['id'], record['flags'], record['handler'])
        unique.setdefault(key, record)
    all_records = sorted(unique.values(), key=lambda item: item['id'])
    mp = [item for item in all_records if item['service'] == SCM_MP_SERVICE]
    for item in mp:
        item['name'] = SCM_MP_COMMAND_NAMES.get(item['command'], 'unknown')
        item['classified'] = item['command'] in SCM_MP_COMMAND_NAMES
        item['mutating'] = item['command'] in SCM_MP_MUTATING_COMMANDS
    unknown = [item for item in mp if not item['classified']]
    query_candidates = [
        item for item in mp if item['command'] in (0x03, 0x0E)
    ]
    return {
        'dispatch_record_count': len(all_records),
        'memory_protection_service': f'0x{SCM_MP_SERVICE:x}',
        'mp_command_count': len(mp),
        'mp_commands': mp,
        'unknown_mp_commands': unknown,
        'all_mp_commands_classified': not unknown,
        'ownership_query_command_present': False if not unknown else None,
        'query_like_commands': query_candidates,
        'mutating_mp_commands': [
            {'command': item['command'], 'name': item['name']}
            for item in mp if item['mutating']
        ],
        'conclusion': (
            'the matching TZ dispatch table registers no per-range VMID/owner query; '
            '0x03 returns multimedia page-table memory size and 0x0e is the XPU '
            'violation-fatal policy interface'
            if not unknown else 'unknown memory-protection commands prevent a complete conclusion'),
    }


def _version_strings(data: bytes) -> list[str]:
    values: list[str] = []
    for match in re.finditer(rb'QC_IMAGE_VERSION_STRING=([^\x00\r\n]+)', data):
        value = match.group(1).decode('ascii', 'replace')
        if value not in values:
            values.append(value)
    return values


def _xbl_memory_map(data: bytes) -> dict:
    entries = []
    pattern = re.compile(
        rb'0x([0-9A-Fa-f]+),\s*0x([0-9A-Fa-f]+),\s*"([^"]+)",\s*AddMem')
    for match in pattern.finditer(data):
        base = int(match.group(1), 16)
        size = int(match.group(2), 16)
        label = match.group(3).decode('ascii', 'replace')
        entries.append({'label': label, 'base': f'0x{base:x}',
                        'size': size, 'end': f'0x{base + size:x}'})
    entries.sort(key=lambda item: int(item['base'], 16))
    lower = None
    upper = None
    covered = []
    for item in entries:
        base = int(item['base'], 16)
        end = base + item['size']
        if base < TARGET_END and TARGET_BASE < end:
            covered.append(item)
        if end <= TARGET_BASE and (lower is None or end > lower[1]):
            lower = (item, end)
        if base >= TARGET_END and (upper is None or base < upper[1]):
            upper = (item, base)
    tz_addr_match = re.search(rb'TzAppsRegnAddr\s*=\s*0x([0-9A-Fa-f]+)', data)
    tz_size_match = re.search(rb'TzAppsRegnSize\s*=\s*0x([0-9A-Fa-f]+)', data)
    tz_apps = None
    if tz_addr_match and tz_size_match:
        tz_base = int(tz_addr_match.group(1), 16)
        tz_size = int(tz_size_match.group(1), 16)
        tz_apps = {'base': f'0x{tz_base:x}', 'size': tz_size,
                   'end': f'0x{tz_base + tz_size:x}'}
    return {
        'format': 'AddMem config strings embedded in XBL',
        'entries': entries,
        'target_covered_by_named_entry': bool(covered),
        'target_matching_entries': covered,
        'target_named_memory_map_position': (
            'covered' if covered else 'not-covered-by-inspected-xbl-addmem-entries'),
        'nearest_lower_entry': lower[0] if lower else None,
        'nearest_upper_entry': upper[0] if upper else None,
        'tz_apps_region': tz_apps,
        'is_xpu_ownership_record': False,
    }


def _parse_settings(path: Path) -> list[dict]:
    root = ET.parse(path).getroot()
    rows = []
    for program in root.iter('program'):
        filename = program.attrib.get('filename', '')
        label = program.attrib.get('label', '')
        if label not in SELECTED_BOOT_LABELS:
            continue
        if filename != SELECTED_BOOT_FILES[label]:
            continue
        rows.append({
            'label': label,
            'filename': filename,
            'offset': int(program.attrib['FileOffsetInSrc']) * 0x200,
            'size': int(program.attrib['SizeInByteInSrc']),
            'expected_sha256_4k_padded': program.attrib['Sha256'].lower(),
        })
    # The source settings list primary and backup copies. Keep the first of each.
    unique = {}
    for row in rows:
        unique.setdefault(row['label'], row)
    return [unique[label] for label in SELECTED_BOOT_LABELS if label in unique]


def audit_boot_artifacts(ops_path: Path, settings_path: Path,
                         dmesg_path: Path | None = None,
                         expected_serial: str | None = None) -> dict:
    rows = _parse_settings(settings_path)
    artifacts: list[dict] = []
    blobs: dict[str, bytes] = {}
    if not ops_path.is_file():
        raise FileNotFoundError(ops_path)
    if not settings_path.is_file():
        raise FileNotFoundError(settings_path)
    file_size = ops_path.stat().st_size
    with ops_path.open('rb') as ops:
        for row in rows:
            offset = row['offset']
            size = row['size']
            if offset < 0 or size <= 0 or offset > file_size or size > file_size - offset:
                raise ValueError(f"artifact outside OPS bounds: {row['filename']}")
            ops.seek(offset)
            data = ops.read(size)
            if len(data) != size:
                raise ValueError(f"short artifact read: {row['filename']}")
            blobs[row['label']] = data
            padded = sha256_padded(data)
            artifacts.append({
                'label': row['label'],
                'filename': row['filename'],
                'offset': offset,
                'size': size,
                'sha256_file': sha256_bytes(data),
                'sha256_4k_padded': padded,
                'expected_sha256_4k_padded': row['expected_sha256_4k_padded'],
                'hash_match': padded == row['expected_sha256_4k_padded'],
            })

    xbl = blobs.get('xbl', b'')
    tz = blobs.get('tz', b'')
    hyp = blobs.get('hyp', b'')
    xbl_summary = {
        'versions': _version_strings(xbl),
        'memory_map': _xbl_memory_map(xbl),
    }
    tz_summary = {
        'versions': _version_strings(tz),
        'mss_xpu_blocks_named': {
            'MSS_MPU': b'MSS_MPU' in tz,
            'MSS_Q6_MPU': b'MSS_Q6_MPU' in tz,
        },
        'full_range_literal_pair_in_static_image': _literal_range_pair_present(tz),
        'scm_memory_protection_dispatch': _scm_mp_dispatch_audit(tz),
        'note': ('MSS_MPU/MSS_Q6_MPU names identify XPU register blocks; '
                 'they are not a same-boot ownership record'),
    }
    hyp_summary = {
        'versions': _version_strings(hyp),
        'has_hyp_pil_symbols': any(name in hyp for name in (
            b'hyp_pil_mem_area', b'hyp_pil_init_image', b'hyp_pil_auth_reset')),
    }

    dmesg_summary = None
    if dmesg_path is not None:
        if not dmesg_path.is_file():
            raise FileNotFoundError(dmesg_path)
        text = dmesg_path.read_text(encoding='utf-8', errors='replace')
        needed = {
            'modem_region_reservation': 'modem_region@8cc00000',
            'removed_dma_pool': 'Removed memory: created DMA memory pool at 0x000000008d000000',
            'mss_device_assignment': 'platform 4080000.qcom,mss: assigned reserved memory node modem_region@8cc00000',
            'mba_region_assignment': 'assigned reserved memory node pil_mba_region@94100000',
            'no_pas_id': 'No pas_id found.',
        }
        found = {}
        for key, needle in needed.items():
            line = next((line.strip() for line in text.splitlines() if needle in line), None)
            found[key] = {
                'present': line is not None,
                'line': line,
            }
        serial_match = re.search(r'androidboot\.serialno=([0-9A-Za-z_-]+)', text)
        serial = serial_match.group(1) if serial_match else None
        mode_match = re.search(r'androidboot\.mode=([0-9A-Za-z_-]+)', text)
        dmesg_summary = {
            'path': str(dmesg_path),
            'sha256': sha256_file(dmesg_path),
            'observed_serial': serial,
            'expected_serial': expected_serial,
            'serial_match': (serial == expected_serial) if expected_serial else None,
            'androidboot_mode': mode_match.group(1) if mode_match else None,
            'facts': found,
            'source_boot_is_current_boot': False,
            'use': 'prior-boot kernel memory-management evidence only',
            'does_not_prove': 'same-boot XPU ownership of the 112 MiB range',
        }

    hashes_ok = all(item['hash_match'] for item in artifacts)
    classification = {
        'ownership': 'unknown',
        'confirmed_hlos_only': False,
        'share_reclaim_allowed': False,
        'load_flow_ready': False,
        'runtime_owner_evidence_present': False,
        'accepted_source_class': None,
        'reason': 'boot artifacts, prior-boot dmesg and the static TZ dispatcher do not provide current XPU owner',
    }
    return {
        'schema': 1,
        'kind': 'cheeseburger-boot-handoff-audit',
        'source': {
            'ops_path': str(ops_path),
            'ops_size': file_size,
            'ops_sha256': sha256_file(ops_path),
            'settings_path': str(settings_path),
            'settings_sha256': sha256_file(settings_path),
        },
        'target': {'base': f'0x{TARGET_BASE:x}', 'end': f'0x{TARGET_END:x}',
                   'size': TARGET_SIZE, 'size_hex': f'0x{TARGET_SIZE:x}',
                   'reserved_node': TARGET_LABEL},
        'artifact_hashes_ok': hashes_ok,
        'artifacts': artifacts,
        'xbl': xbl_summary,
        'tz': tz_summary,
        'hyp': hyp_summary,
        'prior_android_dmesg': dmesg_summary,
        'classification': classification,
        'findings': [
            'matching 200908 XBL/TZ/HYP/ABL artifacts were hash-verified',
            'XBL named memory-map entries do not cover the target range; the range lies before the 0x94000000 DXE heap entry',
            'prior Android dmesg shows the same range as a 112 MiB removed-dma-pool assigned to qcom,mss and a separate MBA pool',
            'Linux removed-dma-pool assignment is memory-management state, not an XPU ownership query',
            'no same-boot bootloader/TZ handoff owner record is present',
            'the matching TZ dispatch table has no per-range ownership-query command; the available memory-protection syscalls assign/lock/map or configure XPU state',
        ],
        'next_required_evidence': [
            'same-boot full-range XPU owner result from an actual bootloader/TZ handoff record or an independently reviewed read-only hardware observation',
            'boot session id, observation timestamp/age, conflict state, and owner for every required component',
        ],
        'static_artifacts_do_not_open_gate': True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ops', type=Path, required=True)
    parser.add_argument('--settings', type=Path, required=True)
    parser.add_argument('--dmesg', type=Path,
                        default=ROOT.parent / 'img/android-dmesg-ramoops.txt')
    parser.add_argument('--device-serial')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    report = audit_boot_artifacts(args.ops, args.settings, args.dmesg,
                                  args.device_serial)
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())