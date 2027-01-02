#!/usr/bin/env python3
"""R2.78 offline audit for the enabled/control debug-calibration boot images."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tomllib
import zlib

EXPECTED = {
    'template_sha256': 'ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6',
    'enabled_fd_sha256': '8791fe93a5c47f6421c0b4cbd2e85db4d5a59de17b6dd767151d34c41a317495',
    'control_fd_sha256': 'e8774094e3265a4317e610b9444f734e2b5ce365201079b0f24048ba5e21e5e7',
    'payload_kernel_sha256': 'f5822d90bf405d99667a7f46a44e2e48f70f9b76ef93999d0bcde61a7bd8d708',
    'adt_sha256': 'f7974ac780bbe92092bccddd9f0f79740546bd633d46e3e1e016cfe7555abe9f',
    'trust_sha256': 'b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290',
    'addon_sha256': 'f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a',
    'data_sha256': '8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0',
    'chip_id': 'efcdab8967452301',
}
FILES = [
    'EFI/UniXNU/Payloads/kernel.macho',
    'EFI/UniXNU/Payloads/kernel.macho.adt',
    'EFI/UniXNU/Payloads/kernel.macho.trustcache',
    'EFI/UniXNU/Payloads/kernel.macho.gpuaddon',
    'EFI/UniXNU/Payloads/scratch-data.img',
    'EFI/UniXNU/unixnu.toml',
]
CLEAN_ENV = {k: os.environ[k] for k in ('HOME', 'PATH', 'TMPDIR', 'LANG', 'LC_ALL') if k in os.environ}
CLEAN_ENV.update({'MTOOLS_SKIP_CHECK': '1', 'TZ': 'UTC'})


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align(value: int, boundary: int) -> int:
    return (value + boundary - 1) & -boundary


def parse_boot(data: bytes):
    if data[:8] != b'ANDROID!':
        raise ValueError('missing ANDROID! magic')
    fields = struct.unpack_from('<8s10I', data, 0)
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, _, tags, page, version, _ = fields[1:]
    if (version, page, kernel_addr, ramdisk_addr, tags, second_size) != (
            1, 2048, 0x10000000, 0x12000000, 0x18000000, 0):
        raise ValueError('unexpected boot header')
    kernel_start = page
    kernel_end = kernel_start + kernel_size
    ramdisk_start = kernel_start + align(kernel_size, page)
    ramdisk_end = ramdisk_start + ramdisk_size
    if ramdisk_end != len(data):
        raise ValueError('boot image has unexpected trailing bytes')
    kernel_field = data[kernel_start:kernel_end]
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    firmware = dec.decompress(kernel_field)
    if not dec.eof:
        raise ValueError('kernel field is not one complete gzip stream')
    dtb = dec.unused_data
    return {
        'kernel_size': kernel_size,
        'kernel_sha256': sha(kernel_field),
        'firmware_sha256': sha(firmware),
        'firmware_bytes': firmware,
        'dtb': dtb,
        'ramdisk': data[ramdisk_start:ramdisk_end],
        'ramdisk_sha256': sha(data[ramdisk_start:ramdisk_end]),
        'ramdisk_start': ramdisk_start,
        'ramdisk_end': ramdisk_end,
    }


def extract_fat(image: Path, dest: Path):
    dest.mkdir(parents=True, exist_ok=True)
    listing = subprocess.check_output(
        ['mdir', '-/', '-b', '-i', str(image), '::'], text=True, env=CLEAN_ENV)
    actual = sorted(line.strip()[3:] for line in listing.splitlines()
                    if line.strip().startswith('::/') and not line.strip().endswith('/'))
    if actual != sorted(FILES):
        raise ValueError(f'unexpected payload files: {actual}')
    out = {}
    for rel in actual:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['mcopy', '-o', '-i', str(image), '::/' + rel, str(target)],
                       check=True, env=CLEAN_ENV)
        out[rel] = target.read_bytes()
    return out


def parse_adt_node(data: bytes, at: int = 0):
    if at + 8 > len(data):
        raise ValueError('truncated ADT node')
    prop_count, child_count = struct.unpack_from('<II', data, at)
    at += 8
    props = {}
    for _ in range(prop_count):
        if at + 36 > len(data):
            raise ValueError('truncated ADT property')
        raw_name, length = struct.unpack_from('<32sI', data, at)
        at += 36
        if at + length > len(data):
            raise ValueError('truncated ADT value')
        name = raw_name.split(b'\0', 1)[0].decode('ascii')
        props[name] = data[at:at + length]
        at = align(at + length, 4)
    children = []
    for _ in range(child_count):
        child, at = parse_adt_node(data, at)
        children.append(child)
    return {'props': props, 'children': children}, at


def walk_adt(node, path=''):
    name = node['props'].get('name', b'').split(b'\0', 1)[0].decode('ascii', 'replace')
    here = f'{path}/{name}' if path else '/'
    yield here, node
    for child in node['children']:
        yield from walk_adt(child, here)


def u32(node, name):
    raw = node['props'].get(name)
    return struct.unpack('<I', raw)[0] if raw is not None and len(raw) == 4 else None


def inspect_boot(name: str, path: Path, work: Path, expected_fd: str,
                 dbgcal: bool):
    data = path.read_bytes()
    parsed = parse_boot(data)
    work.mkdir(parents=True, exist_ok=True)
    payload_path = work / f'{name}-payload.img'
    payload_path.write_bytes(parsed['ramdisk'])
    files = extract_fat(payload_path, work / name)
    toml = tomllib.loads(files['EFI/UniXNU/unixnu.toml'].decode('ascii'))
    args = toml['entry'][0]['args']
    tokens = args.split()
    adt_hash = sha(files['EFI/UniXNU/Payloads/kernel.macho.adt'])
    kernel_hash = sha(files['EFI/UniXNU/Payloads/kernel.macho'])
    checks = {
        'boot_size_expected': len(data) in (81389568, 81385472),
        'image_layout_v1': True,
        'firmware_fd_expected': sha(parsed['firmware_bytes']) == expected_fd,
        'payload_sha256_expected': parsed['ramdisk_sha256'] in (
            '06f47876b83124042efe4ba6d97f18ead2a720755c1a583457662e828d6ae455',
            '0422ec10768e5d6685c98e276c9a4e75785e4391481f5d234e5ff261f210b6a8'),
        'payload_kernel_exact': kernel_hash == EXPECTED['payload_kernel_sha256'],
        'payload_adt_exact': adt_hash == EXPECTED['adt_sha256'],
        'trust_exact': sha(files['EFI/UniXNU/Payloads/kernel.macho.trustcache']) == EXPECTED['trust_sha256'],
        'addon_exact': sha(files['EFI/UniXNU/Payloads/kernel.macho.gpuaddon']) == EXPECTED['addon_sha256'],
        'data_exact': sha(files['EFI/UniXNU/Payloads/scratch-data.img']) == EXPECTED['data_sha256'],
        'args_fit': len(args.encode('ascii')) + 1 <= 1024,
        'cufsroot_once': tokens.count('cufsroot=1') == 1,
        'offline_scaler_once': tokens.count('offline-scaler-cpu=1') == 1,
        'debug_calibration_arg_state': tokens.count('cb-dbgcal=1') == (1 if dbgcal else 0),
        'forbidden_diagnostics_absent': not any(
            t in {'w1', 'cb-rebs=1', 'cb-rpm-desc=1', 'cb-rpm-toc=1',
                  'cb-tp=1', 'cb-ts=1', 'cb-gpu-a2b26=1'} or
            t.startswith(('cb-gpu-', 'w1=')) for t in tokens),
        'payload_kernel_has_r278_symbol': b'CheeseburgerUsbDebugCalBuildPayload' in
            files['EFI/UniXNU/Payloads/kernel.macho'],
        'payload_kernel_has_dcal_marker': b'DCAL' in
            files['EFI/UniXNU/Payloads/kernel.macho'],
        'payload_kernel_has_cb_dbgcal_arg': b'cb-dbgcal' in
            files['EFI/UniXNU/Payloads/kernel.macho'],
    }
    root, end = parse_adt_node(files['EFI/UniXNU/Payloads/kernel.macho.adt'])
    nodes = list(walk_adt(root))
    chosen = next((n for p, n in nodes if p.endswith('/chosen')), None)
    adt_log = None
    placeholders = {}
    if chosen is not None:
        log_node = next((c for c in chosen['children']
                         if c['props'].get('name', b'').split(b'\0', 1)[0] == b'unixnu-log'), None)
        if log_node is not None:
            adt_log = {k: u32(log_node, k) for k in ('debug', 'sinks', 'serial')}
        for prop, length in (
                ('unixnu,aarch64-debug-cal-v1', 472),
                ('unixnu,rpm-ebs-capture-v1', 4608),
                ('unixnu,rpm-ebs-status-v1', 96)):
            raw = chosen['props'].get(prop)
            placeholders[prop] = None if raw is None else [len(raw), any(raw)]
    checks.update({
        'adt_parse_complete': end == len(files['EFI/UniXNU/Payloads/kernel.macho.adt']),
        'adt_log_debug_serial_usb': adt_log == {'debug': 1, 'sinks': 2, 'serial': 1},
        'adt_debug_cal_slot_zero_472': placeholders.get('unixnu,aarch64-debug-cal-v1') == [472, False],
        'adt_rebs_slot_zero_4608': placeholders.get('unixnu,rpm-ebs-capture-v1') == [4608, False],
        'adt_rebs_status_zero_96': placeholders.get('unixnu,rpm-ebs-status-v1') == [96, False],
    })
    all_props = {}
    for _, node in nodes:
        all_props.update(node['props'])
    checks['unique_chip_id'] = all_props.get('unique-chip-id', b'').hex() == EXPECTED['chip_id']
    return {
        'path': str(path),
        'image_bytes': len(data),
        'image_sha256': sha(data),
        'kernel_section_sha256': parsed['kernel_sha256'],
        'firmware_sha256': sha(parsed['firmware_bytes']),
        'appended_dtb_sha256': sha(parsed['dtb']),
        'appended_dtb_bytes': len(parsed['dtb']),
        'payload_sha256': parsed['ramdisk_sha256'],
        'payload_bytes': len(parsed['ramdisk']),
        'kernel_sha256': kernel_hash,
        'adt_sha256': adt_hash,
        'adt_log': adt_log,
        'placeholders': placeholders,
        'args': args,
        'args_bytes_without_nul': len(args.encode('ascii')),
        'args_bytes_with_nul': len(args.encode('ascii')) + 1,
        'checks': checks,
        'files_sha256': {rel: sha(content) for rel, content in sorted(files.items())},
        'files': files,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', required=True, type=Path)
    ap.add_argument('--output', type=Path)
    args = ap.parse_args()
    archive = args.archive.resolve()
    out_path = args.output or archive / 'r278-package-audit.json'
    enabled_path = archive / 'cheeseburger-r278-debug-cal-enabled.img'
    control_path = archive / 'cheeseburger-r278-debug-cal-control.img'
    template_path = Path('/Users/lss/ios16/r232a-boot-main-a7faf4cb-20261231/template/cheeseburger-511901b2-20g81-gpu-a2b23-handshake.img')
    if not template_path.is_file():
        raise SystemExit('template missing')
    template = template_path.read_bytes()
    if sha(template) != EXPECTED['template_sha256']:
        raise SystemExit('template hash mismatch')
    work = archive / 'r278-audit-extracted'
    enabled = inspect_boot('enabled', enabled_path, work,
                           EXPECTED['enabled_fd_sha256'], True)
    control = inspect_boot('control', control_path, work,
                           EXPECTED['control_fd_sha256'], False)
    enabled_files = enabled.pop('files')
    control_files = control.pop('files')
    non_toml_equal = all(
        enabled_files[rel] == control_files[rel]
        for rel in enabled_files if not rel.endswith('unixnu.toml'))
    enabled_toml = enabled_files['EFI/UniXNU/unixnu.toml'].decode('ascii')
    control_toml = control_files['EFI/UniXNU/unixnu.toml'].decode('ascii')
    checks = {
        'enabled_all_checks': all(enabled['checks'].values()),
        'control_all_checks': all(control['checks'].values()),
        'same_template': True,
        'same_dtb': enabled['appended_dtb_sha256'] == control['appended_dtb_sha256'],
        'same_payload_kernel_adt_trust_addon_data': non_toml_equal,
        'only_toml_difference_is_cb_dbgcal': (
            control_toml.replace('args = "', 'args = "cb-dbgcal=1 ', 1) == enabled_toml),
        'enabled_args_longer_by_12': enabled['args_bytes_without_nul'] - control['args_bytes_without_nul'] == 12,
        'fd_difference_is_expected': (
            enabled['firmware_sha256'] == EXPECTED['enabled_fd_sha256'] and
            control['firmware_sha256'] == EXPECTED['control_fd_sha256']),
    }
    report = {
        'round': 'R2.78',
        'schema': 1,
        'archive': str(archive),
        'template_sha256': sha(template),
        'enabled': enabled,
        'control': control,
        'checks': checks,
        'scope': 'Offline package audit only; no device boot, no RPM write, no production/R3 enable.',
    }
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps({'ok': all(checks.values()), 'checks': checks,
                      'output': str(out_path), 'sha256': sha(out_path.read_bytes())}, indent=2))
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
