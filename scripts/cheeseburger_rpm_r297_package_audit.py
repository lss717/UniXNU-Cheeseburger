#!/usr/bin/env python3
"""R2.97 offline package audit for the same-boot RPM trace bundle image."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tomllib

from cheeseburger_rpm_r278_audit import parse_adt_node, parse_boot, walk_adt
from cheeseburger_rpm_r280_audit import inspect_image


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def token_checks(tokens: list[str]) -> dict:
    required = ['cb-usbdiag=1', 'cb-rebs=1', 'cb-rpm-bundle=1']
    forbidden = [
        t for t in tokens
        if t in {'cb-rebs=1', 'cb-usbdiag=1'} and t not in required
        or t in {'cb-dbgcal=1', 'w1', 'w1=18', 'w1=34',
                 'cb-rpm-desc=1', 'cb-rpm-toc=1'}
        or t.startswith(('w1=', 'cb-bt-', 'cb-gpu-', 'cb-tp=', 'cb-ts='))
        or (t.startswith('cb-rpm-') and t not in required)
    ]
    return {
        'cb_usbdiag_once': tokens.count('cb-usbdiag=1') == 1,
        'cb_rebs_once': tokens.count('cb-rebs=1') == 1,
        'cb_rpm_bundle_once': tokens.count('cb-rpm-bundle=1') == 1,
        'cufsroot_once': tokens.count('cufsroot=1') == 1,
        'offline_scaler_once': tokens.count('offline-scaler-cpu=1') == 1,
        'no_forbidden_experiment_args': not forbidden,
        'forbidden_args': forbidden,
    }


def chosen_placeholders(adt_blob: bytes) -> tuple[dict, bool]:
    root, end = parse_adt_node(adt_blob)
    chosen = next((node for path, node in walk_adt(root)
                   if path.endswith('/chosen')), None)
    if chosen is None:
        return {}, end == len(adt_blob)
    out = {}
    for prop in (
            'unixnu,rpm-usb-diag-v1',
            'unixnu,aarch64-debug-cal-v1',
            'unixnu,rpm-ebs-capture-v1',
            'unixnu,rpm-ebs-status-v1'):
        raw = chosen['props'].get(prop)
        out[prop] = None if raw is None else {'length': len(raw),
                                              'all_zero': not any(raw)}
    return out, end == len(adt_blob)


def audit(archive: Path, image_name: str = 'cheeseburger-r297-bundle.img') -> dict:
    archive = archive.resolve()
    image_path = archive / image_name
    verify_path = archive / 'verify.json'
    pack_path = image_path.with_suffix(image_path.suffix + '.json')
    if not pack_path.is_file():
        pack_path = archive / 'pack.json'
    payload_path = archive / 'artifacts/r297-payload.img'
    payload_json_path = archive / 'artifacts/r297-payload.json'
    base_kernel_path = archive / 'artifacts/r297-base-kernel.macho'
    patched_kernel_path = archive / 'artifacts/r297-kernel.macho'
    adt_path = archive / 'artifacts/r297-adt.bin'
    trust_path = archive / 'artifacts/r297-trustcache.bundle'
    for path in (image_path, verify_path, pack_path, payload_path,
                 payload_json_path, base_kernel_path, patched_kernel_path,
                 adt_path, trust_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    x = inspect_image(image_path, archive / 'audit-extracted', 'r297')
    verify = json.loads(verify_path.read_text(encoding='utf-8'))
    payload = json.loads(payload_json_path.read_text(encoding='utf-8'))
    pack = json.loads(pack_path.read_text(encoding='utf-8'))
    payload_bytes = payload_path.read_bytes()
    base_kernel = base_kernel_path.read_bytes()
    patched_kernel = patched_kernel_path.read_bytes()
    adt = adt_path.read_bytes()
    trust = trust_path.read_bytes()
    placeholders, adt_complete = chosen_placeholders(adt)
    toml = tomllib.loads(x['files']['EFI/UniXNU/unixnu.toml'].decode('ascii'))
    logging = toml.get('logging', {})
    target = toml['entry'][0]
    tokens = x['args_tokens']
    tcheck = token_checks(tokens)
    forbidden_args = tcheck.pop('forbidden_args')

    payload_json_sha = payload.get('payload_sha256')
    kernel_json_sha = payload.get('kernel_sha256')
    payload_kernel_sha = payload.get('payload_kernel_sha256')
    checks = {
        'verify_payload_matches': verify.get('payload_matches_source') is True,
        'verify_kernel_matches': verify.get('kernel_matches_source') is True,
        'verify_adt_matches': verify.get('adt_matches_source') is True,
        'verify_trust_matches': verify.get('trust_cache_matches_source') is True,
        'verify_trust_valid': verify.get('trust_cache_valid_for_darwinboot') is True,
        'verify_adt_trust_mapping': verify.get('adt_trust_cache_mapping') is True,
        'boot_sha_matches_verify': verify.get('boot_sha256') == x['image_sha256'],
        'embedded_payload_exact': x['payload_sha256'] == sha(payload_bytes) == payload_json_sha,
        'embedded_firmware_exact': x['firmware_sha256'] == '649aa0dfd5cf77c60b66da32b102565d1b28e5bcd96800d4b4cae33eea298fd1',
        'base_kernel_matches_payload_json': sha(base_kernel) == kernel_json_sha,
        'patched_kernel_matches_payload_json': sha(patched_kernel) == payload_kernel_sha,
        'embedded_kernel_exact_to_extracted': (
            embedded_kernel_bytes is None or sha(embedded_kernel_bytes) == payload_kernel_sha),
        'verify_embedded_kernel_matches': verify.get('embedded_kernel_sha256') == payload_kernel_sha,
        'embedded_adt_exact': x['adt_sha256'] == sha(adt) == payload.get('adt_sha256'),
        'embedded_trust_exact': x['trust_sha256'] == sha(trust) == payload.get('trust_cache_sha256'),
        'addon_matches_payload_json': x['addon_sha256'] == payload['gpu_addon_sha256'],
        'data_matches_payload_json': x['data_sha256'] == payload['data_ramdisk_sha256'],
        'payload_args_match_effective_args': payload['kernel_args'] == x['args'],
        'args_1021_plus_nul': x['args_bytes_with_nul'] == 1022,
        'args_within_1024': x['args_bytes_with_nul'] <= 1024,
        'adt_parse_complete': x['adt_parse_complete'] and adt_complete,
        'adt_debug_serial_usb': x['adt_log'] == {'debug': 1, 'sinks': 2, 'serial': 1},
        'toml_logging_debug': logging.get('debug') is True,
        'usbdiag_slot_640_zero': placeholders.get('unixnu,rpm-usb-diag-v1') ==
            {'length': 640, 'all_zero': True},
        'other_diagnostic_slots_zero': all(
            placeholders.get(p) == {'length': n, 'all_zero': True}
            for p, n in (
                ('unixnu,aarch64-debug-cal-v1', 472),
                ('unixnu,rpm-ebs-capture-v1', 4608),
                ('unixnu,rpm-ebs-status-v1', 96))),
        'unique_chip_id_seed': x['unique_chip_id'] == 'efcdab8967452301',
        'template_dtb_preserved': x['appended_dtb_sha256'] == sha(parse_boot(
            Path(pack['template']).read_bytes())['dtb']),
        'payload_fits_template_ramdisk': len(payload_bytes) <= len(parse_boot(
            Path(pack['template']).read_bytes())['ramdisk']),
        'entry_probe_no_reset': target.get('args') == x['args'] and
            pack.get('command_line_limit_bytes') == 1024,
        'bundle_producer_present_in_kernel': b'cb-rpm-bundle' in patched_kernel,
        'trace_magic_present_in_kernel': b'\x37\x39\x32\x52' in patched_kernel,
        **tcheck,
    }
    result = {
        'round': 'R2.97',
        'schema': 1,
        'status': 'offline_package_verified_pending_single_ram_boot' if all(checks.values()) else 'failed',
        'archive': str(archive),
        'image': {
            'bytes': x['image_bytes'],
            'sha256': x['image_sha256'],
            'firmware_sha256': x['firmware_sha256'],
            'kernel_section_sha256': x['kernel_section_sha256'],
            'payload_sha256': x['payload_sha256'],
            'kernel_sha256': x['kernel_sha256'],
            'base_kernel_sha256': sha(base_kernel),
            'patched_kernel_sha256': sha(patched_kernel),
            'adt_sha256': x['adt_sha256'],
            'trust_sha256': x['trust_sha256'],
            'addon_sha256': x['addon_sha256'],
            'data_sha256': x['data_sha256'],
            'toml_sha256': x['toml_sha256'],
            'appended_dtb_sha256': x['appended_dtb_sha256'],
            'appended_dtb_bytes': x['appended_dtb_bytes'],
        },
        'args': {
            'line': x['args'], 'tokens': tokens,
            'bytes_without_nul': x['args_bytes_without_nul'],
            'bytes_with_nul': x['args_bytes_with_nul'],
            'limit': 1024,
        },
        'adt_log': x['adt_log'],
        'placeholders': placeholders,
        'forbidden_args': forbidden_args,
        'checks': checks,
        'scope': 'Offline same-boot diagnostic trace bundle package only; no hardware evidence and no RPM/SCM/SSR authorization.',
    }
    out = archive / 'r297-package-audit.json'
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--image-name', default='cheeseburger-r297-bundle.img')
    args = ap.parse_args()
    result = audit(args.archive, args.image_name)
    print(json.dumps({'status': result['status'], 'checks': result['checks'],
                      'image': result['image']}, indent=2, sort_keys=True))
    return 0 if result['status'].startswith('offline_package_verified') else 1


if __name__ == '__main__':
    raise SystemExit(main())