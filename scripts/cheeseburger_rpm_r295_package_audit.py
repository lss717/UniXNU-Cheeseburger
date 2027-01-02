#!/usr/bin/env python3
"""R2.95 offline package audit for the read-only USB diagnostic image."""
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
    forbidden = [
        t for t in tokens
        if t in {'cb-rebs=1', 'cb-dbgcal=1', 'w1', 'w1=18', 'w1=34'}
        or t.startswith(('w1=', 'cb-rpm-', 'cb-gpu-', 'cb-tp=', 'cb-ts='))
    ]
    return {
        'cb_usbdiag_once': tokens.count('cb-usbdiag=1') == 1,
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


def audit(archive: Path, image_name: str = 'cheeseburger-r295-usbdiag.img') -> dict:
    archive = archive.resolve()
    image_path = archive / image_name
    verify_path = archive / 'verify.json'
    pack_path = image_path.with_suffix(image_path.suffix + '.json')
    fd_path = archive / 'artifacts/on-MSM8998PKG_UEFI.fd'
    payload_path = archive / 'artifacts/r295-payload.img'
    payload_json_path = archive / 'artifacts/r295-payload.json'
    embedded_dir = archive / 'artifacts/payload-extracted'
    embedded_kernel_path = embedded_dir / 'kernel.macho'
    embedded_adt_path = embedded_dir / 'kernel.macho.adt'
    embedded_trust_path = embedded_dir / 'kernel.macho.trustcache'
    for path in (image_path, verify_path, pack_path, fd_path, payload_path,
                 payload_json_path, embedded_kernel_path, embedded_adt_path,
                 embedded_trust_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    x = inspect_image(image_path, archive / 'audit-extracted', 'r295')
    verify = json.loads(verify_path.read_text(encoding='utf-8'))
    payload = json.loads(payload_json_path.read_text(encoding='utf-8'))
    pack = json.loads(pack_path.read_text(encoding='utf-8'))
    fd = fd_path.read_bytes()
    payload_bytes = payload_path.read_bytes()
    embedded_kernel = embedded_kernel_path.read_bytes()
    embedded_adt = embedded_adt_path.read_bytes()
    embedded_trust = embedded_trust_path.read_bytes()
    placeholders, adt_complete = chosen_placeholders(embedded_adt)
    toml = tomllib.loads(x['files']['EFI/UniXNU/unixnu.toml'].decode('ascii'))
    logging = toml.get('logging', {})
    target = toml['entry'][0]
    tokens = x['args_tokens']
    tcheck = token_checks(tokens)
    forbidden_args = tcheck.pop('forbidden_args')

    checks = {
        'verify_payload_matches': verify.get('payload_matches_source') is True,
        'verify_kernel_matches': verify.get('kernel_matches_source') is True,
        'verify_adt_matches': verify.get('adt_matches_source') is True,
        'verify_trust_matches': verify.get('trust_cache_matches_source') is True,
        'verify_trust_valid': verify.get('trust_cache_valid_for_darwinboot') is True,
        'verify_adt_trust_mapping': verify.get('adt_trust_cache_mapping') is True,
        'boot_sha_matches_verify': verify.get('boot_sha256') == x['image_sha256'],
        'embedded_payload_exact': x['payload_sha256'] == sha(payload_bytes) == payload['payload_sha256'],
        'embedded_firmware_exact': x['firmware_sha256'] == sha(fd),
        'embedded_kernel_exact': x['kernel_sha256'] == sha(embedded_kernel) == payload['payload_kernel_sha256'],
        'embedded_adt_exact': x['adt_sha256'] == sha(embedded_adt) == payload['adt_sha256'],
        'embedded_trust_exact': x['trust_sha256'] == sha(embedded_trust) == payload['trust_cache_sha256'],
        'addon_matches_payload_json': x['addon_sha256'] == payload['gpu_addon_sha256'],
        'data_matches_payload_json': x['data_sha256'] == payload['data_ramdisk_sha256'],
        'payload_args_match_effective_args': payload['kernel_args'] == x['args'],
        'args_995_plus_nul': x['args_bytes_with_nul'] == 996,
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
        **tcheck,
    }
    result = {
        'round': 'R2.95',
        'schema': 1,
        'status': 'offline_package_verified_pending_single_ram_boot' if all(checks.values()) else 'failed',
        'archive': str(archive),
        'image': {
            'bytes': x['image_bytes'],
            'sha256': x['image_sha256'],
            'template_bytes': len(Path(pack['template']).read_bytes()),
            'delta_vs_template': x['image_bytes'] - len(Path(pack['template']).read_bytes()),
            'firmware_sha256': x['firmware_sha256'],
            'kernel_section_sha256': x['kernel_section_sha256'],
            'payload_sha256': x['payload_sha256'],
            'kernel_sha256': x['kernel_sha256'],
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
        'scope': 'Offline read-only USB diagnostic package only; no hardware evidence and no RPM/SCM/SSR authorization.',
    }
    out = archive / 'r295-package-audit.json'
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--image-name', default='cheeseburger-r295-usbdiag.img')
    args = ap.parse_args()
    result = audit(args.archive, args.image_name)
    print(json.dumps({'status': result['status'], 'checks': result['checks'],
                      'image': result['image']}, indent=2, sort_keys=True))
    return 0 if result['status'].startswith('offline_package_verified') else 1


if __name__ == '__main__':
    raise SystemExit(main())
