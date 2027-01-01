#!/usr/bin/env python3
"""R2.100 offline package audit for the ordered RPM EBS callback diagnostic image."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tomllib

from cheeseburger_rpm_r278_audit import parse_adt_node, parse_boot, walk_adt
from cheeseburger_rpm_r280_audit import inspect_image
import cheeseburger_rpm_r294_build_audit as r294
import cheeseburger_rpm_r275_audit as r275

EXPECTED_FIRMWARE_SHA256 = '06875ea5fbd6e104c830ce9f1a82d90576fffb174e57335148540e66fab83402'
EXPECTED_OFF_FD_SHA256 = 'b2d30b175cf07072592a1de1c9aac71a6602afa870744115643d93a3af943b2c'
EXPECTED_ON_DXECORE_SHA256 = 'a71742de2805af6b369727b4124e454f8bd7795601022cb36aaaac2a354192de'
EXPECTED_BASE_KERNEL_SHA256 = '99586d02444193b0c61360b86919c6e2be978c783dd0d0a339a7fd9b2e7569a8'
EXPECTED_PATCHED_KERNEL_SHA256 = '5e493723e0f74c60835d47c63faa03ae27b3dea3d3256e52f2e4edb086ccefd7'
EXPECTED_PAYLOAD_SHA256 = '7162478b81a1ab199f95b42163a3bffb8ca97e0243f5c4b4295d8d171bd71fc3'
EXPECTED_ADT_SHA256 = '9826c7762dcca745436221f69492740ea72640769f659c5a12020c7b03295539'
EXPECTED_BOOT_SHA256 = 'ddfbcf7a72610e22ee3d30ad51f99440de693d760a309fce058fe6bcf757e736'
EXPECTED_DXECORE_GUID = '7fcba2d6186a2f4eb43b9920a733700a'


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


def audit(archive: Path, image_name: str = 'cheeseburger-r2100-order.img') -> dict:
    archive = archive.resolve()
    image_path = archive / image_name
    verify_path = archive / 'verify.json'
    pack_path = image_path.with_suffix(image_path.suffix + '.json')
    if not pack_path.is_file():
        pack_path = archive / 'pack.json'
    payload_path = archive / 'artifacts/r2100-payload.img'
    payload_json_path = archive / 'artifacts/r2100-payload.json'
    base_kernel_path = archive / 'artifacts/r2100-base-kernel.macho'
    patched_kernel_path = archive / 'artifacts/r2100-kernel.macho'
    adt_path = archive / 'artifacts/r2100-adt.bin'
    trust_path = archive / 'artifacts/r2100-trustcache.bundle'
    on_fd_path = archive / 'artifacts/on-MSM8998PKG_UEFI.fd'
    off_fd_path = archive / 'artifacts/off-MSM8998PKG_UEFI.fd'
    on_dxe_path = archive / 'artifacts/on-DxeCore.efi'
    for path in (image_path, verify_path, pack_path, payload_path,
                 payload_json_path, base_kernel_path, patched_kernel_path,
                 adt_path, trust_path, on_fd_path, off_fd_path, on_dxe_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    x = inspect_image(image_path, archive / 'audit-extracted', 'r2100')
    verify = json.loads(verify_path.read_text(encoding='utf-8'))
    payload = json.loads(payload_json_path.read_text(encoding='utf-8'))
    pack = json.loads(pack_path.read_text(encoding='utf-8'))
    payload_bytes = payload_path.read_bytes()
    base_kernel = base_kernel_path.read_bytes()
    patched_kernel = patched_kernel_path.read_bytes()
    adt = adt_path.read_bytes()
    trust = trust_path.read_bytes()
    on_fd = on_fd_path.read_bytes()
    off_fd = off_fd_path.read_bytes()
    on_dxe = on_dxe_path.read_bytes()
    fd_audit = r294.audit(None, off_fd_path, on_fd_path,
                          archive / 'artifacts/off-build.log',
                          archive / 'artifacts/on-build.log')
    fd_pair = fd_audit['comparison']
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
        'boot_sha256_expected': x['image_sha256'] == EXPECTED_BOOT_SHA256,
        'embedded_payload_exact': x['payload_sha256'] == sha(payload_bytes) == payload_json_sha,
        'payload_sha256_expected': sha(payload_bytes) == EXPECTED_PAYLOAD_SHA256,
        'embedded_firmware_exact': x['firmware_sha256'] == sha(on_fd) == EXPECTED_FIRMWARE_SHA256,
        'base_kernel_matches_payload_json': sha(base_kernel) == kernel_json_sha,
        'base_kernel_sha256_expected': sha(base_kernel) == EXPECTED_BASE_KERNEL_SHA256,
        'patched_kernel_matches_payload_json': sha(patched_kernel) == payload_kernel_sha,
        'patched_kernel_sha256_expected': sha(patched_kernel) == EXPECTED_PATCHED_KERNEL_SHA256,
        'verify_embedded_kernel_matches': verify.get('embedded_kernel_sha256') == payload_kernel_sha,
        'embedded_adt_exact': x['adt_sha256'] == sha(adt) == payload.get('adt_sha256'),
        'embedded_adt_sha256_expected': sha(adt) == EXPECTED_ADT_SHA256,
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
        'bundle_status_marker_in_kernel': b'rpmb=st' in patched_kernel,
        'on_fd_sha256_expected': sha(on_fd) == EXPECTED_FIRMWARE_SHA256,
        'off_fd_sha256_expected': sha(off_fd) == EXPECTED_OFF_FD_SHA256,
        'on_dxe_core_exact': on_dxe == r275.parse_fd(on_fd_path)['module_pe_objects'].get(EXPECTED_DXECORE_GUID, b''),
        'on_dxe_core_sha256_expected': sha(on_dxe) == EXPECTED_ON_DXECORE_SHA256,
        'fd_module_count_81': fd_audit['on']['fd']['module_count'] == 81,
        'fd_module_order_equal': fd_audit['comparison']['module_guid_order_equal'] if 'module_guid_order_equal' in fd_audit['comparison'] else fd_audit['comparison']['module_order_equal'],
        'fd_only_dxecore_changed': fd_audit['comparison']['only_expected_pe_changed'],
        'fd_outer_bytes_same': fd_audit['comparison']['outer_fd_bytes_same'],
        'fd_inner_growth_4096': fd_audit['comparison']['inner_fv_growth_bytes'] == 4096,
        **tcheck,
    }
    result = {
        'round': 'R2.100',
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
        'firmware': {
            'on_fd_sha256': sha(on_fd), 'off_fd_sha256': sha(off_fd),
            'on_dxe_core_sha256': sha(on_dxe),
            'module_count': fd_audit['on']['fd']['module_count'],
            'changed_pe_guids': fd_audit['comparison']['changed_pe_guids'],
            'inner_fv_growth_bytes': fd_audit['comparison']['inner_fv_growth_bytes'],
            'outer_fd_bytes_same': fd_audit['comparison']['outer_fd_bytes_same'],
            'off_compact_free_bytes': fd_audit['capacity']['outer_compact_free_bytes'],
        },
        'scope': 'Offline same-boot diagnostic trace bundle package only; no hardware evidence and no RPM/SCM/SSR authorization.',
    }
    out = archive / 'r2100-package-audit.json'
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--image-name', default='cheeseburger-r2100-order.img')
    args = ap.parse_args()
    result = audit(args.archive, args.image_name)
    print(json.dumps({'status': result['status'], 'checks': result['checks'],
                      'image': result['image']}, indent=2, sort_keys=True))
    return 0 if result['status'].startswith('offline_package_verified') else 1


if __name__ == '__main__':
    raise SystemExit(main())
