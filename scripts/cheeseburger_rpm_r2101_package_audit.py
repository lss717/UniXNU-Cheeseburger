#!/usr/bin/env python3
"""R2.101 offline package audit for the tracker/order coexistence fix image."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib

from cheeseburger_rpm_r278_audit import parse_adt_node, parse_boot, walk_adt
from cheeseburger_rpm_r280_audit import inspect_image
import cheeseburger_rpm_r294_build_audit as r294
import cheeseburger_rpm_r275_audit as r275

EXPECTED_FIRMWARE_SHA256 = '1cfed17f6102d914f7a608a78d3836c256449ec7326f06ad898ccfb1e4c1831d'
EXPECTED_OFF_FD_SHA256 = 'b2d30b175cf07072592a1de1c9aac71a6602afa870744115643d93a3af943b2c'
EXPECTED_ON_DXECORE_SHA256 = '2bec4f01f16f6dad59ec51cc8a452da6b7ef27cc35d105e4527e30799deb3db5'
EXPECTED_BASE_KERNEL_SHA256 = '3b96c8adc17869824444bc70f69ca54e07e454721ea01c708f2460bae77e90f9'
EXPECTED_PATCHED_KERNEL_SHA256 = '6ad9333c702fd3879b6d0c879116ba4e7bfcbdafb29f50001eb8f00a776c6958'
EXPECTED_PAYLOAD_SHA256 = '21d4779b7ce24f55cf4d34476501089e766844242e667ecb754935fb5c87831e'
EXPECTED_ADT_SHA256 = '3643649b111d897c9647649b60643094436ac8be3d87bdaf5d4bd4f6c42484b3'
EXPECTED_BOOT_SHA256 = 'ae7d5e87635403a64cf82353b4cd32b19c3c8906b81f8ac6e126ecd4cf205da1'
EXPECTED_DXECORE_GUID = '7fcba2d6186a2f4eb43b9920a733700a'
EXPECTED_TRUST_SHA256 = 'b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290'
EXPECTED_ADDON_SHA256 = 'f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a'
EXPECTED_DATA_SHA256 = '8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0'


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


def audit(archive: Path, image_name: str = 'cheeseburger-r2101-order.img') -> dict:
    archive = archive.resolve()
    image_path = archive / image_name
    verify_path = archive / 'verify.json'
    pack_path = image_path.with_suffix(image_path.suffix + '.json')
    if not pack_path.is_file():
        pack_path = archive / 'pack.json'
    payload_path = archive / 'artifacts/r2101-payload.img'
    payload_json_path = archive / 'artifacts/r2101-payload.json'
    base_kernel_path = archive / 'artifacts/r2101-base-kernel.macho'
    patched_kernel_path = archive / 'artifacts/r2101-kernel.macho'
    adt_path = archive / 'artifacts/r2101-adt.bin'
    trust_path = archive / 'artifacts/r2101-trustcache.bundle'
    gpuaddon_path = archive / 'artifacts/r2101-gpuaddon.bin'
    data_path = archive / 'artifacts/r2101-data-seed.img'
    finish_disasm_path = archive / 'artifacts/on-DxeCore-RpmEbsR239FinishEbs.disasm'
    previous_on_audit_path = archive / 'artifacts/r294-vs-r2100on-audit.json'
    on_fd_path = archive / 'artifacts/on-MSM8998PKG_UEFI.fd'
    off_fd_path = archive / 'artifacts/off-MSM8998PKG_UEFI.fd'
    on_dxe_path = archive / 'artifacts/on-DxeCore.efi'
    for path in (image_path, verify_path, pack_path, payload_path,
                 payload_json_path, base_kernel_path, patched_kernel_path,
                 adt_path, trust_path, gpuaddon_path, data_path, finish_disasm_path,
                 previous_on_audit_path, on_fd_path, off_fd_path, on_dxe_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    x = inspect_image(image_path, archive / 'audit-extracted', 'r2101')
    verify = json.loads(verify_path.read_text(encoding='utf-8'))
    payload = json.loads(payload_json_path.read_text(encoding='utf-8'))
    pack = json.loads(pack_path.read_text(encoding='utf-8'))
    payload_bytes = payload_path.read_bytes()
    base_kernel = base_kernel_path.read_bytes()
    patched_kernel = patched_kernel_path.read_bytes()
    adt = adt_path.read_bytes()
    trust = trust_path.read_bytes()
    gpuaddon = gpuaddon_path.read_bytes()
    data_seed = data_path.read_bytes()
    finish_disasm = finish_disasm_path.read_text(encoding='utf-8')
    previous_on = json.loads(previous_on_audit_path.read_text(encoding='utf-8'))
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
        'trust_source_sha256_expected': sha(trust) == EXPECTED_TRUST_SHA256,
        'embedded_addon_exact': x['addon_sha256'] == sha(gpuaddon) == payload['gpu_addon_sha256'],
        'addon_source_sha256_expected': sha(gpuaddon) == EXPECTED_ADDON_SHA256,
        'embedded_data_exact': x['data_sha256'] == sha(data_seed) == payload['data_ramdisk_sha256'],
        'data_source_sha256_expected': sha(data_seed) == EXPECTED_DATA_SHA256,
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
        'finish_disasm_order_before_tracker': (
            finish_disasm.find('<RpmEbsOrderDiagRecordForCallback>') != -1 and
            re.search(r'cmp\s+x12,\s+#0x58', finish_disasm) is not None and
            finish_disasm.find('<RpmEbsOrderDiagRecordForCallback>') <
            re.search(r'cmp\s+x12,\s+#0x58', finish_disasm).start()),
        'finish_disasm_tracker_clear_is_88_not_252': (
            re.search(r'cmp\s+x12,\s+#0x58', finish_disasm) is not None and
            re.search(r'cmp\s+x12,\s+#0xfc', finish_disasm) is None),
        'vs_r2100_on_only_dxecore_changed': previous_on['comparison']['only_expected_pe_changed'] is True,
        'vs_r2100_on_inner_growth_zero': previous_on['comparison']['inner_fv_growth_bytes'] == 0,
        'vs_r2100_on_outer_bytes_same': previous_on['comparison']['outer_fd_bytes_same'] is True,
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
        'round': 'R2.101',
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
    out = archive / 'r2101-package-audit.json'
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--image-name', default='cheeseburger-r2101-order.img')
    args = ap.parse_args()
    result = audit(args.archive, args.image_name)
    print(json.dumps({'status': result['status'], 'checks': result['checks'],
                      'image': result['image']}, indent=2, sort_keys=True))
    return 0 if result['status'].startswith('offline_package_verified') else 1


if __name__ == '__main__':
    raise SystemExit(main())
