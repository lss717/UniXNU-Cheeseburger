#!/usr/bin/env python3
"""R2.106 offline package audit for ETR1/type-6 tail diagnostic image."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tomllib

from cheeseburger_rpm_r278_audit import parse_adt_node, parse_boot, walk_adt
from cheeseburger_rpm_r280_audit import inspect_image
import cheeseburger_rpm_r275_audit as r275

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_BOOT_SHA256 = '775ce0dc721f2905b6bd6d2fe51b1b9bf95f49d45da0152e1921a102cdab8d95'
EXPECTED_FIRMWARE_SHA256 = '216dca0123634e4aaf7db08dcceedd9d4dedfa053039e9cdb4c2021b3f85e9a4'
EXPECTED_DXECORE_GUID = '7fcba2d6186a2f4eb43b9920a733700a'
EXPECTED_ON_DXECORE_SHA256 = '8509ba9c4f83cf26f74e5b2ff5a6cb0efa98c1e2c25c08bad524b8c1341e7696'
EXPECTED_OFF_FD_SHA256 = 'a46844b9a50b0229bdde2f746d6748597e728e5bf126e7f43130a6d4f81dfc3d'
EXPECTED_OFF_DXECORE_SHA256 = 'ca7b469ee53405b48d72658733d6ce491e8827c35d0b6ef8cd041f2612aa6e73'
EXPECTED_FALLBACK_IMAGE_SHA256 = '17273e33cfc3fe9da14d702858b140e589dbe69c10fb18cc64acc75bf1ce4250'
EXPECTED_BASE_KERNEL_SHA256 = '5a22aca857f816a2057c358a700b44b35dc39effaedf96dca8dc2d86f501a768'
EXPECTED_PATCHED_KERNEL_SHA256 = '58df9c26e13bff28896298f80ee325eaf21b9abe2ee13682bb638531a26b4214'
EXPECTED_PAYLOAD_SHA256 = '4316fa7b224e70c93fac3546cd4e024fbb0cc70826d0c2aaf27151b09c34ba33'
EXPECTED_ADT_SHA256 = '853de950fcf0e1ef808930945acea60d80c03e59f12c12c9475d783469f49ab4'
EXPECTED_TRUST_SHA256 = 'b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290'
EXPECTED_ADDON_SHA256 = 'f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a'
EXPECTED_DATA_SHA256 = '8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0'
EXPECTED_DTB_SHA256 = '53ce0056760e48b9dfedcb268f0f7cd5534139153946f9d7bb310af652359ec0'
EXPECTED_TOML_SHA256 = 'dd7f83209a5435f7ae6c83c911e554cae8687ad5c5e06a2ac4f2d5194c0e56ea'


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


def audit(archive: Path, image_name: str = 'cheeseburger-r2106-tail.img') -> dict:
    archive = archive.resolve()
    image_path = archive / image_name
    verify_path = archive / 'verify.json'
    pack_path = image_path.with_suffix(image_path.suffix + '.json')
    payload_path = archive / 'artifacts/r2106-payload.img'
    payload_json_path = archive / 'artifacts/r2106-payload.json'
    base_kernel_path = archive / 'artifacts/r2106-base-kernel.macho'
    patched_kernel_path = archive / 'artifacts/r2106-kernel.macho'
    adt_path = archive / 'artifacts/r2106-adt.bin'
    trust_path = archive / 'artifacts/r2106-trustcache.bundle'
    gpuaddon_path = archive / 'artifacts/r2106-gpuaddon.bin'
    data_path = archive / 'artifacts/r2106-data-seed.img'
    toml_path = archive / 'artifacts/r2106-unixnu.toml'
    on_fd_path = archive / 'artifacts/on-MSM8998PKG_UEFI.fd'
    on_dxe_path = archive / 'artifacts/on-DxeCore.efi'
    on4_fd_path = archive / 'artifacts/on4-MSM8998PKG_UEFI.fd'
    on4_dxe_path = archive / 'artifacts/on4-DxeCore.efi'
    off_fd_path = archive / 'artifacts/off-MSM8998PKG_UEFI.fd'
    off_dxe_path = archive / 'artifacts/off-DxeCore.efi'
    on_log_path = archive / 'artifacts/on-build.log'
    on4_log_path = archive / 'artifacts/on4-build.log'
    off_log_path = archive / 'artifacts/off-build.log'
    invoke_disasm_path = archive / 'artifacts/on-DxeCore-RpmEbsR239InvokeNotify.disasm'
    finish_disasm_path = archive / 'artifacts/on-DxeCore-RpmEbsR239FinishEbs.disasm'
    test_board_path = archive / 'artifacts/r2106-board-test.toml'
    default_board_path = archive / 'artifacts/r2106-board-default.toml'
    fallback_image_path = archive.parent / 'r2103-usb-lock-20270102' / 'cheeseburger-r2103-usb-lock.img'
    for path in (image_path, verify_path, pack_path, payload_path,
                 payload_json_path, base_kernel_path, patched_kernel_path,
                 adt_path, trust_path, gpuaddon_path, data_path, toml_path,
                 on_fd_path, on_dxe_path, on4_fd_path, on4_dxe_path,
                 off_fd_path, off_dxe_path, on_log_path, on4_log_path,
                 off_log_path, invoke_disasm_path, finish_disasm_path,
                 test_board_path, default_board_path, fallback_image_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    x = inspect_image(image_path, archive / 'audit-extracted', 'r2106')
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
    toml_bytes = toml_path.read_bytes()
    on_fd = on_fd_path.read_bytes()
    on_dxe = on_dxe_path.read_bytes()
    on4_fd = on4_fd_path.read_bytes()
    on4_dxe = on4_dxe_path.read_bytes()
    off_fd = off_fd_path.read_bytes()
    off_dxe = off_dxe_path.read_bytes()
    fd = r275.parse_fd(on_fd_path)
    off_md = r275.parse_fd(off_fd_path)
    on_log = r275.parse_build_log(on_log_path)
    on4_log = r275.parse_build_log(on4_log_path)
    off_log = r275.parse_build_log(off_log_path)
    invoke_disasm = invoke_disasm_path.read_text(encoding='utf-8', errors='replace')
    finish_disasm = finish_disasm_path.read_text(encoding='utf-8', errors='replace')
    usb_format = (ROOT / 'kits/UniXNULog/UniXNULogFormat.h').read_text(encoding='utf-8')
    test_board = tomllib.loads(test_board_path.read_text())
    default_board = tomllib.loads(default_board_path.read_text())
    placeholders, adt_complete = chosen_placeholders(adt)
    embedded_toml = tomllib.loads(x['files']['EFI/UniXNU/unixnu.toml'].decode('ascii'))
    toml = tomllib.loads(toml_bytes.decode('ascii'))
    logging = toml.get('logging', {})
    target = embedded_toml['entry'][0]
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
        'pack_sha_matches_image': pack.get('image_sha256') == x['image_sha256'],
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
        'embedded_addon_exact': x['addon_sha256'] == sha(gpuaddon) == payload.get('gpu_addon_sha256'),
        'addon_source_sha256_expected': sha(gpuaddon) == EXPECTED_ADDON_SHA256,
        'embedded_data_exact': x['data_sha256'] == sha(data_seed) == payload['data_ramdisk_sha256'],
        'data_source_sha256_expected': sha(data_seed) == EXPECTED_DATA_SHA256,
        'payload_args_match_effective_args': payload['kernel_args'] == x['args'],
        'args_1021_plus_nul': x['args_bytes_with_nul'] == 1022,
        'args_within_1024': x['args_bytes_with_nul'] <= 1024,
        'adt_parse_complete': x['adt_parse_complete'] and adt_complete,
        'adt_debug_serial_usb': x['adt_log'] == {'debug': 1, 'sinks': 2, 'serial': 1},
        'toml_logging_debug': logging.get('debug') is True,
        'toml_sha256_expected': sha(toml_bytes) == EXPECTED_TOML_SHA256,
        'usbdiag_slot_640_zero': placeholders.get('unixnu,rpm-usb-diag-v1') ==
            {'length': 640, 'all_zero': True},
        'other_diagnostic_slots_zero': all(
            placeholders.get(p) == {'length': n, 'all_zero': True}
            for p, n in (
                ('unixnu,aarch64-debug-cal-v1', 472),
                ('unixnu,rpm-ebs-capture-v1', 4608),
                ('unixnu,rpm-ebs-status-v1', 96))),
        'unique_chip_id_seed': x['unique_chip_id'] == 'efcdab8967452301',
        'template_dtb_preserved': x['appended_dtb_sha256'] == EXPECTED_DTB_SHA256,
        'payload_fits_template_ramdisk': len(payload_bytes) <= len(parse_boot(
            Path(pack['template']).read_bytes())['ramdisk']),
        'entry_probe_no_reset': target.get('args') == x['args'] and
            pack.get('command_line_limit_bytes') == 1024,
        'bundle_producer_present_in_kernel': b'cb-rpm-bundle' in patched_kernel,
        'bundle_status_marker_in_kernel': b'rpmb=st' in patched_kernel,
        'r2106_r2102_drop_marker_present_in_kernel': b'R2102DROP' in patched_kernel,
        'r2106_r2102_drop_total_label_present_in_kernel': b' dtotal=' in patched_kernel,
        'on_fd_sha256_expected': sha(on_fd) == EXPECTED_FIRMWARE_SHA256,
        'on_dxe_core_exact': on_dxe == fd['module_pe_objects'].get(EXPECTED_DXECORE_GUID, b''),
        'on_dxe_core_sha256_expected': sha(on_dxe) == EXPECTED_ON_DXECORE_SHA256,
        'fd_module_count_81': fd['module_count'] == 81,
        'fallback_r2103_sha256_expected': sha(fallback_image_path.read_bytes()) == EXPECTED_FALLBACK_IMAGE_SHA256,
        'on4_fd_matches_on': sha(on4_fd) == sha(on_fd) == EXPECTED_FIRMWARE_SHA256,
        'on4_dxe_matches_on': sha(on4_dxe) == sha(on_dxe) == EXPECTED_ON_DXECORE_SHA256,
        'off_fd_sha256_expected': sha(off_fd) == EXPECTED_OFF_FD_SHA256,
        'off_dxe_core_sha256_expected': sha(off_dxe) == EXPECTED_OFF_DXECORE_SHA256,
        'off_on_module_count_81': off_md['module_count'] == 81 and fd['module_count'] == 81,
        'off_on_module_order_equal': off_md['module_guid_order'] == fd['module_guid_order'],
        'off_on_only_dxecore_pe_changed': [g for g in fd['module_guid_order'] if fd['module_pe_sha256'].get(g) != off_md['module_pe_sha256'].get(g)] == [EXPECTED_DXECORE_GUID],
        'on_log_done_no_errors': on_log.get('done') is True and not on_log.get('errors'),
        'off_log_done_no_errors': off_log.get('done') is True and not off_log.get('errors'),
        'on4_log_done_no_errors': on4_log.get('done') is True and not on4_log.get('errors'),
        'fvmain_total_6722880': on_log.get('fvmain', {}).get('total') == 6722880 == off_log.get('fvmain', {}).get('total'),
        'fvmain_used_6722872': on_log.get('fvmain', {}).get('used') == 6722872 == off_log.get('fvmain', {}).get('used'),
        'fvmain_free_8_both': on_log.get('fvmain', {}).get('free') == 8 == off_log.get('fvmain', {}).get('free'),
        'fvmain_compact_has_space': (on_log.get('fvmain_compact', {}).get('free') or 0) > 0 and (off_log.get('fvmain_compact', {}).get('free') or 0) > 0,
        'dxe_invoke_disasm_has_tail_state': 'mRpmEbsTailState' in invoke_disasm and 'mRpmEbsTailState' in finish_disasm,
        'dxe_finish_disasm_writes_4584_and_crc_4604': '#0x1e8' in finish_disasm and '#0x1fc' in finish_disasm,
        'dxe_invoke_disasm_has_tpl_signature': '#0x746e' in invoke_disasm and '#0x7665' in invoke_disasm,
        'type6_symbol_present_in_kernel': b'ml_usb_console_rpm_tail_offer' in patched_kernel,
        'type5_bundle_symbol_present_in_kernel': b'ml_usb_console_rpm_bundle_offer' in patched_kernel,
        'type6_transport_type_constant_6': 'UNIXNU_LOG_USB_TYPE_RPM_TAIL_DIAG = 6' in usb_format,
        'board_test_logging_debug_serial': test_board.get('logging', {}).get('debug') is True and test_board.get('logging', {}).get('serial') is True,
        'board_default_logging_unchanged': default_board.get('logging', {}).get('debug') is False and default_board.get('logging', {}).get('serial') is False,
        **tcheck,
    }
    result = {
        'round': 'R2.106',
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
            'on_fd_sha256': sha(on_fd),
            'on_dxe_core_sha256': sha(on_dxe),
            'module_count': fd['module_count'],
            'on4_deterministic': sha(on4_fd) == sha(on_fd),
        },
        'tail_diagnostics': {
            'raw_magic': 'ETR1', 'raw_bytes': 20, 'rebs_offset': 4584, 'rebs_crc_offset': 4604,
            'type6_magic': 'R2T6', 'type6_bytes': 96, 'type5_abi_changed': False,
            'bindings': ['BootId', 'BootNonce', 'Attempt', 'BundleCrc32', 'BundleSize'],
            'no_raw_pointers': True, 'scope': 'DxeCore InvokeNotify wrapper only; zero does not prove remote cleanup or AP FIFO exclusion',
        },
        'fallback': {
            'image': str(fallback_image_path),
            'sha256': sha(fallback_image_path.read_bytes()),
            'role': 'verified prior candidate; retain for rollback',
        },
        'scope': 'Offline ETR1/type-6 diagnostic package only; no hardware evidence and no RPM/SCM/SSR authorization.',
    }
    out = archive / 'r2106-package-audit.json'
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--image-name', default='cheeseburger-r2106-tail.img')
    args = ap.parse_args()
    result = audit(args.archive, args.image_name)
    print(json.dumps({'status': result['status'], 'checks': result['checks'],
                      'image': result['image']}, indent=2, sort_keys=True))
    return 0 if result['status'].startswith('offline_package_verified') else 1


if __name__ == '__main__':
    raise SystemExit(main())