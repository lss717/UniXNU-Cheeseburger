#!/usr/bin/env python3
"""R2.110 offline package audit for the GlinkDxe callback-return W0 probe."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib
from typing import Any

import cheeseburger_rpm_r275_audit as r275
from cheeseburger_rpm_r278_audit import parse_adt_node, walk_adt
from cheeseburger_rpm_r280_audit import inspect_image

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_IMAGE_SHA256 = '74ede11523eded9af16b022996e04755b9586260f3e8a068b1ec8e8b27b01feb'
EXPECTED_IMAGE_BYTES = 81391616
EXPECTED_FIRMWARE_SHA256 = '140e3ef4a84cd46372b5f70e9942108880c74890afab527f51639628df935132'
EXPECTED_DXECORE_GUID = '7fcba2d6186a2f4eb43b9920a733700a'
EXPECTED_DXECORE_SHA256 = 'f8fb91781559aa87fbd439178bfb750da9d313331869f57c3d3f82d071532485'
EXPECTED_DXECORE_BYTES = 376832
EXPECTED_OFF_FD_SHA256 = 'd3d2f06aad75f31e0156ad044d3dd26fe50ed80ee78b86b396badb87455c896e'
EXPECTED_OFF_DXECORE_SHA256 = 'e9842616361c1655db773eb2cc3f0561a342ceb8e72b1bfb0170181b6a7aa86c'
EXPECTED_PAYLOAD_SHA256 = '4454e4d54efb3e7c10cbb93c4d854dee849812a1b647969b742c9c52ff8de9a3'
EXPECTED_BASE_KERNEL_SHA256 = '677baa4b03ff2fdaa11e6e9d0b1f236dfc2335fa311f6dc4727dbd430af9329f'
EXPECTED_KERNEL_SHA256 = '1ad009b71fcad2b8bf6d79b27a1af7e78d0283feecf4c775e05f24cc027fbce3'
EXPECTED_ADT_SHA256 = 'eee0fd81747193dec3d05486d014348f578d07d5e3ad013fccc1151286fb7fd8'
EXPECTED_TRUST_SHA256 = 'b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290'
EXPECTED_ADDON_SHA256 = 'f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a'
EXPECTED_DATA_SHA256 = '8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0'
EXPECTED_DTB_SHA256 = '53ce0056760e48b9dfedcb268f0f7cd5534139153946f9d7bb310af652359ec0'
EXPECTED_TOML_SHA256 = 'dd7f83209a5435f7ae6c83c911e554cae8687ad5c5e06a2ac4f2d5194c0e56ea'
EXPECTED_FALLBACK_SHA256 = '775ce0dc721f2905b6bd6d2fe51b1b9bf95f49d45da0152e1921a102cdab8d95'

WRAPPER_WORDS = [
    'a9be7bfd',  # stp x29, x30, [sp, #-0x20]!
    'f9000bf3',  # str x19, [sp, #0x10]
    '910003fd',  # mov x29, sp
    'aa0303f3',  # mov x19, x3
    'aa0003f0',  # mov x16, x0
    'aa0103e0',  # mov x0, x1
    'aa0203e1',  # mov x1, x2
    'd63f0200',  # blr x16
    'b9000260',  # str w0, [x19]  <-- immediately after callback return
    '52800028',  # mov w8, #1
    'b9000668',  # str w8, [x19, #4]
    'f9400bf3',  # ldr x19, [sp, #0x10]
    'a8c27bfd',  # ldp x29, x30, [sp], #0x20
    'd65f03c0',  # ret
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def token_checks(tokens: list[str]) -> dict[str, Any]:
    required = ['cb-usbdiag=1', 'cb-rebs=1', 'cb-rpm-bundle=1',
                'cufsroot=1', 'offline-scaler-cpu=1']
    forbidden = [
        token for token in tokens
        if token not in required and (
            token in {'cb-dbgcal=1', 'w1', 'w1=18', 'w1=34',
                      'cb-rpm-desc=1', 'cb-rpm-toc=1'}
            or token.startswith(('w1=', 'cb-bt-', 'cb-gpu-', 'cb-tp=', 'cb-ts='))
            or (token.startswith('cb-rpm-') and token not in required))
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


def chosen_placeholders(adt_blob: bytes) -> tuple[dict[str, Any], bool]:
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
        out[prop] = None if raw is None else {
            'length': len(raw), 'all_zero': not any(raw)}
    return out, end == len(adt_blob)


def disassembly_instructions(text: str) -> list[tuple[int, str, str]]:
    found = []
    line_re = re.compile(
        r'^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+(.*?)\s*$')
    for line in text.splitlines():
        match = line_re.match(line)
        if not match:
            continue
        text = ' '.join(match.group(3).split('//', 1)[0].split())
        found.append((int(match.group(1), 16), match.group(2).lower(), text))
    return found


def wrapper_disasm_checks(text: str) -> dict[str, Any]:
    insns = disassembly_instructions(text)
    wanted = list(range(0x8bb0, 0x8bb0 + 4 * len(WRAPPER_WORDS), 4))
    addresses = [item[0] for item in insns]
    words = [item[1] for item in insns]
    mnemonics = [item[2] for item in insns]
    return {
        'wrapper_addresses_exact': addresses == wanted,
        'wrapper_machine_words_exact': words == WRAPPER_WORDS,
        'wrapper_store_w0_first_after_blr': (
            len(mnemonics) >= 9 and mnemonics[7] == 'blr x16'
            and mnemonics[8] == 'str w0, [x19]'),
        'wrapper_restores_x19_x29_x30': (
            len(mnemonics) >= 14 and mnemonics[11] == 'ldr x19, [sp, #0x10]'
            and mnemonics[12] == 'ldp x29, x30, [sp], #0x20'
            and mnemonics[13] == 'ret'),
    }


def invoke_disasm_checks(text: str) -> dict[str, Any]:
    calls = re.findall(r'\bbl\s+0x8bb0\b', text)
    append_calls = re.findall(r'\bbl\s+0xacc0\b', text)
    return {
        'single_wrapper_call': len(calls) == 1,
        'wrapper_call_count': len(calls),
        'single_append_call': len(append_calls) == 1,
        'append_call_count': len(append_calls),
        'glink_after_stage5_present': bool(re.search(r'mov\s+w2,\s+#0x5\b', text)),
    }


def append_disasm_checks(text: str) -> dict[str, Any]:
    return {
        'append_stage_106': bool(re.search(r'mov\s+w2,\s+#0x106\b', text)),
        'append_valid_flag_10000000': bool(
            re.search(r'mov\s+w3,\s+#0x10000000\b', text)),
        'append_meta_5730_0101': (
            bool(re.search(r'mov\s+x10,\s+#0x101010101010101\b', text))
            and text.count('#0x5730') == 2),
        'append_w0_in_waiter_pair': bool(
            re.search(r'stp\s+w5,\s+w5,\s+\[sp,\s+#0x60\]', text)),
    }


def audit(archive: Path, image_name: str = 'cheeseburger-r2110-return-w0.img',
          fallback: Path | None = None) -> dict[str, Any]:
    archive = archive.resolve()
    image_path = archive / image_name
    verify_path = archive / 'verify.json'
    pack_path = image_path.with_suffix(image_path.suffix + '.json')
    artifacts = archive / 'artifacts'
    payload_path = artifacts / 'r2110-payload.img'
    payload_json_path = artifacts / 'r2110-payload.json'
    base_kernel_path = artifacts / 'r2110-base-kernel.macho'
    kernel_path = artifacts / 'r2110-kernel.macho'
    adt_path = artifacts / 'r2110-adt.bin'
    trust_path = artifacts / 'r2110-trustcache.bundle'
    addon_path = artifacts / 'r2110-gpuaddon.bin'
    data_path = artifacts / 'r2110-data-seed.img'
    toml_path = artifacts / 'r2110-unixnu.toml'
    test_board_path = artifacts / 'r2110-board-test.toml'
    default_board_path = artifacts / 'r2110-board-default.toml'
    off_fd_path = artifacts / 'off-MSM8998PKG_UEFI.fd'
    off_dxe_path = artifacts / 'off-DxeCore.efi'
    fd_path = archive / 'on-MSM8998PKG_UEFI.fd'
    dxe_path = archive / 'on-DxeCore.efi'
    build_log_path = archive / 'on-build.log'
    wrapper_path = archive / 'on-DxeCore-R2110-Wrapper.disasm'
    invoke_path = archive / 'on-DxeCore-R2110-InvokeNotify.disasm'
    append_path = archive / 'on-DxeCore-R2110-Append.disasm'

    for path in (image_path, verify_path, pack_path, payload_path,
                 payload_json_path, base_kernel_path, kernel_path, adt_path,
                 trust_path, addon_path, data_path, toml_path, test_board_path,
                 default_board_path, off_fd_path, off_dxe_path,
                 fd_path, dxe_path, build_log_path, wrapper_path, invoke_path,
                 append_path):
        if not path.is_file():
            raise FileNotFoundError(path)

    x = inspect_image(image_path, archive / 'audit-extracted', 'r2110')
    verify = json.loads(verify_path.read_text(encoding='utf-8'))
    payload_json = json.loads(payload_json_path.read_text(encoding='utf-8'))
    pack = json.loads(pack_path.read_text(encoding='utf-8'))
    payload_bytes = payload_path.read_bytes()
    base_kernel = base_kernel_path.read_bytes()
    kernel = kernel_path.read_bytes()
    adt = adt_path.read_bytes()
    trust = trust_path.read_bytes()
    addon = addon_path.read_bytes()
    data = data_path.read_bytes()
    toml_bytes = toml_path.read_bytes()
    fd_bytes = fd_path.read_bytes()
    dxe = dxe_path.read_bytes()
    off_fd = off_fd_path.read_bytes()
    off_dxe = off_dxe_path.read_bytes()

    fd = r275.parse_fd(fd_path)
    off = r275.parse_fd(off_fd_path)
    build_log = r275.parse_build_log(build_log_path)
    wrapper_text = wrapper_path.read_text(encoding='utf-8', errors='replace')
    invoke_text = invoke_path.read_text(encoding='utf-8', errors='replace')
    append_text = append_path.read_text(encoding='utf-8', errors='replace')
    test_board = tomllib.loads(test_board_path.read_text(encoding='utf-8'))
    default_board = tomllib.loads(default_board_path.read_text(encoding='utf-8'))
    placeholders, adt_complete = chosen_placeholders(adt)
    embedded_toml = tomllib.loads(
        x['files']['EFI/UniXNU/unixnu.toml'].decode('ascii'))
    toml = tomllib.loads(toml_bytes.decode('ascii'))
    logging = toml.get('logging', {})
    target = embedded_toml['entry'][0]
    tokens = x['args_tokens']
    tcheck = token_checks(tokens)
    forbidden_args = tcheck.pop('forbidden_args')
    changed_modules = [
        guid for guid in fd['module_guid_order']
        if fd['module_pe_sha256'].get(guid) != off['module_pe_sha256'].get(guid)
    ]
    changed_sizes = [
        guid for guid in fd['module_guid_order']
        if fd['module_pe_bytes'].get(guid) != off['module_pe_bytes'].get(guid)
    ]

    wrapper_checks = wrapper_disasm_checks(wrapper_text)
    invoke_checks = invoke_disasm_checks(invoke_text)
    append_checks = append_disasm_checks(append_text)

    fallback_info = None
    if fallback is not None and fallback.is_file():
        fallback_info = {
            'path': str(fallback),
            'sha256': sha256(fallback.read_bytes()),
            'matches_expected': sha256(fallback.read_bytes()) == EXPECTED_FALLBACK_SHA256,
            'role': 'verified R2.106 prior candidate; retain for rollback',
        }

    checks = {
        'boot_sha256_expected': x['image_sha256'] == EXPECTED_IMAGE_SHA256,
        'boot_bytes_expected': x['image_bytes'] == EXPECTED_IMAGE_BYTES,
        'boot_sha_matches_verify': verify.get('boot_sha256') == x['image_sha256'],
        'pack_sha_matches_image': pack.get('image_sha256') == x['image_sha256'],
        'verify_payload_matches': verify.get('payload_matches_source') is True,
        'verify_kernel_matches': verify.get('kernel_matches_source') is True,
        'verify_adt_matches': verify.get('adt_matches_source') is True,
        'verify_trust_matches': verify.get('trust_cache_matches_source') is True,
        'verify_trust_valid': verify.get('trust_cache_valid_for_darwinboot') is True,
        'verify_adt_trust_mapping': verify.get('adt_trust_cache_mapping') is True,
        'embedded_payload_exact': x['payload_sha256'] == sha256(payload_bytes) == payload_json.get('payload_sha256'),
        'payload_sha256_expected': sha256(payload_bytes) == EXPECTED_PAYLOAD_SHA256,
        'base_kernel_matches_payload_json': sha256(base_kernel) == payload_json.get('kernel_sha256'),
        'base_kernel_sha256_expected': sha256(base_kernel) == EXPECTED_BASE_KERNEL_SHA256,
        'patched_kernel_matches_payload_json': sha256(kernel) == payload_json.get('payload_kernel_sha256'),
        'patched_kernel_sha256_expected': sha256(kernel) == EXPECTED_KERNEL_SHA256,
        'verify_embedded_kernel_matches': verify.get('embedded_kernel_sha256') == payload_json.get('payload_kernel_sha256'),
        'embedded_adt_exact': x['adt_sha256'] == sha256(adt) == payload_json.get('adt_sha256'),
        'embedded_adt_sha256_expected': sha256(adt) == EXPECTED_ADT_SHA256,
        'embedded_trust_exact': x['trust_sha256'] == sha256(trust) == payload_json.get('trust_cache_sha256'),
        'trust_source_sha256_expected': sha256(trust) == EXPECTED_TRUST_SHA256,
        'embedded_addon_exact': x['addon_sha256'] == sha256(addon) == payload_json.get('gpu_addon_sha256'),
        'addon_source_sha256_expected': sha256(addon) == EXPECTED_ADDON_SHA256,
        'embedded_data_exact': x['data_sha256'] == sha256(data) == payload_json.get('data_ramdisk_sha256'),
        'data_source_sha256_expected': sha256(data) == EXPECTED_DATA_SHA256,
        'embedded_firmware_exact': x['firmware_sha256'] == sha256(fd_bytes) == EXPECTED_FIRMWARE_SHA256,
        'embedded_dxecore_exact': dxe == fd['module_pe_objects'].get(EXPECTED_DXECORE_GUID),
        'dxecore_sha256_expected': sha256(dxe) == EXPECTED_DXECORE_SHA256,
        'dxecore_bytes_expected': len(dxe) == EXPECTED_DXECORE_BYTES,
        'fd_module_count_81': fd['module_count'] == 81 and off['module_count'] == 81,
        'fd_module_order_equal_off': fd['module_guid_order'] == off['module_guid_order'],
        'fd_only_dxecore_changed_vs_off': changed_modules == [EXPECTED_DXECORE_GUID],
        'fd_module_sizes_equal_off': not changed_sizes,
        'off_fd_sha256_expected': sha256(off_fd) == EXPECTED_OFF_FD_SHA256,
        'off_dxecore_sha256_expected': sha256(off_dxe) == EXPECTED_OFF_DXECORE_SHA256,
        'build_log_done_no_errors': build_log.get('done') is True and not build_log.get('errors'),
        'fvmain_total_6722880': build_log.get('fvmain', {}).get('total') == 6722880,
        'fvmain_used_6722872': build_log.get('fvmain', {}).get('used') == 6722872,
        'fvmain_free_8': build_log.get('fvmain', {}).get('free') == 8,
        'fvmain_compact_has_space': (build_log.get('fvmain_compact', {}).get('free') or 0) > 0,
        'payload_args_match_effective_args': payload_json.get('kernel_args') == x['args'],
        'args_1021_plus_nul': x['args_bytes_with_nul'] == 1022,
        'args_within_1024': x['args_bytes_with_nul'] <= 1024,
        'adt_parse_complete': x['adt_parse_complete'] and adt_complete,
        'adt_debug_serial_usb': x['adt_log'] == {'debug': 1, 'sinks': 2, 'serial': 1},
        'toml_logging_debug': logging.get('debug') is True,
        'toml_sha256_expected': sha256(toml_bytes) == EXPECTED_TOML_SHA256,
        'template_dtb_preserved': x['appended_dtb_sha256'] == EXPECTED_DTB_SHA256,
        'unique_chip_id_seed': x['unique_chip_id'] == 'efcdab8967452301',
        'board_test_logging_debug_serial': (
            test_board.get('logging', {}).get('debug') is True
            and test_board.get('logging', {}).get('serial') is True),
        'board_default_logging_unchanged': (
            default_board.get('logging', {}).get('debug') is False
            and default_board.get('logging', {}).get('serial') is False),
        'diagnostic_placeholders_zero': all(
            placeholders.get(prop) == {'length': length, 'all_zero': True}
            for prop, length in (
                ('unixnu,rpm-usb-diag-v1', 640),
                ('unixnu,aarch64-debug-cal-v1', 472),
                ('unixnu,rpm-ebs-capture-v1', 4608),
                ('unixnu,rpm-ebs-status-v1', 96))),
        'entry_probe_no_reset': target.get('args') == x['args'],
        'kernel_has_glink_w0_reader_format': kernel.count(
            b'CB-REBS glink-w0 present=%u valid=%u w0=%08x') == 1,
        'existing_type5_producer_present': b'ml_usb_console_rpm_bundle_offer' in kernel,
        'existing_type6_producer_present': b'ml_usb_console_rpm_tail_offer' in kernel,
        **{f'wrapper_{key}': value for key, value in wrapper_checks.items()},
        **{f'invoke_{key}': value for key, value in invoke_checks.items()
           if isinstance(value, bool)},
        **{f'append_{key}': value for key, value in append_checks.items()},
        **tcheck,
    }
    if fallback_info is not None:
        checks['fallback_r2106_matches_expected'] = fallback_info['matches_expected']

    result = {
        'round': 'R2.110',
        'schema': 1,
        'status': ('offline_package_verified_pending_single_ram_boot'
                   if all(checks.values()) else 'failed'),
        'archive': str(archive),
        'image': {
            'bytes': x['image_bytes'],
            'sha256': x['image_sha256'],
            'firmware_sha256': x['firmware_sha256'],
            'kernel_section_sha256': x['kernel_section_sha256'],
            'payload_sha256': x['payload_sha256'],
            'base_kernel_sha256': sha256(base_kernel),
            'patched_kernel_sha256': sha256(kernel),
            'adt_sha256': x['adt_sha256'],
            'trust_sha256': x['trust_sha256'],
            'addon_sha256': x['addon_sha256'],
            'data_sha256': x['data_sha256'],
            'toml_sha256': x['toml_sha256'],
            'appended_dtb_sha256': x['appended_dtb_sha256'],
            'appended_dtb_bytes': x['appended_dtb_bytes'],
        },
        'args': {
            'line': x['args'],
            'tokens': tokens,
            'bytes_without_nul': x['args_bytes_without_nul'],
            'bytes_with_nul': x['args_bytes_with_nul'],
            'limit': 1024,
        },
        'adt_log': x['adt_log'],
        'placeholders': placeholders,
        'forbidden_args': forbidden_args,
        'firmware': {
            'fd_sha256': sha256(fd_bytes),
            'dxecore_sha256': sha256(dxe),
            'dxecore_bytes': len(dxe),
            'module_count': fd['module_count'],
            'off_fd_sha256': sha256(off_fd),
            'off_dxecore_sha256': sha256(off_dxe),
            'changed_modules_vs_off': changed_modules,
            'changed_module_sizes_vs_off': changed_sizes,
            'fvmain': build_log.get('fvmain'),
            'fvmain_compact': build_log.get('fvmain_compact'),
        },
        'return_w0_observation': {
            'stage': '0x106',
            'valid_flag': '0x10000000',
            'meta': '0x57300101',
            'entry_rva': '0x1464',
            'body_rva': '0x4c18',
            'captured_value': 'W0 left at the exact GlinkDxe callback return',
            'scope': ('build-specific W0 residue only; zero proves only the observed '
                      'callback-return path returned zero, never TX publication, '
                      'peer cleanup, remote reset or AP FIFO exclusion'),
            'disassembly': {
                'wrapper': wrapper_checks,
                'invoke': invoke_checks,
                'append': append_checks,
            },
        },
        'fallback': fallback_info,
        'checks': checks,
        'passed': sum(1 for value in checks.values() if value is True),
        'total': len(checks),
        'scope': ('Offline R2.110 callback-return W0 diagnostic package only; '
                  'no device operation and no RPM/SCM/SSR authorization.'),
    }
    (archive / 'r2110-package-audit.json').write_text(
        json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return result


def find_fallback(archive: Path) -> Path | None:
    candidates = [
        archive.parent / 'r2106-tail-audit-20270102/cheeseburger-r2106-tail.img',
        Path('/Users/lss/ios16/r2106-tail-audit-20270102/cheeseburger-r2106-tail.img'),
    ]
    return next((path for path in candidates if path.is_file()), None)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--image-name', default='cheeseburger-r2110-return-w0.img')
    ap.add_argument('--fallback', type=Path, default=None)
    args = ap.parse_args()
    fallback = args.fallback or find_fallback(args.archive.resolve())
    result = audit(args.archive, args.image_name, fallback)
    print(json.dumps({
        'status': result['status'],
        'passed': result['passed'],
        'total': result['total'],
        'image': result['image'],
        'failed_checks': [k for k, v in result['checks'].items() if not v],
    }, indent=2, sort_keys=True))
    return 0 if result['status'].startswith('offline_package_verified') else 1


if __name__ == '__main__':
    raise SystemExit(main())
