#!/usr/bin/env python3
"""R2.79 offline audit for the enabled-FD + original-control-payload image."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import tomllib

from cheeseburger_rpm_r278_audit import (
    EXPECTED as R278_EXPECTED,
    extract_fat,
    parse_adt_node,
    parse_boot,
    sha,
    u32,
    walk_adt,
)

MID_SHA = 'e774aa7d95832bf8e9d3b672f2ba3b5637d0178e7aeb3e38501e45e80e05b476'
R278_CONTROL_SHA = 'f36fcc358770eb79ce7a683e7c9da7d3992bd0f3664be81945f101be31ad5ab8'
R278_ENABLED_SHA = '0907359bd00c6cbc5ba4eabdccb70a8b93b14d746e367ebcc26cc8ba703c28c1'
R278_AUDIT_SHA = '279407e2e9b503afd44a32625747a849cfbb3d7a1dcdae0d8c55dc3210fa7257'


def inspect_image(path: Path, work: Path, name: str):
    data = path.read_bytes()
    boot = parse_boot(data)
    work.mkdir(parents=True, exist_ok=True)
    payload_path = work / f'{name}-payload.img'
    payload_path.write_bytes(boot['ramdisk'])
    files = extract_fat(payload_path, work / name)
    config = tomllib.loads(files['EFI/UniXNU/unixnu.toml'].decode('ascii'))
    args = config['entry'][0]['args']
    tokens = args.split()
    adt_blob = files['EFI/UniXNU/Payloads/kernel.macho.adt']
    kernel_blob = files['EFI/UniXNU/Payloads/kernel.macho']
    root, end = parse_adt_node(adt_blob)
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
    all_props = {}
    for _, node in nodes:
        all_props.update(node['props'])
    obj = {
        'path': str(path),
        'image_bytes': len(data),
        'image_sha256': sha(data),
        'kernel_section_sha256': boot['kernel_sha256'],
        'firmware_sha256': sha(boot['firmware_bytes']),
        'appended_dtb_sha256': sha(boot['dtb']),
        'appended_dtb_bytes': len(boot['dtb']),
        'payload_sha256': boot['ramdisk_sha256'],
        'payload_bytes': len(boot['ramdisk']),
        'kernel_sha256': sha(kernel_blob),
        'adt_sha256': sha(adt_blob),
        'adt_log': adt_log,
        'placeholders': placeholders,
        'unique_chip_id': all_props.get('unique-chip-id', b'').hex(),
        'args': args,
        'args_bytes_without_nul': len(args.encode('ascii')),
        'args_bytes_with_nul': len(args.encode('ascii')) + 1,
        'args_tokens': tokens,
        'files': files,
        'files_sha256': {k: sha(v) for k, v in sorted(files.items())},
        'adt_parse_complete': end == len(adt_blob),
    }
    return obj


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', required=True, type=Path)
    ap.add_argument('--r278-archive', required=True, type=Path)
    ap.add_argument('--r276-archive', required=True, type=Path)
    args = ap.parse_args()
    archive = args.archive.resolve()
    r278 = args.r278_archive.resolve()
    r276 = args.r276_archive.resolve()
    mid_path = archive / 'cheeseburger-r279-enabledfd-nocal.img'
    control_path = r278 / 'cheeseburger-r278-debug-cal-control.img'
    enabled_path = r278 / 'cheeseburger-r278-debug-cal-enabled.img'
    control_payload = r278 / 'control-payload.img'
    enabled_fd = r276 / 'artifacts/enabled-samepath-MSM8998PKG_UEFI.fd'
    orig_audit = r278 / 'r278-package-audit.json'
    if not all(p.is_file() for p in (mid_path, control_path, enabled_path,
                                     control_payload, enabled_fd, orig_audit)):
        raise SystemExit('missing R2.78/R2.79 package input')

    mid = inspect_image(mid_path, archive / 'r279-audit-extracted', 'mid')
    control = inspect_image(control_path, archive / 'r279-audit-extracted', 'control')
    enabled = inspect_image(enabled_path, archive / 'r279-audit-extracted', 'enabled')

    mid_tokens = mid['args_tokens']
    checks = {
        'mid_sha256_expected': mid['image_sha256'] == MID_SHA,
        'original_r278_enabled_unchanged': enabled['image_sha256'] == R278_ENABLED_SHA,
        'original_r278_control_unchanged': control['image_sha256'] == R278_CONTROL_SHA,
        'original_r278_audit_unchanged': sha(orig_audit.read_bytes()) == R278_AUDIT_SHA,
        'original_control_payload_exact': sha(control_payload.read_bytes()) ==
            '0422ec10768e5d6685c98e276c9a4e75785e4391481f5d234e5ff261f210b6a8',
        'original_enabled_fd_exact': sha(enabled_fd.read_bytes()) ==
            R278_EXPECTED['enabled_fd_sha256'],
        'mid_uses_original_enabled_fd': mid['firmware_sha256'] ==
            R278_EXPECTED['enabled_fd_sha256'],
        'mid_uses_original_control_payload': mid['payload_sha256'] ==
            control['payload_sha256'] ==
            '0422ec10768e5d6685c98e276c9a4e75785e4391481f5d234e5ff261f210b6a8',
        'mid_has_no_cb_dbgcal': mid_tokens.count('cb-dbgcal=1') == 0,
        'mid_has_required_root_scaler': (mid_tokens.count('cufsroot=1') == 1 and
                                         mid_tokens.count('offline-scaler-cpu=1') == 1),
        'mid_args_fit': mid['args_bytes_with_nul'] <= 1024,
        'mid_has_no_other_diagnostics': not any(
            t in {'w1', 'cb-rebs=1', 'cb-rpm-desc=1', 'cb-rpm-toc=1',
                  'cb-tp=1', 'cb-ts=1', 'cb-gpu-a2b26=1'} or
            t.startswith(('cb-gpu-', 'w1=')) for t in mid_tokens),
        'mid_payload_kernel_exact': mid['kernel_sha256'] ==
            R278_EXPECTED['payload_kernel_sha256'],
        'mid_payload_adt_exact': mid['adt_sha256'] == R278_EXPECTED['adt_sha256'],
        'mid_trust_addon_data_exact': (
            mid['files_sha256']['EFI/UniXNU/Payloads/kernel.macho.trustcache'] == R278_EXPECTED['trust_sha256'] and
            mid['files_sha256']['EFI/UniXNU/Payloads/kernel.macho.gpuaddon'] == R278_EXPECTED['addon_sha256'] and
            mid['files_sha256']['EFI/UniXNU/Payloads/scratch-data.img'] == R278_EXPECTED['data_sha256']),
        'mid_adt_parse_and_log_zero_slots': (
            mid['adt_parse_complete'] and mid['adt_log'] == {'debug': 1, 'sinks': 2, 'serial': 1} and
            mid['placeholders'].get('unixnu,aarch64-debug-cal-v1') == [472, False] and
            mid['placeholders'].get('unixnu,rpm-ebs-capture-v1') == [4608, False] and
            mid['placeholders'].get('unixnu,rpm-ebs-status-v1') == [96, False]),
        'mid_unique_chip_id_exact': mid['unique_chip_id'] == R278_EXPECTED['chip_id'],
        'mid_and_control_same_payload': mid['payload_sha256'] == control['payload_sha256'],
        'mid_and_enabled_same_fd_dtb': (
            mid['firmware_sha256'] == enabled['firmware_sha256'] and
            mid['appended_dtb_sha256'] == enabled['appended_dtb_sha256']),
        'mid_vs_enabled_only_toml_diff': all(
            mid['files'][k] == enabled['files'][k]
            for k in mid['files'] if not k.endswith('unixnu.toml')),
        'mid_no_cb_dbgcal_vs_enabled': (
            control['files']['EFI/UniXNU/unixnu.toml'].decode('ascii').replace(
                'args = "', 'args = "cb-dbgcal=1 ', 1) ==
            enabled['files']['EFI/UniXNU/unixnu.toml'].decode('ascii')),
        'r279_fix_not_in_payload_fd': (
            mid['payload_sha256'] == '0422ec10768e5d6685c98e276c9a4e75785e4391481f5d234e5ff261f210b6a8' and
            mid['firmware_sha256'] == R278_EXPECTED['enabled_fd_sha256']),
    }

    # Record the static no-argument behavior without treating it as runtime proof.
    patch_text = (Path(__file__).resolve().parents[1] /
                  'tools/rpm-trace-probe/uefi-r276/patch_debug_calibration.py').read_text(encoding='utf-8')
    darwin_text = (Path(__file__).resolve().parents[1] /
                   'drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c').read_text(encoding='utf-8')
    xnu_text = (Path(__file__).resolve().parents[1] /
                'drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h').read_text(encoding='utf-8')
    disasm_path = r276 / 'artifacts/enabled-samepath-DxeCore-symbols-disasm.txt'
    disasm = disasm_path.read_text(encoding='utf-8') if disasm_path.is_file() else ''
    disasm_has_direct_call = bool(re.search(
        r'\bbl\s+0x[0-9a-f]+\s+<RpmDebugCalibrationRun>', disasm))
    disasm_has_daif_or_3c0 = bool(re.search(
        r'\borr\s+x[0-9]+, x[0-9]+, #0x3c0', disasm))
    disasm_has_daif_restore = bool(re.search(r'\bmsr\s+DAIF, x[0-9]+', disasm))
    uefi_behavior = {
        'enabled_fd_runs_calibration_without_boot_arg': (
            '#if RPM_DEBUG_CALIBRATION_ENABLE' in patch_text and
            'RpmDebugCalibrationRun ();' in patch_text and
            'cb-dbgcal' not in patch_text),
        'enabled_fd_disassembly_has_direct_call': disasm_has_direct_call,
        'enabled_fd_disassembly_has_daif_mask_0x3c0': disasm_has_daif_or_3c0,
        'enabled_fd_disassembly_has_daif_restore': disasm_has_daif_restore,
        'darwinboot_copy_requires_cb_dbgcal': (
            'RpmDebugCalibrationGate = (BOOLEAN)RpmEbsBootArgIsOne (CommandLine, "cb-dbgcal")' in darwin_text),
        'xnu_dcal_offer_requires_cb_dbgcal': (
            'RpmEbsBootArgIsOne(PE_boot_args(), "cb-dbgcal")' in xnu_text and
            'ml_usb_console_debug_cal_offer(' in xnu_text),
        'note': 'Static call-site/compiled-disassembly check only; device behavior remains to be measured by the one-shot test.',
    }
    checks['static_no_arg_uefi_calibration_call_site'] = (
        uefi_behavior['enabled_fd_runs_calibration_without_boot_arg'] and
        uefi_behavior['enabled_fd_disassembly_has_direct_call'] and
        uefi_behavior['darwinboot_copy_requires_cb_dbgcal'] and
        uefi_behavior['xnu_dcal_offer_requires_cb_dbgcal'])
    checks['original_fd_disassembly_contains_daif_error_evidence'] = (
        uefi_behavior['enabled_fd_disassembly_has_daif_mask_0x3c0'] and
        uefi_behavior['enabled_fd_disassembly_has_daif_restore'])

    # Avoid serializing raw file bytes.
    for obj in (mid, control, enabled):
        obj.pop('files', None)
    report = {
        'round': 'R2.79',
        'schema': 1,
        'archive': str(archive),
        'mid': mid,
        'original_r278_control': {
            'path': control['path'], 'image_sha256': control['image_sha256'],
            'firmware_sha256': control['firmware_sha256'],
            'payload_sha256': control['payload_sha256'],
            'args_bytes_with_nul': control['args_bytes_with_nul']},
        'original_r278_enabled': {
            'path': enabled['path'], 'image_sha256': enabled['image_sha256'],
            'firmware_sha256': enabled['firmware_sha256'],
            'payload_sha256': enabled['payload_sha256'],
            'args_bytes_with_nul': enabled['args_bytes_with_nul']},
        'uefi_no_parameter_behavior': uefi_behavior,
        'checks': checks,
        'scope': 'Offline package audit only; no device operation, no new fix in this image.',
    }
    out_path = archive / 'r279-package-audit.json'
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps({'ok': all(checks.values()), 'checks': checks,
                      'output': str(out_path), 'sha256': sha(out_path.read_bytes())},
                     indent=2, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
