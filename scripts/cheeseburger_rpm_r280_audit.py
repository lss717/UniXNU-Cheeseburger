#!/usr/bin/env python3
"""R2.80 offline audit: only calibration reportThread/IOLog disabled."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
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

R280_IMAGE_SHA = '7c88a8cc3af99c1cd322824247ca045d6c2b1cf19a3147b9a53ab2b282eea918'
R280_PAYLOAD_SHA = '839bee7fd5e3fb58cd81da125e22c442f4e3cc08853e31025b03ed6d3f7da1d1'
R280_PAYLOAD_KERNEL_SHA = '8eec80a3aecdf44eecb74867ca56bf2b7416c4b29dab8bcefc7bff529435bdca'
R280_BASE_KERNEL_SHA = '3aec70cf798e760c361123fbc65baf18acd60aaa5a09f1112fc5301c3a1e2ac8'
R278_ENABLED_IMAGE_SHA = '0907359bd00c6cbc5ba4eabdccb70a8b93b14d746e367ebcc26cc8ba703c28c1'
R278_ENABLED_PAYLOAD_SHA = '06f47876b83124042efe4ba6d97f18ead2a720755c1a583457662e828d6ae455'
R278_ENABLED_KERNEL_SHA = 'f5822d90bf405d99667a7f46a44e2e48f70f9b76ef93999d0bcde61a7bd8d708'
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
    log_node = None
    placeholders = {}
    if chosen is not None:
        log_node = next((c for c in chosen['children']
                         if c['props'].get('name', b'').split(b'\0', 1)[0] == b'unixnu-log'), None)
        for prop, length in (
                ('unixnu,aarch64-debug-cal-v1', 472),
                ('unixnu,rpm-ebs-capture-v1', 4608),
                ('unixnu,rpm-ebs-status-v1', 96)):
            raw = chosen['props'].get(prop)
            placeholders[prop] = None if raw is None else [len(raw), any(raw)]
    adt_log = {k: u32(log_node, k) for k in ('debug', 'sinks', 'serial')} if log_node else None
    all_props = {}
    for _, node in nodes:
        all_props.update(node['props'])
    return {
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
        'trust_sha256': sha(files['EFI/UniXNU/Payloads/kernel.macho.trustcache']),
        'addon_sha256': sha(files['EFI/UniXNU/Payloads/kernel.macho.gpuaddon']),
        'data_sha256': sha(files['EFI/UniXNU/Payloads/scratch-data.img']),
        'toml_sha256': sha(files['EFI/UniXNU/unixnu.toml']),
        'adt_log': adt_log,
        'placeholders': placeholders,
        'unique_chip_id': all_props.get('unique-chip-id', b'').hex(),
        'args': args,
        'args_tokens': tokens,
        'args_bytes_without_nul': len(args.encode('ascii')),
        'args_bytes_with_nul': len(args.encode('ascii')) + 1,
        'adt_parse_complete': end == len(adt_blob),
        'files': files,
        'files_sha256': {k: sha(v) for k, v in sorted(files.items())},
        'kernel_blob': kernel_blob,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', required=True, type=Path)
    ap.add_argument('--r278-archive', required=True, type=Path)
    ap.add_argument('--r276-archive', required=True, type=Path)
    args = ap.parse_args()
    archive = args.archive.resolve()
    r278 = args.r278_archive.resolve()
    r276 = args.r276_archive.resolve()
    image = archive / 'cheeseburger-r280-textoff.img'
    original = r278 / 'cheeseburger-r278-debug-cal-enabled.img'
    original_audit = r278 / 'r278-package-audit.json'
    fd = r276 / 'artifacts/enabled-samepath-MSM8998PKG_UEFI.fd'
    compile_command = archive / 'compile-command.json'
    build_report = archive / 'build-report.json'
    object_path = archive / 'NativeCheeseburgerInput.o'
    for path in (image, original, original_audit, fd, compile_command, build_report, object_path):
        if not path.is_file():
            raise SystemExit(f'missing input: {path}')

    new = inspect_image(image, archive / 'r280-audit-extracted', 'r280')
    old = inspect_image(original, archive / 'r280-audit-extracted', 'r278-enabled')
    new_kernel = new.pop('kernel_blob')
    old_kernel = old.pop('kernel_blob')
    new_files = new.pop('files')
    old_files = old.pop('files')
    compile_cmd = json.loads(compile_command.read_text(encoding='utf-8'))
    report = json.loads(build_report.read_text(encoding='utf-8'))
    compile_text = ' '.join(str(x) for x in compile_cmd)
    nm_obj = subprocess.check_output(['nm', '-nm', str(object_path)], text=True)
    nm_kernel_path = archive / 'r280-payload-kernel.macho'
    nm_kernel = subprocess.check_output(['nm', '-nm', str(nm_kernel_path)], text=True) if nm_kernel_path.is_file() else ''
    obj_strings = subprocess.check_output(['strings', str(object_path)], text=True)
    kernel_strings = subprocess.check_output(['strings', str(nm_kernel_path)], text=True) if nm_kernel_path.is_file() else ''

    tokens = new['args_tokens']
    checks = {
        'image_sha256_expected': new['image_sha256'] == R280_IMAGE_SHA,
        'payload_sha256_expected': new['payload_sha256'] == R280_PAYLOAD_SHA,
        'payload_kernel_sha256_expected': new['kernel_sha256'] == R280_PAYLOAD_KERNEL_SHA,
        'base_kernel_build_log_hash_present': R280_BASE_KERNEL_SHA in (archive / 'kernel-build.log').read_text(errors='replace'),
        'original_r278_enabled_unchanged': old['image_sha256'] == R278_ENABLED_IMAGE_SHA,
        'original_r278_payload_unchanged': old['payload_sha256'] == R278_ENABLED_PAYLOAD_SHA,
        'original_r278_kernel_unchanged': old['kernel_sha256'] == R278_ENABLED_KERNEL_SHA,
        'original_r278_audit_unchanged': sha(original_audit.read_bytes()) == R278_AUDIT_SHA,
        'original_enabled_fd_exact': sha(fd.read_bytes()) == R278_EXPECTED['enabled_fd_sha256'],
        'uses_original_enabled_fd': new['firmware_sha256'] == R278_EXPECTED['enabled_fd_sha256'],
        'same_template_dtb_as_r278': (new['appended_dtb_sha256'] == old['appended_dtb_sha256'] and
                                      new['appended_dtb_bytes'] == old['appended_dtb_bytes']),
        'args_exact_same_as_r278_enabled': new['args'] == old['args'],
        'args_995_with_nul': new['args_bytes_with_nul'] == 995,
        'cb_dbgcal_once': tokens.count('cb-dbgcal=1') == 1,
        'required_root_scaler_once': tokens.count('cufsroot=1') == 1 and tokens.count('offline-scaler-cpu=1') == 1,
        'no_other_diagnostics': not any(
            t in {'w1', 'cb-rebs=1', 'cb-rpm-desc=1', 'cb-rpm-toc=1',
                  'cb-tp=1', 'cb-ts=1', 'cb-gpu-a2b26=1'} or
            t.startswith(('cb-gpu-', 'w1=')) for t in tokens),
        'same_adt_trust_addon_data_toml': (
            new['adt_sha256'] == old['adt_sha256'] == R278_EXPECTED['adt_sha256'] and
            new['trust_sha256'] == old['trust_sha256'] == R278_EXPECTED['trust_sha256'] and
            new['addon_sha256'] == old['addon_sha256'] == R278_EXPECTED['addon_sha256'] and
            new['data_sha256'] == old['data_sha256'] == R278_EXPECTED['data_sha256'] and
            new['toml_sha256'] == old['toml_sha256']),
        'adt_log_zero_slots_chip_exact': (
            new['adt_parse_complete'] and new['adt_log'] == {'debug': 1, 'sinks': 2, 'serial': 1} and
            new['placeholders'].get('unixnu,aarch64-debug-cal-v1') == [472, False] and
            new['placeholders'].get('unixnu,rpm-ebs-capture-v1') == [4608, False] and
            new['placeholders'].get('unixnu,rpm-ebs-status-v1') == [96, False] and
            new['unique_chip_id'] == R278_EXPECTED['chip_id']),
        'only_kernel_differs_from_r278_enabled_payload': (
            new['kernel_sha256'] != old['kernel_sha256'] and
            all(new_files[k] == old_files[k] for k in new_files
                if not k.endswith('Payloads/kernel.macho'))),
        'compile_command_text_report_off': (
            '-DCHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT=0' in compile_text and
            '-DCHEESEBURGER_RPM_DEBUG_CAL_TEXT_REPORT=1' not in compile_text),
        'build_report_records_header_and_build_script': (
            'drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h' in report.get('source_sha256', {}) and
            'scripts/build-arm-driver.py' in report.get('source_sha256', {})),
        'object_has_no_debug_cal_report_thread': 'debug_cal_ioL12reportThread' not in nm_obj,
        'object_keeps_offer_call': '_ml_usb_console_debug_cal_offer' in nm_obj,
        'object_keeps_capture_storage': ('debug_cal_ioL8gSummary' in nm_obj and
                                         'debug_cal_ioL13gEnvelopeCopy' in nm_obj),
        'object_has_no_cb_dcal_text_strings': not any(
            s in obj_strings for s in ('CB-DCAL hdr', 'CB-DCAL rec', 'CB-DCAL regs')),
        'kernel_keeps_type4_marker': 'DCAL' in kernel_strings,
        'kernel_keeps_debug_cal_property': 'unixnu,aarch64-debug-cal-v1' in kernel_strings,
        'kernel_has_no_cb_dcal_text_outputs': not any(
            s in kernel_strings for s in ('CB-DCAL hdr', 'CB-DCAL rec', 'CB-DCAL regs')),
        'kernel_has_offer_and_dcal_builder': (
            '_ml_usb_console_debug_cal_offer' in nm_kernel and
            'CheeseburgerUsbDebugCalBuildPayload' in nm_kernel),
        'r279_daif_fix_not_in_build_inputs': (
            'tools/rpm-trace-probe/uefi-r279/rpm_debug_calibration_core.h' not in
            report.get('source_sha256', {})),
    }

    out = {
        'round': 'R2.80',
        'schema': 1,
        'archive': str(archive),
        'r280': new,
        'r278_enabled': old,
        'source_inputs': {
            'compile_command': str(compile_command),
            'build_report': str(build_report),
            'object': str(object_path),
            'rpm_debug_cal_header_sha256': report.get('source_sha256', {}).get(
                'drivers/CheeseburgerInput/CheeseburgerRpmDebugCal.h'),
            'build_arm_driver_sha256': report.get('source_sha256', {}).get(
                'scripts/build-arm-driver.py'),
        },
        'checks': checks,
        'scope': 'Offline package audit only; exactly the calibration reportThread/IOLog path is removed relative to R2.78 enabled.',
    }
    p = archive / 'r280-package-audit.json'
    p.write_text(json.dumps(out, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps({'ok': all(checks.values()), 'checks': checks,
                      'output': str(p), 'sha256': sha(p.read_bytes())},
                     indent=2, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
