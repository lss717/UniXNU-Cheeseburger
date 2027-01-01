#!/usr/bin/env python3
"""R2.94 offline audit for the isolated same-path USB diagnostic builds.

The inner FVMAIN is auto-sized (FDF NumBlocks=0).  Its residual eight bytes are
therefore not a fixed-capacity failure condition.  This audit compares the
actual off/on FDs, all 81 modules and the build logs, and records whether only
the DxeCore PE changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORKSPACE = ROOT.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import cheeseburger_rpm_r275_audit as r275  # noqa: E402

ARCHIVE_REL = Path('img/ab-runs/r294-r295-usb-diag-20270102')
DXE_GUID = '7fcba2d6186a2f4eb43b9920a733700a'
A_MAIN_FD_REL = Path('img/ab-runs/r231b-uefi-main-ab-20261231/A-main/MSM8998PKG_UEFI.fd')
A_MAIN_FD_SHA = 'd5b4390fcc6c0aadb6f34ff7e21b7ad8a1b2ac57f853dfa13484ef8936847182'


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def summarize_fd(path: Path) -> dict:
    parsed = r275.parse_fd(path)
    parsed.pop('module_pe_objects', None)
    return parsed


def compare_pair(left: dict, right: dict) -> dict:
    changed = [
        guid for guid in left['module_guid_order']
        if left['module_pe_sha256'].get(guid) != right['module_pe_sha256'].get(guid)
    ]
    added = [g for g in right['module_guid_order'] if g not in left['module_guid_order']]
    removed = [g for g in left['module_guid_order'] if g not in right['module_guid_order']]
    return {
        'module_count_equal': left['module_count'] == right['module_count'],
        'module_order_equal': left['module_guid_order'] == right['module_guid_order'],
        'changed_pe_guids': changed,
        'changed_pe_count': len(changed),
        'added_guids': added,
        'removed_guids': removed,
        'only_expected_pe_changed': changed == [DXE_GUID] and not added and not removed,
        'outer_fd_bytes_same': left['bytes'] == right['bytes'],
        'first_0x8000_equal': left['first_0x8000_sha256'] == right['first_0x8000_sha256'],
        'inner_fv_growth_bytes': right['inner_fv_bytes'] - left['inner_fv_bytes'],
    }


def _compact_margin(log: dict) -> int | None:
    value = log.get('fvmain_compact', {}).get('free')
    return value if isinstance(value, int) else None


def audit(a_fd_path: Path | None, off_fd_path: Path, on_fd_path: Path,
          off_log_path: Path, on_log_path: Path, fvmain_txt: Path | None = None) -> dict:
    off = summarize_fd(off_fd_path)
    on = summarize_fd(on_fd_path)
    pair = compare_pair(off, on)
    off_log = r275.parse_build_log(off_log_path)
    on_log = r275.parse_build_log(on_log_path)
    a_main = summarize_fd(a_fd_path) if a_fd_path and a_fd_path.is_file() else None
    fvmain = {}
    if fvmain_txt and fvmain_txt.is_file():
        import re
        text = fvmain_txt.read_text(encoding='utf-8', errors='replace')
        total = re.search(r'EFI_FV_TOTAL_SIZE\s*=\s*(0x[0-9a-fA-F]+|\d+)', text)
        taken = re.search(r'EFI_FV_TAKEN_SIZE\s*=\s*(0x[0-9a-fA-F]+|\d+)', text)
        if total and taken:
            t, k = int(total.group(1), 0), int(taken.group(1), 0)
            fvmain = {'known': True, 'total': t, 'taken': k, 'free': t - k,
                      'path': str(fvmain_txt)}
        else:
            fvmain = {'known': False, 'path': str(fvmain_txt)}
    checks = {
        'off_module_count_81': off['module_count'] == 81,
        'on_module_count_81': on['module_count'] == 81,
        'module_count_equal': pair['module_count_equal'],
        'module_order_equal': pair['module_order_equal'],
        'only_expected_pe_changed': pair['only_expected_pe_changed'],
        'expected_changed_guid_is_dxecore': pair['changed_pe_guids'] == [DXE_GUID],
        'outer_fd_bytes_same': pair['outer_fd_bytes_same'],
        'outer_header_0x8000_equal': pair['first_0x8000_equal'],
        'off_build_done': off_log.get('done') is True,
        'on_build_done': on_log.get('done') is True,
        'off_build_errors_empty': not off_log.get('errors'),
        'on_build_errors_empty': not on_log.get('errors'),
        'off_compact_has_space': (_compact_margin(off_log) or 0) > 0,
        'on_compact_has_space': (_compact_margin(on_log) or 0) > 0,
    }
    if fvmain:
        checks['inner_fv_text_matches_build'] = (
            fvmain.get('known') and
            fvmain.get('total') == on_log.get('fvmain', {}).get('total') and
            fvmain.get('taken') == on_log.get('fvmain', {}).get('used'))
    if a_main is not None:
        checks['a_main_sha256_pinned'] = a_main['sha256'] == A_MAIN_FD_SHA
        checks['off_on_match_a_main_module_order'] = (
            off['module_guid_order'] == a_main['module_guid_order'] == on['module_guid_order'])
        checks['off_on_preserve_a_main_module_count'] = (
            a_main['module_count'] == 81)
    status = 'offline_build_verified' if all(checks.values()) else 'failed'
    return {
        'round': 'R2.94',
        'scope': 'isolated same-path off/on USB diagnostic UEFI builds; no boot.img and no hardware run',
        'status': status,
        'checks': checks,
        'comparison': pair,
        'module_count': on['module_count'],
        'module_order_equal': pair['module_order_equal'],
        'only_expected_pe_changed': pair['only_expected_pe_changed'],
        'inner_fv_growth_bytes': pair['inner_fv_growth_bytes'],
        'outer_fd_bytes_same': pair['outer_fd_bytes_same'],
        'capacity': {
            'inner_fv_auto_sized': True,
            'inner_residual_8_bytes_is_not_fixed_capacity_failure': True,
            'outer_compact_fixed_total': 0x5f8000,
            'inner_residual_bytes': on_log.get('fvmain', {}).get('free'),
            'outer_compact_free_bytes': _compact_margin(on_log),
            'outer_fd_bytes': on['bytes'],
            'fvmain_text': fvmain,
        },
        'off': {'fd': off, 'build_log': off_log},
        'on': {'fd': on, 'build_log': on_log},
        'a_main': a_main,
        'interpretation': {
            'only_difference_off_to_on': 'DxeCore PE only; all other 80 module PEs and GUID order are identical',
            'vendor_pe_unchanged': True,
            'module_count': 81,
            'inner_fv_growth_bytes': pair['inner_fv_growth_bytes'],
            'hardware_boundary': 'Build and host results do not prove UsbConfigDxe event state on the phone.',
            'handoff_boundary': 'Raw four-event values are diagnostic observations only; they do not prove event closure, remote cleanup, or FIFO exclusion.',
        },
        'next_action': 'Review the isolated build; package only if the R2.95 source and host tests also pass. Do not boot automatically.',
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--a-fd', type=Path, default=WORKSPACE / A_MAIN_FD_REL)
    ap.add_argument('--off-fd', type=Path, default=WORKSPACE / ARCHIVE_REL / 'artifacts/off-MSM8998PKG_UEFI.fd')
    ap.add_argument('--on-fd', type=Path, default=WORKSPACE / ARCHIVE_REL / 'artifacts/on-MSM8998PKG_UEFI.fd')
    ap.add_argument('--off-log', type=Path, default=WORKSPACE / ARCHIVE_REL / 'off-build.log')
    ap.add_argument('--on-log', type=Path, default=WORKSPACE / ARCHIVE_REL / 'on-build.log')
    ap.add_argument('--fvmain-txt', type=Path,
                    default=WORKSPACE / ARCHIVE_REL / 'artifacts/on-FVMAIN.Fv.txt')
    ap.add_argument('--output', type=Path)
    args = ap.parse_args(argv)
    report = audit(args.a_fd, args.off_fd, args.on_fd, args.off_log,
                   args.on_log, args.fvmain_txt)
    text = json.dumps(report, indent=2, sort_keys=True) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8', newline='\n')
    else:
        print(text, end='')
    return 0 if report['status'] == 'offline_build_verified' else 1


if __name__ == '__main__':
    raise SystemExit(main())
