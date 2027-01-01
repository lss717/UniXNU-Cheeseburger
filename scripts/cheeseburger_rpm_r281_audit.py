#!/usr/bin/env python3
"""R2.81 offline audit: R2.80 text-off payload + isolated DxeCore R2.79 DAIF fix."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from cheeseburger_rpm_r278_audit import EXPECTED as R278_EXPECTED, parse_boot, sha
from cheeseburger_rpm_r280_audit import inspect_image
import cheeseburger_rpm_r244_fvpath_audit as r244
import cheeseburger_rpm_r275_audit as r275

R280_IMAGE_SHA = '7c88a8cc3af99c1cd322824247ca045d6c2b1cf19a3147b9a53ab2b282eea918'
R280_PAYLOAD_SHA = '839bee7fd5e3fb58cd81da125e22c442f4e3cc08853e31025b03ed6d3f7da1d1'
R280_KERNEL_SHA = '8eec80a3aecdf44eecb74867ca56bf2b7416c4b29dab8bcefc7bff529435bdca'
R280_TOML_SHA = '39dacdaae55a5006d1d617e95ad50a46494022fc977b56909845f66272329cd5'
R280_ADT_SHA = 'f7974ac780bbe92092bccddd9f0f79740546bd633d46e3e1e016cfe7555abe9f'
R280_TRUST_SHA = 'b49eef61b3ef588c35bd0fdde4b359cd29f0ba25399e440e3ba0dad34ba87290'
R280_ADDON_SHA = 'f67fd641297673e27831303b113a989d848732f59d52ddee6cc37be2dd0f1a6a'
R280_DATA_SHA = '8cd37800e1dd6378918dfe0cfe399af9cb802c96209a6e9e8691a30096ad06e0'
R278_ENABLED_IMAGE_SHA = '0907359bd00c6cbc5ba4eabdccb70a8b93b14d746e367ebcc26cc8ba703c28c1'
R278_ENABLED_FD_SHA = '8791fe93a5c47f6421c0b4cbd2e85db4d5a59de17b6dd767151d34c41a317495'
R278_AUDIT_SHA = '279407e2e9b503afd44a32625747a849cfbb3d7a1dcdae0d8c55dc3210fa7257'
R279_MIDCELL_SHA = 'e774aa7d95832bf8e9d3b672f2ba3b5637d0178e7aeb3e38501e45e80e05b476'

R281_IMAGE_SHA = 'a8e9d3004c8c855c9cbc80684371aa8e172ef90cb50443a12bd6c0e7325a6332'
R281_FD_SHA = '9c1559b7332bc3ac914244ed4a6a683a1641a5af46137c4a75a79c78abbef438'
R281_DXECORE_SHA = '215f3bce436a73b36e77e534d1aa753b9f16bf4085a12bf93fb6fb3c25fcb8e0'
R281_IMAGE_BYTES = 81389568
R281_FD_BYTES = 6291456
R281_INNER_FV_BYTES = 6714696
R281_TEMPLATE_SHA = 'ca898a02f077b3d9346e604aa42b262799238e495000d583fc7df4231bfc17f6'
R281_DTB_SHA = '53ce0056760e48b9dfedcb268f0f7cd5534139153946f9d7bb310af652359ec0'
R281_DTB_BYTES = 421048

R279_CORE_SHA = 'ab52bd46e983c0fcf6052f0353a3e1a0cf92535fb97dd2429db406c1b4a4511d'
R276_CORE_SHA = '2113e352a522b5f4b8ea45b159cc0fe12c114989b5be8a135358fc7b4e49e227'
R281_ADAPTER_SHA = '08529be15359ccec7fb3c7e1f88605c69535e8d7489e88a9a19faeaf7516fb59'
R281_RECORD_SHA = 'bdc30932f572239d2733a2cc3f9ea9ab35aa28af65bd9817fc468d86d33852f4'

LINE_RE = re.compile(r'^\s*([0-9a-f]+):\s+(.*)$')


def parse_insns(text: str):
    out = []
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if m:
            out.append((int(m.group(1), 16), m.group(2).strip()))
    return out


def function_body(disasm: str, name: str) -> str | None:
    marker = f'<{name}>:'
    i = disasm.find(marker)
    if i < 0:
        return None
    j = disasm.find('\n000000', i + 1)
    return disasm[i:j if j > 0 else None]


def ascii_checks(kernel: bytes):
    return {
        'no_cb_dcal_text': not any(s in kernel for s in (
            b'CB-DCAL hdr', b'CB-DCAL rec', b'CB-DCAL regs')),
        'has_type4_dcal': b'DCAL' in kernel,
        'has_cb_dbgcal': b'cb-dbgcal' in kernel,
        'has_debug_cal_property': b'unixnu,aarch64-debug-cal-v1' in kernel,
        'has_offer_and_builder': (b'ml_usb_console_debug_cal_offer' in kernel and
                                  b'CheeseburgerUsbDebugCalBuildPayload' in kernel),
    }


def run_test(relative: str) -> dict:
    path = Path(__file__).resolve().parents[1] / relative
    cp = subprocess.run([sys.executable, str(path), '-v'], capture_output=True, text=True,
                        timeout=240)
    return {'path': relative, 'exit': cp.returncode, 'ok': cp.returncode == 0,
            'stdout_tail': cp.stdout[-4000:], 'stderr_tail': cp.stderr[-4000:]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--archive', required=True, type=Path)
    ap.add_argument('--r280-archive', required=True, type=Path)
    ap.add_argument('--r278-archive', required=True, type=Path)
    ap.add_argument('--r276-archive', required=True, type=Path)
    ap.add_argument('--r279-archive', type=Path)
    ap.add_argument('--template', type=Path)
    args = ap.parse_args()
    archive = args.archive.resolve()
    r280_archive = args.r280_archive.resolve()
    r278_archive = args.r278_archive.resolve()
    r276_archive = args.r276_archive.resolve()
    r279_archive = (args.r279_archive or (archive.parent / 'r279-midcell-20270101')).resolve()

    image = archive / 'cheeseburger-r281-daif-fix.img'
    image_json = archive / 'cheeseburger-r281-daif-fix.img.json'
    fd_artifact = archive / 'artifacts/MSM8998PKG_UEFI.fd'
    dxe_artifact = archive / 'artifacts/DxeCore.efi'
    disasm_path = archive / 'artifacts/DxeCore-symbols-disasm.txt'
    core_path = archive / 'artifacts/rpm_debug_calibration_core.h'
    record_path = archive / 'artifacts/RpmDebugCalibrationRecord.h'
    adapter_path = archive / 'artifacts/rpm_debug_calibration.h'
    build_log = archive / 'r281-daif-build.log'
    r280_image = r280_archive / 'cheeseburger-r280-textoff.img'
    r278_image = r278_archive / 'cheeseburger-r278-debug-cal-enabled.img'
    r278_audit = r278_archive / 'r278-package-audit.json'
    r276_fd = r276_archive / 'artifacts/enabled-samepath-MSM8998PKG_UEFI.fd'
    r279_image = r279_archive / 'cheeseburger-r279-enabledfd-nocal.img'
    required = [image, image_json, fd_artifact, dxe_artifact, disasm_path,
                core_path, record_path, adapter_path, build_log, r280_image,
                r278_image, r278_audit, r276_fd]
    missing = [str(p) for p in required if not p.is_file()]
    if missing:
        raise SystemExit('missing inputs: ' + ', '.join(missing))

    work = archive / 'r281-audit-extracted'
    new = inspect_image(image, work, 'r281')
    old = inspect_image(r280_image, work, 'r280')
    r278 = inspect_image(r278_image, work, 'r278-enabled')
    new_kernel = new.pop('kernel_blob')
    new.pop('files', None)
    old.pop('kernel_blob', None)
    old.pop('files', None)
    r278.pop('kernel_blob', None)
    r278.pop('files', None)

    boot_json = json.loads(image_json.read_text(encoding='utf-8'))
    r280_boot_json = json.loads((r280_archive / 'cheeseburger-r280-textoff.img.json')
                                .read_text(encoding='utf-8'))
    tokens = new['args_tokens']
    text_checks = ascii_checks(new_kernel)

    new_fd = r275.parse_fd(fd_artifact)
    old_fd = r275.parse_fd(r276_fd)
    new_fd.pop('module_pe_objects', None)
    old_fd.pop('module_pe_objects', None)
    changed = [g for g in old_fd['module_guid_order']
               if old_fd['module_pe_sha256'].get(g) != new_fd['module_pe_sha256'].get(g)]
    vendor_ok = all(
        old_fd['module_pe_sha256'].get(r244.TARGETS[name]['guid_hex']) ==
        new_fd['module_pe_sha256'].get(r244.TARGETS[name]['guid_hex']) ==
        r244.TARGETS[name]['expected_sha256']
        for name in ('DALSys', 'NpaDxe', 'GlinkDxe'))

    disasm = disasm_path.read_text(encoding='utf-8', errors='replace')
    run_body = function_body(disasm, 'RpmDebugCalibrationRun') or ''
    exec_probe = function_body(disasm, 'RpmDebugCalibrationExecProbe') or ''
    write_probe = function_body(disasm, 'RpmDebugCalibrationWriteProbe') or ''
    run_insns = parse_insns(run_body)
    all_cal_names = [
        'RpmDebugCalibrationRun', 'RpmDebugCalibrationExecProbe',
        'RpmDebugCalibrationHandler', 'RpmDebugCalibrationWriteProbe',
        'RpmDebugCalibrationReadReg', 'RpmDebugCalibrationWriteReg',
        'RpmDebugCalibrationBarrier', 'RpmDebugCalibrationSetHandler',
    ]
    cal_text = '\n'.join(function_body(disasm, n) or '' for n in all_cal_names)
    msr_regs = sorted(set(re.findall(r'\bmsr\s+([A-Za-z0-9_]+)', cal_text)))
    allowed_msr = re.compile(r'^(DAIF|MDSCR_EL1|DBG(?:BCR|BVR|WCR|WVR)\d+_EL1)$')

    daif_read = None
    for idx, (addr, insn) in enumerate(run_insns):
        m = re.match(r'mrs\s+x(\d+),\s*DAIF$', insn)
        if m:
            daif_read = (idx, addr, m.group(1))
            break
    guard = None
    mask = None
    restore = None
    if daif_read is not None:
        di, daddr, dreg = daif_read
        for idx in range(di + 1, len(run_insns)):
            addr, insn = run_insns[idx]
            m = re.match(rf'tbnz\s+w{dreg},\s*#0x9,\s*0x([0-9a-f]+)$', insn)
            if m:
                guard = (idx, addr, int(m.group(1), 16), insn)
                break
        if guard is not None:
            for idx in range(guard[0] + 1, len(run_insns)):
                addr, insn = run_insns[idx]
                if re.match(r'msr\s+DAIF,\s*x\d+$', insn):
                    prev = [x[1] for x in run_insns[max(0, idx - 2):idx]]
                    mask = (idx, addr, insn, prev)
                    break
        for idx in range((mask[0] + 1) if mask else 0, len(run_insns)):
            addr, insn = run_insns[idx]
            if re.match(rf'msr\s+DAIF,\s*x{dreg}$', insn):
                restore = (idx, addr, insn)
                break

    guard_block = []
    if guard is not None:
        for addr, insn in run_insns:
            if addr >= guard[2]:
                guard_block.append((addr, insn))
                if re.match(r'b\s+0x[0-9a-f]+(?:\s+<[^>]+>)?$', insn):
                    break
    guard_before_writes = (
        guard is not None and daif_read is not None and
        not any(re.match(r'msr\s', insn) or re.match(r'bl\s', insn)
                for _, insn in run_insns[:guard[0] + 1]))
    mask_only_aif = (
        mask is not None and
        any(re.search(r'orr\s+x\d+,\s*x\d+,\s*#0x1c0$', insn) for insn in mask[3]))
    restore_exact = False
    if restore is not None and daif_read is not None:
        dreg = daif_read[2]
        tail = [insn for _, insn in run_insns[restore[0] + 1:restore[0] + 14]]
        mrs_seen = any(re.match(r'mrs\s+x\d+,\s*DAIF$', insn) for insn in tail)
        cmp_seen = any(re.match(rf'cmp\s+x\d+,\s*x{dreg}$', insn) for insn in tail)
        cset_seen = any(re.match(r'cset\s+w\d+,\s*ne$', insn) for insn in tail)
        restore_exact = mrs_seen and cmp_seen and cset_seen
    bl_targets = re.findall(r'\bbl\s+0x[0-9a-f]+\s+<([^>]+)>', run_body)
    probe_exec_calls = bl_targets.count('RpmDebugCalibrationExecProbe')
    probe_write_calls = bl_targets.count('RpmDebugCalibrationWriteProbe')
    unexpected_bl = [t for t in bl_targets if re.search(
        r'(Glink|Scm|Fifo|Smmu|Pmic|Uart|I2c|Spi|RpmS?md|RpmVote|RpmWrite|RpmRing)', t)]
    probe_shapes = {
        'exec': all(s in exec_probe for s in (
            'ldr\tw8, [x0]', 'add\tw8, w8, #0x1', 'str\tw8, [x0]', 'ret')),
        'write': all(s in write_probe for s in (
            'str\tx2, [x0]', 'ldr\tw8, [x1]', 'add\tw8, w8, #0x1',
            'str\tw8, [x1]', 'ret')),
    }
    dmain_match = re.search(
        r'bl\s+0x[0-9a-f]+\s+<RpmEbsR239EarlyInit>[^\n]*\n[^\n]*'
        r'bl\s+0x[0-9a-f]+\s+<RpmDebugCalibrationRun>', disasm)

    core_text = core_path.read_text(encoding='utf-8')
    record_text = record_path.read_text(encoding='utf-8')
    adapter_text = adapter_path.read_text(encoding='utf-8')
    build_text = build_log.read_text(encoding='utf-8', errors='replace')
    template_ok = True
    if args.template is not None:
        template_ok = sha(args.template.read_bytes()) == R281_TEMPLATE_SHA

    checks = {
        'image_sha256_expected': new['image_sha256'] == R281_IMAGE_SHA,
        'image_bytes_expected': new['image_bytes'] == R281_IMAGE_BYTES,
        'boot_json_exact': (boot_json.get('image_sha256') == new['image_sha256'] and
                            boot_json.get('firmware_sha256') == new['firmware_sha256'] and
                            boot_json.get('ramdisk_sha256') == new['payload_sha256'] and
                            boot_json.get('kernel_sha256') == new['kernel_section_sha256'] and
                            boot_json.get('template_sha256') == R281_TEMPLATE_SHA),
        'template_hash_expected': template_ok,
        'payload_sha256_expected': new['payload_sha256'] == R280_PAYLOAD_SHA,
        'payload_kernel_sha256_expected': new['kernel_sha256'] == R280_KERNEL_SHA,
        'payload_adt_sha256_expected': new['adt_sha256'] == R280_ADT_SHA,
        'payload_exact_same_as_r280': new['payload_sha256'] == old['payload_sha256'],
        'payload_files_same_as_r280': new['files_sha256'] == old['files_sha256'],
        'adt_trust_addon_data_toml_expected': (
            new['adt_sha256'] == R280_ADT_SHA and
            new['trust_sha256'] == R280_TRUST_SHA and
            new['addon_sha256'] == R280_ADDON_SHA and
            new['data_sha256'] == R280_DATA_SHA and
            new['toml_sha256'] == R280_TOML_SHA),
        'args_exact_same_as_r280': new['args'] == old['args'],
        'args_995_with_nul': new['args_bytes_with_nul'] == 995,
        'cb_dbgcal_once': tokens.count('cb-dbgcal=1') == 1,
        'required_root_scaler_once': (tokens.count('cufsroot=1') == 1 and
                                      tokens.count('offline-scaler-cpu=1') == 1),
        'no_other_diagnostics': not any(
            t in {'w1', 'cb-rebs=1', 'cb-rpm-desc=1', 'cb-rpm-toc=1',
                  'cb-tp=1', 'cb-ts=1', 'cb-gpu-a2b26=1'} or t.startswith(('cb-gpu-', 'w1='))
            for t in tokens),
        'dtb_same_as_r280_and_expected': (
            new['appended_dtb_sha256'] == old['appended_dtb_sha256'] == R281_DTB_SHA and
            new['appended_dtb_bytes'] == old['appended_dtb_bytes'] == R281_DTB_BYTES),
        'text_off_kernel_checks': all(text_checks.values()),
        'r280_image_unchanged': old['image_sha256'] == R280_IMAGE_SHA,
        'r278_enabled_image_unchanged': r278['image_sha256'] == R278_ENABLED_IMAGE_SHA,
        'r278_audit_unchanged': sha(r278_audit.read_bytes()) == R278_AUDIT_SHA,
        'r279_midcell_fallback_unchanged': (r279_image.is_file() and
                                            sha(r279_image.read_bytes()) == R279_MIDCELL_SHA),
        'new_fd_sha256_expected': new_fd['sha256'] == R281_FD_SHA,
        'old_fd_sha256_expected': old_fd['sha256'] == R278_ENABLED_FD_SHA,
        'fd_bytes_expected': new_fd['bytes'] == old_fd['bytes'] == R281_FD_BYTES,
        'fd_inner_fv_bytes_expected': new_fd['inner_fv_bytes'] == R281_INNER_FV_BYTES,
        'fd_module_count_81': new_fd['module_count'] == old_fd['module_count'] == 81,
        'fd_module_order_equal': new_fd['module_guid_order'] == old_fd['module_guid_order'],
        'fd_only_dxecore_pe_changed': changed == [r275.DXE_GUID],
        'fd_first_0x8000_equal': new_fd['first_0x8000_sha256'] == old_fd['first_0x8000_sha256'],
        'fd_vendor_modules_unchanged': vendor_ok,
        'dxe_artefact_matches_fd': (sha(dxe_artifact.read_bytes()) == R281_DXECORE_SHA and
                                    new_fd['dxecore_pe_sha256'] == R281_DXECORE_SHA and
                                    new_fd['dxecore_pe_bytes'] == old_fd['dxecore_pe_bytes'] == 372736),
        'core_header_r279_exact': (sha(core_path.read_bytes()) == R279_CORE_SHA and
                                   sha((Path(__file__).resolve().parents[1] /
                                       'tools/rpm-trace-probe/uefi-r279/rpm_debug_calibration_core.h')
                                       .read_bytes()) == R279_CORE_SHA and
                                   '#define RPM_DEBUG_DAIF_ASYNC_MASK            0x1C0ULL' in core_text and
                                   '#define RPM_DEBUG_DAIF_DEBUG_MASK            0x200ULL' in core_text),
        'record_header_daif_define_present': (
            sha(record_path.read_bytes()) == R281_RECORD_SHA and
            '#define RPM_DEBUG_FAIL_DAIF_DEBUG_MASKED    16u' in record_text),
        'adapter_enabled_exact': (sha(adapter_path.read_bytes()) == R281_ADAPTER_SHA and
                                  '#define RPM_DEBUG_CALIBRATION_ENABLE 1' in adapter_text),
        'build_log_done': ('- Done -' in build_text and 'Build total time:' in build_text and
                           ' - Failed -' not in build_text and
                           '/r276-debug-calibration-20270102/off/workspace' in build_text),
        'disasm_guard_before_writes': guard_before_writes,
        'disasm_guard_target_no_msr': bool(guard_block) and not any(
            'msr' in insn for _, insn in guard_block),
        'disasm_mask_only_aif': mask_only_aif,
        'disasm_no_legacy_0x3c0': '#0x3c0' not in run_body.lower(),
        'disasm_restore_verified': restore_exact,
        'disasm_no_forbidden_msr': all(allowed_msr.match(r) for r in msr_regs) and
                                   not any(r in msr_regs for r in (
                                       'MDCR_EL2', 'OSLAR_EL1', 'OSLSR_EL1',
                                       'DBGAUTHSTATUS_EL1')),
        'disasm_no_smc_hvc': not re.search(r'\b(smc|hvc)\b', cal_text),
        'disasm_self_probe_only': (probe_exec_calls == 2 and probe_write_calls == 2 and
                                   not unexpected_bl),
        'disasm_probe_shapes': all(probe_shapes.values()),
        'disasm_dmain_call_order': dmain_match is not None,
    }

    host_tests = {
        'r279_daif': run_test('tests/build/test_cheeseburger_rpm_r279_daif.py'),
        'r276_debug_cal': run_test('tests/build/test_cheeseburger_rpm_r276_debug_cal.py'),
    }
    checks['host_tests_pass'] = all(t['ok'] for t in host_tests.values())

    out = {
        'round': 'R2.81',
        'schema': 1,
        'status': ('offline_verified_pending_single_ram_boot'
                   if all(checks.values()) else 'failed'),
        'archive': str(archive),
        'r281': new,
        'r280': old,
        'r278_enabled': r278,
        'boot_json': {
            'image_sha256': boot_json.get('image_sha256'),
            'firmware_sha256': boot_json.get('firmware_sha256'),
            'ramdisk_sha256': boot_json.get('ramdisk_sha256'),
            'kernel_sha256': boot_json.get('kernel_sha256'),
            'template_sha256': boot_json.get('template_sha256'),
            'image_bytes': boot_json.get('image_bytes'),
            'command_lines': boot_json.get('command_lines'),
        },
        'text_off_kernel_checks': text_checks,
        'fd': {
            'new': new_fd,
            'old': old_fd,
            'changed_pe_guids': changed,
            'vendor_modules_unchanged': vendor_ok,
        },
        'source_headers': {
            'rpm_debug_calibration_core_sha256': sha(core_path.read_bytes()),
            'RpmDebugCalibrationRecord_sha256': sha(record_path.read_bytes()),
            'rpm_debug_calibration_adapter_sha256': sha(adapter_path.read_bytes()),
            'r276_core_sha256': R276_CORE_SHA,
        },
        'disasm': {
            'daif_read': daif_read,
            'daif_guard': guard,
            'daif_mask': mask,
            'daif_restore': restore,
            'guard_block': guard_block,
            'bl_targets': bl_targets,
            'probe_shapes': probe_shapes,
            'msr_registers': msr_regs,
            'dmain_call_order': dmain_match.group(0) if dmain_match else None,
        },
        'host_tests': host_tests,
        'checks': checks,
        'scope': ('Offline R2.81 audit only; R2.80 text-off payload/ADT/args are reused '
                  'byte-for-byte and only the isolated DxeCore carries the R2.79 DAIF fix.'),
    }
    out_path = archive / 'r281-package-audit.json'
    out_path.write_text(json.dumps(out, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps({'status': out['status'], 'ok': all(checks.values()),
                      'checks': checks, 'output': str(out_path),
                      'sha256': sha(out_path.read_bytes())}, indent=2, sort_keys=True))
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())