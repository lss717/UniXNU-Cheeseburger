#!/usr/bin/env python3
"""Audit HLOS ownership evidence for the 112 MiB MSS modem window.

The audit is driven by explicit evidence fields and boot mode rather than a
hard-coded classification.  With the current workspace evidence, the result
must remain unknown: DTB reservations, pmap absence, A4 metadata transfer and
vendor cold-boot assumptions are not proof for this fastboot temporary boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_wifi_audit as wifi

TARGET_BASE = 0x8D000000
TARGET_SIZE = 0x07000000
TARGET_END = TARGET_BASE + TARGET_SIZE
COMPONENTS = ('modem', 'mba', 'mdt')
BASELINE_OWNERS = {'modem': 'hlos_only', 'mba': 'mss_only', 'mdt': 'hlos_only'}
OWNERSHIP_RANGES = {
    'modem': {'address': TARGET_BASE, 'size': TARGET_SIZE},
    'mba': {'address': 0x94500000, 'size': 0x00100000},
    'mdt': {'address': 0x94600000, 'size': 0x00003000},
}
SCM_ARGUMENT_PAGE_ALIGNMENT = 0x1000
ACCEPTED_SOURCE_NAMES = {'boot_handoff', 'scm_query', 'runtime_scm'}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def line_of(path: Path, needle: str) -> dict | None:
    try:
        lines = path.read_text(encoding='utf-8', errors='replace').splitlines()
    except OSError:
        return None
    for index, line in enumerate(lines, 1):
        if needle in line:
            return {'path': str(path), 'line': index, 'text': line.strip(),
                    'sha256': sha256_file(path)}
    return None


def _evidence_failure(error: str, reason: str) -> dict:
    return {
        'ownership': 'unknown',
        'confirmed_hlos_only': False,
        'share_reclaim_allowed': False,
        'load_flow_ready': False,
        'evidence_error': error,
        'reason': reason,
    }


def _valid_scm_range(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    address = value.get('address')
    size = value.get('size')
    if (not isinstance(address, int) or isinstance(address, bool) or
            not isinstance(size, int) or isinstance(size, bool) or size == 0):
        return False
    if (address & (SCM_ARGUMENT_PAGE_ALIGNMENT - 1)) != 0 or \
            (size & (SCM_ARGUMENT_PAGE_ALIGNMENT - 1)) != 0:
        return False
    return address <= (0xFFFFFFFFFFFFFFFF - size)


def _scm_range_is(value: object, expected: object) -> bool:
    return (isinstance(value, dict) and isinstance(expected, dict) and
            value.get('address') == expected.get('address') and
            value.get('size') == expected.get('size'))


def _scm_ranges_overlap(first: dict, second: dict) -> bool:
    a = first['address']
    b = second['address']
    return a < b + second['size'] and b < a + first['size']


def classify_evidence(
        evidence: dict | None, *, required_components: tuple[str, ...],
        expected_owners: dict[str, str],
        expected_boot_session_id: int | None, now_tick: int | None,
        expected_ranges: dict[str, dict] | None = None) -> dict:
    """Apply the same explicit gate semantics as CheeseburgerMssLoadCore.h."""
    if evidence is None:
        return _evidence_failure('missing-source', 'runtime evidence absent')
    if (not required_components or
            any(component not in COMPONENTS for component in required_components)):
        return _evidence_failure('invalid-range', 'invalid required component mask')

    ranges = expected_ranges if expected_ranges is not None else OWNERSHIP_RANGES
    for component in required_components:
        expected_range = ranges.get(component)
        if not _valid_scm_range(expected_range):
            return _evidence_failure('invalid-range', 'expected range is invalid')
        if not _scm_range_is(evidence.get(component), expected_range):
            return _evidence_failure('range-mismatch', 'evidence range differs from expected range')
    for index, component in enumerate(required_components):
        for other in required_components[index + 1:]:
            if _scm_ranges_overlap(ranges[component], ranges[other]):
                return _evidence_failure('invalid-range', 'expected ranges overlap')

    sources = set(evidence.get('sources') or [])
    if not (sources & ACCEPTED_SOURCE_NAMES):
        return _evidence_failure('missing-source', 'no accepted runtime source')
    covered = set(evidence.get('covered_components') or [])
    if not set(required_components).issubset(covered):
        return _evidence_failure('partial-coverage', 'required components not fully covered')
    if evidence.get('conflicts'):
        return _evidence_failure('ownership-conflict', 'conflicting ownership evidence')
    boot_session = evidence.get('boot_session_id')
    if (boot_session is None or boot_session == 0 or expected_boot_session_id is None or
            boot_session != expected_boot_session_id):
        return _evidence_failure('different-boot', 'evidence is not from the current boot')
    observed = evidence.get('observed_tick')
    max_age = evidence.get('max_age_ticks')
    if (not isinstance(observed, int) or isinstance(observed, bool) or
            not isinstance(max_age, int) or isinstance(max_age, bool) or max_age <= 0 or
            now_tick is None or now_tick < observed or now_tick - observed > max_age):
        return _evidence_failure('stale-evidence', 'evidence age is outside the allowed window')
    owners = evidence.get('owners') or {}
    if any(owners.get(component) != expected_owners.get(component)
           for component in required_components):
        return _evidence_failure('ownership-mismatch', 'owner differs from expected baseline')

    modem_hlos = ('modem' in required_components and
                  owners.get('modem') == 'hlos_only')
    full = (set(required_components) == set(COMPONENTS) and
            all(owners.get(component) == BASELINE_OWNERS[component]
                for component in COMPONENTS))
    return {
        'ownership': 'hlos_only' if modem_hlos else 'unknown',
        'confirmed_hlos_only': modem_hlos,
        'share_reclaim_allowed': modem_hlos,
        'load_flow_ready': full,
        'evidence_error': 'ok',
        'reason': 'complete fresh same-boot ownership evidence accepted',
    }


def detect_runtime_boot(runtime_run: Path | None) -> dict:
    if runtime_run is None or not runtime_run.is_dir():
        return {'boot_mode': 'unknown', 'evidence_path': None,
                'fastboot_command': None, 'observed_full_range_ownership': False}
    boot_files = sorted(runtime_run.rglob('fastboot-boot.txt'), key=lambda p: p.stat().st_mtime)
    if not boot_files:
        return {'boot_mode': 'unknown', 'evidence_path': str(runtime_run),
                'fastboot_command': None, 'observed_full_range_ownership': False}
    boot_file = boot_files[-1]
    text = boot_file.read_text(encoding='utf-8', errors='replace')
    match = re.search(r'^command=(fastboot .+)$', text, re.M)
    command = match.group(1) if match else None
    return {
        'boot_mode': 'fastboot_temporary' if command and ' boot ' in command else 'unknown',
        'evidence_path': str(boot_file),
        'fastboot_command': command,
        'observed_full_range_ownership': False,
    }


def collect(a5_summary: Path | None, a4_capture: Path | None,
            dtb: Path | None, runtime_run: Path | None = None,
            boot_audit: Path | None = None) -> dict:
    facts = []
    plan_core = ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssPlanCore.h'
    load_core = ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssLoadCore.h'
    for needle in ('kTargetBase = 0x8d000000ULL',
                   'kTargetBytes = 0x07000000ULL',
                   '{0x8d000000ULL, 0x07000000ULL, true,  "modem_region"}'):
        hit = line_of(plan_core, needle)
        if hit:
            facts.append({'kind': 'dtb-plan-reservation-only', **hit,
                          'proves': 'the audited PVT1 DTB reserves the range as modem_region',
                          'does_not_prove': 'current HLOS XPU ownership'})
    for needle in ('struct OwnershipEvidence',
                   'validateOwnershipEvidence(',
                   'evidence.conflictCount != 0U',
                   'evidence.bootSessionId != expectedBootSessionId',
                   'nowTick - evidence.observedTick > evidence.maxAgeTicks',
                   'evidence.sources & kOwnershipSourceKnownMask'):
        hit = line_of(load_core, needle)
        if hit:
            facts.append({'kind': 'explicit-ownership-evidence-gate', **hit,
                          'proves': 'both ownership flows share the explicit evidence gate',
                          'does_not_prove': 'the current runtime owner'})

    if dtb and dtb.is_file():
        reserved = wifi.fdt_reserved_audit(dtb.read_bytes())
        facts.append({'kind': 'live-adt-reservation', 'path': str(dtb),
                      'sha256': sha256_file(dtb), 'modem': reserved.get('modem'),
                      'proves': 'the actual appended DTB reserves the range',
                      'does_not_prove': 'current HLOS XPU ownership'})

    if a5_summary and a5_summary.is_file():
        summary = json.loads(a5_summary.read_text(encoding='utf-8'))
        plan = summary.get('plan', {})
        facts.append({'kind': 'a5-load-plan-preflight', 'path': str(a5_summary),
                      'sha256': sha256_file(a5_summary), 'plan_ok': plan.get('ok'),
                      'pmap_valid': plan.get('memory', {}).get('pmap_valid'),
                      'pmap_pages': plan.get('memory', {}).get('pmap_pages'),
                      'proves': 'the load plan fits and XNU has no valid pmap page there',
                      'does_not_prove': 'HLOS XPU ownership'})

    if a4_capture and a4_capture.is_file():
        text = a4_capture.read_text(encoding='utf-8', errors='replace')
        relevant = [line for line in text.splitlines() if 'CB-AN n=4 ' in line and
                    ('scm mss=' in line or ' done ' in line)]
        facts.append({'kind': 'a4-metadata-authentication-only',
                      'path': str(a4_capture), 'sha256': sha256_file(a4_capture),
                      'lines': relevant[-4:],
                      'proves': '0x3000 bytes at 0x94600000 transferred for metadata authentication',
                      'does_not_prove': 'ownership of the 112 MiB modem range'})

    boot_audit_summary = None
    if boot_audit and boot_audit.is_file():
        artifact_report = json.loads(boot_audit.read_text(encoding='utf-8'))
        xbl_map = artifact_report.get('xbl', {}).get('memory_map', {})
        dmesg = artifact_report.get('prior_android_dmesg') or {}
        dmesg_facts = dmesg.get('facts') or {}
        scm_query = artifact_report.get('scm_ownership_query_audit') or {}
        raw_dispatch = (artifact_report.get('tz', {}).get(
            'scm_memory_protection_dispatch') or {})
        query_classification = scm_query.get('ownership_query_classification')
        if query_classification is None:
            query_classification = ('none' if raw_dispatch.get(
                'ownership_query_command_present') is False and
                artifact_report.get('static_audit_status') == 'complete' else 'unknown')
        boot_audit_summary = {
            'path': str(boot_audit),
            'sha256': sha256_file(boot_audit),
            'static_audit_status': artifact_report.get('static_audit_status', 'unknown'),
            'artifact_set_complete': artifact_report.get('artifact_set_complete'),
            'artifact_hashes_ok': artifact_report.get('artifact_hashes_ok'),
            'version_checks_ok': artifact_report.get('version_checks_ok'),
            'xbl_versions': artifact_report.get('xbl', {}).get('versions'),
            'tz_versions': artifact_report.get('tz', {}).get('versions'),
            'target_covered_by_named_xbl_memory_map':
                xbl_map.get('target_covered_by_named_entry'),
            'nearest_lower_xbl_entry': xbl_map.get('nearest_lower_entry'),
            'nearest_upper_xbl_entry': xbl_map.get('nearest_upper_entry'),
            'prior_dmesg_serial_match': dmesg.get('serial_match'),
            'prior_dmesg_removed_dma_pool':
                (dmesg_facts.get('removed_dma_pool') or {}).get('present'),
            'prior_dmesg_mss_assignment':
                (dmesg_facts.get('mss_device_assignment') or {}).get('present'),
            'mp_ownership_query_command_present':
                scm_query.get('ownership_query_command_present'),
            'mp_command_count': scm_query.get('mp_command_count',
                                               raw_dispatch.get('mp_command_count')),
            'ownership_query_classification': query_classification,
            'query_conclusion_valid': scm_query.get('conclusion_valid') is True,
            'ownership': artifact_report.get('classification', {}).get('ownership'),
            'runtime_owner_evidence_present':
                artifact_report.get('classification', {}).get(
                    'runtime_owner_evidence_present'),
            'source_boot_is_current_boot': dmesg.get('source_boot_is_current_boot'),
        }
        facts.append({
            'kind': 'offline-boot-handoff-artifact-audit',
            **boot_audit_summary,
            'proves': (
                'matching 200908 XBL/TZ/HYP/ABL were hash-verified; the target '
                'range is outside named XBL memory-map entries and prior Android '
                'dmesg assigned it as an mss removed-dma-pool'
                if boot_audit_summary['static_audit_status'] == 'complete' and
                boot_audit_summary['artifact_hashes_ok']
                else 'boot-artifact audit supplied only partial or profile-mismatched supporting facts'),
            'does_not_prove': 'same-boot XPU ownership or permission to share',
        })

    msa = ROOT.parent / 'img/wifi-fpd/pil-msa.c'
    loaders = sorted((ROOT.parent / 'img/wifi-fpd/lineage-9932c9e3-src').rglob('peripheral-loader.c'))
    loader = loaders[0] if loaders else None
    cold_refs = []
    ssr_refs = []
    for needle in ('pil_assign_mem_to_subsys_and_linux(desc,',
                   'pil_reclaim_mem(desc, priv->region_start,',
                   'int srcVM[1] = {VMID_HLOS};'):
        if loader:
            hit = line_of(loader, needle)
            if hit: cold_refs.append(hit)
    for needle in ('since linux already owns', 'if (pil->modem_ssr)',
                   'pil_assign_mem_to_linux(pil, phy_addr, phy_sz)',
                   'pil_assign_mem_to_subsys(pil, mdata_phys,'):
        hit = line_of(msa, needle)
        if hit:
            (ssr_refs if 'modem_ssr' in needle or 'phy_addr' in needle else cold_refs).append(hit)
    boot = detect_runtime_boot(runtime_run)

    boot_mode_analysis = {
        'cold_boot': {
            'vendor_references': cold_refs,
            'vendor_expected_path': (
                'vendor pil_boot() sources the full modem region from HLOS into HLOS+MSS_MSA, '
                'loads segments, then reclaims the region to MSS; pil_msa_auth_modem_mdt notes '
                'Linux already owns the region after cold boot'),
            'executed_in_current_boot': False,
            'why_not_proof': 'no matching bootloader/TZ handoff record or executed vendor pil_boot trace for this boot',
        },
        'fastboot_temporary': {
            'observed_boot_mode': boot,
            'vendor_references': [],
            'executed_in_current_boot': False,
            'why_not_proof': (
                'fastboot temporary boot loads the UniXNU image directly; no vendor PIL ownership sequence, '
                'SCM query or full-range transition was observed in A6b'),
        },
        'ssr': {
            'vendor_references': ssr_refs,
            'executed_in_current_boot': False,
            'why_not_proof': 'no modem SSR occurred and no SSR ownership-return trace exists for this boot',
        },
    }

    runtime_evidence = None  # No runtime SCM ownership query exists in A4/A5/A6b.
    now_tick = None
    expected_boot_session_id = None
    share_eval = classify_evidence(
        runtime_evidence, required_components=('modem',),
        expected_owners={'modem': 'hlos_only'},
        expected_ranges={'modem': OWNERSHIP_RANGES['modem']},
        expected_boot_session_id=expected_boot_session_id, now_tick=now_tick)
    load_eval = classify_evidence(
        runtime_evidence, required_components=COMPONENTS,
        expected_owners=BASELINE_OWNERS,
        expected_ranges=OWNERSHIP_RANGES,
        expected_boot_session_id=expected_boot_session_id, now_tick=now_tick)

    blockers = [
        'runtime evidence is absent: no same-boot full-range ownership source exists',
        'DTB reservation is not ownership',
        'pmap-valid=0 is not ownership',
        'A4 covers only 0x3000 bytes at 0x94600000',
        'no bootloader/TZ handoff record or executed pil_boot transition is present for this fastboot boot',
        'no same-boot SCM ownership-query result or full-range MEM_PROT_ASSIGN result is present for this boot',
        'no accepted source identifies the boot session, observation time, full component coverage or conflict state',
    ]
    if boot_audit_summary is not None:
        if boot_audit_summary['ownership_query_classification'] == 'none':
            blockers.append(
                'matching boot artifacts were inspected, but named XBL memory-map entries '
                'omit the target, prior Android removed-dma-pool assignment is not XPU '
                'ownership, and the TZ dispatch table has no per-range owner-query syscall')
        else:
            blockers.append(
                'boot-artifact audit is incomplete or profile-mismatched; '
                'SCM ownership-query support remains unknown')

    if boot_audit_summary is None:
        acquisition_plan = [
            'Obtain the actual boot-mode handoff evidence for this fastboot temporary boot (ABL/TZ log or matching bootloader image analysis). No matching bootloader/TZ artifact is present in this workspace.',
            'Find a vendor-supported read-only SCM ownership query or add an independently approved same-boot observation that covers all of [0x8d000000,0x94000000) and records bootSessionId, timestamp, conflict state and owners.',
            'Only after that evidence exists, revisit a separately reviewed share/reclaim-only experiment; do not use DT/pmap/A4/Linux assumptions as substitutes.',
        ]
        next_offline_work = 'inspect matching bootloader/TZ or a read-only ownership-query interface; no such artifact/interface is available in the current tree'
    elif boot_audit_summary['ownership_query_classification'] == 'none':
        acquisition_plan = [
            'Matching 200908 XBL/TZ/HYP/ABL artifacts were inspected and the fixed-version static audit was complete; they contain no same-boot full-range XPU owner record and the target range is outside named XBL memory-map entries.',
            'The matching TZ dispatch table exposes no per-range ownership-query command; do not treat assign/toggle commands as queries. Obtain an actual same-boot bootloader/TZ handoff owner record or independently review a read-only hardware observation.',
            'Only after that evidence exists, revisit a separately reviewed share/reclaim-only experiment; do not use DT/pmap/A4/Linux assumptions or prior-boot dmesg as substitutes.',
        ]
        next_offline_work = 'matching boot artifacts were inspected and no supported per-range SCM ownership query exists; audit a safe boot-handoff record or independently reviewed read-only hardware observation path without issuing share/reclaim'
    else:
        acquisition_plan = [
            'Boot-artifact audit is incomplete, profile-mismatched or not hash-verified; resolve the missing or mismatched static evidence before making any SCM-query claim.',
            'SCM ownership-query support is unknown; do not infer its absence or presence until the fixed-version dispatch parse is complete.',
            'Only after same-boot ownership evidence exists, revisit a separately reviewed share/reclaim-only experiment; simulated evidence cannot authorize it.',
        ]
        next_offline_work = 'resolve fixed-version boot-artifact and SCM dispatch uncertainty before asserting whether an ownership-query interface exists'

    return {
        'schema': 1,
        'kind': 'cheeseburger-mss-ownership-audit',
        'target': {'base': f'0x{TARGET_BASE:x}', 'end': f'0x{TARGET_END:x}',
                   'size': TARGET_SIZE, 'size_hex': f'0x{TARGET_SIZE:x}'},
        'classification': load_eval,
        'share_reclaim_classification': share_eval,
        'ownership': load_eval['ownership'],
        'confirmed_hlos_only': load_eval['confirmed_hlos_only'],
        'share_reclaim_allowed': share_eval['share_reclaim_allowed'],
        'load_flow_ready': load_eval['load_flow_ready'],
        'boot_mode_analysis': boot_mode_analysis,
        'evidence': facts,
        'offline_boot_handoff_audit': boot_audit_summary,
        'blockers': blockers,
        'evidence_requirements': {
            'required_sources': sorted(ACCEPTED_SOURCE_NAMES),
            'required_components_for_share': ['modem'],
            'required_components_for_load_baseline': list(COMPONENTS),
            'expected_owners': BASELINE_OWNERS,
            'freshness': 'observed_tick must be from the same boot and inside maxAgeTicks',
            'conflict_free': True,
        },
        'acquisition_plan': acquisition_plan,
        'static_audit_exhausted': True,
        'do_not_rerun_until': 'new same-boot runtime or bootloader/TZ handoff evidence is supplied',
        'next_offline_work': next_offline_work,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--a5-summary', type=Path)
    parser.add_argument('--a4-capture', type=Path)
    parser.add_argument('--runtime-run', type=Path,
                        help='A5/A6b run directory used to detect the observed boot mode')
    parser.add_argument('--dtb', type=Path,
                        default=ROOT.parent / 'img/wifi-fpd/pvt1-al-appended.dtb')
    parser.add_argument('--boot-audit', type=Path,
                        help='offline boot-artifact audit JSON to include as supporting evidence')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    report = collect(args.a5_summary, args.a4_capture, args.dtb,
                     args.runtime_run, args.boot_audit)
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
