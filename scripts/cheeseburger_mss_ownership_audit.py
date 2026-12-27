#!/usr/bin/env python3
"""Audit HLOS ownership evidence for the 112 MiB MSS modem window.

The only safe conclusion from the present evidence is UNKNOWN: DTB reservation,
pmap absence and the A4 metadata-only transfer do not establish XPU ownership.
The script records the evidence and keeps ShareReclaimFlow's explicit
confirmed-HLOS-only precondition unsatisfied.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import cheeseburger_wifi_audit as wifi

TARGET_BASE = 0x8D000000
TARGET_SIZE = 0x07000000
TARGET_END = TARGET_BASE + TARGET_SIZE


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


def classify(full_range_hlos_only_proof: bool, source_accepted: bool) -> tuple[str, bool]:
    if full_range_hlos_only_proof and source_accepted:
        return 'hlos_only', True
    return 'unknown', False


def collect(a5_summary: Path | None, a4_capture: Path | None,
            dtb: Path | None) -> dict:
    facts = []
    plan_core = ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssPlanCore.h'
    load_core = ROOT / 'drivers/CheeseburgerInput/CheeseburgerMssLoadCore.h'
    for needle in ('kTargetBase = 0x8d000000ULL',
                   'kTargetBytes = 0x07000000ULL',
                   '{0x8d000000ULL, 0x07000000ULL, true,  "modem_region"}'):
        hit = line_of(plan_core, needle)
        if hit:
            facts.append({'kind': 'dtb-plan-reservation-only', **hit,
                          'proves': 'the audited PVT1 DTB reserves the 112 MiB range as modem_region',
                          'does_not_prove': 'XPU/SCM HLOS ownership'})
    for needle in ('confirmedOwnership != ScmOwnership::HlosOnly',
                   'owner_ = ScmOwnership::Unknown'):
        hit = line_of(load_core, needle)
        if hit:
            facts.append({'kind': 'share-reclaim-refusal-gate', **hit,
                          'proves': 'ShareReclaimFlow refuses unknown ownership before emitting a request',
                          'does_not_prove': 'which VM owns the target'})

    if dtb and dtb.is_file():
        reserved = wifi.fdt_reserved_audit(dtb.read_bytes())
        modem = reserved.get('modem')
        facts.append({
            'kind': 'live-adt-reservation',
            'path': str(dtb), 'sha256': sha256_file(dtb),
            'modem': modem,
            'proves': 'the actual appended DTB reserves the range for modem use',
            'does_not_prove': 'current HLOS ownership',
        })

    if a5_summary and a5_summary.is_file():
        summary = json.loads(a5_summary.read_text(encoding='utf-8'))
        plan = summary.get('plan', {})
        facts.append({
            'kind': 'a5-load-plan-preflight',
            'path': str(a5_summary), 'sha256': sha256_file(a5_summary),
            'plan_ok': plan.get('ok'),
            'pmap_valid': plan.get('memory', {}).get('pmap_valid'),
            'pmap_pages': plan.get('memory', {}).get('pmap_pages'),
            'proves': 'the load plan fits and XNU reports no valid pmap page in the range',
            'does_not_prove': 'HLOS XPU ownership; an unmapped reserved window can belong to another VM',
        })

    if a4_capture and a4_capture.is_file():
        text = a4_capture.read_text(encoding='utf-8', errors='replace')
        lines = [line for line in text.splitlines() if 'CB-AN n=4 ' in line]
        relevant = [line for line in lines if ('scm mss=' in line or ' done ' in line)]
        facts.append({
            'kind': 'a4-metadata-authentication-only',
            'path': str(a4_capture), 'sha256': sha256_file(a4_capture),
            'lines': relevant[-4:],
            'proves': 'the 0x3000-byte MDT metadata transfer completed for MBA authentication',
            'does_not_prove': 'ownership of the 112 MiB modem range',
        })

    # Vendor source documents the expected cold-boot assumption, not this XNU boot's state.
    vendor_refs = []
    msa = ROOT.parent / 'img/wifi-fpd/pil-msa.c'
    for needle in ('since linux already owns', 'pil_assign_mem_to_subsys_and_linux',
                   'pil_assign_mem_to_linux(pil, phy_addr, phy_sz)'):
        hit = line_of(msa, needle)
        if hit:
            vendor_refs.append(hit)
    loader_candidates = list((ROOT.parent / 'img/wifi-fpd/lineage-9932c9e3-src').rglob('peripheral-loader.c'))
    loader = loader_candidates[0] if loader_candidates else None
    if loader is not None:
        for needle in ('pil_assign_mem_to_subsys_and_linux(desc,',
                       'pil_reclaim_mem(desc, priv->region_start,'):
            hit = line_of(loader, needle)
            if hit:
                vendor_refs.append(hit)
    if vendor_refs:
        facts.append({
            'kind': 'vendor-cold-boot-expectation',
            'references': vendor_refs,
            'proves': 'vendor PIL normally assumes/establishes the cold-boot transition in its own boot path',
            'does_not_prove': 'that UniXNU has executed that path or currently holds the full 112 MiB range',
        })

    blockers = []
    if not any(item.get('kind') == 'runtime-full-range-proof' for item in facts):
        blockers.append('no runtime full-range HLOS ownership proof or SCM ownership query')
    blockers.extend([
        'DTB reservation is not ownership',
        'pmap-valid=0 is not ownership',
        'A4 metadata authentication covers only 0x3000 bytes at 0x94600000',
        'no bootloader/TZ handoff record establishes the initial owner of [0x8d000000,0x94000000)',
    ])
    ownership, allowed = classify(False, False)
    return {
        'schema': 1,
        'kind': 'cheeseburger-mss-ownership-audit',
        'target': {'base': f'0x{TARGET_BASE:x}', 'end': f'0x{TARGET_END:x}',
                   'size': TARGET_SIZE, 'size_hex': f'0x{TARGET_SIZE:x}'},
        'ownership': ownership,
        'confirmed_hlos_only': False,
        'share_reclaim_allowed': allowed,
        'share_reclaim_refusal': 'ShareReclaimFlow::init requires confirmed HlosOnly ownership',
        'blockers': blockers,
        'evidence': facts,
        'condition_for_future_share': (
            'Only after a separate runtime proof establishes HLOS-only ownership for the complete '
            '[0x8d000000,0x94000000) range, or an approved boot path performs the full vendor '
            'HLOS->[HLOS,MSS_MSA] transition with verified rollback, may ShareReclaimFlow be enabled.'
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--a5-summary', type=Path)
    parser.add_argument('--a4-capture', type=Path)
    parser.add_argument('--dtb', type=Path,
                        default=ROOT.parent / 'img/wifi-fpd/pvt1-al-appended.dtb')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    report = collect(args.a5_summary, args.a4_capture, args.dtb)
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
