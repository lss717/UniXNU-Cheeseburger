#!/usr/bin/env python3
"""Independent offline rehearsal of the audited 200908 MSS load plan.

This host-side reference reads the rescue OPS MODEM FAT and checks that the
A3 manifest, A4 profile inputs and A5 load plan describe the same 25 files and
28 loadable segments.  It then replays every segment into one bounded ordinary
bytearray sized for the largest segment.  No physical target address is mapped
or written by this tool.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import cheeseburger_modem_manifest as manifest_generator
import cheeseburger_mss_auth_profile as auth_profile
import cheeseburger_mss_plan_audit as plan_audit

TARGET_BASE = 0x8D000000
TARGET_SIZE = 0x07000000
TARGET_END = TARGET_BASE + TARGET_SIZE
EXPECTED_NONHLOS_SHA256 = '6cc74aaddfa22b93e7742245e2b3b3e0425a476dd3f3dac7ddcc26aa84ef50de'


class RehearsalError(ValueError):
    def __init__(self, code: str, message: str, *, ph: int | None = None,
                 file: str | None = None):
        super().__init__(message)
        self.code = code
        self.ph = ph
        self.file = file


def sha256(data) -> str:
    return hashlib.sha256(data).hexdigest()


def rehearse_plan(entries: list[dict], read_file, *, expected_by_ph: dict[int, str] | None = None,
                  window_bytes: int | None = None, zero_tail: bool = True,
                  fill_zero_segments: bool = True) -> dict:
    """Replay loadable plan entries using one bounded ordinary buffer."""
    loadable = [entry for entry in entries if entry.get('loadable')]
    if not loadable:
        raise RehearsalError('empty-plan', 'no loadable entries')
    largest = max(int(entry['memsz']) for entry in loadable)
    if window_bytes is None:
        window_bytes = largest
    if window_bytes < largest:
        raise RehearsalError('window-bounds',
                             f'window {window_bytes} is smaller than segment {largest}')
    # Start with a non-zero pattern so missing tail/zero clearing cannot pass.
    window = bytearray(b'\xa5') * window_bytes
    previous_end = None
    gap_total = 0
    file_bytes = 0
    mem_bytes = 0
    tail_zero = 0
    segments = []
    for ordinal, entry in enumerate(loadable, 1):
        ph = int(entry['index'])
        action = entry.get('action')
        paddr = int(entry['paddr'])
        filesz = int(entry['filesz'])
        memsz = int(entry['memsz'])
        tail = int(entry.get('tail_zero', memsz - filesz))
        gap = int(entry.get('gap', 0))
        if ph < 0 or ph >= 30 or paddr < TARGET_BASE or paddr + memsz > TARGET_END:
            raise RehearsalError('target-bounds', f'PH{ph} lies outside target',
                                 ph=ph, file=entry.get('file'))
        if previous_end is None:
            if paddr != TARGET_BASE:
                raise RehearsalError('gap-mismatch', f'first PH{paddr:#x} is not target base',
                                     ph=ph, file=entry.get('file'))
        else:
            if paddr < previous_end:
                raise RehearsalError('segment-overlap', f'PH{ph} overlaps previous end',
                                     ph=ph, file=entry.get('file'))
            actual_gap = paddr - previous_end
            if actual_gap != gap:
                raise RehearsalError('gap-mismatch',
                                     f'PH{ph} gap {actual_gap} != {gap}',
                                     ph=ph, file=entry.get('file'))
        if tail != memsz - filesz or filesz > memsz:
            raise RehearsalError('tail-zero', f'PH{ph} tail metadata is inconsistent',
                                 ph=ph, file=entry.get('file'))
        source_digest = None
        if action == 'copy':
            name = entry.get('file')
            if not name:
                raise RehearsalError('manifest-mismatch', f'PH{ph} has no filename', ph=ph)
            data = read_file(name)
            if len(data) < filesz:
                raise RehearsalError('short-read', f'{name} returned {len(data)} < {filesz}',
                                     ph=ph, file=name)
            if len(data) != filesz:
                raise RehearsalError('length-mismatch', f'{name} returned {len(data)} != {filesz}',
                                     ph=ph, file=name)
            window[:filesz] = data
            if zero_tail:
                window[filesz:memsz] = b'\0' * (memsz - filesz)
            if any(window[filesz:memsz]):
                raise RehearsalError('tail-zero', f'PH{ph} tail is not zero',
                                     ph=ph, file=name)
            source_digest = sha256(data)
            expected = None if expected_by_ph is None else expected_by_ph.get(ph)
            if expected is not None and source_digest != expected:
                raise RehearsalError('digest-mismatch', f'{name} digest differs from manifest',
                                     ph=ph, file=name)
            file_bytes += filesz
        elif action == 'zero':
            if filesz != 0 or tail != memsz:
                raise RehearsalError('segment-kind', f'PH{ph} zero segment shape changed', ph=ph)
            if fill_zero_segments:
                window[:memsz] = b'\0' * memsz
            if any(window[:memsz]):
                raise RehearsalError('zero-bytes', f'PH{ph} zero segment is not zero', ph=ph)
        else:
            raise RehearsalError('segment-kind', f'PH{ph} unsupported action {action!r}', ph=ph)
        destination_digest = hashlib.sha256(memoryview(window)[:memsz]).hexdigest()
        gap_total += gap
        mem_bytes += memsz
        tail_zero += tail
        segments.append({
            'ordinal': ordinal,
            'program_header_index': ph,
            'action': action,
            'file': entry.get('file'),
            'target_offset': paddr - TARGET_BASE,
            'target_address': paddr,
            'filesz': filesz,
            'memsz': memsz,
            'tail_zero': tail,
            'gap': gap,
            'source_sha256': source_digest,
            'destination_sha256': destination_digest,
            'tail_verified': True,
            'status': 'ok',
        })
        previous_end = paddr + memsz
    if previous_end != TARGET_END:
        raise RehearsalError('target-bounds', f'last segment ends at {previous_end:#x}')
    if file_bytes + tail_zero + gap_total != TARGET_SIZE:
        raise RehearsalError('totals', 'file + tail + gaps does not equal 112 MiB')
    return {
        'ok': True,
        'window_bytes': window_bytes,
        'summary': {
            'segments': len(loadable),
            'file_segments': sum(1 for item in segments if item['action'] == 'copy'),
            'zero_segments': sum(1 for item in segments if item['action'] == 'zero'),
            'file_bytes': file_bytes,
            'mem_bytes': mem_bytes,
            'tail_zero_bytes': tail_zero,
            'gap_bytes': gap_total,
            'span_bytes': TARGET_SIZE,
            'assigned_bytes': mem_bytes,
            'gap_writes': 0,
            'largest_segment_bytes': largest,
        },
        'segments': segments,
    }


def audit_reference(nonhlos: Path, manifest_json: Path, manifest_header: Path,
                    mdt_override: Path | None = None) -> dict:
    raw = nonhlos.read_bytes()
    actual_nonhlos = sha256(raw)
    if actual_nonhlos != EXPECTED_NONHLOS_SHA256:
        raise RehearsalError('firmware-hash', 'NON-HLOS.bin is not the audited 200908 rescue image')
    from pyfatfs.PyFatFS import PyFatBytesIOFS
    with PyFatBytesIOFS(__import__('io').BytesIO(raw)) as fs:
        names = sorted(Path(name).name for name in fs.listdir('/IMAGE'))

        def read(name: str) -> bytes:
            if names.count(name) != 1:
                raise RehearsalError('duplicate-or-missing', f'{name} count {names.count(name)}')
            return fs.readbytes('/IMAGE/' + name)

        bundle = auth_profile.validate_bundle(
            '200908', read('MBA.MBN'), read('MODEM.MDT'),
            read('MODEM.B00'), read('MODEM.B01'), require_split=True)
        mdt = read('MODEM.MDT')
        if mdt_override is not None:
            mdt = mdt_override.read_bytes()
            if mdt != read('MODEM.MDT'):
                raise RehearsalError('mdt-override', 'supplied MDT differs from rescue FAT')
        document = json.loads(manifest_json.read_text(encoding='utf-8'))
        manifest_rows = manifest_generator.extract_requirements(document, '200908')
        rendered = manifest_generator.render_header(manifest_rows)
        if rendered != manifest_header.read_text(encoding='ascii'):
            raise RehearsalError('manifest-header', 'fixed C++ manifest is not canonical')

        header_rows = plan_audit.parse_manifest_header(manifest_header)
        header_expected = {
            'name': [row['name'] for row in header_rows],
            'sizes': [row['size'] for row in header_rows],
            'mem_sizes': [row['mem_size'] for row in header_rows],
            'digests': [],
        }
        for row in header_rows:
            header_expected['digests'].append(
                hashlib.sha256(read(row['name'])).hexdigest())
        expected = {
            'name': [row['name'] for row in manifest_rows],
            'sizes': [row['size'] for row in manifest_rows],
            'mem_sizes': [row['mem_size'] for row in manifest_rows],
            'digests': [row['sha256'] for row in manifest_rows],
        }
        if header_expected != expected:
            raise RehearsalError('manifest-mismatch', 'reference manifest and fixed header differ')

        plan = plan_audit.audit_plan(mdt, header_rows)
        expected_by_ph = {row['program_header_index']: row['sha256'] for row in manifest_rows}
        rehearsal = rehearse_plan(plan['entries'], read, expected_by_ph=expected_by_ph)
        return {
            'schema': 1,
            'kind': 'cheeseburger-mss-rehearsal-audit',
            'ok': True,
            'nonhlos_sha256': actual_nonhlos,
            'mba_sha256': bundle['mba']['sha256'],
            'mdt_sha256': bundle['mdt']['sha256'],
            'b00_sha256': bundle['split_mdt']['b00']['sha256'],
            'b01_sha256': bundle['split_mdt']['b01']['sha256'],
            'profile_layout': bundle['layout'],
            'plan_summary': plan['summary'],
            'manifest_rows': len(header_rows),
            'header_sha256': sha256(manifest_header.read_bytes()),
            'manifest_json_sha256': sha256(manifest_json.read_bytes()),
            'rehearsal': rehearsal,
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--non-hlos', required=True, type=Path)
    parser.add_argument('--manifest-json', required=True, type=Path)
    parser.add_argument('--manifest-header', default=ROOT / 'drivers/CheeseburgerUfs/CheeseburgerModemManifest.h', type=Path)
    parser.add_argument('--mdt', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        report = audit_reference(args.non_hlos, args.manifest_json,
                                 args.manifest_header, args.mdt)
    except (OSError, ValueError, RehearsalError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
