#!/usr/bin/env python3
"""Audit CUFSMODRHY serial evidence without guessing hidden fields.

The parser separates observed fields, truncated lines, missing paired lines
and capture-layer dropped frames.  It never turns an unobserved cleanup or
digest into an observed value.
"""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import re
import sys

LINE_CAP = 252
PREFIX = 'CheeseburgerUfs: '
META = re.compile(
    r'CUFSMODRHY seg=(\d+) ph=(\d+) (copy|zero) file=(\S+) off=([0-9a-f]+) '
    r'fs=(\d+) ms=(\d+) tz=(\d+) gp=(\d+)(?: ok=1)?')
DIGEST = re.compile(
    r'CUFSMODRHY seg=(\d+) ph=(\d+) sha256=([0-9a-f]{64}|zero) '
    r'hash=1 dst=1 zero=1 clusters=(\d+) us=(\d+)(?: ok=1)?')
DONE = re.compile(
    r'CUFSMODRHY done ok=(\d+) stage=(\d+) reason=(\S+) cleanup=(\d+) '
    r'segs=(\d+) files=(\d+) zero=(\d+) failed-ph=(\d+) name=(\S+)')
BYTES = re.compile(
    r'CUFSMODRHY bytes file=(\d+) mem=(\d+) tail=(\d+) gaps=(\d+) span=(\d+)')
RES = re.compile(
    r'CUFSMODRHY res peak=(\d+) win=(\d+) reads=(\d+) blocks=(\d+) us=(\d+)')


def reconstruct_jsonl(path: Path) -> list[str]:
    parts = []
    with path.open(encoding='utf-8') as source:
        for line in source:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get('payload_b64'):
                parts.append(base64.b64decode(record['payload_b64']).decode('utf-8', 'replace'))
    stream = ''.join(parts)
    stream = re.sub(r'tx=\d+\r?\n', '', stream)
    return stream.splitlines()


def line_timestamp(line: str) -> int | None:
    match = re.match(r'^t=(\d+) ', line)
    return int(match.group(1)) if match else None


def audit_lines(lines: list[str], *, dropped_frames: int = 0, gap_events: int = 0) -> dict:
    relevant = [line for line in lines if 'CUFSMODRHY' in line]
    truncated = [line for line in relevant if len(line) >= LINE_CAP]
    metas = {}
    digests = {}
    all_segment_tails = []
    done = None
    bytes_line = None
    res_line = None

    for line in relevant:
        timestamp = line_timestamp(line)
        body = line
        if timestamp is not None:
            body = line[len(f't={timestamp} '):]
        prefixed = body.startswith(PREFIX)
        message = body[len(PREFIX):] if prefixed else body
        if not prefixed:
            continue
        ok_suffix = message.endswith('ok=1')
        match = META.search(message)
        if match:
            ordinal, ph, action, file, off, fs, ms, tz, gp = match.groups()
            metas[int(ordinal)] = {
                'seg': int(ordinal), 'ph': int(ph), 'action': action, 'file': file,
                'offset_hex': off, 'filesz': int(fs), 'memsz': int(ms),
                'tail_zero': int(tz), 'gap': int(gp), 'line_length': len(line),
                'timestamp': timestamp, 'prefix_ok': True,
                'complete': len(line) < LINE_CAP and ok_suffix,
            }
        match = DIGEST.search(message)
        if match:
            ordinal, ph, digest, clusters, elapsed = match.groups()
            digests[int(ordinal)] = {
                'seg': int(ordinal), 'ph': int(ph), 'sha256': digest,
                'clusters': int(clusters), 'elapsed_us': int(elapsed),
                'line_length': len(line), 'timestamp': timestamp,
                'prefix_ok': True,
                'complete': len(line) < LINE_CAP and ok_suffix,
            }
        match = DONE.search(message)
        if match:
            ok, stage, reason, cleanup, segs, files, zero, failed_ph, name = match.groups()
            done = {
                'ok': int(ok), 'stage': int(stage), 'reason': reason,
                'cleanup': int(cleanup), 'segments': int(segs), 'files': int(files),
                'zero_segments': int(zero), 'failed_ph': int(failed_ph),
                'name': name, 'line_length': len(line), 'timestamp': timestamp,
                'prefix_ok': True,
                'complete_fields': len(line) < LINE_CAP and message.endswith(name),
            }
        match = BYTES.search(message)
        if match:
            file_bytes, mem_bytes, tail, gaps, span = match.groups()
            bytes_line = {
                'file_bytes': int(file_bytes), 'mem_bytes': int(mem_bytes),
                'tail_zero_bytes': int(tail), 'gap_bytes': int(gaps),
                'span_bytes': int(span), 'line_length': len(line),
                'timestamp': timestamp, 'prefix_ok': True,
                'complete': len(line) < LINE_CAP,
            }
        match = RES.search(message)
        if match:
            peak, window, reads, blocks, elapsed = match.groups()
            res_line = {
                'peak': int(peak), 'window': int(window), 'reads': int(reads),
                'blocks': int(blocks), 'elapsed_us': int(elapsed),
                'line_length': len(line), 'timestamp': timestamp,
                'prefix_ok': True, 'complete': len(line) < LINE_CAP,
            }

    segment_ids = sorted(set(metas) | set(digests))
    pairs = []
    missing_meta = []
    missing_digest = []
    inconsistent = []
    for ordinal in segment_ids:
        meta = metas.get(ordinal)
        digest = digests.get(ordinal)
        if meta is None:
            missing_meta.append(ordinal)
        if digest is None:
            missing_digest.append(ordinal)
        if meta is not None and digest is not None:
            consistent = meta['ph'] == digest['ph'] and meta['complete'] and digest['complete']
            if not consistent:
                inconsistent.append(ordinal)
            pairs.append({'seg': ordinal, 'ph': meta['ph'], 'meta': meta,
                          'digest': digest, 'consistent': consistent})

    missing_segments = sorted(set(range(1, 29)) - set(segment_ids))
    failed = done is not None and done['ok'] == 0
    observed_pass = (
        done is not None and done['ok'] == 1 and done['cleanup'] == 1 and
        len(pairs) == 28 and not missing_segments and not missing_meta and
        not missing_digest and not inconsistent and not truncated and
        bytes_line is not None and bytes_line['complete'] and
        res_line is not None and res_line['complete'] and
        done['complete_fields']
    )
    if failed:
        status = 'failed'
    elif observed_pass:
        status = 'observed_pass'
    elif truncated:
        status = 'incomplete_log_truncated'
    elif missing_meta or missing_digest or missing_segments or truncated:
        status = 'incomplete_log_missing_lines'
    else:
        status = 'incomplete_evidence'

    max_length = max((len(line) for line in relevant), default=0)
    return {
        'schema': 1,
        'kind': 'cheeseburger-mss-rehearsal-log-audit',
        'status': status,
        'observed_pass': observed_pass,
        'failed': failed,
        'line_cap': LINE_CAP,
        'margin': LINE_CAP - max_length,
        'max_observed_line_length': max_length,
        'observed': {
            'segment_meta': len(metas), 'segment_digest': len(digests),
            'complete_pairs': len(pairs), 'done': done,
            'bytes': bytes_line, 'resources': res_line,
            'cleanup_observed': done is not None and done['cleanup'] in (0, 1),
            'failure_reason_observed': done is not None,
        },
        'truncation': {
            'count': len(truncated),
            'segments': sorted({int(m.group(1)) for line in truncated
                                if (m := re.search(r'CUFSMODRHY seg=(\d+)', line))}),
        },
        'capture': {'dropped_frames': dropped_frames, 'gap_events': gap_events,
                    'drops_do_not_imply_rehearsal_failure': True},
        'missing': {
            'segments': missing_segments, 'meta': missing_meta,
            'digest': missing_digest, 'inconsistent': inconsistent,
        },
        'pairs': pairs,
        'inferred': [],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--jsonl', required=True, type=Path)
    parser.add_argument('--dropped-frames', type=int, default=0)
    parser.add_argument('--gap-events', type=int, default=0)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    report = audit_lines(reconstruct_jsonl(args.jsonl),
                         dropped_frames=args.dropped_frames, gap_events=args.gap_events)
    text = json.dumps(report, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding='utf-8')
    else:
        sys.stdout.write(text)
    return 0 if report['observed_pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
