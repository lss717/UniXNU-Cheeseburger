#!/usr/bin/env python3
"""Validate a userdata image and its live fastboot partition, then optionally flash it.

The report and board configuration name the target partition (for cheeseburger this is
`userdata_ios`).  This helper refuses a missing/blank partition, a capacity mismatch, an
image whose size or SHA-256 differs from the report, an image overlapping the
[logging] ring window, or an image larger than the live partition.  Without
--flash it performs the checks and prints the exact flash command.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


def getvar(fastboot, name, serial=None):
    command = [fastboot]
    if serial:
        command += ['-s', serial]
    command += ['getvar', name]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f'cannot run {fastboot}: {error}')
    return result.returncode, result.stdout + '\n' + result.stderr


def getvar_value(output, name):
    match = re.search(r'^' + re.escape(name) + r':[ \t]*([^\s\r\n]+)[ \t]*$', output, re.MULTILINE)
    if not match:
        return None
    value = match.group(1).strip()
    return value or None


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(8 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('report', type=Path, help='userdata-root.json produced by build userdata')
    parser.add_argument('--image', type=Path, help='image override (default: userdata-root.img beside the report)')
    parser.add_argument('--fastboot', default='fastboot', help='fastboot executable (default: fastboot)')
    parser.add_argument('--serial', help='fastboot serial number when several devices are connected')
    parser.add_argument('--flash', action='store_true', help='run fastboot flash after every check passes')
    args = parser.parse_args()

    try:
        report = json.loads(args.report.read_text(encoding='utf-8'))
    except (FileNotFoundError, ValueError) as error:
        sys.exit(f'cannot read report {args.report}: {error}')
    partition = report.get('partition')
    if not isinstance(partition, str) or not re.fullmatch(r'[A-Za-z0-9._-]+', partition):
        sys.exit('report has no valid target partition')
    image = args.image or args.report.with_name('userdata-root.img')
    if not image.is_file():
        sys.exit(f'image not found: {image}')

    image_bytes = image.stat().st_size
    expected_bytes = report.get('image_bytes')
    if not isinstance(expected_bytes, int) or expected_bytes != image_bytes:
        sys.exit(f'image size mismatch: report={expected_bytes!r}, file={image_bytes}')
    expected_sha = report.get('image_sha256')
    actual_sha = sha256_file(image)
    if not isinstance(expected_sha, str) or actual_sha.lower() != expected_sha.lower():
        sys.exit(f'image SHA-256 mismatch: report={expected_sha!r}, file={actual_sha}')

    type_name = f'partition-type:{partition}'
    type_code, type_output = getvar(args.fastboot, type_name, args.serial)
    partition_type = getvar_value(type_output, type_name)
    if type_code or not partition_type or partition_type.lower() in ('none', 'null', 'unknown'):
        sys.exit(f'target partition {partition!r} was not confirmed by fastboot ({type_name})')

    size_name = f'partition-size:{partition}'
    size_code, size_output = getvar(args.fastboot, size_name, args.serial)
    size_value = getvar_value(size_output, size_name)
    try:
        live_bytes = int(size_value, 0) if size_value else None
    except ValueError:
        live_bytes = None
    if size_code or live_bytes is None or live_bytes <= 0:
        sys.exit(f'target partition {partition!r} has no usable capacity from fastboot ({size_name})')

    reported_bytes = report.get('partition_bytes', report.get('userdata_bytes'))
    if isinstance(reported_bytes, int) and reported_bytes != live_bytes:
        sys.exit(f'report capacity mismatch for {partition}: report={reported_bytes}, device={live_bytes}')
    if image_bytes > live_bytes:
        sys.exit(f'image is larger than {partition}: image={image_bytes}, device={live_bytes}')

    window = report.get('logging_window')
    legacy_tail = report.get('log_tail')
    if window is not None and legacy_tail is not None:
        sys.exit('build report has both logging_window and legacy log_tail')
    if window is not None:
        if not isinstance(window, dict):
            sys.exit('invalid logging_window in the build report')
        offset, size, block = window.get('offset'), window.get('size'), window.get('block_size')
        geometry = window.get('geometry')
        if (type(offset) is not int or type(size) is not int or block != 4096
                or offset <= 0 or size <= 0 or offset % block or size % block
                or offset + size != live_bytes or not isinstance(geometry, dict)):
            sys.exit(f'invalid logging_window for live partition {partition}')
        if (geometry.get('magic') != 'UNXNLG1' or geometry.get('version') != 1):
            sys.exit('logging_window has an unknown ring format')
        metadata, slot_blocks, slot_count, total = (
            geometry.get('metadata_blocks'), geometry.get('slot_blocks'),
            geometry.get('slot_count'), size // block)
        if (type(metadata) is not int or type(slot_blocks) is not int or type(slot_count) is not int
                or metadata <= 0 or slot_blocks <= 0 or slot_count <= 0
                or metadata + slot_blocks * slot_count != total):
            sys.exit('logging_window geometry does not fit the reserved region')
        if image_bytes + block > offset:
            sys.exit(f'image would overlap the logging window guard block of {partition}')
    elif legacy_tail is not None:
        if not isinstance(legacy_tail, dict):
            sys.exit('invalid log tail in the build report')
        offset, size = legacy_tail.get('offset'), legacy_tail.get('size')
        if (type(offset) is not int or type(size) is not int
                or offset <= 0 or size <= 0 or offset % 4096 or size % 4096
                or offset + size != live_bytes):
            sys.exit(f'invalid log tail for live partition {partition}')
        if image_bytes > offset:
            sys.exit(f'image would overlap the reserved log tail of {partition}')

    command = [args.fastboot]
    if args.serial:
        command += ['-s', args.serial]
    command += ['flash', partition, str(image)]
    print(f'partition {partition}: type={partition_type} capacity={live_bytes} image={image_bytes}')
    print('flash command: ' + ' '.join(command))
    if args.flash:
        try:
            result = subprocess.run(command)
        except OSError as error:
            sys.exit(f'cannot run {args.fastboot}: {error}')
        if result.returncode:
            sys.exit(result.returncode)


if __name__ == '__main__':
    main()
