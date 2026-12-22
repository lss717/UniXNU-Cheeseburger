#!/usr/bin/env python3
"""Build the iOS 16.6.1 Cheeseburger H6ISP flashlight plug-in."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = 'H6ISP.mediacapture'
INSTALL_NAME = '/System/Library/MediaCapture/' + NAME
IDENTIFIER = 'org.unixnu.cheeseburger.torch'
SOURCE = ROOT / 'scripts/cheeseburger-torch-plugin.m'


def run(argv, **kwargs):
    print('+', ' '.join(str(x) for x in argv), flush=True)
    return subprocess.run([str(x) for x in argv], check=True, **kwargs)


def fail(message):
    raise SystemExit('build-cheeseburger-torch-plugin: ' + message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path,
                        default=ROOT / 'build/cheeseburger-torch-plugin')
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sdk = subprocess.check_output(
        ['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    target = out / NAME
    target.unlink(missing_ok=True)
    result = subprocess.run([
        'xcrun', 'clang', '-target', 'arm64-apple-ios16.0', '-isysroot', sdk,
        '-O2', '-g0', '-Wall', '-Wextra', '-Werror', '-fno-objc-arc',
        '-fvisibility=hidden', '-dynamiclib', '-Wl,-no_warn_inits',
        '-install_name', INSTALL_NAME,
        '-framework', 'Foundation', '-framework', 'CoreFoundation',
        '-framework', 'IOKit', '-lobjc', str(SOURCE), '-o', str(target),
    ], capture_output=True, text=True)
    output = (result.stdout + result.stderr).strip()
    if result.returncode or 'warning:' in output:
        fail(output[-6000:])
    data = target.read_bytes()
    magic, cpu, subtype, kind = struct.unpack_from('<4I', data)
    if (magic, cpu, subtype & 0xffffff, kind) != (0xfeedfacf, 0x100000c, 0, 6):
        fail('not an arm64 MH_DYLIB')
    exported = subprocess.check_output(['xcrun', 'nm', '-gU', str(target)], text=True)
    if 'CaptureDeviceCreate' in exported:
        fail('plug-in must not export a capture-device constructor')
    load = subprocess.check_output(['xcrun', 'otool', '-l', str(target)], text=True)
    if INSTALL_NAME not in load or 'minos 16.0' not in load:
        fail('wrong install name or minimum OS')
    linked = subprocess.check_output(['xcrun', 'otool', '-L', str(target)], text=True)
    outside = [line.split()[0] for line in linked.splitlines()[1:]
               if line.split() and not line.split()[0].startswith(('/System/', '/usr/lib/'))]
    if outside:
        fail('links outside the system: ' + ', '.join(outside))
    subprocess.run([
        'codesign', '--force', '--sign', '-', '--pagesize', '4096',
        '--identifier', IDENTIFIER, str(target),
    ], check=True, capture_output=True)
    subprocess.run(['codesign', '--verify', '--strict', str(target)], check=True)
    detail = subprocess.run(
        ['codesign', '--display', '--verbose=4', str(target)],
        capture_output=True, text=True, check=True).stderr
    cdhash = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    page = re.search(r'^Page size=(\d+)$', detail, re.M)
    ident = re.search(r'^Identifier=(.+)$', detail, re.M)
    if not cdhash or not page or page.group(1) != '4096' or not ident or ident.group(1) != IDENTIFIER:
        fail('unexpected signature:\n' + detail)
    report = {
        'path': str(target),
        'sha256': hashlib.sha256(data).hexdigest(),
        'cdhash': cdhash.group(1),
        'identifier': IDENTIFIER,
        'page_size': 4096,
        'install_name': INSTALL_NAME,
    }
    (out / 'trust.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
