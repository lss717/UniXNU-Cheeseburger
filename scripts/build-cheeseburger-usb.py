#!/usr/bin/env python3
"""Build the Cheeseburger MSM8998 native IOUSBDeviceController and CDC stack."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = (ROOT / 'drivers/CheeseburgerUsb').resolve().parents[1]
OUT = ROOT / 'build' / 'cheeseburger-usb'
SOURCES = [
    ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsb.cpp',
    ROOT / 'drivers/CheeseburgerUsb/NativeCheeseburgerUsbLog.cpp',
    ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBDevice.cpp',
    ROOT / 'drivers/CheeseburgerUsb/native/QcomUSBConsole.cpp',
    ROOT / 'drivers/CheeseburgerUsb/native/CheeseburgerDmaPool.cpp',
]
BINDINGS = ROOT / 'scripts/data/ios16-20g81-usb-bindings.S'

recipe_path = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
if not recipe_path.is_file():
    raise SystemExit('no kernel build records: run unixnu build kernel first')
record = json.loads(recipe_path.read_text().strip().rstrip(','))
OUT.mkdir(parents=True, exist_ok=True)

def command_for(source, destination):
    args = record['arguments']
    command = []
    index = 0
    while index < len(args):
        value = args[index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command.extend(['-o', str(destination)])
            index += 1
        elif value == '-Xclang' and index + 1 < len(args) and args[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W'):
            command.append(value)
        index += 1
    command.extend([
        '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
        '-Wno-c99-designator', '-Wno-reorder-init-list',
        '-Wno-deprecated-enum-enum-conversion', '-Wno-unused-but-set-variable',
        '-Wno-shadow', '-Wno-sign-conversion', '-Wno-implicit-int-conversion', '-Wno-unused-private-field',
        '-I', str(ROOT / 'drivers/CheeseburgerUsb'),
        '-I', str(ROOT / 'drivers/CheeseburgerUsb/native'),
        '-I', str(ROOT / 'drivers/CheeseburgerUsb/native/include'),
        '-I', str(SOURCE_ROOT / 'kits/UniXNULog'),
        '-I', str(ROOT / '.cache/xnu-work/osfmk'),
    ])
    return command

objects = []
for source in SOURCES:
    destination = OUT / (source.stem + '.o')
    command = command_for(source, destination)
    result = subprocess.run(command, cwd=record['directory'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (OUT / (source.stem + '.log')).write_text(result.stdout)
    if result.returncode:
        raise SystemExit(str(source) + ':\n' + result.stdout[-5000:])
    objects.append(destination)

archive = OUT / 'libCheeseburgerUsb.a'
archive.unlink(missing_ok=True)
members = [str(x) for x in objects]
if BINDINGS.is_file():
    bindings_obj = OUT / 'usb-bindings.o'
    subprocess.run(['xcrun', 'clang', '-target', 'arm64-apple-ios16.0', '-Werror',
                    '-Wno-incompatible-sysroot', '-c', str(BINDINGS), '-o', str(bindings_obj)], check=True)
    members.append(str(bindings_obj))
else:
    print('WARNING: bindings source not present; producing an unresolved inspection archive', file=sys.stderr)
subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *members], check=True)
report = {
    'sources': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in SOURCES},
    'bindings_source': str(BINDINGS.relative_to(ROOT)) if BINDINGS.is_file() else None,
    'bindings_sha256': hashlib.sha256(BINDINGS.read_bytes()).hexdigest() if BINDINGS.is_file() else None,
    'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
}
(OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
print(f'BUILT {archive}')

