#!/usr/bin/env python3
"""Build the cheeseburger peripheral NGPUADD2 addon and optionally extend its owner trust cache.

The addon contains the guarded Actuator audio HAL and the H6ISP flashlight
plug-in.  Haptics remains available as the fallback image; flashlight and
battery do not depend on the Actuator bridge opening.
"""
import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HAL = Path('/System/Library/Audio/Plug-Ins/HAL')


def run(argv, **kwargs):
    print('+', ' '.join(str(x) for x in argv), flush=True)
    return subprocess.run([str(x) for x in argv], check=True, **kwargs)


def cdhash(path):
    detail = run(['codesign', '--display', '--verbose=4', path],
                 capture_output=True, text=True).stderr
    match = re.search(r'^CDHash=([0-9a-f]{40})$', detail, re.M)
    if not match:
        raise SystemExit('codesign did not report a CDHash for ' + str(path))
    return match.group(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='NGPUADD2 output')
    parser.add_argument('--os-root', required=True, type=Path,
                        help='mounted 20G81 system cryptex root')
    parser.add_argument('--driver-dir', type=Path,
                        help='prebuilt CheeseburgerHaptics.driver')
    parser.add_argument('--torch-plugin', type=Path,
                        help='prebuilt H6ISP.mediacapture')
    parser.add_argument('--trust-in', type=Path,
                        help='original trust-cache bundle to extend')
    parser.add_argument('--trust-out', type=Path,
                        help='output owner trust-cache bundle')
    args = parser.parse_args()
    if bool(args.trust_in) != bool(args.trust_out):
        parser.error('--trust-in and --trust-out must be passed together')
    hal_source = args.os_root / 'System/Library/Audio/Plug-Ins/HAL'
    if not hal_source.is_dir():
        raise SystemExit('system HAL directory not found: ' + str(hal_source))
    with tempfile.TemporaryDirectory(prefix='cheeseburger-haptics-') as td:
        work = Path(td)
        driver = args.driver_dir
        if driver is None:
            run(['python3', ROOT / 'scripts/build-cheeseburger-haptics-hal.py', work, 'ios16'])
            driver = work / 'CheeseburgerHaptics.driver'
        if not (driver / 'CheeseburgerHaptics').is_file():
            raise SystemExit('missing built HAL driver: ' + str(driver))
        plugin = args.torch_plugin
        if plugin is None:
            torch_dir = work / 'torch'
            run(['python3', ROOT / 'scripts/build-cheeseburger-torch-plugin.py',
                 '--out', torch_dir])
            plugin = torch_dir / 'H6ISP.mediacapture'
        if not plugin.is_file():
            raise SystemExit('missing built torch plug-in: ' + str(plugin))
        media_dir = work / 'media'
        media_dir.mkdir()
        installed_plugin = media_dir / 'H6ISP.mediacapture'
        shutil.copyfile(plugin, installed_plugin)
        installed_plugin.chmod(0o755)
        plugin = installed_plugin
        base = work / 'base.bin'
        base.write_bytes(b'NGPUADD2' + struct.pack('<IIQ', 0, 0, 24))
        pairs = [
            'audio/CheeseburgerHaptics.driver', driver,
            'media', media_dir,
        ]
        preserved = []
        for bundle in sorted(p for p in hal_source.iterdir() if p.is_dir()):
            pairs += [f'audio/{bundle.name}', bundle]
            preserved.append(bundle.name)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        run(['python3', ROOT / 'scripts/addon-add-dir.py', base, args.output, *pairs])
        if args.trust_in:
            run(['python3', ROOT / 'scripts/trust-append-module.py', args.trust_in,
                 args.trust_out, cdhash(driver / 'CheeseburgerHaptics'),
                 cdhash(plugin)])
        report = {
            'addon': str(args.output),
            'addon_sha256': hashlib.sha256(args.output.read_bytes()).hexdigest(),
            'driver_cdhash': cdhash(driver / 'CheeseburgerHaptics'),
            'torch_plugin_cdhash': cdhash(plugin),
            'torch_plugin_sha256': hashlib.sha256(plugin.read_bytes()).hexdigest(),
            'preserved_system_hal': preserved,
        }
        if args.trust_out:
            report['trust_out'] = str(args.trust_out)
            report['trust_out_sha256'] = hashlib.sha256(args.trust_out.read_bytes()).hexdigest()
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()