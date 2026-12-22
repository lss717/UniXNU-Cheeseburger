#!/usr/bin/env python3
"""Build CheeseburgerHaptics.driver for the 20G81 Actuator audio endpoint."""
import argparse
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(argv):
    print('+', ' '.join(str(x) for x in argv), flush=True)
    subprocess.run([str(x) for x in argv], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('target', nargs='?', default='ios16')
    args = parser.parse_args()
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    bundle = args.output / 'CheeseburgerHaptics.driver'
    bundle.mkdir(parents=True, exist_ok=True)
    binary = bundle / 'CheeseburgerHaptics'
    run(['xcrun', '--sdk', 'iphoneos', 'clang', '-arch', 'arm64',
         '-miphoneos-version-min=16.0', '-isysroot', sdk, '-O1', '-Wall', '-Wextra',
         '-bundle', '-framework', 'CoreFoundation', '-framework', 'IOKit',
         '-o', binary, ROOT / 'scripts/cheeseburger-haptics-hal.c'])
    run(['codesign', '-s', '-', '-f', binary])
    run(['codesign', '--verify', '--strict', binary])
    shutil.copyfile(ROOT / 'scripts/cheeseburger-haptics-hal.plist', bundle / 'Info.plist')
    run(['plutil', '-lint', bundle / 'Info.plist'])
    print(bundle)


if __name__ == '__main__':
    main()