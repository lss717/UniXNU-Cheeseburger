#!/usr/bin/env python3
"""Capture read-only OnePlus 5 diagnostics over USB COM or from the userdata_ios tail."""

import argparse
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

BLOCK = 4096
TAIL_BLOCKS = 8192
PARTITION = '/dev/block/by-name/userdata_ios'
CDC_MAGIC = b'UXL1'
CDC_HEADER = 32
CDC_MAX_PAYLOAD = 1984
STAMP = re.compile(rb'SHLOGS v2 boot=([0-9a-fA-F]+) seq=(\d+) build=\S+ uptime=\d+ bytes=(\d+)')


def cdc_frames(buffer):
    """Consume complete frames while retaining fragmented input."""
    while buffer:
        start = buffer.find(CDC_MAGIC)
        if start < 0:
            del buffer[:-3]
            break
        del buffer[:start]
        if len(buffer) < CDC_HEADER:
            break
        length, = struct.unpack_from('<H', buffer, 24)
        if buffer[4:6] != b'\x01\x20' or length > CDC_MAX_PAYLOAD:
            del buffer[0]
            continue
        end = CDC_HEADER + length
        if len(buffer) < end:
            break
        boot, sequence, dropped = struct.unpack_from('<III', buffer, 8)
        payload = bytes(buffer[CDC_HEADER:end])
        del buffer[:end]
        yield boot, sequence, dropped, payload


def capture_com(port, output, seconds):
    try:
        import serial
    except ImportError as error:
        raise ValueError('USB COM capture requires pyserial') from error
    deadline = time.monotonic() + seconds if seconds else float('inf')
    carry = bytearray()
    previous = None
    with serial.Serial(port, 115200, timeout=0.25) as device, output.open('xb') as log:
        device.dtr = True
        device.rts = True
        while time.monotonic() < deadline:
            carry.extend(device.read(4096))
            for boot, sequence, dropped, payload in cdc_frames(carry):
                if previous is None or previous[0] != boot:
                    print(f'USB COM boot={boot:08x}', file=sys.stderr)
                elif sequence != ((previous[1] + 1) & 0xFFFFFFFF) or dropped != previous[2]:
                    print(f'USB COM gap: boot={boot:08x} seq={sequence} dropped={dropped}', file=sys.stderr)
                previous = (boot, sequence, dropped)
                log.write(payload)
            log.flush()


def read_tail(adb, serial):
    command = [adb, '-s', serial]
    size = int(subprocess.check_output(
        [*command, 'shell', 'blockdev', '--getsize64', PARTITION], timeout=30))
    blocks, remainder = divmod(size, BLOCK)
    if remainder or blocks <= TAIL_BLOCKS:
        raise ValueError('userdata_ios has no valid aligned 32 MiB log tail')
    data = subprocess.check_output(
        [*command, 'exec-out', 'dd', f'if={PARTITION}', f'bs={BLOCK}',
         f'skip={blocks - TAIL_BLOCKS}', f'count={TAIL_BLOCKS}'], timeout=300)
    expected = TAIL_BLOCKS * BLOCK
    if len(data) < expected:
        raise ValueError(f'userdata_ios log read returned {len(data)} of {expected} bytes')
    # Some recovery-toolbox dd builds append their transfer summary to stdout.
    return data[:expected]


def decode_tail(window, boot_id=None):
    if len(window) != TAIL_BLOCKS * BLOCK:
        raise ValueError('expected exactly 32 MiB of userdata_ios log data')
    magic, version, _, active_boot = struct.unpack_from('<8sIIQ', window)
    if magic != b'SHLOG001' or version != 3:
        raise ValueError('no SHLOG001 version 3 log header')
    window_blocks, = struct.unpack_from('<I', window, 32)
    first, blocks, count = struct.unpack_from('<III', window, 48)
    if window_blocks != TAIL_BLOCKS or not first or not blocks or not count or first + blocks * count > TAIL_BLOCKS:
        raise ValueError('invalid log ring geometry')
    boot = active_boot if boot_id is None else boot_id
    slots = {}
    slot_size = blocks * BLOCK
    for index in range(count):
        start = (first + index * blocks) * BLOCK
        data = window[start:start + slot_size]
        match = STAMP.fullmatch(data[:128].split(b'\n', 1)[0].strip())
        if not match or int(match[1], 16) != boot:
            continue
        length = int(match[3])
        if length > slot_size - 128:
            continue
        slots[int(match[2])] = data[128:128 + length]
    if not slots:
        raise ValueError(f'no complete slots for boot {boot:x}')
    return b'\n'.join(slots[key].rstrip(b'\n') for key in sorted(slots)) + b'\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_subparsers(dest='mode', required=True)
    com = mode.add_parser('com')
    com.add_argument('port')
    com.add_argument('output', type=Path)
    com.add_argument('--seconds', type=int, default=0, help='capture duration; zero waits until interrupted')
    tail = mode.add_parser('tail')
    source = tail.add_mutually_exclusive_group(required=True)
    source.add_argument('--input', type=Path, help='previously captured 32 MiB tail')
    source.add_argument('--serial', help='ADB serial of the device running Recovery')
    tail.add_argument('--adb', default='adb')
    tail.add_argument('--boot-id', type=lambda value: int(value, 16))
    tail.add_argument('--raw-output', type=Path, help='also save the original tail')
    tail.add_argument('output', type=Path)
    args = parser.parse_args()
    try:
        if args.mode == 'com':
            if args.seconds < 0:
                parser.error('--seconds must be nonnegative')
            capture_com(args.port, args.output, args.seconds)
        else:
            window = args.input.read_bytes() if args.input else read_tail(args.adb, args.serial)
            if args.raw_output:
                with args.raw_output.open('xb') as raw:
                    raw.write(window)
            decoded = decode_tail(window, args.boot_id)
            with args.output.open('xb') as log:
                log.write(decoded)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == '__main__':
    sys.exit(main())
