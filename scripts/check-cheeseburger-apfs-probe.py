#!/usr/bin/env python3
"""Verify the calibrated APFS instruction-window address in a kernel Mach-O.

The runtime guard in cheeseburger-apfs-guard.patch reads five instruction words
around the fsgetpath fault PC.  This check locates the unique 24-byte code
sequence inside __PLK_TEXT_EXEC, computes its virtual address from that
segment's VM base/file offset, and refuses a build whose address differs from
the guard's calibrated constant.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

DEFAULT_EXPECTED_VA = 0xFFFFFFF00A2EBC04
SIGNATURE_WORDS = (0x940193FA, 0xF90017FF, 0x35FFECF7,
                   0xF94013E0, 0x94020DDA, 0xAA0003F4)
SIGNATURE = struct.pack('<6I', *SIGNATURE_WORDS)


def segment(data, wanted):
    if len(data) < 32 or data[:4] != b'\xcf\xfa\xed\xfe':
        raise SystemExit('not a little-endian 64-bit Mach-O kernel')
    ncmds = struct.unpack_from('<I', data, 16)[0]
    at = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', data, at)
        if cmd == 0x19:
            segname, vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                '<16sQQQQ', data, at + 8)
            name = segname.split(b'\0', 1)[0].decode('ascii', 'replace')
            if name == wanted:
                if fileoff + filesize > len(data):
                    raise SystemExit(f'{wanted} extends past end of file')
                return {
                    'name': name,
                    'vmaddr': vmaddr,
                    'vmsize': vmsize,
                    'fileoff': fileoff,
                    'filesize': filesize,
                    'bytes': data[fileoff:fileoff + filesize],
                }
        at += size
    raise SystemExit(f'{wanted} segment not found')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kernel', type=Path)
    parser.add_argument('--expected-va', type=lambda value: int(value, 0),
                        default=DEFAULT_EXPECTED_VA)
    args = parser.parse_args()
    data = args.kernel.read_bytes()
    seg = segment(data, '__PLK_TEXT_EXEC')
    hits = []
    pos = 0
    while True:
        found = seg['bytes'].find(SIGNATURE, pos)
        if found < 0:
            break
        hits.append(found)
        pos = found + 1
    if len(hits) != 1:
        raise SystemExit(f'expected one APFS instruction signature, found {len(hits)}')
    file_offset = seg['fileoff'] + hits[0]
    target_va = seg['vmaddr'] + hits[0] + 8
    if target_va != args.expected_va:
        raise SystemExit(
            f'calibrated APFS PC is {target_va:#x}, expected {args.expected_va:#x}; '
            'update CB_APFS_PROBE_VA before building')
    words = struct.unpack_from('<5I', data, file_offset)
    if tuple(words) != SIGNATURE_WORDS[:5]:
        raise SystemExit('unexpected instruction window')
    report = {
        'kernel': str(args.kernel),
        'kernel_sha256': hashlib.sha256(data).hexdigest(),
        'segment': seg['name'],
        'segment_vmaddr': hex(seg['vmaddr']),
        'segment_fileoff': hex(seg['fileoff']),
        'signature_fileoff': hex(file_offset),
        'target_va': hex(target_va),
        'words_n2_to_p2': [hex(word) for word in words],
        'calibrated': True,
    }
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
