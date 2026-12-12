#!/usr/bin/env python3
"""Verify the cheeseburger userdata root layout without mounting or writing it."""
import argparse
import binascii
import hashlib
import json
import struct
import uuid
from pathlib import Path

SECTOR = 512
SHN_HEADER = struct.Struct('<8sIIQ')
SHN_ENTRY = struct.Struct('<32sQQII32s40s')


def align(value, size):
    return (value + size - 1) // size * size


def gpt_partitions(data, base):
    if len(data) < 2 * SECTOR or data[510:512] != b'\x55\xaa':
        return {'present': False, 'error': 'protective MBR signature missing'}
    if data[446 + 4] != 0xee:
        return {'present': False, 'error': 'protective MBR type is not 0xEE'}
    header = data[SECTOR:2 * SECTOR]
    if header[:8] != b'EFI PART':
        return {'present': False, 'error': 'GPT header signature missing'}
    header_size, header_crc = struct.unpack_from('<II', header, 12)
    if header_size < 92 or header_size > SECTOR:
        return {'present': False, 'error': f'bad GPT header size {header_size}'}
    check = bytearray(header[:header_size]); check[16:20] = b'\0' * 4
    if struct.unpack('<I', header[16:20])[0] != header_crc:
        return {'present': False, 'error': 'GPT header CRC field mismatch against itself'}
    # binascii.crc32 is stable across Python versions.
    if binascii.crc32(check) & 0xffffffff != header_crc:
        return {'present': False, 'error': 'GPT header CRC mismatch'}
    entry_lba, count, entry_size, entries_crc = struct.unpack_from('<QIII', header, 72)
    if entry_size < 128 or entry_size > 4096 or count > 4096:
        return {'present': False, 'error': 'invalid GPT entry geometry'}
    raw = data[entry_lba * SECTOR:entry_lba * SECTOR + count * entry_size]
    if len(raw) != count * entry_size:
        return {'present': False, 'error': 'GPT entry array is truncated'}
    if binascii.crc32(raw) & 0xffffffff != entries_crc:
        return {'present': False, 'error': 'GPT entry array CRC mismatch'}
    partitions = []
    for index in range(count):
        entry = raw[index * entry_size:(index + 1) * entry_size]
        if entry[:16] == b'\0' * 16:
            continue
        first, last, flags = struct.unpack_from('<QQQ', entry, 32)
        name = entry[56:128].decode('utf-16le', 'replace').split('\0', 1)[0]
        start = base + first * SECTOR
        size = (last - first + 1) * SECTOR
        parts = {'index': index, 'name': name, 'first_lba': first, 'last_lba': last,
                 'offset': start, 'size': size, 'flags': flags,
                 'type_guid': str(uuid.UUID(bytes_le=entry[:16])),
                 'unique_guid': str(uuid.UUID(bytes_le=entry[16:32]))}
        partitions.append(parts)
    return {'present': True, 'header_size': header_size, 'entry_lba': entry_lba,
            'entry_count': count, 'entry_size': entry_size, 'partitions': partitions}


def apfs_volumes(data, base, limit):
    limit = min(limit, len(data))
    hits = []
    start = 0
    while True:
        at = data.find(b'APSB', start, limit)
        if at < 0:
            break
        obj = at - 32
        if obj >= 0 and obj + 976 <= len(data):
            vh = data[obj:obj + 976]
            volume_uuid = uuid.UUID(bytes=vh[0xf0:0x100])
            name = vh[0x2c0:0x3c0].split(b'\0', 1)[0].decode('utf-8', 'replace')
            role = struct.unpack_from('<H', vh, 0x3c4)[0]
            hits.append({'offset': base + obj, 'window_offset': obj,
                         'uuid': str(volume_uuid), 'name': name, 'role': role,
                         'volume_superblock_sha256': hashlib.sha256(vh).hexdigest()})
        start = at + 4
    unique = {}
    for hit in hits:
        unique.setdefault(hit['uuid'], hit)
    return {'hits': hits, 'unique': list(unique.values())}


def container_candidates(data, base, limit):
    result = []
    total = 0
    start = 0
    while True:
        at = data.find(b'NXSB', start, min(limit, len(data)))
        if at < 0:
            break
        if at >= 32:
            total += 1
            if len(result) < 8:
                result.append({'offset': base + at - 32, 'window_offset': at - 32})
        start = at + 4
    return {'count': total, 'first': result}


def verify(image_path, scan_mib=256):
    path = Path(image_path)
    data = path.read_bytes()
    if len(data) < 4096 or data[:8] != b'SHNGROOT':
        raise SystemExit('SHNGROOT manifest magic missing')
    magic, version, count, image_size = SHN_HEADER.unpack_from(data, 0)
    if version != 1 or count > 16 or image_size != len(data):
        raise SystemExit(f'bad SHNGROOT header version={version} count={count} image_size={image_size} actual={len(data)}')
    manifest_digest = hashlib.sha256(data[:4064]).digest()
    if manifest_digest != data[4064:4096]:
        raise SystemExit('SHNGROOT manifest SHA-256 mismatch')
    windows = []
    for index in range(count):
        name, offset, size, block_size, flags, digest, _ = SHN_ENTRY.unpack_from(data, 24 + index * 128)
        name = name.split(b'\0', 1)[0].decode('ascii', 'replace')
        if offset + size > len(data):
            raise SystemExit(f'{name}: window exceeds image')
        window = data[offset:offset + size]
        gpt = {'present': False}
        if len(window) >= 2 * SECTOR and window[510:512] == b'\x55\xaa':
            gpt = gpt_partitions(window, offset)
        containers = container_candidates(window, offset, min(size, scan_mib << 20))
        vols = apfs_volumes(window, offset, min(size, scan_mib << 20))
        windows.append({'name': name, 'index': index, 'offset': offset, 'size': size,
                        'block_size': block_size, 'flags': flags,
                        'sha256': digest.hex(), 'gpt': gpt,
                        'containers': containers, 'apfs_volumes': vols})
    return {'image': str(path.resolve()), 'image_bytes': len(data),
            'image_sha256': hashlib.sha256(data).hexdigest(),
            'manifest_sha256': manifest_digest.hex(), 'version': version,
            'window_count': count, 'windows': windows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--scan-mib', type=int, default=256)
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    report = verify(args.image, args.scan_mib)
    if args.json:
        print(json.dumps(report, indent=2))
        return
    print(f"image {report['image']} bytes={report['image_bytes']} sha256={report['image_sha256']}")
    print(f"SHNGROOT v{report['version']} windows={report['window_count']} manifest={report['manifest_sha256']}")
    for window in report['windows']:
        print(f"window {window['name']}: offset={window['offset']:#x} size={window['size']} sha256={window['sha256']}")
        gpt = window['gpt']
        if gpt.get('present'):
            print(f"  GPT entries={len(gpt['partitions'])}")
            for part in gpt['partitions']:
                print(f"    {part['index']} {part['name']!r} {part['type_guid']} offset={part['offset']:#x} size={part['size']}")
        else:
            print(f"  GPT: {gpt.get('error', 'not present')}")
        print(f"  NXSB candidates={window['containers']['count']}")
        for vol in window['apfs_volumes']['unique']:
            print(f"  APSB uuid={vol['uuid']} role={vol['role']} name={vol['name']!r} offset={vol['offset']:#x}")

if __name__ == '__main__':
    main()
