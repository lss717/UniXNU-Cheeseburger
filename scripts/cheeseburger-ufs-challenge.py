#!/usr/bin/env python3
"""Create or inspect the fixed 4 KiB CheeseburgerUfs challenge/response block."""
import argparse
import json
import re
import struct
import zlib
from pathlib import Path

RECORD_BYTES = 4096
VERSION = 1
CHECKSUM_OFF = 16
CHALLENGE_MAGIC = b'CBCHAL01'
RESPONSE_MAGIC = b'CBRESP01'
TARGET_CONTROLLER_BASE = 0x1DA4000
TARGET_CONTROLLER_BYTES = 0x2500
TARGET_PARTITION_FIRST = 16863040
TARGET_PARTITION_LAST = 29763578
TARGET_TAIL_FIRST = 29755387
TARGET_TAIL_BLOCKS = 8192
TARGET_MARKER_LBA = 29763578
TARGET_BLOCK_BYTES = 4096
TARGET_LUN = 0
TOPOLOGY_RETURN_STAGE = 0x4F504F54

OFF = {
    'version': 8,
    'record_bytes': 12,
    'flags': 20,
    'sequence': 24,
    'absolute_lba': 32,
    'block_bytes': 40,
    'lun': 44,
    'controller_base': 48,
    'controller_bytes': 56,
    'partition_first_lba': 64,
    'partition_last_lba': 72,
    'tail_first_lba': 80,
    'tail_blocks': 88,
    'device': 96,
    'partition': 128,
    'nonce': 160,
}

def checksum(record):
    value = bytearray(record)
    value[CHECKSUM_OFF:CHECKSUM_OFF + 4] = b'\0\0\0\0'
    return zlib.crc32(value) & 0xFFFFFFFF

def finalize(record):
    struct.pack_into('<I', record, CHECKSUM_OFF, checksum(record))

def fixed(record, offset, size):
    return bytes(record[offset:offset + size]).split(b'\0', 1)[0].decode('ascii', 'replace')

def make(args):
    if not re.fullmatch(r'[0-9a-fA-F]{32}', args.nonce):
        raise SystemExit('nonce must be exactly 32 hexadecimal characters')
    record = bytearray(RECORD_BYTES)
    record[:8] = CHALLENGE_MAGIC
    struct.pack_into('<III', record, 8, VERSION, RECORD_BYTES, 0)
    struct.pack_into('<I', record, 20, 1)
    struct.pack_into('<Q', record, OFF['sequence'], args.sequence)
    struct.pack_into('<Q', record, OFF['absolute_lba'], TARGET_MARKER_LBA)
    struct.pack_into('<II', record, OFF['block_bytes'], TARGET_BLOCK_BYTES, TARGET_LUN)
    struct.pack_into('<QQ', record, OFF['controller_base'], args.controller_base, args.controller_bytes)
    struct.pack_into('<QQQ', record, OFF['partition_first_lba'], TARGET_PARTITION_FIRST,
                     TARGET_PARTITION_LAST, TARGET_TAIL_FIRST)
    struct.pack_into('<I', record, OFF['tail_blocks'], TARGET_TAIL_BLOCKS)
    record[OFF['device']:OFF['device'] + len(b'cheeseburger')] = b'cheeseburger'
    record[OFF['partition']:OFF['partition'] + len(b'userdata_ios')] = b'userdata_ios'
    record[OFF['nonce']:OFF['nonce'] + 32] = args.nonce.encode('ascii')
    finalize(record)
    args.output.write_bytes(record)
    print(json.dumps(inspect_bytes(record), indent=2))

def inspect_bytes(record):
    if len(record) != RECORD_BYTES:
        raise SystemExit(f'record is {len(record)} bytes, expected {RECORD_BYTES}')
    magic = bytes(record[:8])
    result = {
        'magic': magic.decode('ascii', 'replace'),
        'kind': 'challenge' if magic == CHALLENGE_MAGIC else 'response' if magic == RESPONSE_MAGIC else 'unknown',
        'version': struct.unpack_from('<I', record, 8)[0],
        'record_bytes': struct.unpack_from('<I', record, 12)[0],
        'stored_checksum': f'{struct.unpack_from("<I", record, CHECKSUM_OFF)[0]:08x}',
        'computed_checksum': f'{checksum(record):08x}',
        'checksum_valid': struct.unpack_from('<I', record, CHECKSUM_OFF)[0] == checksum(record),
        'flags': struct.unpack_from('<I', record, 20)[0],
        'sequence': struct.unpack_from('<Q', record, OFF['sequence'])[0],
        'absolute_lba': struct.unpack_from('<Q', record, OFF['absolute_lba'])[0],
        'block_bytes': struct.unpack_from('<I', record, OFF['block_bytes'])[0],
        'lun': struct.unpack_from('<I', record, OFF['lun'])[0],
        'controller_base': struct.unpack_from('<Q', record, OFF['controller_base'])[0],
        'controller_bytes': struct.unpack_from('<Q', record, OFF['controller_bytes'])[0],
    }
    if magic == CHALLENGE_MAGIC:
        result.update({
            'partition_first_lba': struct.unpack_from('<Q', record, OFF['partition_first_lba'])[0],
            'partition_last_lba': struct.unpack_from('<Q', record, OFF['partition_last_lba'])[0],
            'tail_first_lba': struct.unpack_from('<Q', record, OFF['tail_first_lba'])[0],
            'tail_blocks': struct.unpack_from('<I', record, OFF['tail_blocks'])[0],
            'device': fixed(record, OFF['device'], 32),
            'partition': fixed(record, OFF['partition'], 32),
            'nonce': bytes(record[OFF['nonce']:OFF['nonce'] + 32]).decode('ascii', 'replace'),
        })
    elif magic == RESPONSE_MAGIC:
        result.update({
            'challenge_checksum': f'{struct.unpack_from("<I", record, 64)[0]:08x}',
            'writer_executed': struct.unpack_from('<I', record, 68)[0],
            'topology_stage': f'{struct.unpack_from("<I", record, 72)[0]:08x}',
            'topology_stage_valid': struct.unpack_from('<I', record, 72)[0] == TOPOLOGY_RETURN_STAGE,
            'build_id': fixed(record, 80, 64),
            'response_nonce': bytes(record[144:176]).decode('ascii', 'replace'),
            'response_device': fixed(record, 176, 32),
            'response_partition': fixed(record, 208, 32),
            'source': fixed(record, 240, 16),
            'device': fixed(record, 176, 32),
            'partition': fixed(record, 208, 32),
            'nonce': bytes(record[144:176]).decode('ascii', 'replace'),
        })
    return result

def inspect(args):
    record = args.input.read_bytes()
    result = inspect_bytes(record)
    target_valid = (
        result['version'] == VERSION and
        result['record_bytes'] == RECORD_BYTES and
        result['absolute_lba'] == TARGET_MARKER_LBA and
        result['block_bytes'] == TARGET_BLOCK_BYTES and
        result['lun'] == TARGET_LUN and
        result['controller_base'] == TARGET_CONTROLLER_BASE and
        result['controller_bytes'] == TARGET_CONTROLLER_BYTES and
        result['device'] == 'cheeseburger' and result['partition'] == 'userdata_ios')
    if result['kind'] == 'challenge':
        target_valid = target_valid and (
            result['partition_first_lba'] == TARGET_PARTITION_FIRST and
            result['partition_last_lba'] == TARGET_PARTITION_LAST and
            result['tail_first_lba'] == TARGET_TAIL_FIRST and
            result['tail_blocks'] == TARGET_TAIL_BLOCKS)
    result['target_valid'] = target_valid
    if args.expected_nonce is not None:
        result['nonce_matches'] = result['nonce'].lower() == args.expected_nonce.lower()
    if args.challenge is not None:
        challenge_record = args.challenge.read_bytes()
        challenge = inspect_bytes(challenge_record)
        result['challenge_matches'] = (
            challenge['kind'] == 'challenge' and challenge['checksum_valid'] and
            result['kind'] == 'response' and
            result['challenge_checksum'] == challenge['stored_checksum'] and
            result['sequence'] == challenge['sequence'] and
            result['nonce'] == challenge['nonce'])
    kind_valid = target_valid and result['checksum_valid']
    if result['kind'] == 'challenge':
        kind_valid = kind_valid and result['flags'] == 1 and not any(record[192:])
    elif result['kind'] == 'response':
        kind_valid = (kind_valid and result['flags'] == 1 and result['writer_executed'] == 1 and
                      result['source'] == 'XNU' and result['response_nonce'] == result['nonce'] and
                      not any(record[256:]))
        if args.require_topology_stage:
            kind_valid = kind_valid and result['topology_stage_valid']
    else:
        kind_valid = False
    if args.expected_nonce is not None:
        kind_valid = kind_valid and result['nonce_matches']
    if args.challenge is not None:
        kind_valid = kind_valid and result['challenge_matches']
    result['record_valid'] = kind_valid
    print(json.dumps(result, indent=2))
    if args.require_valid and not kind_valid:
        raise SystemExit('record validation failed')

parser = argparse.ArgumentParser(description=__doc__)
sub = parser.add_subparsers(dest='command', required=True)
make_parser = sub.add_parser('make')
make_parser.add_argument('--output', required=True, type=Path)
make_parser.add_argument('--sequence', required=True, type=lambda value: int(value, 0))
make_parser.add_argument('--nonce', required=True)
make_parser.add_argument('--controller-base', type=lambda value: int(value, 0), default=TARGET_CONTROLLER_BASE)
make_parser.add_argument('--controller-bytes', type=lambda value: int(value, 0), default=TARGET_CONTROLLER_BYTES)
make_parser.set_defaults(func=make)
inspect_parser = sub.add_parser('inspect')
inspect_parser.add_argument('input', type=Path)
inspect_parser.add_argument('--expected-nonce')
inspect_parser.add_argument('--require-valid', action='store_true')
inspect_parser.add_argument('--challenge', type=Path, help='prewritten challenge to bind the response checksum, sequence and nonce')
inspect_parser.add_argument('--require-topology-stage', action='store_true')
inspect_parser.set_defaults(func=inspect)
args = parser.parse_args()
args.func(args)
