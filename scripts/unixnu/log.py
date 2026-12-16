"""Host decoder, verifier and capture tools for UniXNULog.

The persistent ring uses ``UNXNLG1`` metadata and ``UNXLSLOT`` slots.  The
live USB stream uses ``UXNL1`` frames.  All multi-byte fields are little
endian.
"""
import argparse
import base64
import json
import struct
import sys
import time
import zlib
from pathlib import Path

BLOCK = 4096
META_BLOCKS = 32
SLOT_BLOCKS = 32
SLOT_HEADER = 256
SLOT_BYTES = SLOT_BLOCKS * BLOCK
SLOT_PAYLOAD_MAX = SLOT_BYTES - SLOT_HEADER
USB_HEADER = 32
USB_MAX_PAYLOAD = 1984
USB_MAGIC = b'UXNL'  # UXNL + version 1 is the UXNL1 protocol
META_MAGIC = b'UNXNLG1\0'  # 8-byte on-disk field, NUL padded
SLOT_MAGIC = b'UNXLSLOT'
PARTITION = '/dev/block/by-name/userdata_ios'

FLAG_INCREMENTAL = 1 << 0
FLAG_FULL = 1 << 1
FLAG_PANIC = 1 << 2
FLAG_GAP = 1 << 3


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def crc16(data):
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _u16(data, offset):
    return struct.unpack_from('<H', data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from('<I', data, offset)[0]


def _u64(data, offset):
    return struct.unpack_from('<Q', data, offset)[0]


def _put_crc32(data, offset, value):
    struct.pack_into('<I', data, offset, value)


def parse_meta_block(block):
    if len(block) != BLOCK:
        raise ValueError('metadata block is not 4096 bytes')
    magic = bytes(block[:8])
    version, stored = _u32(block, 8), _u32(block, 12)
    if magic != META_MAGIC or version != 1 or stored == 0:
        raise ValueError('not a valid UNXNLG1 metadata header')
    check = bytearray(block)
    _put_crc32(check, 12, 0)
    if crc32(check) != stored:
        raise ValueError('UNXNLG1 metadata CRC mismatch')
    return {
        'magic': magic.rstrip(b'\0').decode('ascii'),
        'version': version,
        'header_crc32': stored,
        'block_size': _u32(block, 16),
        'total_blocks': _u32(block, 20),
        'metadata_blocks': _u32(block, 24),
        'slot_first_block': _u32(block, 28),
        'slot_blocks': _u32(block, 32),
        'slot_count': _u32(block, 36),
        'boot_id': _u64(block, 40),
        'write_sequence': _u64(block, 48),
        'newest_slot': _u32(block, 56),
        'last_committed_seq': _u64(block, 60),
        'flags': _u32(block, 68),
    }


def pack_meta_block(**values):
    data = bytearray(BLOCK)
    data[:8] = META_MAGIC
    struct.pack_into('<I', data, 8, values.get('version', 1))
    struct.pack_into('<I', data, 16, values.get('block_size', BLOCK))
    struct.pack_into('<I', data, 20, values.get('total_blocks', 0))
    struct.pack_into('<I', data, 24, values.get('metadata_blocks', META_BLOCKS))
    struct.pack_into('<I', data, 28, values.get('slot_first_block', META_BLOCKS))
    struct.pack_into('<I', data, 32, values.get('slot_blocks', SLOT_BLOCKS))
    struct.pack_into('<I', data, 36, values.get('slot_count', 0))
    struct.pack_into('<Q', data, 40, values.get('boot_id', 0))
    struct.pack_into('<Q', data, 48, values.get('write_sequence', 0))
    struct.pack_into('<I', data, 56, values.get('newest_slot', 0))
    struct.pack_into('<Q', data, 60, values.get('last_committed_seq', 0))
    struct.pack_into('<I', data, 68, values.get('flags', 0))
    struct.pack_into('<I', data, 12, crc32(data))
    return bytes(data)


def parse_slot_header(header):
    if len(header) < SLOT_HEADER:
        raise ValueError('short slot header')
    magic = bytes(header[:8])
    version, stored = _u32(header, 8), _u32(header, 48)
    if magic != SLOT_MAGIC or version != 1 or stored == 0:
        raise ValueError('not a UNXLSLOT header')
    check = bytearray(header[:SLOT_HEADER])
    _put_crc32(check, 48, 0)
    if crc32(check) != stored:
        raise ValueError('UNXLSLOT header CRC mismatch')
    return {
        'magic': magic.rstrip(b'\0').decode('ascii'),
        'version': version,
        'boot_id': _u64(header, 12),
        'sequence': _u64(header, 20),
        'uptime_ms': _u64(header, 28),
        'payload_offset': _u32(header, 36),
        'payload_length': _u32(header, 40),
        'payload_crc32': _u32(header, 44),
        'header_crc32': stored,
        'flags': _u32(header, 52),
        'dropped_bytes': _u64(header, 56),
    }


def pack_slot(slot_bytes=SLOT_BYTES, **values):
    if slot_bytes % BLOCK:
        raise ValueError('slot size must be a multiple of 4096')
    data = bytearray(slot_bytes)
    payload = values.get('payload', b'')
    if len(payload) > slot_bytes - SLOT_HEADER:
        raise ValueError('slot payload is too large')
    data[:8] = SLOT_MAGIC
    struct.pack_into('<I', data, 8, values.get('version', 1))
    struct.pack_into('<Q', data, 12, values.get('boot_id', 0))
    struct.pack_into('<Q', data, 20, values.get('sequence', 0))
    struct.pack_into('<Q', data, 28, values.get('uptime_ms', 0))
    struct.pack_into('<I', data, 36, SLOT_HEADER)
    struct.pack_into('<I', data, 40, len(payload))
    struct.pack_into('<I', data, 44, crc32(payload))
    struct.pack_into('<I', data, 52, values.get('flags', 0))
    struct.pack_into('<Q', data, 56, values.get('dropped_bytes', 0))
    struct.pack_into('<I', data, 48, crc32(data[:SLOT_HEADER]))
    data[SLOT_HEADER:SLOT_HEADER + len(payload)] = payload
    return bytes(data)


def parse_ring(window, boot_id=None, expected_geometry=None):
    window = bytes(window)
    if len(window) < (META_BLOCKS * BLOCK) or len(window) % BLOCK:
        raise ValueError('log window is too small or not 4 KiB aligned')
    headers, errors = [], []
    for name, offset in (('A', 0), ('B', BLOCK)):
        try:
            header = parse_meta_block(window[offset:offset + BLOCK])
            header['copy'] = name
            headers.append(header)
        except ValueError as error:
            errors.append(f'header {name}: {error}')
    if not headers:
        raise ValueError('no valid UNXNLG1 metadata header (' + '; '.join(errors) + ')')
    header = max(headers, key=lambda item: item['write_sequence'])
    total_blocks = len(window) // BLOCK
    geometry = header
    if (header['block_size'] != BLOCK or header['total_blocks'] != total_blocks
            or header['metadata_blocks'] != META_BLOCKS
            or header['slot_first_block'] != META_BLOCKS
            or header['slot_blocks'] != SLOT_BLOCKS or header['slot_count'] <= 0
            or header['slot_first_block'] + header['slot_blocks'] * header['slot_count'] != total_blocks):
        raise ValueError('UNXNLG1 ring geometry is invalid')
    if expected_geometry:
        for key in ('block_size', 'total_blocks', 'metadata_blocks', 'slot_first_block',
                    'slot_blocks', 'slot_count'):
            if expected_geometry.get(key) is not None and expected_geometry[key] != geometry[key]:
                raise ValueError(f'ring geometry mismatch for {key}')
    selected = boot_id if boot_id is not None else header['boot_id']
    records, corrupt, boots = [], 0, {}
    for index in range(header['slot_count']):
        start = (header['slot_first_block'] + index * header['slot_blocks']) * BLOCK
        raw = window[start:start + header['slot_blocks'] * BLOCK]
        if raw[:8] == b'\0' * 8:
            # Never-written ring slots are all zero, not corruption.
            continue
        try:
            slot_header = parse_slot_header(raw[:SLOT_HEADER])
            payload_offset, payload_length = slot_header['payload_offset'], slot_header['payload_length']
            if (payload_offset != SLOT_HEADER or payload_length > len(raw) - SLOT_HEADER):
                raise ValueError('invalid slot payload bounds')
            payload = raw[payload_offset:payload_offset + payload_length]
            if crc32(payload) != slot_header['payload_crc32']:
                raise ValueError('slot payload CRC mismatch')
        except ValueError:
            corrupt += 1
            continue
        boots[slot_header['boot_id']] = boots.get(slot_header['boot_id'], 0) + 1
        if slot_header['boot_id'] != selected:
            continue
        record = dict(slot_header, slot=index, payload=payload, source='disk')
        records.append(record)
    records.sort(key=lambda item: item['sequence'])
    return {'header': header, 'headers': headers, 'header_errors': errors, 'selected_boot': selected,
            'records': records, 'corrupt_slots': corrupt, 'boots': boots,
            'valid_slots': sum(boots.values())}


def decode_records(records, boot_id=None):
    """Decode snapshots into plaintext and report sequence gaps.

    FULL or PANIC snapshots replace the accumulated text.  Incremental records
    append.  Duplicate sequences are ignored; a gap is recorded and decoding
    continues with the next valid record.
    """
    ordered = sorted(records, key=lambda item: (item.get('sequence', 0), item.get('source', '')))
    seen, gaps, out, previous = set(), [], bytearray(), None
    for record in ordered:
        if boot_id is not None and record.get('boot_id', 0) != boot_id:
            continue
        seq = int(record.get('sequence', 0))
        if seq in seen:
            continue
        seen.add(seq)
        flags = int(record.get('flags', FLAG_INCREMENTAL))
        if previous is not None and seq != previous + 1:
            gaps.append({'after': previous, 'before': seq})
        payload = record.get('payload', b'')
        if isinstance(payload, str):
            payload = payload.encode()
        if flags & FLAG_FULL:
            out = bytearray(payload)
        else:
            out.extend(payload)
        previous = seq
    return bytes(out), gaps


def pack_usb_frame(record):
    payload = record.get('payload', b'')
    if isinstance(payload, str):
        payload = payload.encode()
    if len(payload) > USB_MAX_PAYLOAD:
        raise ValueError('UXNL1 payload exceeds 1984 bytes')
    frame = bytearray(USB_HEADER)
    frame[:4] = USB_MAGIC
    struct.pack_into('<HHHH', frame, 4, 1, USB_HEADER, int(record.get('type', 1)),
                     int(record.get('flags', 0)))
    struct.pack_into('<III', frame, 12, int(record.get('boot_id', 0)) & 0xFFFFFFFF,
                     int(record.get('sequence', 0)) & 0xFFFFFFFF,
                     int(record.get('dropped_bytes', 0)) & 0xFFFFFFFF)
    struct.pack_into('<H', frame, 24, len(payload))
    struct.pack_into('<H', frame, 26, crc16(payload))
    return bytes(frame) + payload


def parse_usb_frame(data, start=0):
    if len(data) - start < USB_HEADER or data[start:start + 4] != USB_MAGIC:
        return None
    version, header_size, frame_type, flags = struct.unpack_from('<HHHH', data, start + 4)
    if version != 1 or header_size != USB_HEADER:
        return None
    boot_id, sequence, dropped = struct.unpack_from('<III', data, start + 12)
    length, expected_crc = struct.unpack_from('<HH', data, start + 24)
    if length > USB_MAX_PAYLOAD:
        return None
    end = start + USB_HEADER + length
    if len(data) < end:
        return None
    payload = bytes(data[start + USB_HEADER:end])
    if crc16(payload) != expected_crc:
        return None
    return {'type': frame_type, 'flags': flags, 'boot_id': boot_id, 'sequence': sequence,
            'dropped_bytes': dropped, 'payload': payload, 'source': 'usb'}, end


class UsbStreamDecoder:
    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        self.buffer.extend(data)
        while True:
            start = self.buffer.find(USB_MAGIC)
            if start < 0:
                if len(self.buffer) > 3:
                    del self.buffer[:-3]
                break
            if start:
                del self.buffer[:start]
            if len(self.buffer) < USB_HEADER:
                break
            version, header_size, _, _ = struct.unpack_from('<HHHH', self.buffer, 4)
            length = struct.unpack_from('<H', self.buffer, 24)[0]
            if version != 1 or header_size != USB_HEADER or length > USB_MAX_PAYLOAD:
                del self.buffer[0]
                continue
            total = USB_HEADER + length
            if len(self.buffer) < total:
                break
            parsed = parse_usb_frame(self.buffer)
            if parsed is None:
                del self.buffer[0]
                continue
            record, _ = parsed
            del self.buffer[:total]
            yield record


def write_jsonl(path, records):
    path = Path(path)
    with path.open('w', encoding='utf-8') as handle:
        for record in records:
            payload = record.get('payload', b'')
            if isinstance(payload, str):
                payload = payload.encode()
            row = {key: record.get(key) for key in
                   ('boot_id', 'sequence', 'flags', 'type', 'uptime_ms', 'dropped_bytes', 'source')}
            row['payload_b64'] = base64.b64encode(payload).decode('ascii')
            handle.write(json.dumps(row, sort_keys=True) + '\n')


def load_jsonl(path):
    records = []
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        row['payload'] = base64.b64decode(row.pop('payload_b64', ''))
        records.append(row)
    return records


def sidecar_path(path):
    path = Path(path)
    if path.suffix == '.jsonl':
        return path
    return Path(str(path) + '.jsonl')


def load_records(path):
    path = Path(path)
    data = path.read_bytes()
    if data[:8] == META_MAGIC or (len(data) >= BLOCK + 8 and data[BLOCK:BLOCK + 8] == META_MAGIC):
        parsed = parse_ring(data)
        return parsed['records'], parsed
    if USB_MAGIC in data:
        decoder = UsbStreamDecoder()
        return list(decoder.feed(data)), None
    if path.suffix == '.jsonl':
        return load_jsonl(path), None
    sidecar = sidecar_path(path)
    if sidecar.is_file():
        return load_jsonl(sidecar), None
    lines = data.splitlines(keepends=True)
    return [{'boot_id': 0, 'sequence': index + 1, 'flags': FLAG_INCREMENTAL,
             'type': 1, 'payload': line, 'source': 'text'} for index, line in enumerate(lines)], None


def read_tail(adb, serial, partition=PARTITION):
    import subprocess
    command = [adb, '-s', serial]
    size = int(subprocess.check_output(
        [*command, 'shell', 'blockdev', '--getsize64', partition], timeout=30).strip())
    blocks, remainder = divmod(size, BLOCK)
    if remainder or blocks <= META_BLOCKS + SLOT_BLOCKS:
        raise ValueError('userdata_ios has no aligned UniXNULog window')
    count = min(8192, blocks - META_BLOCKS)
    data = subprocess.check_output(
        [*command, 'exec-out', 'dd', f'if={partition}', f'bs={BLOCK}',
         f'skip={blocks - count}', f'count={count}'], timeout=300)
    expected = count * BLOCK
    if len(data) < expected:
        raise ValueError(f'userdata_ios log read returned {len(data)} of {expected} bytes')
    return data[:expected], size


def cmd_com(args):
    try:
        import serial
    except ImportError as error:
        raise SystemExit('USB COM capture requires pyserial') from error
    deadline = time.monotonic() + args.seconds if args.seconds else float('inf')
    decoder = UsbStreamDecoder()
    records = []
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = Path(args.raw_output).open('wb') if args.raw_output else None
    with serial.Serial(args.port, 115200, timeout=0.25) as device, output.open('wb') as text:
        device.dtr = True
        device.rts = True
        try:
            while time.monotonic() < deadline:
                chunk = device.read(4096)
                if not chunk:
                    continue
                if raw:
                    raw.write(chunk)
                for record in decoder.feed(chunk):
                    records.append(record)
                    text.write(record['payload'])
                text.flush()
        finally:
            if raw:
                raw.close()
    write_jsonl(sidecar_path(output), records)
    print(f'captured {len(records)} UXNL1 frame(s) -> {output}', file=sys.stderr)


def cmd_tail(args):
    if args.input:
        raw = Path(args.input).read_bytes()
        partition_bytes = args.partition_bytes or len(raw)
    else:
        if not args.serial:
            raise SystemExit('tail needs --input or --serial')
        raw, partition_bytes = read_tail(args.adb, args.serial)
    if args.raw_output:
        Path(args.raw_output).write_bytes(raw)
    parsed = parse_ring(raw, args.boot_id)
    output, gaps = decode_records(parsed['records'], parsed['selected_boot'])
    Path(args.output).write_bytes(output)
    write_jsonl(sidecar_path(args.output), parsed['records'])
    print(f"boot {parsed['selected_boot']:016x}: {len(parsed['records'])} slot(s), "
          f"{parsed['corrupt_slots']} corrupt, {len(gaps)} gap(s) -> {args.output}", file=sys.stderr)


def cmd_decode(args):
    data = Path(args.input).read_bytes()
    if data[:8] == META_MAGIC or (len(data) >= BLOCK + 8 and data[BLOCK:BLOCK + 8] == META_MAGIC):
        parsed = parse_ring(data, args.boot_id)
        records = parsed['records']
        selected = parsed['selected_boot']
    else:
        decoder = UsbStreamDecoder()
        records = list(decoder.feed(data))
        selected = args.boot_id
    output, gaps = decode_records(records, selected)
    Path(args.output).write_bytes(output)
    write_jsonl(sidecar_path(args.output), records)
    print(f'decoded {len(records)} record(s), {len(gaps)} gap(s) -> {args.output}', file=sys.stderr)


def cmd_verify(args):
    data = Path(args.input).read_bytes()
    try:
        parsed = parse_ring(data, args.boot_id)
    except ValueError as error:
        print(json.dumps({'ok': False, 'error': str(error)}, indent=2) if args.json else f'FAIL: {error}')
        raise SystemExit(1)
    output, gaps = decode_records(parsed['records'], parsed['selected_boot'])
    report = {
        'ok': parsed['header']['slot_count'] > 0,
        'geometry': {key: parsed['header'][key] for key in
                     ('block_size', 'total_blocks', 'metadata_blocks', 'slot_first_block',
                      'slot_blocks', 'slot_count')},
        'header_copy': parsed['header']['copy'],
        'header_copies': len(parsed['headers']),
        'header_errors': parsed['header_errors'],
        'boot_id': parsed['selected_boot'],
        'boots': {f'{key:016x}': value for key, value in sorted(parsed['boots'].items())},
        'valid_slots': parsed['valid_slots'],
        'selected_slots': len(parsed['records']),
        'corrupt_slots': parsed['corrupt_slots'],
        'gaps': gaps,
        'decoded_bytes': len(output),
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"OK: boot={report['boot_id']:016x} slots={report['selected_slots']} "
              f"corrupt={report['corrupt_slots']} gaps={len(gaps)} bytes={len(output)}")


def cmd_merge(args):
    all_records = []
    sources = []
    for text in args.inputs:
        records, parsed = load_records(text)
        all_records.extend(records)
        sources.append({'path': text, 'records': len(records),
                        'ring': bool(parsed)})
    grouped = {}
    for record in all_records:
        grouped.setdefault(int(record.get('boot_id', 0)), {})
        key = int(record.get('sequence', 0))
        previous = grouped[int(record.get('boot_id', 0))].get(key)
        if previous is None or record.get('source') == 'usb' and previous.get('source') != 'usb':
            grouped[int(record.get('boot_id', 0))][key] = record
    if args.boot_id is not None:
        grouped = {args.boot_id: grouped.get(args.boot_id, {})}
    if not grouped:
        raise SystemExit('merge found no records')
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    sections = []
    summary = []
    for boot_id in sorted(grouped):
        records = [grouped[boot_id][key] for key in sorted(grouped[boot_id])]
        text, gaps = decode_records(records, boot_id)
        per_boot = output.with_name(output.stem + f'.boot-{boot_id:016x}' + output.suffix)
        per_boot.write_bytes(text)
        write_jsonl(sidecar_path(per_boot), records)
        summary.append({'boot_id': f'{boot_id:016x}', 'records': len(records),
                        'bytes': len(text), 'gaps': gaps, 'output': str(per_boot)})
        if len(grouped) > 1:
            sections.append(b'=== boot ' + f'{boot_id:016x}'.encode() + b' ===\n' + text)
    if len(grouped) == 1:
        only = next(iter(grouped))
        records = [grouped[only][key] for key in sorted(grouped[only])]
        text, _ = decode_records(records, only)
        output.write_bytes(text)
        write_jsonl(sidecar_path(output), records)
        summary[0]['output'] = str(output)
    else:
        output.write_bytes(b'\n'.join(sections))
    if '--json' in sys.argv:
        print(json.dumps({'sources': sources, 'boots': summary}, indent=2))


def add_parser(sub):
    parser = sub.add_parser('log', help='decode and capture UniXNULog UXNL1/UNXNLG1 logs')
    modes = parser.add_subparsers(dest='log_mode', required=True)

    com = modes.add_parser('com', help='capture UXNL1 frames from a CDC COM port')
    com.add_argument('port')
    com.add_argument('--seconds', type=int, default=0)
    com.add_argument('--output', required=True, type=Path)
    com.add_argument('--raw-output', type=Path)
    com.set_defaults(handler=cmd_com)

    tail = modes.add_parser('tail', help='read and decode the userdata_ios ring over ADB')
    source = tail.add_mutually_exclusive_group(required=True)
    source.add_argument('--input', type=Path, help='previously captured ring window')
    source.add_argument('--serial', help='ADB serial of the device in Recovery')
    tail.add_argument('--adb', default='adb')
    tail.add_argument('--partition-bytes', type=int)
    tail.add_argument('--boot-id', type=lambda value: int(value, 0))
    tail.add_argument('--output', required=True, type=Path)
    tail.add_argument('--raw-output', type=Path)
    tail.set_defaults(handler=cmd_tail)

    decode = modes.add_parser('decode', help='decode a ring window or UXNL1 stream to text')
    decode.add_argument('--input', required=True, type=Path)
    decode.add_argument('--output', required=True, type=Path)
    decode.add_argument('--boot-id', type=lambda value: int(value, 0))
    decode.set_defaults(handler=cmd_decode)

    verify = modes.add_parser('verify', help='verify ring metadata and slot CRCs')
    verify.add_argument('--input', required=True, type=Path)
    verify.add_argument('--boot-id', type=lambda value: int(value, 0))
    verify.add_argument('--json', action='store_true')
    verify.set_defaults(handler=cmd_verify)

    merge = modes.add_parser('merge', help='merge USB and persistent records by boot_id/sequence')
    merge.add_argument('inputs', nargs='+')
    merge.add_argument('--output', required=True, type=Path)
    merge.add_argument('--boot-id', type=lambda value: int(value, 0))
    merge.set_defaults(handler=cmd_merge)
    return parser


def run(args):
    try:
        args.handler(args)
    except ValueError as error:
        raise SystemExit(f'unixnu log: {error}') from error