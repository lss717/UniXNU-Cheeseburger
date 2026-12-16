"""Host capture and decoder for OnePlus 5 USB CDC UXNL1 log frames."""
import argparse
import base64
import json
import struct
import sys
import time
from pathlib import Path

USB_VERSION = 1
USB_HEADER = 32
USB_MAX_PAYLOAD = 1984
USB_MAGIC = b"UXNL"

FLAG_INCREMENTAL = 1 << 0
FLAG_FULL = 1 << 1


def crc16(data):
    """CRC-16/CCITT-FALSE, matching unixnu_log_crc16() in UniXNULogFormat.h."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def pack_usb_frame(record):
    payload = record.get("payload", b"")
    if isinstance(payload, str):
        payload = payload.encode()
    if len(payload) > USB_MAX_PAYLOAD:
        raise ValueError("UXNL1 payload exceeds 1984 bytes")
    frame = bytearray(USB_HEADER)
    frame[:4] = USB_MAGIC
    struct.pack_into("<HHHH", frame, 4, USB_VERSION, USB_HEADER,
                     int(record.get("type", 1)), int(record.get("flags", 0)))
    struct.pack_into("<III", frame, 12,
                     int(record.get("boot_id", 0)) & 0xFFFFFFFF,
                     int(record.get("sequence", 0)) & 0xFFFFFFFF,
                     int(record.get("dropped_bytes", 0)) & 0xFFFFFFFF)
    struct.pack_into("<H", frame, 24, len(payload))
    struct.pack_into("<H", frame, 26, crc16(payload))
    return bytes(frame) + payload


def parse_usb_frame(data, start=0):
    if len(data) - start < USB_HEADER or data[start:start + 4] != USB_MAGIC:
        return None
    version, header_size, frame_type, flags = struct.unpack_from("<HHHH", data, start + 4)
    if version != USB_VERSION or header_size != USB_HEADER:
        return None
    boot_id, sequence, dropped = struct.unpack_from("<III", data, start + 12)
    length, expected_crc = struct.unpack_from("<HH", data, start + 24)
    if length > USB_MAX_PAYLOAD:
        return None
    end = start + USB_HEADER + length
    if len(data) < end:
        return None
    payload = bytes(data[start + USB_HEADER:end])
    if crc16(payload) != expected_crc:
        return None
    return {
        "type": frame_type,
        "flags": flags,
        "boot_id": boot_id,
        "sequence": sequence,
        "dropped_bytes": dropped,
        "payload": payload,
        "source": "usb",
    }, end


class UsbStreamDecoder:
    """Incrementally decode a fragmented or coalesced UXNL1 byte stream."""

    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        self.buffer.extend(data)
        while True:
            start = self.buffer.find(USB_MAGIC)
            if start < 0:
                if len(self.buffer) > len(USB_MAGIC) - 1:
                    del self.buffer[:-(len(USB_MAGIC) - 1)]
                break
            if start:
                del self.buffer[:start]
            if len(self.buffer) < USB_HEADER:
                break
            version, header_size = struct.unpack_from("<HH", self.buffer, 4)
            length = struct.unpack_from("<H", self.buffer, 24)[0]
            if version != USB_VERSION or header_size != USB_HEADER or length > USB_MAX_PAYLOAD:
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
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            payload = record.get("payload", b"")
            if isinstance(payload, str):
                payload = payload.encode()
            row = {key: record.get(key) for key in
                   ("boot_id", "sequence", "flags", "type", "dropped_bytes", "source")}
            row["payload_b64"] = base64.b64encode(payload).decode("ascii")
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def sidecar_path(path):
    path = Path(path)
    if path.suffix == ".jsonl":
        return path
    return Path(str(path) + ".jsonl")


def stream_gaps(records):
    """Report sequence gaps and drop-counter changes inside each boot session."""
    issues = []
    previous = None
    for record in records:
        boot_id = int(record.get("boot_id", 0))
        sequence = int(record.get("sequence", 0))
        dropped = int(record.get("dropped_bytes", 0))
        if previous is None or boot_id != previous["boot_id"]:
            previous = {"boot_id": boot_id, "sequence": sequence, "dropped_bytes": dropped}
            continue
        expected = (previous["sequence"] + 1) & 0xFFFFFFFF
        if sequence != expected or dropped != previous["dropped_bytes"]:
            issues.append({
                "boot_id": boot_id,
                "expected_sequence": expected,
                "sequence": sequence,
                "previous_dropped_bytes": previous["dropped_bytes"],
                "dropped_bytes": dropped,
            })
        previous = {"boot_id": boot_id, "sequence": sequence, "dropped_bytes": dropped}
    return issues


def decode_records(records, boot_id=None):
    """Join payloads, optionally for one boot ID, ignoring duplicate sequences."""
    output = bytearray()
    seen = set()
    for record in records:
        record_boot = int(record.get("boot_id", 0))
        if boot_id is not None and record_boot != boot_id:
            continue
        sequence = int(record.get("sequence", 0))
        key = (record_boot, sequence)
        if key in seen:
            continue
        seen.add(key)
        payload = record.get("payload", b"")
        if isinstance(payload, str):
            payload = payload.encode()
        if int(record.get("flags", 0)) & FLAG_FULL:
            output = bytearray(payload)
        else:
            output.extend(payload)
    return bytes(output)


def cmd_com(args):
    try:
        import serial
    except ImportError as error:
        raise ValueError("USB COM capture requires pyserial") from error
    deadline = time.monotonic() + args.seconds if args.seconds else float("inf")
    decoder = UsbStreamDecoder()
    records = []
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = Path(args.raw_output) if args.raw_output else None
    if raw is not None:
        raw.parent.mkdir(parents=True, exist_ok=True)
    raw_handle = raw.open("wb") if raw is not None else None
    previous = None
    captured_bytes = 0
    try:
        with serial.Serial(args.port, 115200, timeout=0.25) as device, output.open("wb") as text:
            device.dtr = True
            device.rts = True
            while time.monotonic() < deadline:
                chunk = device.read(4096)
                if not chunk:
                    continue
                if raw_handle is not None:
                    raw_handle.write(chunk)
                    raw_handle.flush()
                for record in decoder.feed(chunk):
                    records.append(record)
                    text.write(record["payload"])
                    text.flush()
                    captured_bytes += len(record["payload"])
                    boot = record["boot_id"]
                    sequence = record["sequence"]
                    dropped = record["dropped_bytes"]
                    if previous is None or previous["boot_id"] != boot:
                        print(f"USB COM boot={boot:08x} seq={sequence}", file=sys.stderr)
                    else:
                        expected = (previous["sequence"] + 1) & 0xFFFFFFFF
                        if sequence != expected or dropped != previous["dropped_bytes"]:
                            print(
                                f"USB COM gap: boot={boot:08x} seq={sequence} "
                                f"expected={expected} dropped={dropped}",
                                file=sys.stderr,
                            )
                    previous = {"boot_id": boot, "sequence": sequence, "dropped_bytes": dropped}
    finally:
        if raw_handle is not None:
            raw_handle.close()
    write_jsonl(sidecar_path(output), records)
    print(f"captured {len(records)} UXNL1 frame(s), {captured_bytes} payload bytes -> {output}",
          file=sys.stderr)


def cmd_decode(args):
    data = Path(args.input).read_bytes()
    records = list(UsbStreamDecoder().feed(data))
    if args.boot_id is not None:
        records = [record for record in records if record["boot_id"] == args.boot_id]
    if not records:
        raise ValueError("no matching UXNL1 frames found")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(decode_records(records, args.boot_id))
    write_jsonl(sidecar_path(output), records)
    gaps = stream_gaps(records)
    print(f"decoded {len(records)} UXNL1 frame(s), {len(gaps)} gap(s) -> {output}",
          file=sys.stderr)


def add_parser(sub):
    parser = sub.add_parser("log", help="capture and decode OnePlus 5 USB CDC UXNL1 logs")
    modes = parser.add_subparsers(dest="log_mode", required=True)

    com = modes.add_parser("com", help="capture UXNL1 frames from a USB CDC ACM COM port")
    com.add_argument("port")
    com.add_argument("--seconds", type=int, default=0,
                     help="capture duration; zero waits until interrupted")
    com.add_argument("--output", required=True, type=Path)
    com.add_argument("--raw-output", type=Path)
    com.set_defaults(handler=cmd_com)

    decode = modes.add_parser("decode", help="decode a raw UXNL1 stream to text")
    decode.add_argument("--input", required=True, type=Path)
    decode.add_argument("--output", required=True, type=Path)
    decode.add_argument("--boot-id", type=lambda value: int(value, 0))
    decode.set_defaults(handler=cmd_decode)
    return parser


def run(args):
    try:
        if args.log_mode == "com" and args.seconds < 0:
            raise ValueError("--seconds must be nonnegative")
        args.handler(args)
    except ValueError as error:
        raise SystemExit(f"unixnu log: {error}") from error
    except KeyboardInterrupt:
        raise SystemExit(130)
