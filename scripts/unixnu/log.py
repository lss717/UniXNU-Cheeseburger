"""Host capture and decoder for OnePlus 5 USB CDC UXNL1 log frames."""
import argparse
import base64
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

USB_VERSION = 1
USB_HEADER = 32
USB_MAX_PAYLOAD = 1984
USB_MAGIC = b"UXNL"

FLAG_INCREMENTAL = 1 << 0
FLAG_FULL = 1 << 1
FLAG_PANIC = 1 << 2
FLAG_GAP = 1 << 3

FRAME_TYPE_LOG = 1
FRAME_TYPE_MARKER = 2
FRAME_TYPE_STATUS = 3
FRAME_TYPE_DEBUG_CAL = 4
FRAME_TYPE_RPM_BUNDLE = 5
FRAME_TYPE_RPM_TAIL_DIAG = 6

DEBUG_CAL_MAGIC = b"DCAL"
DEBUG_CAL_VERSION = 1
DEBUG_CAL_HEADER = 28
DEBUG_CAL_ENVELOPE = 472
DEBUG_CAL_STATUS = {0: "complete", 1: "absent", 2: "invalid"}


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


def debug_cal_record_fields(payload):
    """Decode the bounded R2.78 compact calibration payload without guessing."""
    if len(payload) < DEBUG_CAL_HEADER or payload[:4] != DEBUG_CAL_MAGIC:
        return {"valid": False, "error": "malformed_header"}
    version, status, envelope_length, failure, nonce, record_crc, envelope_crc = \
        struct.unpack_from("<HHHHQII", payload, 4)
    result = {
        "version": version,
        "status_code": status,
        "status": DEBUG_CAL_STATUS.get(status, f"status_{status}"),
        "envelope_length": envelope_length,
        "failure": failure,
        "nonce": nonce,
        "record_crc": record_crc,
        "envelope_crc": envelope_crc,
        "valid": False,
        "envelope": b"",
    }
    if version != DEBUG_CAL_VERSION:
        result["error"] = "unsupported_version"
        return result
    if status in (1, 2):
        if len(payload) != DEBUG_CAL_HEADER or envelope_length != 0:
            result["error"] = "unexpected_short_payload_shape"
        return result
    if status != 0:
        result["error"] = "unknown_status"
        return result
    if len(payload) != DEBUG_CAL_HEADER + DEBUG_CAL_ENVELOPE or envelope_length != DEBUG_CAL_ENVELOPE:
        result["error"] = "envelope_length_mismatch"
        return result
    envelope = payload[DEBUG_CAL_HEADER:]
    result["envelope"] = envelope
    env_nonce = struct.unpack_from("<Q", envelope, 16)[0]
    env_record_crc = struct.unpack_from("<Q", envelope, 40)[0]
    env_envelope_crc = struct.unpack_from("<Q", envelope, 464)[0]
    inner_crc = zlib.crc32(envelope[48:48 + 416]) & 0xFFFFFFFF
    outer_crc = zlib.crc32(envelope[:464]) & 0xFFFFFFFF
    checks = (
        nonce != 0 and nonce == env_nonce,
        env_record_crc == record_crc and env_record_crc == inner_crc,
        env_envelope_crc == envelope_crc and env_envelope_crc == outer_crc,
    )
    if not all(checks):
        result["error"] = "envelope_validation_mismatch"
        return result
    result["valid"] = True
    return result


def payload_text(record):
    """Return printable console bytes; raw UXNL1 JSONL remains byte-exact."""
    payload = record.get("payload", b"")
    if isinstance(payload, str):
        payload = payload.encode()
    if int(record.get("type", 0)) == FRAME_TYPE_RPM_BUNDLE:
        if len(payload) != 1560:
            return (f"CB-RPMB len={len(payload)} valid=0 error=size\n").encode("ascii")
        magic, version, header_size, total_size, flags, failure, \
            bundle_boot_id, usb_status, ebs_status, radar_status, reserved0, \
            nonce, sample_timer, reserved1 = struct.unpack_from(
                "<IHHIIIIIIIIQQQ", payload, 0)
        stored_crc = struct.unpack_from("<I", payload, 1556)[0]
        actual_crc = zlib.crc32(payload[:1556]) & 0xFFFFFFFF
        valid = (magic == 0x52323937 and version == 1 and
                 header_size == 64 and total_size == 1560 and
                 stored_crc == actual_crc)
        line = (f"CB-RPMB len={len(payload)} v={version} flags={flags:04x} "
                f"fail={failure:08x} boot={bundle_boot_id:08x} "
                f"usb={usb_status} ebs={ebs_status} rad={radar_status} "
                f"nonce={nonce:016x} t={sample_timer} "
                f"crc={stored_crc:08x}/{actual_crc:08x} "
                f"valid={1 if valid else 0}")
        return (line + "\n").encode("ascii")
    if int(record.get("type", 0)) != FRAME_TYPE_DEBUG_CAL:
        return payload
    fields = debug_cal_record_fields(payload)
    line = (
        f"CB-DCALX v={fields.get('version', 0)} status={fields.get('status', 'invalid')} "
        f"len={fields.get('envelope_length', 0)} failure={fields.get('failure', 0)} "
        f"nonce={int(fields.get('nonce', 0)):016x} "
        f"rcrc={int(fields.get('record_crc', 0)):08x} "
        f"ecrc={int(fields.get('envelope_crc', 0)):08x} "
        f"valid={1 if fields.get('valid') else 0}"
    )
    if fields.get("error"):
        line += f" error={fields['error']}"
    if fields.get("envelope"):
        line += " env_b64=" + base64.b64encode(fields["envelope"]).decode("ascii")
    return (line + "\n").encode("ascii")


class UsbStreamDecoder:
    """Incrementally decode a fragmented or coalesced UXNL1 byte stream."""

    def __init__(self):
        self.buffer = bytearray()

    def has_partial_frame(self):
        """Return true only when the retained tail can still begin a frame."""
        if not self.buffer:
            return False
        data = bytes(self.buffer)
        if len(data) < len(USB_MAGIC):
            return USB_MAGIC.startswith(data)
        return data.startswith(USB_MAGIC)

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


def json_row(record, received_at=None, host_ms=None):
    payload = record.get("payload", b"")
    if isinstance(payload, str):
        payload = payload.encode()
    row = {key: record.get(key) for key in
           ("boot_id", "sequence", "flags", "type", "dropped_bytes", "source")}
    row["payload_b64"] = base64.b64encode(payload).decode("ascii")
    if received_at is not None:
        row["received_at"] = received_at
    if host_ms is not None:
        row["host_ms"] = host_ms
    return row


def write_jsonl(path, records):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(json_row(record), sort_keys=True) + "\n")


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
        payload = payload_text(record)
        if int(record.get("flags", 0)) & FLAG_FULL:
            output = bytearray(payload)
        else:
            output.extend(payload)
    return bytes(output)


def _windows_ports():
    """Return currently present Ports-class USB devices as small dictionaries."""
    if os.name != "nt":
        return []
    command = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$items=@(Get-PnpDevice -PresentOnly -Class Ports | Where-Object { $_.InstanceId -like 'USB\\VID_*' } | "
        "ForEach-Object { $p=(Get-ItemProperty -LiteralPath ('HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\' + $_.InstanceId + '\\Device Parameters') "
        "-Name 'PortName' -ErrorAction SilentlyContinue).PortName; "
        "[pscustomobject]@{id=$_.InstanceId;status=$_.Status;port=$p;service=$_.Service} });"
        "$items | ConvertTo-Json -Compress"
    )
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        return []
    result = subprocess.run([shell, "-NoProfile", "-Command", command],
                            capture_output=True, text=True, timeout=5, check=False)
    if result.returncode != 0 or not result.stdout.strip():
        return []
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []
    if isinstance(value, dict):
        value = [value]
    return [item for item in value if isinstance(item, dict)]


def discover_serial(port, identity):
    """Extract the stable USB instance suffix for an explicit identity/port."""
    if not identity or os.name != "nt":
        return None
    identity = identity.lower()
    if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{4}", identity):
        raise ValueError("--identity must be VID:PID in four hex digits")
    prefix = "usb\\vid_" + identity[0:4] + "&pid_" + identity[5:9] + "\\"
    for item in _windows_ports():
        instance = str(item.get("id", ""))
        if str(item.get("port", "")).lower() == str(port).lower() and instance.lower().startswith(prefix):
            return instance.rsplit("\\", 1)[-1]
    return None


def resolve_target_port(identity, serial=None, fallback=None, explicit_port=None):
    """Return (port, reason). Refuse ambiguous identity matches."""
    if not identity:
        return (fallback or explicit_port, None)
    identity = identity.lower()
    match = re.fullmatch(r"([0-9a-f]{4}):([0-9a-f]{4})", identity)
    if not match:
        raise ValueError("--identity must be VID:PID in four hex digits")
    prefix = "usb\\vid_" + match.group(1) + "&pid_" + match.group(2) + "\\"
    candidates = []
    for item in _windows_ports():
        instance = str(item.get("id", ""))
        port = str(item.get("port", ""))
        if not port or str(item.get("status", "")) != "OK" or not instance.lower().startswith(prefix):
            continue
        if str(item.get("service", "")).lower() != "usbser":
            continue
        if serial and instance.rsplit("\\", 1)[-1].lower() != serial.lower():
            continue
        candidates.append(port)
    candidates = sorted(set(candidates))
    if len(candidates) == 1:
        return candidates[0], None
    if not candidates:
        return None, "no matching usbser device"
    return None, "ambiguous identity match: " + ",".join(candidates)


def _write_event(handle, event, **fields):
    row = {"event": event, "time": time.time()}
    row.update(fields)
    handle.write(json.dumps(row, sort_keys=True, default=str) + "\n")
    handle.flush()


def _usb_tail_frame_status(buffer):
    """Classify the single frame left in the decoder when capture stops.

    The caller may only read the bytes needed to complete this already-started
    frame.  In particular, a valid header packet is never permission to consume
    another following frame.  Return ``(state, needed, reason)`` where state is
    one of ``empty``, ``partial``, ``complete`` and ``invalid``.
    """
    data = bytes(buffer)
    if not data:
        return "empty", 0, None
    if len(data) < len(USB_MAGIC):
        if USB_MAGIC.startswith(data):
            return "partial", len(USB_MAGIC) - len(data), None
        return "invalid", 0, "tail_not_uxnl_prefix"
    if data[:len(USB_MAGIC)] != USB_MAGIC:
        return "invalid", 0, "tail_not_uxnl_prefix"
    if len(data) < USB_HEADER:
        return "partial", USB_HEADER - len(data), None
    version, header_size = struct.unpack_from("<HH", data, 4)
    if version != USB_VERSION:
        return "invalid", 0, "tail_version_mismatch"
    if header_size != USB_HEADER:
        return "invalid", 0, "tail_header_size_invalid"
    length = struct.unpack_from("<H", data, 24)[0]
    if length > USB_MAX_PAYLOAD:
        return "invalid", 0, "tail_payload_length_exceeded"
    total = USB_HEADER + length
    if len(data) < total:
        return "partial", total - len(data), None
    if len(data) > total:
        return "invalid", 0, "tail_exceeds_declared_frame"
    if parse_usb_frame(data) is None:
        return "invalid", 0, "tail_crc_mismatch"
    return "complete", 0, None


def cmd_com(args):
    try:
        import serial
    except ImportError as error:
        raise ValueError("USB COM capture requires pyserial") from error
    if args.reconnect and not args.identity:
        raise ValueError("--reconnect requires --identity VID:PID")
    finish_frame_ms = int(getattr(args, "finish_frame_ms", 0) or 0)
    if finish_frame_ms < 0 or finish_frame_ms > 5000:
        raise ValueError("--finish-frame-ms must be from 0 to 5000")
    start = time.monotonic()
    deadline = start + args.seconds if args.seconds else float("inf")
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = Path(args.raw_output) if args.raw_output else None
    if raw is not None:
        raw.parent.mkdir(parents=True, exist_ok=True)
    jsonl_path = sidecar_path(output)
    events_path = Path(str(output) + ".events.jsonl")
    serial_port = args.port
    serial_number = args.serial
    if args.identity and not serial_number:
        serial_number = discover_serial(serial_port, args.identity)
    json_handle = jsonl_path.open("w", encoding="utf-8")
    raw_handle = raw.open("wb") if raw is not None else None
    text_handle = output.open("wb")
    event_handle = events_path.open("w", encoding="utf-8")
    decoder = UsbStreamDecoder()
    previous = None
    captured_bytes = 0
    frames = 0
    last_valid = time.monotonic()
    last_alarm = 0.0
    retry_delay = 0.25
    opened_once = False
    resume_pending = False
    finish_frame_deadline = None
    finish_frame_reason = None
    finish_frame_error = None
    stop_on_first_drop = bool(getattr(args, "stop_on_first_drop", False))
    stop_trigger = None
    stop_report_path = Path(str(output) + ".stop.json")
    stop_report_path.unlink(missing_ok=True)
    raw_bytes_received = 0

    def consume_records(records):
        nonlocal captured_bytes, frames, last_valid, previous, resume_pending
        nonlocal stop_trigger
        batch = list(records)
        for index, record in enumerate(batch):
            frames += 1
            printable = payload_text(record)
            captured_bytes += len(printable)
            text_handle.write(printable)
            text_handle.flush()
            received = time.time()
            host_ms = int((time.monotonic() - start) * 1000)
            row = json_row(record, received_at=received, host_ms=host_ms)
            json_handle.write(json.dumps(row, sort_keys=True) + "\n")
            json_handle.flush()
            last_valid = time.monotonic()
            boot = record["boot_id"]
            sequence = record["sequence"]
            dropped = record["dropped_bytes"]
            prior = previous
            if resume_pending:
                expected = None if prior is None or prior["boot_id"] != boot else (prior["sequence"] + 1) & 0xFFFFFFFF
                _write_event(event_handle, "resume-frame",
                             port=serial_port, boot_id=boot, sequence=sequence,
                             expected_sequence=expected, dropped_bytes=dropped)
                resume_pending = False
            if prior is None or prior["boot_id"] != boot:
                print(f"USB COM boot={boot:08x} seq={sequence}", file=sys.stderr)
            else:
                expected = (prior["sequence"] + 1) & 0xFFFFFFFF
                if sequence != expected or dropped != prior["dropped_bytes"]:
                    print(
                        f"USB COM gap: boot={boot:08x} seq={sequence} "
                        f"expected={expected} dropped={dropped}",
                        file=sys.stderr,
                    )
            if stop_on_first_drop and stop_trigger is None:
                trigger_rule = None
                if prior is None or prior["boot_id"] != boot:
                    if dropped != 0:
                        trigger_rule = "first_nonzero"
                elif dropped != prior["dropped_bytes"]:
                    trigger_rule = "changed"
                if trigger_rule is not None:
                    stop_trigger = {
                        "rule": trigger_rule,
                        "boot_id": boot,
                        "sequence": sequence,
                        "type": record["type"],
                        "flags": record["flags"],
                        "dropped_bytes": dropped,
                        "previous_boot_id": None if prior is None else prior["boot_id"],
                        "previous_sequence": None if prior is None else prior["sequence"],
                        "previous_dropped_bytes": None if prior is None else prior["dropped_bytes"],
                        "raw_bytes_received": raw_bytes_received,
                        "frames_at_trigger": frames,
                        "same_batch_remaining": len(batch) - index - 1,
                        "frame": row,
                    }
                    _write_event(event_handle, "stop-on-first-drop",
                                 port=serial_port, rule=trigger_rule,
                                 boot_id=boot, sequence=sequence,
                                 type=record["type"], flags=record["flags"],
                                 dropped_bytes=dropped,
                                 previous_boot_id=stop_trigger["previous_boot_id"],
                                 previous_sequence=stop_trigger["previous_sequence"],
                                 previous_dropped_bytes=stop_trigger["previous_dropped_bytes"],
                                 raw_bytes_received=raw_bytes_received,
                                 same_batch_remaining=len(batch) - index - 1)
            previous = {"boot_id": boot, "sequence": sequence,
                        "dropped_bytes": dropped}

    try:
        _write_event(event_handle, "capture-start", port=serial_port,
                     identity=args.identity, serial=serial_number)
        while time.monotonic() < deadline:
            try:
                device = serial.Serial(serial_port, 115200, timeout=0.25, write_timeout=1)
            except (serial.SerialException, OSError) as error:
                _write_event(event_handle, "open-failed", port=serial_port, error=str(error))
                if not args.reconnect:
                    raise
                time.sleep(min(retry_delay, max(0.0, deadline - time.monotonic())))
                retry_delay = min(2.0, retry_delay * 2.0)
                new_port, reason = resolve_target_port(args.identity, serial_number,
                                                       fallback=serial_port)
                if new_port and new_port != serial_port:
                    _write_event(event_handle, "port-changed", old=serial_port, port=new_port)
                    serial_port = new_port
                elif reason:
                    _write_event(event_handle, "resolve", reason=reason)
                continue
            retry_delay = 0.25
            decoder = UsbStreamDecoder()
            open_time = time.monotonic()
            last_valid = open_time
            resume_pending = opened_once
            opened_once = True
            _write_event(event_handle, "open", port=serial_port)
            try:
                device.dtr = True
                device.rts = True
                while time.monotonic() < deadline:
                    chunk = device.read(4096)
                    if chunk:
                        if raw_handle is not None:
                            raw_handle.write(chunk)
                            raw_handle.flush()
                            raw_bytes_received += len(chunk)
                        consume_records(decoder.feed(chunk))
                        if stop_trigger is not None:
                            break
                    now = time.monotonic()
                    if args.frame_timeout and now - last_valid >= args.frame_timeout and now - last_alarm >= args.frame_timeout:
                        last_alarm = now
                        _write_event(event_handle, "no-valid-frame", port=serial_port,
                                     seconds=round(now - last_valid, 3),
                                     boot_id=None if previous is None else previous["boot_id"],
                                     sequence=None if previous is None else previous["sequence"])
                        print(f"USB COM warning: no valid UXNL1 frame for {now - last_valid:.1f}s",
                              file=sys.stderr)
                        if args.reconnect:
                            resolved, reason = resolve_target_port(args.identity, serial_number,
                                                                   fallback=serial_port)
                            if resolved is None or resolved != serial_port:
                                raise serial.SerialException(reason or f"port changed to {resolved}")

                # Deadline reached.  Never enter a new frame.  If the last read
                # ended in the middle of an already-started frame, finish only
                # the exact bytes that frame declares, within a bounded grace.
                if decoder.buffer:
                    status, need, reason = _usb_tail_frame_status(decoder.buffer)
                    if status == "partial" and finish_frame_ms:
                        finish_frame_deadline = time.monotonic() + finish_frame_ms / 1000.0
                        print(
                            f"USB COM {'first-drop stop' if stop_trigger is not None else 'deadline reached'} "
                            f"with partial UXNL1 frame; finishing for at most {finish_frame_ms} ms",
                            file=sys.stderr,
                        )
                        _write_event(event_handle, "capture-tail", status="start",
                                     buffered_bytes=len(decoder.buffer), need_bytes=need)
                        while True:
                            status, need, reason = _usb_tail_frame_status(decoder.buffer)
                            if status == "complete":
                                parsed = parse_usb_frame(decoder.buffer)
                                if parsed is None:
                                    finish_frame_reason = "tail_crc_mismatch"
                                    finish_frame_error = finish_frame_reason
                                else:
                                    record, used = parsed
                                    if used != len(decoder.buffer):
                                        finish_frame_reason = "tail_exceeds_declared_frame"
                                        finish_frame_error = finish_frame_reason
                                    else:
                                        del decoder.buffer[:used]
                                        consume_records([record])
                                        finish_frame_reason = "completed"
                                break
                            if status == "invalid":
                                finish_frame_reason = reason
                                finish_frame_error = reason
                                break
                            if status != "partial":
                                finish_frame_reason = "tail_unexpected_state"
                                finish_frame_error = finish_frame_reason
                                break
                            now = time.monotonic()
                            if now >= finish_frame_deadline:
                                finish_frame_reason = "timeout"
                                finish_frame_error = "bounded_frame_timeout"
                                break
                            try:
                                # read(size) is the central bound: do not ask for
                                # bytes past this frame's declared end.
                                chunk = device.read(need)
                            except (serial.SerialException, OSError) as error:
                                _write_event(event_handle, "disconnect", port=serial_port,
                                             error=str(error), phase="bounded-frame-finish",
                                             boot_id=None if previous is None else previous["boot_id"],
                                             sequence=None if previous is None else previous["sequence"])
                                finish_frame_reason = "disconnect"
                                finish_frame_error = "bounded_frame_disconnect"
                                break
                            if chunk:
                                if raw_handle is not None:
                                    raw_handle.write(chunk)
                                    raw_handle.flush()
                                    raw_bytes_received += len(chunk)
                                if len(chunk) > need:
                                    finish_frame_reason = "tail_overread"
                                    finish_frame_error = finish_frame_reason
                                    break
                                decoder.buffer.extend(chunk)
                            else:
                                time.sleep(min(0.01, max(0.0, finish_frame_deadline - time.monotonic())))
                        _write_event(event_handle, "capture-tail",
                                     status="completed" if finish_frame_reason == "completed" else "failed",
                                     reason=finish_frame_reason,
                                     buffered_bytes=len(decoder.buffer))
                    elif status == "complete":
                        parsed = parse_usb_frame(decoder.buffer)
                        if parsed is not None:
                            record, used = parsed
                            del decoder.buffer[:used]
                            consume_records([record])
                            finish_frame_reason = "completed"
                        else:
                            finish_frame_reason = "tail_crc_mismatch"
                            finish_frame_error = finish_frame_reason
                    elif status == "partial":
                        _write_event(event_handle, "capture-tail", status="not-attempted",
                                     reason="finish-frame-ms-zero",
                                     buffered_bytes=len(decoder.buffer), need_bytes=need)
                    else:
                        _write_event(event_handle, "capture-tail", status="invalid",
                                     reason=reason, buffered_bytes=len(decoder.buffer))
                        finish_frame_reason = reason
                        finish_frame_error = reason
            except (serial.SerialException, OSError) as error:
                _write_event(event_handle, "disconnect", port=serial_port, error=str(error),
                             boot_id=None if previous is None else previous["boot_id"],
                             sequence=None if previous is None else previous["sequence"])
                try:
                    device.close()
                except Exception:
                    pass
                if stop_trigger is not None:
                    if finish_frame_error is None:
                        finish_frame_reason = "disconnect"
                        finish_frame_error = "disconnect_after_first_drop"
                    break
                if not args.reconnect:
                    raise
                decoder = UsbStreamDecoder()
                time.sleep(min(retry_delay, max(0.0, deadline - time.monotonic())))
                retry_delay = min(2.0, retry_delay * 2.0)
                new_port, reason = resolve_target_port(args.identity, serial_number,
                                                       fallback=serial_port)
                if new_port and new_port != serial_port:
                    _write_event(event_handle, "port-changed", old=serial_port, port=new_port)
                    serial_port = new_port
                elif reason:
                    _write_event(event_handle, "resolve", reason=reason)
            else:
                try:
                    device.close()
                except Exception:
                    pass
                if finish_frame_error:
                    print(
                        f"USB COM bounded frame finish: {finish_frame_reason}; "
                        f"decoder_buffer={len(decoder.buffer)} bytes at stop",
                        file=sys.stderr,
                    )
                    raise ValueError(
                        f"bounded frame finish failed: {finish_frame_error}; "
                        "all raw bytes preserved"
                    )
                if stop_trigger is not None:
                    break
                if time.monotonic() < deadline:
                    new_port, reason = resolve_target_port(args.identity, serial_number,
                                                           fallback=serial_port)
                    if new_port:
                        serial_port = new_port
        if finish_frame_reason:
            print(
                f"USB COM bounded frame finish: {finish_frame_reason}; "
                f"decoder_buffer={len(decoder.buffer)} bytes at stop",
                file=sys.stderr,
            )
    finally:
        if stop_trigger is not None:
            stop_report = {
                "schema": 1,
                "reason": "stop-on-first-drop",
                "rule": stop_trigger["rule"],
                "port": serial_port,
                "trigger": {k: v for k, v in stop_trigger.items() if k != "frame"},
                "frame": stop_trigger["frame"],
                "raw_bytes_received_at_trigger": stop_trigger["raw_bytes_received"],
                "raw_bytes_final": raw_bytes_received,
                "raw_bytes_after_trigger_reads": raw_bytes_received - stop_trigger["raw_bytes_received"],
                "frames_at_trigger": stop_trigger["frames_at_trigger"],
                "frames_final": frames,
                "frames_after_trigger": frames - stop_trigger["frames_at_trigger"],
                "same_batch_remaining_at_trigger": stop_trigger["same_batch_remaining"],
                "decoder_buffer_bytes": len(decoder.buffer),
                "finish_frame_reason": finish_frame_reason,
                "finish_frame_error": finish_frame_error,
                "strict_failure": True,
            }
            stop_report_path.write_text(json.dumps(stop_report, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8")
            _write_event(event_handle, "capture-stop", reason="stop-on-first-drop",
                         rule=stop_trigger["rule"], boot_id=stop_trigger["boot_id"],
                         sequence=stop_trigger["sequence"],
                         dropped_bytes=stop_trigger["dropped_bytes"],
                         raw_bytes_final=raw_bytes_received, frames_final=frames,
                         decoder_buffer_bytes=len(decoder.buffer),
                         finish_frame_reason=finish_frame_reason,
                         finish_frame_error=finish_frame_error)
        text_handle.close()
        json_handle.close()
        event_handle.close()
        if raw_handle is not None:
            raw_handle.close()
    print(f"captured {frames} UXNL1 frame(s), {captured_bytes} payload bytes -> {output}",
          file=sys.stderr)
    if stop_trigger is not None:
        print(
            f"USB COM stop-on-first-drop: rule={stop_trigger['rule']} "
            f"boot={stop_trigger['boot_id']:08x} seq={stop_trigger['sequence']} "
            f"dropped={stop_trigger['dropped_bytes']} raw={raw_bytes_received}",
            file=sys.stderr,
        )
        return 2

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


def bounded_finish_frame_ms(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError("must be an integer from 0 to 5000") from error
    if parsed < 0 or parsed > 5000:
        raise argparse.ArgumentTypeError("must be from 0 to 5000")
    return parsed


def add_parser(sub):
    parser = sub.add_parser("log", help="capture and decode OnePlus 5 USB CDC UXNL1 logs")
    modes = parser.add_subparsers(dest="log_mode", required=True)

    com = modes.add_parser("com", help="capture UXNL1 frames from a USB CDC ACM COM port")
    com.add_argument("port")
    com.add_argument("--seconds", type=int, default=0,
                     help="capture duration; zero waits until interrupted")
    com.add_argument("--output", required=True, type=Path)
    com.add_argument("--raw-output", type=Path)
    com.add_argument("--identity", help="target VID:PID (for example 1209:0001)")
    com.add_argument("--serial", help="stable USB instance suffix for reconnect matching")
    com.add_argument("--reconnect", action="store_true",
                     help="re-open a matching port after read/write errors")
    com.add_argument("--frame-timeout", type=float, default=5.0,
                     help="warn after this many seconds without a valid frame")
    com.add_argument("--finish-frame-ms", type=bounded_finish_frame_ms, default=0,
                     help="after --seconds, wait up to 0..5000 ms to finish a partial frame")
    com.add_argument("--stop-on-first-drop", action="store_true",
                     help="stop on the first nonzero or changed dropped_bytes; preserve all raw bytes, write a stop report, and do not reconnect (exit 2 on trigger)")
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
        result = args.handler(args)
        if isinstance(result, int) and result:
            raise SystemExit(result)
    except ValueError as error:
        raise SystemExit(f"unixnu log: {error}") from error
    except KeyboardInterrupt:
        raise SystemExit(130)
