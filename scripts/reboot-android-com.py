"""Request a normal Android reboot over the UniXNU USB CDC debug port."""

from __future__ import annotations

import argparse
import re
import secrets
import struct
import time
import zlib
from dataclasses import dataclass

from unixnu.log import FRAME_TYPE_STATUS, UsbStreamDecoder

SYNC_BYTE = b"\x00"
REBOOT_FRAME_SIZE = 16
_CD_WORDS = 8
_RX_SUBMIT = 2
_RX_COMPLETE = 3
_RX_ABORT = 4


class RebootComError(RuntimeError):
    """A safe, user-visible COM protocol failure."""


@dataclass(frozen=True)
class HbStatus:
    boot_id: int
    sequence: int
    session: int
    device_us: int
    diag: tuple[int, ...]

    @property
    def rx_submit(self) -> int:
        return self.diag[_RX_SUBMIT]

    @property
    def rx_complete(self) -> int:
        return self.diag[_RX_COMPLETE]

    @property
    def rx_abort(self) -> int:
        return self.diag[_RX_ABORT]


def build_reboot_frame(request: int) -> bytes:
    """Build the device's 16-byte UXC1 reboot request, including CRC32."""
    if not 1 <= request <= 0xFFFFFFFF:
        raise ValueError("request must be in 1..0xffffffff")
    header = struct.pack("<4sBBHI", b"UXC1", 1, 1, 0, request)
    return header + struct.pack("<I", zlib.crc32(header) & 0xFFFFFFFF)


def parse_hb_status(record: dict) -> HbStatus | None:
    """Decode the console diagnostics embedded in one UXNL1 status frame."""
    if int(record.get("type", 0)) != FRAME_TYPE_STATUS:
        return None
    payload = record.get("payload", b"")
    if isinstance(payload, str):
        payload = payload.encode("ascii", "replace")
    fields = {}
    for match in re.finditer(rb"(?:^|[ \t\r\n])([A-Za-z_]+)=([^\s]+)", payload):
        fields.setdefault(match.group(1), match.group(2))
    try:
        if b"HB" not in fields or b"sess" not in fields or b"t" not in fields:
            return None
        cd_hex = fields[b"cd"].decode("ascii")
        if len(cd_hex) != _CD_WORDS * 8:
            return None
        diag = tuple(int(cd_hex[index:index + 8], 16)
                     for index in range(0, len(cd_hex), 8))
        return HbStatus(
            boot_id=int(record["boot_id"]),
            sequence=int(record["sequence"]),
            session=int(fields[b"sess"]),
            device_us=int(fields[b"t"]),
            diag=diag,
        )
    except (KeyError, TypeError, ValueError):
        return None


def _u32_delta(after: int, before: int) -> int:
    return (after - before) & 0xFFFFFFFF


def _u32_increased(after: int, before: int) -> bool:
    delta = _u32_delta(after, before)
    return 0 < delta < 0x80000000


def _records_until(port, decoder: UsbStreamDecoder, deadline: float, clock):
    while clock() < deadline:
        chunk = port.read(2048)
        if not chunk:
            continue
        yield from decoder.feed(chunk)


def establish_live_session(port, *, timeout: float = 3.0, settle: float = 0.25,
                           clock=time.monotonic, sleep=time.sleep):
    """Force a fresh open generation and wait for two live status frames.

    The port was opened with its default DTR state. Toggling DTR low, pausing,
    clearing host input text, and toggling high creates a new device session and
    ensures the first HB frames read below were produced by that open state.
    """
    port.dtr = False
    sleep(settle)
    reset_input = getattr(port, "reset_input_buffer", None)
    if reset_input is not None:
        reset_input()
    decoder = UsbStreamDecoder()
    port.dtr = True
    deadline = clock() + timeout
    candidate: HbStatus | None = None
    for record in _records_until(port, decoder, deadline, clock):
        status = parse_hb_status(record)
        if status is None:
            continue
        if status.boot_id == 0 or (status.session & 1) == 0:
            candidate = None
            continue
        if (candidate is not None and candidate.boot_id == status.boot_id and
                candidate.session == status.session and
                status.device_us > candidate.device_us and
                status.sequence != candidate.sequence):
            return status, decoder
        candidate = status
    raise RebootComError(
        "No stable live COM session telemetry (need two HB status frames with "
        "an odd open session). Verify the port and device state before retrying.")


def _write_once(port, data: bytes, label: str) -> None:
    written = port.write(data)
    if written != len(data):
        amount = "unknown" if written is None else str(written)
        raise RebootComError(
            f"{label}: wrote {amount} of {len(data)} bytes; not retrying or "
            "sending a reboot command. Check device state first.")


def confirm_rx_rearmed(port, decoder: UsbStreamDecoder, baseline: HbStatus, *,
                       timeout: float = 3.0, clock=time.monotonic) -> HbStatus:
    """Send one harmless byte and prove the RX path completed and rearmed.

    The byte is zero, not the UXC1 prefix. It cannot trigger a reboot. With a
    stale RX OUT parked by the old host session, the byte completes that stale
    transfer; polling then submits a fresh current-session OUT. We require both
    RxComplete and RxSubmit to advance under the same boot and open session.
    """
    _write_once(port, SYNC_BYTE, "COM RX resynchronization")
    deadline = clock() + timeout
    latest = baseline
    for record in _records_until(port, decoder, deadline, clock):
        if int(record.get("boot_id", 0)) != baseline.boot_id:
            raise RebootComError(
                "Boot ID changed while confirming COM RX resynchronization; "
                "refusing to send a reboot command.")
        status = parse_hb_status(record)
        if status is None:
            continue
        if status.session != baseline.session:
            raise RebootComError(
                f"COM session changed during RX resynchronization "
                f"({baseline.session} -> {status.session}); refusing to send a reboot command.")
        latest = status
        if status.rx_abort != baseline.rx_abort:
            raise RebootComError(
                "RX abort count changed during COM resynchronization; RX state is "
                "not confirmed. Refusing to send a reboot command.")
        completed = _u32_increased(status.rx_complete, baseline.rx_complete)
        submitted = _u32_increased(status.rx_submit, baseline.rx_submit)
        if completed and submitted:
            return status
    raise RebootComError(
        f"RX resynchronization timed out (RxComplete {baseline.rx_complete}->"
        f"{latest.rx_complete}, RxSubmit {baseline.rx_submit}->{latest.rx_submit}, "
        "session unchanged). Refusing to send a reboot command.")


def read_reboot_ack(port, decoder: UsbStreamDecoder, session: HbStatus,
                    request: int, *, timeout: float = 5.0, clock=time.monotonic) -> None:
    """Wait for an ACK tied to this boot/session and exact request number."""
    expected = f"CB USB: ack req={request} op=reboot.android".encode("ascii")
    accepted = re.compile(re.escape(expected) + rb"(?![A-Za-z0-9_.])")
    tail = b""
    deadline = clock() + timeout
    for record in _records_until(port, decoder, deadline, clock):
        if int(record.get("boot_id", 0)) != session.boot_id:
            raise RebootComError(
                "Boot ID changed before a matching ACK; the reboot result is unknown.")
        status = parse_hb_status(record)
        if status is not None:
            if status.session != session.session:
                raise RebootComError(
                    f"COM session changed before a matching ACK "
                    f"({session.session} -> {status.session}); result is unknown.")
            if status.rx_abort != session.rx_abort:
                raise RebootComError(
                    "RX abort count changed before a matching ACK; result is unknown.")
        payload = record.get("payload", b"")
        if isinstance(payload, str):
            payload = payload.encode("ascii", "replace")
        combined = tail + payload
        if accepted.search(combined):
            return
        tail = combined[-(len(expected) - 1):] if len(expected) > 1 else b""
    raise RebootComError(
        f"No matching ACK for request {request}. The single reboot command was "
        "not retried; check whether the device restarted or remains on COM before retrying.")


def execute(port, *, sync_only: bool = False, request: int | None = None,
            session_timeout: float = 3.0, sync_timeout: float = 3.0,
            ack_timeout: float = 5.0, settle: float = 0.25,
            clock=time.monotonic, sleep=time.sleep) -> dict:
    baseline, decoder = establish_live_session(
        port, timeout=session_timeout, settle=settle, clock=clock, sleep=sleep)
    rearmed = confirm_rx_rearmed(
        port, decoder, baseline, timeout=sync_timeout, clock=clock)
    print(
        f"COM session live: boot={baseline.boot_id} sess={baseline.session} "
        f"RxComplete={baseline.rx_complete}->{rearmed.rx_complete} "
        f"RxSubmit={baseline.rx_submit}->{rearmed.rx_submit}")
    result = {
        "boot_id": baseline.boot_id,
        "session": baseline.session,
        "sync_before": baseline.diag,
        "sync_after": rearmed.diag,
        "sync_only": bool(sync_only),
    }
    if sync_only:
        print("COM RX resynchronization confirmed; no reboot command sent.")
        return result

    request = secrets.randbelow(0xFFFFFFFF) + 1 if request is None else request
    frame = build_reboot_frame(request)
    _write_once(port, frame, f"Reboot request {request}")
    result["request"] = request
    read_reboot_ack(port, decoder, rearmed, request, timeout=ack_timeout, clock=clock)
    print(f"Reboot request {request} accepted. Verify Android has booted.")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True)
    parser.add_argument("--sync-only", action="store_true",
                        help="only prove a live session and RX rearm; never send UXC1")
    parser.add_argument("--session-timeout", type=float, default=3.0)
    parser.add_argument("--sync-timeout", type=float, default=3.0)
    parser.add_argument("--ack-timeout", type=float, default=5.0)
    parser.add_argument("--settle", type=float, default=0.25,
                        help="DTR-low settle time before clearing stale host input")
    args = parser.parse_args()
    if min(args.session_timeout, args.sync_timeout, args.ack_timeout, args.settle) < 0:
        parser.error("timeouts and settle time must be nonnegative")
    import serial

    try:
        with serial.Serial(args.port, 115200, timeout=0.2, write_timeout=2) as port:
            execute(port, sync_only=args.sync_only,
                    session_timeout=args.session_timeout,
                    sync_timeout=args.sync_timeout,
                    ack_timeout=args.ack_timeout,
                    settle=args.settle)
    except RebootComError as error:
        parser.exit(1, f"{error}\n")
    except serial.SerialException as error:
        parser.exit(1, f"COM error: {error}. Check device state before retrying.\n")


if __name__ == "__main__":
    main()
