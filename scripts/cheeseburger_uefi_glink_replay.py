#!/usr/bin/env python3
"""Offline model for the packaged GlinkDxe RPM transport boundary.

This is a host-only model of the static disassembly in the packaged
GlinkDxe.efi.  It is not a device capture and never accesses a device or an
MMIO address.  The model records two facts that are easy to conflate:

* 0x4c18's post-TX loop calls 0x3d20, which calls the transport callback at
  xport+0x98.  In this build that callback is 0x5610, the wait_link_down
  predicate over the four ring indices.  It is not xport_rpm_poll.
* xport_rpm_poll is 0x5150.  It has a separate path that consumes RX frames and
  advances the RX read index.  The transport declares intentless mode
  (set_version at 0x4f80 returns GCAP_SIGNALS|GCAP_INTENTLESS=3), so a DATA
  frame can be delivered without a queued RX intent.  The glink_ssr callback's
  no-op handler means delivery is not a cleanup_done proof.

All frames and events created here are synthetic.  The helper only supplies a
conservative discriminator for future reviewed producers; it does not make the
packaged GlinkDxe emit a record.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import struct
from typing import Iterable


GCAP_SIGNALS = 0x1
GCAP_INTENTLESS = 0x2
UEFI_XPORT_SET_VERSION_RESULT = GCAP_SIGNALS | GCAP_INTENTLESS  # 0x4f80 returns 3

# Command IDs from the Qualcomm SMEM/RPM GLink command enum.
VERSION = 0
VERSION_ACK = 1
OPEN = 2
CLOSE = 3
OPEN_ACK = 4
RX_INTENT = 5
RX_DONE = 6
RX_INTENT_REQ = 7
RX_INTENT_REQ_ACK = 8
TX_DATA = 9
ZERO_COPY_TX_DATA = 10
CLOSE_ACK = 11
TX_DATA_CONT = 12
READ_NOTIF = 13
RX_DONE_W_REUSE = 14
SIGNALS = 15
TRACER_PKT = 16
TRACER_PKT_CONT = 17

# The jump table at 0x7ad0 in this exact binary has entries only for these
# command IDs.  Other commands go to 0x53ec and then 0x4bd8 (assert/deadloop).
UEFI_SUPPORTED_RX_COMMANDS = frozenset({0, 1, 2, 3, 4, 9, 11, 15})
UEFI_DATA_COMMAND = TX_DATA
UEFI_CLEANUP_DONE_COMMAND = TX_DATA  # a cleanup_done is DATA payload, not a control command
UEFI_CLEANUP_REQUEST_CMD = 0
UEFI_CLEANUP_DONE_RESPONSE = 1

ALIGNMENT = 8


def align8(value: int) -> int:
    return (value + 7) & ~7


class ReplayStop(Exception):
    """The modelled GlinkDxe path would assert/deadloop or reject the frame."""


@dataclass
class XportState:
    """Small, explicit model of the four indices used by wait_link_down.

    Descriptor layout mirrors the XNU layout and the Linux SMEM transport:
      tx = (tx_read_index, tx_write_index)
      rx = (rx_read_index, rx_write_index)
    tx[0] and rx[1] are peer-owned; tx[1] and rx[0] are AP-owned.  The model
    stores them in one object only to make ownership visible in tests.
    """

    tx_read_index: int = 0
    tx_write_index: int = 0
    rx_read_index: int = 0
    rx_write_index: int = 0
    rx_ring_size: int = 0x6F8

    def wait_link_down(self) -> int:
        """Exact 0x5610 predicate: 1 iff all four indices are zero."""
        if self.tx_write_index != 0:
            return 0
        if self.tx_read_index != 0:
            return 0
        if self.rx_write_index != 0:
            return 0
        return 1 if self.rx_read_index == 0 else 0

    def cleanup_wait_continues(self) -> bool:
        """Exact 0x3d20 low-byte predicate for the post-TX loop.

        0x3d20 returns true iff (callback_result & 0xff) == 0.  With the
        configured 0x5610 callback, true means 'at least one index nonzero'.
        A nonzero low-byte value (including a hypothetical error) exits the
        loop, so this is not an error classifier.
        """
        return (self.wait_link_down() & 0xFF) == 0


@dataclass(frozen=True)
class CleanupFreshness:
    """Freshness needed to reject an old fixed-seq=0 cleanup_done response.

    The packaged GlinkDxe does not produce these fields.  A future reviewed
    producer must bind the response to the same boot/session, a request that
    predates it, and a monotonic ring/trace cursor.  A fixed seq_num alone is
    not a freshness token.
    """

    captured_boot_id: str
    expected_boot_id: str
    captured_session: str
    expected_session: str
    request_cursor: int
    response_cursor: int

    def is_fresh(self) -> bool:
        return (
            bool(self.captured_boot_id)
            and self.captured_boot_id == self.expected_boot_id
            and bool(self.captured_session)
            and self.captured_session == self.expected_session
            and self.response_cursor > self.request_cursor
        )


@dataclass(frozen=True)
class CleanupResponse:
    version: int
    response: int
    seq_num: int


@dataclass
class PollEvent:
    cmd: int
    rcid: int
    payload: bytes
    start: int
    end: int
    complete: bool = True
    intent_required: bool = False
    delivered_to: str = "core_if+0x58"
    frame_kind: str = ""

    def cleanup_response(self) -> CleanupResponse | None:
        if self.cmd != UEFI_CLEANUP_DONE_COMMAND or len(self.payload) < 12:
            return None
        version, response, seq_num = struct.unpack_from("<III", self.payload, 0)
        return CleanupResponse(version, response, seq_num)


@dataclass
class PollResult:
    return_code: int = 0
    events: list[PollEvent] = field(default_factory=list)
    no_work: bool = False


@dataclass
class CleanupVerdict:
    status: str
    reason: str
    response: CleanupResponse | None = None
    global_exclusion_proven: bool = False


def _command_kind(cmd: int) -> str:
    return {
        VERSION: "version",
        VERSION_ACK: "version_ack",
        OPEN: "open",
        CLOSE: "close",
        OPEN_ACK: "open_ack",
        TX_DATA: "tx_data",
        CLOSE_ACK: "close_ack",
        SIGNALS: "signals",
    }.get(cmd, "unsupported")


def encode_control(cmd: int, rcid: int, param: int = 0) -> bytes:
    """Encode an 8-byte control command (word0 = cmd|rcid, word1 = param)."""
    if cmd not in UEFI_SUPPORTED_RX_COMMANDS or cmd in (OPEN, TX_DATA):
        raise ValueError("not an 8-byte control command in the supported table")
    return struct.pack("<II", ((rcid & 0xFFFF) << 16) | (cmd & 0xFFFF), param & 0xFFFFFFFF)


def encode_open(rcid: int, name: bytes) -> bytes:
    """Encode OPEN_CMD: header, name_len word, 8-byte-padded name bytes."""
    if len(name) > 0xFFFF:
        raise ValueError("name too long")
    body = struct.pack("<II", ((rcid & 0xFFFF) << 16) | OPEN, len(name)) + name
    return body + b"\0" * (align8(len(body)) - len(body))


def encode_tx_data(rcid: int, payload: bytes, *, riid: int = 0,
                   size_left: int = 0) -> bytes:
    """Encode TX_DATA (command 9) with the 16-byte wire header.

    word0 = (rcid<<16)|9, word1 = riid, word2 = payload length, word3 =
    size_left, followed by 8-byte-padded payload.  The packaged 0x53fc path
    reads word2 and starts payload at +16; it passes complete=1 and does not
    use word3 for its completion decision.
    """
    header = struct.pack(
        "<IIII",
        ((rcid & 0xFFFF) << 16) | TX_DATA,
        riid & 0xFFFFFFFF,
        len(payload),
        size_left & 0xFFFFFFFF,
    )
    body = header + payload
    return body + b"\0" * (align8(len(body)) - len(body))


def encode_do_cleanup(*, version: int = 0, command: int = 0, seq_num: int = 0,
                      name: bytes = b"apss") -> bytes:
    """Encode struct do_cleanup_msg (48 bytes)."""
    if len(name) > 31:
        raise ValueError("cleanup name is bounded to 31 bytes + NUL")
    return struct.pack("<IIII", version, command, seq_num, len(name)) + name + b"\0" * (32 - len(name))


def encode_cleanup_done(*, version: int = 0, response: int = 1,
                        seq_num: int = 0) -> bytes:
    """Encode struct cleanup_done_msg (12 bytes)."""
    return struct.pack("<III", version, response, seq_num)


class RingReplay:
    """Bounded host replay of the 0x5120 RX-ring behavior.

    The ring is writable only through write_frame(), which is a synthetic
    producer.  poll_once() mirrors xport_rpm_poll's 0x5150 path closely enough
    to test tail advancement and ordering; strict availability checks are
    intentionally conservative where the binary relies on assert/deadloop.
    """

    def __init__(self, state: XportState | None = None) -> None:
        self.state = state or XportState()
        if self.state.rx_ring_size <= 0 or self.state.rx_ring_size % ALIGNMENT:
            raise ValueError("rx ring size must be a positive multiple of 8")
        self.ring = bytearray(self.state.rx_ring_size)

    def _read_u32(self, offset: int) -> int:
        raw = self._read_bytes(offset, 4)
        return struct.unpack("<I", raw)[0]

    def _read_bytes(self, offset: int, count: int) -> bytes:
        size = self.state.rx_ring_size
        if offset < 0:
            raise ReplayStop("RX offset outside ring")
        offset %= size
        out = bytearray()
        for index in range(count):
            out.append(self.ring[(offset + index) % size])
        return bytes(out)

    def write_frame(self, frame: bytes) -> int:
        """Synthetic peer producer: write frame and publish RX write index."""
        if not frame or len(frame) % ALIGNMENT:
            raise ValueError("frame must be nonempty and 8-byte aligned")
        if len(frame) >= self.state.rx_ring_size:
            raise ValueError("frame must be smaller than the ring")
        size = self.state.rx_ring_size
        start = self.state.rx_write_index
        if start >= size or start % ALIGNMENT:
            raise ReplayStop("invalid producer RX write index")
        for index, value in enumerate(frame):
            self.ring[(start + index) % size] = value
        self.state.rx_write_index = (start + len(frame)) % size
        return start

    def _available(self) -> int:
        size = self.state.rx_ring_size
        read = self.state.rx_read_index
        write = self.state.rx_write_index
        if read >= size or write >= size:
            raise ReplayStop("RX index outside ring")
        if read == write:
            return 0
        return (write - read) % size

    def _decode_frame(self, available: int) -> tuple[bytes, PollEvent, int]:
        """Decode one frame using the command layout in the disassembly."""
        start = self.state.rx_read_index
        if available < 8:
            raise ReplayStop("truncated RX header")
        word0 = self._read_u32(start)
        cmd = word0 & 0xFFFF
        rcid = word0 >> 16
        if cmd not in UEFI_SUPPORTED_RX_COMMANDS:
            raise ReplayStop(f"unsupported RX command {cmd} reaches 0x53ec/0x4bd8")

        if cmd == OPEN:
            name_len = self._read_u32(start + 4)
            padded = align8(name_len)
            frame_len = 8 + padded
            if frame_len > available:
                raise ReplayStop("OPEN frame truncated or overwritten")
            if frame_len > self.state.rx_ring_size:
                raise ReplayStop("OPEN frame larger than ring")
            payload = self._read_bytes(start + 8, name_len)
            event = PollEvent(cmd=cmd, rcid=rcid, payload=payload,
                              start=start, end=(start + frame_len) % self.state.rx_ring_size,
                              frame_kind="open")
            return self._read_bytes(start, frame_len), event, frame_len

        if cmd == TX_DATA:
            if available < 16:
                raise ReplayStop("TX_DATA header truncated or overwritten")
            frag_size = self._read_u32(start + 8)
            size_left = self._read_u32(start + 12)
            if frag_size >= self.state.rx_ring_size:
                raise ReplayStop("TX_DATA frag_size reaches 0x54d4 assert")
            frame_len = 16 + align8(frag_size)
            if frame_len > available:
                raise ReplayStop("TX_DATA payload truncated or overwritten")
            payload = self._read_bytes(start + 16, frag_size)
            event = PollEvent(cmd=cmd, rcid=rcid, payload=payload,
                              start=start, end=(start + frame_len) % self.state.rx_ring_size,
                              complete=True, intent_required=False,
                              frame_kind="tx_data")
            # The binary reads word3 but the 0x53fc path does not use it to
            # decide completion; expose it in the event payload contract rather
            # than claiming continuation support.
            if size_left:
                event.frame_kind = "tx_data_with_ignored_size_left"
            return self._read_bytes(start, frame_len), event, frame_len

        # Commands 0,1,3,4,11,15 use one 4-byte parameter word after the header.
        frame_len = 8
        if available < frame_len:
            raise ReplayStop("control frame truncated or overwritten")
        param = self._read_u32(start + 4)
        event = PollEvent(cmd=cmd, rcid=rcid, payload=struct.pack("<I", param),
                          start=start, end=(start + frame_len) % self.state.rx_ring_size,
                          frame_kind=_command_kind(cmd))
        return self._read_bytes(start, frame_len), event, frame_len

    def poll(self, max_frames: int | None = None) -> PollResult:
        """Host model of xport_rpm_poll (0x5150).

        Normal completion always returns 0, whether empty or after draining
        frames.  An unsupported/malformed frame stops the replay instead of
        silently advancing the RX tail.
        """
        events: list[PollEvent] = []
        if self.state.rx_write_index % ALIGNMENT:
            raise ReplayStop("producer write index alignment check at 0x5218 failed")
        if max_frames is not None and max_frames <= 0:
            raise ValueError("max_frames must be positive")
        while True:
            available = self._available()
            if available == 0:
                return PollResult(return_code=0, events=events, no_work=not events)
            if max_frames is not None and len(events) >= max_frames:
                return PollResult(return_code=0, events=events, no_work=False)
            _, event, frame_len = self._decode_frame(available)
            # Tail update at 0x54f4/0x5510 occurs after the callback returns.
            self.state.rx_read_index = (self.state.rx_read_index + frame_len) % self.state.rx_ring_size
            events.append(event)


def bounded_cleanup_wait(state: XportState, ticks: int) -> dict[str, object]:
    """Model the no-timeout 0x4c18 loop with an external bounded test clock.

    It deliberately does not call xport_rpm_poll: the packaged callback does
    not call 0x5150, so pending RX data cannot be consumed by this loop alone.
    """
    if ticks < 0:
        raise ValueError("ticks must be nonnegative")
    for tick in range(ticks):
        if not state.cleanup_wait_continues():
            return {
                "result": "returned_on_nonzero_low_byte",
                "all_indices_zero": state.wait_link_down() == 1,
                "ticks": tick,
                "cleanup_response_parsed": False,
                "poll_called": False,
                "handoff_proven": False,
            }
    return {
        "result": "timeout",
        "all_indices_zero": state.wait_link_down() == 1,
        "ticks": ticks,
        "cleanup_response_parsed": False,
        "poll_called": False,
        "handoff_proven": False,
    }


def classify_cleanup_response(event: PollEvent, *, expected_rcid: int,
                              expected_seq: int = 0,
                              freshness: CleanupFreshness | None = None) -> CleanupVerdict:
    """Conservative discriminator for a hypothetical reviewed producer.

    The actual packaged callback does not call this function.  Even a
    ``matched_cleanup_done`` verdict only proves a matching remote response was
    observed; it never proves that no other AP/TZ/HYP writer exists.
    """
    if event.cmd != UEFI_CLEANUP_DONE_COMMAND:
        return CleanupVerdict("not_data", "cleanup_done is a DATA payload, not a control frame")
    if event.rcid != expected_rcid:
        return CleanupVerdict("wrong_channel", f"rcid {event.rcid} != expected {expected_rcid}")
    response = event.cleanup_response()
    if response is None:
        return CleanupVerdict("malformed", "DATA payload shorter than cleanup_done_msg (12 bytes)")
    if response.version != 0:
        return CleanupVerdict("mismatch", f"version {response.version} != 0", response)
    if response.response != UEFI_CLEANUP_DONE_RESPONSE:
        return CleanupVerdict("mismatch", f"response {response.response} != 1", response)
    if response.seq_num != expected_seq:
        return CleanupVerdict("mismatch", f"seq_num {response.seq_num} != {expected_seq}", response)
    if freshness is None or not freshness.is_fresh():
        # This is the fixed-seq=0 trap: version/response/seq alone can match a
        # stale response from an earlier boot/session/ring occupancy.
        return CleanupVerdict("stale_or_unbound", "fixed seq=0 lacks same-boot/session/cursor freshness", response)
    return CleanupVerdict(
        "matched_cleanup_done",
        "same-boot/session, after-request cursor, version/response/seq matched",
        response,
        global_exclusion_proven=False,
    )


def summarize_actual_uefi_cleanup() -> dict[str, object]:
    """Facts established from the packaged binary and not from a device."""
    return {
        "cleanup_callback_rva": "0x4c18",
        "post_tx_wait_wrapper_rva": "0x3d20",
        "post_tx_callback_rva": "0x5610",
        "post_tx_callback_semantics": "all four TX/RX read/write indices equal zero (wait_link_down-shaped)",
        "xport_rpm_poll_rva": "0x5150",
        "post_tx_loop_calls_xport_poll": False,
        "intentless_capability_result": UEFI_XPORT_SET_VERSION_RESULT,
        "intentless_capability_bits": {"signals": GCAP_SIGNALS, "intentless": GCAP_INTENTLESS},
        "cleanup_done_parsed_by_uefi": False,
        "tx_data_delivered_without_rx_intent": True,
        "predecessor_handoff_proven": False,
        "firmware_global_exclusion_proven": False,
    }
