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

# ---------------------------------------------------------------------------
# R2.16: time-ordered cleanup/reset replay and conservative callback inference

UEFI_CLEANUP_FRAME_BYTES = 64
UEFI_CLEANUP_REQUEST_BYTES = encode_do_cleanup(
    version=0, command=UEFI_CLEANUP_REQUEST_CMD, seq_num=0, name=b"apss")
UBOOT_REFERENCE_CLEANUP_REQUEST_BYTES = encode_do_cleanup(
    version=0, command=UEFI_CLEANUP_REQUEST_CMD, seq_num=1, name=b"apss")

# 0x5610 reads the four indices in this order, short-circuiting on a nonzero.
WAIT_LINK_DOWN_FIELD_ORDER = (
    "tx_write_index",  # tx_desc+4
    "tx_read_index",   # tx_desc+0
    "rx_write_index",  # rx_desc+4
    "rx_read_index",   # rx_desc+0
)
INDEX_FIELDS = WAIT_LINK_DOWN_FIELD_ORDER


@dataclass(frozen=True)
class IndexEvent:
    """A synthetic timestamped change to one of the four ring indices."""

    tick: float
    field: str
    value: int

    def __post_init__(self) -> None:
        if self.field not in INDEX_FIELDS:
            raise ValueError(f"unknown index field: {self.field}")
        if self.value < 0 or self.value > 0xFFFFFFFF:
            raise ValueError("index value outside uint32")


@dataclass
class DynamicCleanupTrace:
    """Synthetic same-boot timeline for the 0x4c18/0x5610/0x5150 boundary.

    The defaults describe a clean, synthetic positive: a UEFI APSS cleanup
    request has been synchronously published (64-byte TX_DATA frame), the four
    indices are zero at the 0x5610 read ticks and remain zero through a short
    stability window until EBS success.  This is still model data: it never
    turns the gate true for a real device.
    """

    boot_id: str = "boot-A"
    ebs_attempt: int = 1
    request_boot_id: str | None = None
    request_ebs_attempt: int | None = None
    wait_boot_id: str | None = None
    wait_ebs_attempt: int | None = None
    fifo_base: int = 0x778000
    fifo_size: int = 0x7000
    request_fifo_base: int | None = None
    wait_fifo_base: int | None = None
    image_sha256: str = "7937a8bba87276ff7a14ef2faa4f0ac9486552c708ac4639ff54e1cffe8c24ba"
    callback_rva: int = 0x4C18
    wait_callback_rva: int = 0x5610
    open_status: int = 0
    tx_published: bool = True
    tx_write_before: int = 0
    tx_read_at_publish: int = 0
    tx_write_after: int = UEFI_CLEANUP_FRAME_BYTES
    tx_ring_size: int = 0x6F8
    request_bytes: bytes = field(default_factory=lambda: UEFI_CLEANUP_REQUEST_BYTES)
    wait_started: bool = True
    wait_finished: bool = True
    wait_exit_low_byte: int | None = 1
    ebs_success: bool = True
    read_ticks: tuple[float, float, float, float] = (10.0, 11.0, 12.0, 13.0)
    stability_until_tick: float = 20.0
    events: list[IndexEvent] = field(default_factory=list)


def _value_at(events: list[IndexEvent], field_name: str, tick: float) -> int:
    value = 0
    best_tick: float | None = None
    for event in events:
        if event.field != field_name or event.tick > tick:
            continue
        if best_tick is None or event.tick >= best_tick:
            best_tick = event.tick
            value = event.value
    return value


def _state_at(events: list[IndexEvent], tick: float) -> dict[str, int]:
    return {name: _value_at(events, name, tick) for name in INDEX_FIELDS}


def _scan_all_zero(trace: DynamicCleanupTrace) -> tuple[bool, list[int]]:
    if len(trace.read_ticks) != len(WAIT_LINK_DOWN_FIELD_ORDER):
        raise ValueError("exactly four scan read ticks are required")
    values = [
        _value_at(trace.events, field_name, tick)
        for field_name, tick in zip(WAIT_LINK_DOWN_FIELD_ORDER, trace.read_ticks)
    ]
    return all(value == 0 for value in values), values


def _stable_all_zero_through_ebs(trace: DynamicCleanupTrace) -> bool:
    if len(trace.read_ticks) != 4:
        return False
    start = min(trace.read_ticks)
    end = trace.stability_until_tick
    if end < max(trace.read_ticks):
        return False
    checkpoints = set(float(t) for t in trace.read_ticks)
    checkpoints.add(float(end))
    for event in trace.events:
        if start <= event.tick <= end:
            checkpoints.add(float(event.tick))
    # Sampling at every change point plus the endpoints catches a transient
    # nonzero value even if the four individual scan reads happened to see 0.
    return all(all(v == 0 for v in _state_at(trace.events, tick).values())
               for tick in sorted(checkpoints))


def _matches_optional(observed: str | int | None, expected: str | int) -> bool:
    return observed is None or observed == expected


def replay_dynamic_cleanup(trace: DynamicCleanupTrace | None, *,
                           expected_image_sha256: str | None = None,
                           expected_fifo_base: int = 0x778000,
                           expected_fifo_size: int = 0x7000) -> dict[str, object]:
    """Replay a synthetic same-boot cleanup timeline with strict stop rules.

    A positive result is intentionally named ``consistent_with_stable_reset``,
    not ``handoff_proven``.  It means the supplied synthetic record contains
    the complete path and stable all-zero evidence; it does not establish that
    a real device produced such a record or that no other writer exists.
    """
    base: dict[str, object] = {
        "model_only": True,
        "predecessor_handoff_proven": False,
        "global_exclusion_proven": False,
        "reset_wait_consumed_rx": False,
        "actual_callback_return_alone_is_sufficient": False,
        "requires_same_boot_image_identity": True,
    }

    def reject(status: str, reason: str, **extra: object) -> dict[str, object]:
        out = dict(base)
        out.update({"result": status, "reason": reason})
        out.update(extra)
        return out

    if trace is None:
        return reject("missing_record", "no same-boot callback/wait record")
    if trace.fifo_base != expected_fifo_base or trace.fifo_size != expected_fifo_size:
        return reject("wrong_fifo", "record FIFO does not match the PVT1 RPM FIFO")
    if not _matches_optional(trace.request_fifo_base, trace.fifo_base):
        return reject("wrong_fifo", "request FIFO identity differs")
    if not _matches_optional(trace.wait_fifo_base, trace.fifo_base):
        return reject("wrong_fifo", "wait FIFO identity differs")
    if expected_image_sha256 is not None and trace.image_sha256 != expected_image_sha256:
        return reject("wrong_image_or_boot", "image identity mismatch")
    if trace.callback_rva != 0x4C18 or trace.wait_callback_rva != 0x5610:
        return reject("wrong_callback", "callback or wait callback RVA mismatch")
    if not _matches_optional(trace.request_boot_id, trace.boot_id) or not _matches_optional(trace.wait_boot_id, trace.boot_id):
        return reject("cross_boot_or_retry", "boot identity mismatch")
    if (not _matches_optional(trace.request_ebs_attempt, trace.ebs_attempt) or
            not _matches_optional(trace.wait_ebs_attempt, trace.ebs_attempt)):
        return reject("cross_boot_or_retry", "EBS attempt mismatch")
    if trace.open_status != 0:
        return reject("early_open_failure", "0x4c18 returned before cleanup TX after glink_open failure")
    if not trace.tx_published or trace.tx_write_after == trace.tx_write_before:
        return reject("unpublished_request", "no synchronous TX write-index publication recorded")
    if trace.tx_ring_size <= 0 or trace.tx_ring_size % 8:
        return reject("invalid_ring", "TX ring size is invalid")
    if not (0 <= trace.tx_write_before < trace.tx_ring_size and
            0 <= trace.tx_read_at_publish < trace.tx_ring_size):
        return reject("invalid_ring", "TX descriptor indices are outside the ring")
    delta = trace.tx_read_at_publish - trace.tx_write_before
    free_bytes = delta if delta > 0 else trace.tx_ring_size + delta
    if free_bytes < UEFI_CLEANUP_FRAME_BYTES + 8:
        return reject("tx_publish_mismatch", "xport free-space guard requires 64-byte frame plus 8 bytes")
    expected_after = (trace.tx_write_before + UEFI_CLEANUP_FRAME_BYTES) % trace.tx_ring_size
    if trace.tx_write_after != expected_after:
        return reject("tx_publish_mismatch", "TX write index does not reflect a published 64-byte cleanup frame")
    if trace.request_bytes != UEFI_CLEANUP_REQUEST_BYTES:
        if trace.request_bytes == UBOOT_REFERENCE_CLEANUP_REQUEST_BYTES:
            return reject("request_mismatch", "reference U-Boot seq=1 bytes differ from the packaged UEFI seq=0 request")
        return reject("request_mismatch", "request bytes are not the packaged UEFI do_cleanup_msg")
    if not trace.wait_started:
        return reject("wait_skipped", "0x4c18 did not enter the post-TX 0x3d20 wait")
    if len(trace.read_ticks) != 4:
        return reject("missing_wait_observation", "no four-index 0x5610 scan was recorded")
    if not trace.wait_finished:
        scan_ok, scan_values = _scan_all_zero(trace)
        return reject("timeout", "bounded host replay reached timeout without all-zero scan",
                      scan_values=scan_values, scan_all_zero=scan_ok)
    if trace.wait_exit_low_byte is None:
        return reject("missing_wait_observation", "0x3d20 return low byte was not recorded")
    if (trace.wait_exit_low_byte & 0xFF) == 0:
        return reject("inconsistent_wait_record", "0x3d20 would continue, not return, on low byte 0")
    if trace.wait_callback_rva == 0x5610 and (trace.wait_exit_low_byte & 0xFF) != 1:
        return reject("inconsistent_wait_record", "0x5610 only returns 0 or 1; normal return must have low byte 1")

    scan_ok, scan_values = _scan_all_zero(trace)
    if not scan_ok:
        return reject("wait_not_quiescent", "0x5610 scan values were not all zero",
                      scan_values=scan_values, scan_all_zero=False)
    stable_zero = _stable_all_zero_through_ebs(trace)
    if not stable_zero:
        return reject("transient_or_mixed_zero",
                      "one four-read scan was all zero, but indices were not stable zero through EBS",
                      scan_values=scan_values, scan_all_zero=True, stable_zero=False)
    if not trace.ebs_success:
        return reject("ebs_not_success", "EBS did not succeed after cleanup callback",
                      scan_values=scan_values, scan_all_zero=True, stable_zero=True)

    out = dict(base)
    out.update({
        "result": "consistent_with_stable_reset",
        "reason": "same-boot image/RVA record has a published UEFI cleanup request, 0x5610 read all four indices zero, and indices stayed zero through EBS success",
        "scan_values": scan_values,
        "scan_all_zero": True,
        "stable_zero": True,
        "tx_frame_bytes": UEFI_CLEANUP_FRAME_BYTES,
        "tx_wrapped": trace.tx_write_after < trace.tx_write_before,
        "wait_observed_single_scan_zero": True,
        "wait_observed_stable_zero": True,
        "inference_limit": "consistent with APSS link reset only; not proof of real-device execution or global AP FIFO exclusion",
    })
    return out


def infer_callback_return(*, image_identity_verified: bool,
                          callback_rva: int = 0x4C18,
                          open_status: int = 0,
                          wait_path_entered: bool = False,
                          wait_callback_rva: int = 0x5610,
                          wait_exit_low_byte: int | None = None) -> dict[str, object]:
    """What can be inferred from a normal 0x4c18 return, with no branch log.

    A void EBS callback return alone is compatible with the early
    ``glink_open`` failure branch.  Even when a reviewed record proves the
    post-TX wait ran and the exact 0x5610 callback returned 1, it proves only a
    single four-read scan, not a stable queue or global exclusion.
    """
    base = {
        "image_identity_verified": image_identity_verified,
        "predecessor_handoff_proven": False,
        "global_exclusion_proven": False,
        "implies_stable_zero": False,
    }
    if not image_identity_verified:
        return {**base, "result": "unknown", "reason": "image identity not verified"}
    if callback_rva != 0x4C18:
        return {**base, "result": "wrong_callback", "reason": "callback RVA is not 0x4c18"}
    if open_status != 0:
        return {**base, "result": "returned_before_cleanup_tx", "reason": "glink_open failure skips TX and wait"}
    if not wait_path_entered:
        return {**base, "result": "unknown", "reason": "callback normal return does not prove wait_path was entered"}
    if wait_callback_rva != 0x5610:
        return {**base, "result": "unknown", "reason": "wait callback identity is not 0x5610"}
    if wait_exit_low_byte is None:
        return {**base, "result": "unknown", "reason": "0x3d20 exit low byte not recorded"}
    low = wait_exit_low_byte & 0xFF
    if low == 0:
        return {**base, "result": "not_returned", "reason": "0x3d20 continues on a zero low byte"}
    if low != 1:
        return {**base, "result": "inconsistent", "reason": "0x5610 cannot return a nonzero low byte other than 1"}
    return {
        **base,
        "result": "single_scan_all_zero_implied",
        "reason": "exact 0x5610 returned 1 once; only that sequential four-read scan saw zero",
        "implies_single_scan_all_zero": True,
        "implies_stable_zero": False,
        "note": "does not prove TX was published, a stable window, or absence of another writer",
    }
