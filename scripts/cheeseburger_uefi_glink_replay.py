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
        "apss_self_cleanup_reply_expected": False,
        "other_target_reply_branch": "0x381a..0x3830 -> send 0x3864",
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
REMOTE_RESET_SOURCES = frozenset({"captured-remote-reset", "synthetic-remote-reset"})
LOCAL_RESET_SOURCES = frozenset({
    "local-reset", "captured-local-reset", "synthetic-local-reset",
})


def _source_kind(source: str) -> str:
    if source in REMOTE_RESET_SOURCES:
        return "remote"
    if source in LOCAL_RESET_SOURCES:
        return "local"
    return "unknown"


@dataclass(frozen=True)
class IndexRead:
    """One explicit 0x5610 read, with provenance and same-boot identity."""

    tick: float
    field: str
    value: int
    source: str
    boot_id: str
    ebs_attempt: int
    fifo_base: int
    fifo_size: int

    def __post_init__(self) -> None:
        if self.field not in INDEX_FIELDS:
            raise ValueError(f"unknown index field: {self.field}")
        if self.value < 0 or self.value > 0xFFFFFFFF:
            raise ValueError("index value outside uint32")


@dataclass(frozen=True)
class IndexBaseline:
    tick: float
    tx_read_index: int
    tx_write_index: int
    rx_read_index: int
    rx_write_index: int
    source: str
    boot_id: str
    ebs_attempt: int
    fifo_base: int
    fifo_size: int

    def values(self) -> dict[str, int]:
        return {
            "tx_read_index": self.tx_read_index,
            "tx_write_index": self.tx_write_index,
            "rx_read_index": self.rx_read_index,
            "rx_write_index": self.rx_write_index,
        }


@dataclass(frozen=True)
class TxPublishRecord:
    tick_before: float
    tick_after: float
    tx_write_before: int
    tx_write_after: int
    tx_read_at_publish: int
    tx_ring_size: int
    frame_bytes: int
    source: str
    boot_id: str
    ebs_attempt: int
    fifo_base: int
    fifo_size: int


@dataclass(frozen=True)
class IndexSnapshot:
    tick: float
    tx_read_index: int
    tx_write_index: int
    rx_read_index: int
    rx_write_index: int
    source: str
    boot_id: str
    ebs_attempt: int
    fifo_base: int
    fifo_size: int

    def values(self) -> dict[str, int]:
        return {
            "tx_read_index": self.tx_read_index,
            "tx_write_index": self.tx_write_index,
            "rx_read_index": self.rx_read_index,
            "rx_write_index": self.rx_write_index,
        }


@dataclass(frozen=True)
class StabilityEvidence:
    """Explicit post-scan coverage record.

    ``coverage_mode='continuous'`` means the source asserts a continuous
    observation interval from ``start_tick`` through ``end_tick``.  A sparse
    sample list (``coverage_mode='sparse'``) is intentionally never sufficient.
    """

    coverage_mode: str
    start_tick: float
    end_tick: float
    source: str
    boot_id: str
    ebs_attempt: int
    fifo_base: int
    fifo_size: int
    snapshots: tuple[IndexSnapshot, ...] = ()


@dataclass(frozen=True)
class IndexWriteRecord:
    """Explicit write to one of the four indices after the zero scan.

    The R2.12 APSS self-cleanup branch clears the RPM-side target indices and
    deliberately sends no CLEANUP_DONE reply.  A later write after the local
    scan observed zero means the stability claim is no longer valid.
    """

    tick: float
    field: str
    value: int
    source: str
    boot_id: str
    ebs_attempt: int
    fifo_base: int
    fifo_size: int

    def __post_init__(self) -> None:
        if self.field not in INDEX_FIELDS:
            raise ValueError(f"unknown index field: {self.field}")
        if self.value < 0 or self.value > 0xFFFFFFFF:
            raise ValueError("index write value outside uint32")


@dataclass
class DynamicCleanupTrace:
    """Explicit same-boot record used by the host-only R2.17 replay.

    No baseline, publish, scan, stability, identity, or source field is
    synthesized from absence.  Constructing an empty ``DynamicCleanupTrace()``
    is therefore a negative test, not an implicit all-zero positive.
    """

    boot_id: str = ""
    ebs_attempt: int | None = None
    fifo_base: int | None = None
    fifo_size: int | None = None
    image_sha256: str = ""
    callback_rva: int = 0x4C18
    wait_callback_rva: int = 0x5610
    open_status: int | None = None
    request_bytes: bytes = b""
    baseline: IndexBaseline | None = None
    publish: TxPublishRecord | None = None
    scan_reads: tuple[IndexRead, ...] = ()
    stability: StabilityEvidence | None = None
    wait_started: bool = False
    wait_finished: bool = False
    wait_exit_low_byte: int | None = None
    ebs_success: bool = False
    ebs_end_tick: float | None = None
    # R2.34: the packaged RPM branch only clears an APSS self-cleanup when
    # the configured glink_ssr target was registered.  Keep those facts
    # explicit rather than inferring them from a zero scan.
    selected_channel: str = ""
    registered_target: bool | None = None
    reset_writer: str = "unknown"
    post_zero_writes: tuple[IndexWriteRecord, ...] = ()


def _identity_status(boot_id: str, ebs_attempt: int | None,
                     fifo_base: int | None, fifo_size: int | None,
                     trace: DynamicCleanupTrace) -> str:
    if not boot_id or ebs_attempt is None or fifo_base is None or fifo_size is None:
        return "missing"
    if boot_id != trace.boot_id or ebs_attempt != trace.ebs_attempt:
        return "boot_or_attempt"
    if fifo_base != trace.fifo_base or fifo_size != trace.fifo_size:
        return "fifo"
    return "ok"


def _all_sources(trace: DynamicCleanupTrace) -> list[str]:
    sources: list[str] = []
    if trace.baseline is not None:
        sources.append(trace.baseline.source)
    if trace.publish is not None:
        sources.append(trace.publish.source)
    sources.extend(read.source for read in trace.scan_reads)
    if trace.stability is not None:
        sources.append(trace.stability.source)
        sources.extend(snapshot.source for snapshot in trace.stability.snapshots)
    sources.extend(write.source for write in trace.post_zero_writes)
    return sources


def _tick_value_conflict(trace: DynamicCleanupTrace) -> str | None:
    seen: dict[tuple[float, str], int] = {}

    def add(tick: float, field: str, value: int) -> str | None:
        key = (float(tick), field)
        previous = seen.get(key)
        if previous is not None and previous != value:
            return f"{field} at tick {tick}: {previous} != {value}"
        seen[key] = value
        return None

    if trace.baseline is not None:
        for field, value in trace.baseline.values().items():
            conflict = add(trace.baseline.tick, field, value)
            if conflict:
                return conflict
    if trace.publish is not None:
        for tick, field, value in (
            (trace.publish.tick_before, "tx_write_index", trace.publish.tx_write_before),
            (trace.publish.tick_before, "tx_read_index", trace.publish.tx_read_at_publish),
            (trace.publish.tick_after, "tx_write_index", trace.publish.tx_write_after),
        ):
            conflict = add(tick, field, value)
            if conflict:
                return conflict
    for read in trace.scan_reads:
        conflict = add(read.tick, read.field, read.value)
        if conflict:
            return conflict
    if trace.stability is not None:
        for snapshot in trace.stability.snapshots:
            for field, value in snapshot.values().items():
                conflict = add(snapshot.tick, field, value)
                if conflict:
                    return conflict
    return None


def replay_dynamic_cleanup(trace: DynamicCleanupTrace | None, *,
                           expected_image_sha256: str | None = None,
                           expected_fifo_base: int = 0x778000,
                           expected_fifo_size: int = 0x7000) -> dict[str, object]:
    """Replay an explicit same-boot cleanup timeline with strict stop rules.

    The positive result is only ``consistent_with_apss_link_reset_model``.  It
    requires the R2.34 RPM APSS self-cleanup branch facts (registered
    glink_ssr target and explicit RPM 0x46ce reset-writer identity) in addition
    to the older same-boot publication/scan/stability model.  It never accepts
    local-only reset evidence and never enables either production gate.
    """
    base: dict[str, object] = {
        "model_only": True,
        "predecessor_handoff_proven": False,
        "global_exclusion_proven": False,
        "reset_wait_consumed_rx": False,
        "actual_callback_return_alone_is_sufficient": False,
        "requires_same_boot_image_identity": True,
        "npa_drain_proven": False,
        "production_allowed": False,
    }

    def reject(status: str, reason: str, **extra: object) -> dict[str, object]:
        out = dict(base)
        out.update({"result": status, "reason": reason})
        out.update(extra)
        return out

    if trace is None:
        return reject("missing_record", "no same-boot callback/wait record")
    if (not trace.boot_id or trace.ebs_attempt is None or
            trace.fifo_base is None or trace.fifo_size is None or
            not trace.image_sha256 or trace.open_status is None or
            not trace.request_bytes):
        return reject("missing_record_fields", "top-level identity/open/request fields are missing")
    if trace.fifo_base != expected_fifo_base or trace.fifo_size != expected_fifo_size:
        return reject("wrong_fifo", "record FIFO does not match the PVT1 RPM FIFO")
    if not trace.selected_channel:
        return reject("missing_channel_identity", "the selected SSR channel was not recorded")
    if trace.selected_channel != "glink_ssr":
        return reject("wrong_channel", "APSS self-cleanup must use the glink_ssr channel")
    if trace.registered_target is None:
        return reject("missing_registration_evidence", "whether the configured target was registered is unknown")
    if not trace.registered_target:
        return reject("target_not_registered", "RPM 0x363c cannot reach 0x46ce without a registered target object")
    if expected_image_sha256 is not None and trace.image_sha256 != expected_image_sha256:
        return reject("wrong_image_or_boot", "image identity mismatch")
    if trace.callback_rva != 0x4C18 or trace.wait_callback_rva != 0x5610:
        return reject("wrong_callback", "callback or wait callback RVA mismatch")
    if trace.open_status != 0:
        return reject("early_open_failure", "0x4c18 returned before cleanup TX after glink_open failure")
    if trace.baseline is None:
        return reject("missing_baseline", "no explicit four-index baseline was recorded")
    if trace.publish is None:
        return reject("missing_publish_record", "no explicit TX publish record was recorded")
    if len(trace.scan_reads) != 4:
        return reject("missing_scan_record", "explicit four-read 0x5610 scan record is incomplete")
    if trace.stability is None:
        return reject("missing_stability_coverage", "no explicit post-scan stability record")
    if trace.ebs_end_tick is None:
        return reject("missing_ebs_boundary", "EBS success time is missing")

    sources = _all_sources(trace)
    if not sources:
        return reject("unknown_observation_source", "no observation provenance")
    if any(_source_kind(source) == "local" for source in sources):
        return reject("local_reset_only", "at least one observation is local-reset provenance, not remote reset")
    if any(_source_kind(source) != "remote" for source in sources):
        return reject("unknown_observation_source", "observation provenance is missing or unknown")
    if len(set(sources)) != 1:
        return reject("mixed_observation_source", "all observations must share one provenance class")
    if not trace.reset_writer or trace.reset_writer == "unknown":
        return reject("missing_writer_identity", "the four-index clear has no attributable writer")
    if trace.reset_writer != "rpm-cleanup-handler-0x46ce":
        return reject("wrong_writer_identity", "the observed clear is not the RPM cleanup handler used by the packaged APSS branch")

    identity_records = [
        ("baseline", trace.baseline.boot_id, trace.baseline.ebs_attempt,
         trace.baseline.fifo_base, trace.baseline.fifo_size),
        ("publish", trace.publish.boot_id, trace.publish.ebs_attempt,
         trace.publish.fifo_base, trace.publish.fifo_size),
        ("stability", trace.stability.boot_id, trace.stability.ebs_attempt,
         trace.stability.fifo_base, trace.stability.fifo_size),
    ]
    identity_records.extend(
        ("scan", read.boot_id, read.ebs_attempt, read.fifo_base, read.fifo_size)
        for read in trace.scan_reads
    )
    identity_records.extend(
        ("stability", snapshot.boot_id, snapshot.ebs_attempt,
         snapshot.fifo_base, snapshot.fifo_size)
        for snapshot in trace.stability.snapshots
    )
    identity_records.extend(
        ("post-zero-write", write.boot_id, write.ebs_attempt,
         write.fifo_base, write.fifo_size)
        for write in trace.post_zero_writes
    )
    for _name, boot_id, attempt, fifo_base, fifo_size in identity_records:
        status = _identity_status(boot_id, attempt, fifo_base, fifo_size, trace)
        if status == "missing":
            return reject("missing_record_fields", "an observation is missing boot/attempt/FIFO identity")
        if status == "boot_or_attempt":
            return reject("cross_boot_or_retry", "observation boot or EBS attempt differs")
        if status == "fifo":
            return reject("wrong_fifo", "observation FIFO identity differs")

    conflict = _tick_value_conflict(trace)
    if conflict:
        return reject("same_tick_conflict", conflict)

    baseline_values = trace.baseline.values()
    if all(value == 0 for value in baseline_values.values()):
        return reject("initial_all_zero_no_activity", "baseline is all zero; no active-link context was observed")

    if trace.request_bytes != UEFI_CLEANUP_REQUEST_BYTES:
        if trace.request_bytes == UBOOT_REFERENCE_CLEANUP_REQUEST_BYTES:
            return reject("request_mismatch", "reference U-Boot seq=1 bytes differ from the packaged UEFI seq=0 request")
        return reject("request_mismatch", "request bytes are not the packaged UEFI do_cleanup_msg")

    publish = trace.publish
    if not (trace.baseline.tick <= publish.tick_before < publish.tick_after):
        return reject("publish_not_ordered", "publish event is not ordered after baseline")
    if publish.frame_bytes != UEFI_CLEANUP_FRAME_BYTES or publish.tx_ring_size <= 0 or publish.tx_ring_size % 8:
        return reject("tx_publish_mismatch", "publish frame/ring size is invalid")
    if publish.tx_write_before != baseline_values["tx_write_index"]:
        return reject("tx_publish_mismatch", "publish before-value does not match the baseline TX write index")
    if not (0 <= publish.tx_write_before < publish.tx_ring_size and
            0 <= publish.tx_read_at_publish < publish.tx_ring_size):
        return reject("invalid_ring", "publish indices are outside the TX ring")
    delta = publish.tx_read_at_publish - publish.tx_write_before
    free_bytes = delta if delta > 0 else publish.tx_ring_size + delta
    if free_bytes < publish.frame_bytes + 8:
        return reject("tx_publish_mismatch", "xport free-space guard requires 64-byte frame plus 8 bytes")
    expected_after = (publish.tx_write_before + publish.frame_bytes) % publish.tx_ring_size
    if publish.tx_write_after != expected_after:
        return reject("tx_publish_mismatch", "TX write after-value does not reflect the published frame")

    if not trace.wait_started:
        return reject("wait_skipped", "0x4c18 did not enter the post-TX 0x3d20 wait")
    if [read.field for read in trace.scan_reads] != list(WAIT_LINK_DOWN_FIELD_ORDER):
        return reject("scan_field_order_invalid", "0x5610 must read TX write, TX read, RX write, RX read")
    if any(trace.scan_reads[index].tick >= trace.scan_reads[index + 1].tick for index in range(3)):
        return reject("scan_not_ordered", "the four 0x5610 read timestamps must be strictly increasing")
    if trace.scan_reads[0].tick < publish.tick_after:
        return reject("scan_not_ordered", "wait scan begins before the TX publish record")
    if not trace.wait_finished:
        return reject("timeout", "bounded host replay reached timeout without a completed wait")
    if trace.wait_exit_low_byte is None:
        return reject("missing_wait_result", "0x3d20 exit low byte was not recorded")
    if (trace.wait_exit_low_byte & 0xFF) == 0:
        return reject("inconsistent_wait_record", "0x3d20 would continue, not return, on low byte 0")
    if (trace.wait_exit_low_byte & 0xFF) != 1:
        return reject("inconsistent_wait_record", "exact 0x5610 returns only 0 or 1")

    scan_values = [read.value for read in trace.scan_reads]
    if any(value != 0 for value in scan_values):
        return reject("wait_not_quiescent", "0x5610 scan values were not all zero",
                      scan_values=scan_values, scan_all_zero=False)

    stability = trace.stability
    if stability.coverage_mode != "continuous":
        return reject("sparse_stability_evidence" if stability.coverage_mode == "sparse"
                      else "missing_stability_coverage",
                      "stability record is not an explicit continuous coverage interval")
    if not (stability.start_tick <= trace.scan_reads[0].tick and
            stability.end_tick >= trace.ebs_end_tick and
            stability.end_tick >= trace.scan_reads[-1].tick):
        return reject("stability_not_through_ebs", "stability coverage does not span the scan and EBS boundary")
    if not stability.snapshots:
        return reject("missing_stability_coverage", "continuous stability record has no endpoint snapshots")
    if min(snapshot.tick for snapshot in stability.snapshots) != stability.start_tick or             max(snapshot.tick for snapshot in stability.snapshots) != stability.end_tick:
        return reject("missing_stability_coverage", "continuous coverage lacks snapshots at both endpoints")
    for snapshot in stability.snapshots:
        if any(value != 0 for value in snapshot.values().values()):
            return reject("transient_or_mixed_zero", "stability snapshot is not all zero",
                          scan_values=scan_values, scan_all_zero=True, stable_zero=False)

    if trace.post_zero_writes:
        return reject("post_zero_write", "an index write occurred after the zero scan",
                      scan_values=scan_values, scan_all_zero=True, stable_zero=False)
    if not trace.ebs_success:
        return reject("ebs_not_success", "EBS did not succeed after cleanup callback",
                      scan_values=scan_values, scan_all_zero=True, stable_zero=True)

    out = dict(base)
    out.update({
        "result": "consistent_with_apss_link_reset_model",
        "reason": "registered glink_ssr target, exact APSS self-cleanup request, matching TX publication, ordered all-zero 0x5610 scan, explicit RPM 0x46ce writer identity, and continuous zero coverage through EBS success",
        "scan_values": scan_values,
        "scan_all_zero": True,
        "stable_zero": True,
        "tx_frame_bytes": publish.frame_bytes,
        "tx_wrapped": publish.tx_write_after < publish.tx_write_before,
        "wait_observed_single_scan_zero": True,
        "wait_observed_stable_zero": True,
        "reset_source": trace.baseline.source,
        "reset_origin": "rpm-cleanup-handler-0x46ce",
        "reset_writer_identity": trace.reset_writer,
        "selected_channel": trace.selected_channel,
        "registered_target": trace.registered_target,
        "self_target_reply_expected": False,
        "cleanup_done_required": False,
        "npa_drain_proven": False,
        "production_allowed": False,
        "inference_limit": "model-only: a link-reset-shaped record is not proof of real-device execution, NPA drain, predecessor handoff, or global AP FIFO exclusion",
    })
    return out


def infer_callback_return(*, image_identity_verified: bool,
                          callback_rva: int = 0x4C18,
                          open_status: int = 0,
                          wait_path_entered: bool = False,
                          wait_callback_rva: int = 0x5610,
                          wait_exit_low_byte: int | None = None) -> dict[str, object]:
    """What can be inferred from a normal 0x4c18 return, with no branch log."""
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
