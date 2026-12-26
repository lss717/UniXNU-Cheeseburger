# SPDX-License-Identifier: MIT
"""Pure host-side A5xx PM4/ring/IOVA/fence contract for offline tests.

No function in this module opens a device, maps memory, submits to a GPU,
loads firmware, or votes a power rail.  The encoders are deterministic and the
decoder checks packet headers independently of the encoder helpers.

Pinned layout references:

* Mesa 25.0.7 commit 742a20f48c59e8649533c84c4d49dd95b403f5da:
  ``src/freedreno/common/freedreno_pm4.h`` and
  ``src/freedreno/registers/adreno/adreno_pm4.xml``.
* LineageOS android_kernel_oneplus_msm8998 commit
  9932c9e387c8e9a82f3ce57b2104216c3ae958bb:
  ``adreno_pm4types.h`` and ``adreno_ringbuffer.c``.

The kernel allocator deliberately leaves pointer equality as the empty state
and never writes the final ring dword.  Those are separate invariants and are
modeled separately below.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

U32_MASK = 0xFFFF_FFFF
U64_MASK = 0xFFFF_FFFF_FFFF_FFFF
PAGE_SIZE = 4096

CP_TYPE4_PKT = 0x4000_0000
CP_TYPE7_PKT = 0x7000_0000
CP_NOP = 0x10
CP_WAIT_FOR_IDLE = 0x26
CP_MEM_WRITE = 0x3D
CP_EVENT_WRITE = 0x46
CACHE_FLUSH_TS = 4
EVENT_WRITE_TIMESTAMP = 1 << 30
EVENT_WRITE_IRQ = 1 << 31

PROVENANCE = {
    "mesa_commit": "742a20f48c59e8649533c84c4d49dd95b403f5da",
    "mesa_freedreno_pm4_h_sha256": "74f9a3fda2ea27a21535ae310d911df3d30fb06f336eda70a9408be5309d996c",
    "mesa_adreno_pm4_xml_sha256": "38910be0ba35799374c66b16a5538b407bd0032406934609c8d8a5fe48af7218",
    "lineage_commit": "9932c9e387c8e9a82f3ce57b2104216c3ae958bb",
    "lineage_adreno_ringbuffer_c_blob": "f478a34d1129425835e16dbd0391c31d214f085d",
    "lineage_adreno_pm4types_h_blob": "ec2c29b929c16838e2ce2af021dd9b2f798cbb8c",
}


class HostModelError(ValueError):
    """A protocol, ring, IOVA, or completion contract violation."""


class RingFull(HostModelError):
    """The ring cannot fit the requested packet atomically."""


class IovaError(HostModelError):
    """An IOVA allocation or access violates the fixed window contract."""


def u32(value: int) -> int:
    if not isinstance(value, int) or not 0 <= value <= U32_MASK:
        raise HostModelError(f"not a 32-bit unsigned value: {value!r}")
    return value


def odd_parity_bit(value: int) -> int:
    """Return 1 when adding this parity bit makes the population odd."""
    return 0 if (value & U32_MASK).bit_count() & 1 else 1


def pkt4_header(regindx: int, count: int) -> int:
    """Encode a type-4 register packet header (count excludes the header)."""
    if not 1 <= count < 0x7F:
        raise HostModelError(f"type-4 payload count out of range: {count}")
    if not 1 <= regindx <= 0x3FFFF:
        raise HostModelError(f"type-4 register index out of range: {regindx:#x}")
    return (CP_TYPE4_PKT | count | (odd_parity_bit(count) << 7) |
            ((regindx & 0x3FFFF) << 8) | (odd_parity_bit(regindx) << 27))


def pkt7_header(opcode: int, count: int) -> int:
    """Encode a type-7 opcode packet header (count excludes the header)."""
    if not 0 <= opcode <= 0x7F:
        raise HostModelError(f"type-7 opcode out of range: {opcode:#x}")
    if not 0 <= count <= 0x3FFF:
        raise HostModelError(f"type-7 payload count out of range: {count}")
    return (CP_TYPE7_PKT | count | (odd_parity_bit(count) << 15) |
            ((opcode & 0x7F) << 16) | (odd_parity_bit(opcode) << 23))


def iova_parts(iova: int) -> tuple[int, int]:
    if not 0 <= iova <= U64_MASK:
        raise IovaError(f"IOVA outside 64-bit space: {iova:#x}")
    return iova & U32_MASK, (iova >> 32) & U32_MASK


def checked_add_u64(base: int, size: int) -> int:
    if not 0 <= base <= U64_MASK or not 0 <= size <= U64_MASK:
        raise IovaError("IOVA base or size outside unsigned 64-bit range")
    end = base + size
    if end > U64_MASK + 1:
        raise IovaError("IOVA range overflows 64-bit address space")
    return end


class Pm4Encoder:
    """Append-only deterministic PM4 encoder."""

    def __init__(self) -> None:
        self.words: list[int] = []

    def pkt4(self, regindx: int, payload: Sequence[int]) -> None:
        values = [u32(value) for value in payload]
        self.words.append(pkt4_header(regindx, len(values)))
        self.words.extend(values)

    def pkt7(self, opcode: int, payload: Sequence[int] = ()) -> None:
        values = [u32(value) for value in payload]
        self.words.append(pkt7_header(opcode, len(values)))
        self.words.extend(values)

    def nop(self) -> None:
        self.pkt7(CP_NOP, ())

    def wait_for_idle(self) -> None:
        self.pkt7(CP_WAIT_FOR_IDLE, ())

    def event_write(self, iova: int, value: int, *, event: int = CACHE_FLUSH_TS,
                    irq: bool = False, timestamp: bool = False) -> None:
        if not 0 <= event <= 0xFF:
            raise HostModelError(f"event id out of range: {event:#x}")
        flags = event
        if irq:
            flags |= EVENT_WRITE_IRQ
        if timestamp:
            flags |= EVENT_WRITE_TIMESTAMP
        lo, hi = iova_parts(iova)
        self.pkt7(CP_EVENT_WRITE, [flags, lo, hi, u32(value)])

    def mem_write(self, iova: int, values: Sequence[int]) -> None:
        lo, hi = iova_parts(iova)
        payload = [lo, hi, *[u32(value) for value in values]]
        if len(payload) > 0x3FFF:
            raise HostModelError("CP_MEM_WRITE payload exceeds PM4 type-7 count")
        self.pkt7(CP_MEM_WRITE, payload)


@dataclass(frozen=True)
class DecodedPacket:
    offset: int
    header: int
    packet_type: int
    count: int
    identifier: int
    payload: tuple[int, ...]
    total_dwords: int
    skipped_dwords: int = 0


def _decode_header_checked(header: int) -> tuple[int, int, int, int]:
    """Independently parse and verify one PM4 header.

    Returns ``(packet_type, count, identifier, total_dwords)``.  This does not
    call the encoder or its parity helper.
    """
    u32(header)
    packet_type = (header >> 28) & 0xF

    def parity_ok(value: int, bit: int) -> bool:
        expected = 0 if (value & U32_MASK).bit_count() & 1 else 1
        return ((header >> bit) & 1) == expected

    if packet_type == 4:
        count = header & 0x7F
        regindx = (header >> 8) & 0x3FFFF
        if not 1 <= count <= 126:
            raise HostModelError(f"decoded type-4 count is invalid: {count}")
        if regindx == 0:
            raise HostModelError("decoded type-4 register index is zero")
        if not parity_ok(count, 7) or not parity_ok(regindx, 27):
            raise HostModelError("type-4 header parity mismatch")
        if header & 0x0400_0000:
            raise HostModelError("type-4 reserved bit 26 is set")
        return 4, count, regindx, 1 + count

    if packet_type == 7:
        if header & 0x0F00_0000:
            raise HostModelError("type-7 reserved bits 24..27 are set")
        if header & 0x0000_4000:
            raise HostModelError("type-7 reserved bit 14 is set")
        count = header & 0x3FFF
        opcode = (header >> 16) & 0x7F
        if not parity_ok(count, 15) or not parity_ok(opcode, 23):
            raise HostModelError("type-7 header parity mismatch")
        return 7, count, opcode, 1 + count

    raise HostModelError(f"unsupported PM4 packet type nibble: {packet_type:#x}")


def decode_stream(words: Sequence[int]) -> list[DecodedPacket]:
    """Decode a linear PM4 stream without sharing encoder code."""
    stream = [u32(word) for word in words]
    packets: list[DecodedPacket] = []
    offset = 0
    while offset < len(stream):
        packet_type, count, identifier, total = _decode_header_checked(stream[offset])
        if offset + total > len(stream):
            raise HostModelError(
                f"packet at dword {offset} needs {total} dwords, stream has {len(stream) - offset}")
        if packet_type == 7 and identifier == CP_NOP:
            # NOP count is a skip count.  Its skipped dwords need not be written.
            payload: tuple[int, ...] = ()
            skipped = count
        else:
            payload = tuple(stream[offset + 1:offset + total])
            skipped = 0
        packets.append(DecodedPacket(offset, stream[offset], packet_type, count,
                                     identifier, payload, total, skipped))
        offset += total
    return packets


def decode_ring(ring: Sequence[int], start: int, end: int) -> list[DecodedPacket]:
    """Decode the occupied part of a ring from WPTR/RPTR-style markers."""
    words = [u32(word) for word in ring]
    size = len(words)
    if size < 4:
        raise HostModelError("ring is too small")
    if not 0 <= start < size or not 0 <= end < size:
        raise HostModelError("ring start/end out of range")
    packets: list[DecodedPacket] = []
    position = start
    wrapped = False
    guard = 0
    while position != end:
        guard += 1
        if guard > size:
            raise HostModelError("ring decode made no progress")
        packet_type, count, identifier, total = _decode_header_checked(words[position])
        raw_end = position + total
        if raw_end > size:
            raise HostModelError("packet crosses ring end without explicit NOP wrap")
        if not wrapped and start < end and raw_end > end:
            raise HostModelError("packet crosses RPTR boundary")
        if wrapped and raw_end > end:
            raise HostModelError("packet crosses final RPTR boundary after wrap")
        if packet_type == 7 and identifier == CP_NOP:
            payload: tuple[int, ...] = ()
            skipped = count
        else:
            # A real packet may never include the fixed final ring dword.
            if raw_end == size:
                raise HostModelError("non-NOP packet includes fixed final ring dword")
            payload = tuple(words[position + 1:raw_end])
            skipped = 0
        packets.append(DecodedPacket(position, words[position], packet_type, count,
                                     identifier, payload, total, skipped))
        next_position = raw_end % size
        if raw_end == size:
            wrapped = True
        position = next_position
    return packets


@dataclass(frozen=True)
class RingReservation:
    start: int
    dwords: int
    next_wptr: int
    wrapped: bool
    pad_header_index: int | None
    pad_skip_dwords: int | None


class RingAllocator:
    """Model of LineageOS ``adreno_ringbuffer_allocspace`` on gen5.

    The ring is a fixed dword array.  ``wptr == rptr`` means empty; a write is
    refused before it would erase that distinction.  Independently, index
    ``size_dwords - 1`` is never written.  A wrap pad is a single CP_NOP header
    at the tail whose skip count logically advances to zero without touching
    the final dword.
    """

    def __init__(self, size_dwords: int, *, fill: int = 0xA5A5A5A5,
                 wptr: int = 0, rptr: int = 0) -> None:
        if size_dwords < 8 or size_dwords & (size_dwords - 1):
            raise HostModelError("ring size must be a power of two and at least 8 dwords")
        if not (0 <= wptr < size_dwords - 1) or not (0 <= rptr < size_dwords):
            raise HostModelError("initial WPTR/RPTR outside ring contract")
        self.size_dwords = size_dwords
        self.storage = [u32(fill)] * size_dwords
        self.wptr = wptr
        self.rptr = rptr
        self.write_count = 0
        self.wrap_count = 0

    def set_rptr(self, rptr: int) -> None:
        if not 0 <= rptr < self.size_dwords:
            raise HostModelError("RPTR outside ring")
        self.rptr = rptr

    def _plan(self, dwords: int) -> tuple[int, bool, int | None, int | None] | None:
        k = self.size_dwords
        wptr = self.wptr
        rptr = self.rptr
        if not 1 <= dwords <= k - 2:
            return None
        # Exact shape of LineageOS 9932c9e3 adreno_ringbuffer_allocspace().
        if rptr <= wptr:
            if wptr + dwords <= k - 2:
                return wptr, False, None, None
            if dwords < rptr:
                # Header sits at wptr; its NOP skip count reaches index K-1.
                if wptr >= k - 1:
                    return None
                return 0, True, wptr, k - wptr - 1
        elif wptr + dwords < rptr:
            return wptr, False, None, None
        return None

    def _write(self, index: int, value: int) -> None:
        if not 0 <= index < self.size_dwords - 1:
            raise HostModelError(f"attempt to write fixed final ring dword {index}")
        self.storage[index] = u32(value)
        self.write_count += 1

    def allocate(self, dwords: Sequence[int]) -> RingReservation:
        values = [u32(value) for value in dwords]
        plan = self._plan(len(values))
        if plan is None:
            raise RingFull(
                f"ring full: size={self.size_dwords}, wptr={self.wptr}, "
                f"rptr={self.rptr}, request={len(values)}")
        start, wrapped, pad_index, pad_skip = plan
        # All validation is complete before this first mutation (atomic refusal).
        if wrapped:
            assert pad_index is not None and pad_skip is not None
            self._write(pad_index, pkt7_header(CP_NOP, pad_skip))
            self.wrap_count += 1
        for offset, value in enumerate(values):
            self._write(start + offset, value)
        self.wptr = (start + len(values)) % self.size_dwords
        return RingReservation(start, len(values), self.wptr, wrapped,
                               pad_index, pad_skip)


@dataclass
class IovaMapping:
    address: int
    size: int
    owner: str
    generation: int
    readable: bool
    writable: bool
    guard_before: int
    guard_after: int
    active: bool = True

    @property
    def block_start(self) -> int:
        return self.address - self.guard_before

    @property
    def block_end(self) -> int:
        return self.address + self.size + self.guard_after

    @property
    def end(self) -> int:
        return self.address + self.size


class IovaAllocator:
    """Fixed-window first-fit allocator with explicit guards and generations."""

    def __init__(self, base: int, size: int, *, page_size: int = PAGE_SIZE) -> None:
        if page_size <= 0 or page_size & (page_size - 1):
            raise IovaError("page size must be a power of two")
        if size <= 0 or size > U64_MASK:
            raise IovaError("window size must be nonzero and fit 64-bit")
        checked_add_u64(base, size)
        if base + size > U64_MASK + 1:
            raise IovaError("window overflows 64-bit space")
        self.base = base
        self.size = size
        self.end = base + size
        self.page_size = page_size
        self._next_generation = 1
        self.mappings: list[IovaMapping] = []

    @staticmethod
    def _align_up(value: int, alignment: int) -> int:
        return (value + alignment - 1) & ~(alignment - 1)

    def allocate(self, size: int, *, owner: str, alignment: int = PAGE_SIZE,
                 guard_before: int = 0, guard_after: int = 0,
                 readable: bool = True, writable: bool = False) -> IovaMapping:
        if size <= 0 or size > U64_MASK:
            raise IovaError("allocation size must be nonzero and fit 64-bit")
        if alignment <= 0 or alignment & (alignment - 1):
            raise IovaError("alignment must be a power of two")
        for guard in (guard_before, guard_after):
            if guard < 0 or guard % self.page_size:
                raise IovaError("guard sizes must be nonnegative page multiples")
        if not owner:
            raise IovaError("allocation requires an owner")
        cursor = self.base
        while cursor < self.end:
            data_address = self._align_up(cursor + guard_before, alignment)
            block_start = data_address - guard_before
            block_end = data_address + size + guard_after
            if block_start < self.base:
                cursor = self._align_up(cursor + 1, alignment)
                continue
            if block_end > U64_MASK + 1 or block_end > self.end:
                raise IovaError("allocation or guard crosses IOVA window end")
            overlaps = [mapping for mapping in self.mappings
                        if mapping.active and block_start < mapping.block_end and
                        mapping.block_start < block_end]
            if not overlaps:
                mapping = IovaMapping(data_address, size, owner,
                                      self._next_generation, readable, writable,
                                      guard_before, guard_after)
                self._next_generation += 1
                self.mappings.append(mapping)
                return mapping
            cursor = max(mapping.block_end for mapping in overlaps)
        raise IovaError("no free IOVA range with guards in fixed window")

    def find(self, generation: int) -> IovaMapping | None:
        for mapping in self.mappings:
            if mapping.generation == generation:
                return mapping
        return None

    def validate(self, address: int, size: int, *, generation: int | None = None,
                 write: bool = False) -> IovaMapping:
        if size <= 0:
            raise IovaError("zero-length access is not valid")
        end = checked_add_u64(address, size)
        if address < self.base or end > self.end:
            raise IovaError("access outside IOVA window")
        for mapping in self.mappings:
            if not mapping.active:
                continue
            if mapping.address <= address and end <= mapping.end:
                if generation is not None and mapping.generation != generation:
                    raise IovaError("stale IOVA generation")
                if write and not mapping.writable:
                    raise IovaError("write to read-only mapping")
                if not mapping.readable and not mapping.writable:
                    raise IovaError("mapping is inaccessible")
                return mapping
        raise IovaError("access is unmapped or intersects a guard page")

    def free(self, generation: int) -> IovaMapping:
        mapping = self.find(generation)
        if mapping is None or not mapping.active:
            raise IovaError("unknown or already freed mapping generation")
        mapping.active = False
        return mapping

    def split(self, iova: int) -> tuple[int, int]:
        return iova_parts(iova)


@dataclass
class FenceRecord:
    sequence: int
    generation: int
    address: int
    expected_value: int
    ring_range: tuple[int, int] | None = None
    status: str = "pending"
    irq_count: int = 0
    duplicate_irq_count: int = 0
    rptr_observations: int = 0
    duplicate_writeback_count: int = 0
    late_event_count: int = 0
    mismatch_count: int = 0
    writeback_value: int | None = None


@dataclass
class CompletionModel:
    """Authoritative page-writeback completion with IRQ/RPTR observability.

    A matching writeback value is the only event that completes a fence.  IRQ
    and RPTR delivery update diagnostics but never complete by themselves.
    This permits completion to be observed before a late IRQ, while catching
    lost/duplicate/out-of-order interrupts, sequence wrap, timeout quarantine,
    and stale-generation events after queue reopen.
    """

    generation: int = 0
    tasks: dict[int, FenceRecord] = field(default_factory=dict)
    history: list[FenceRecord] = field(default_factory=list)
    released_ranges: list[tuple[int, int]] = field(default_factory=list)
    quarantined_ranges: list[tuple[int, int]] = field(default_factory=list)
    completed_count: int = 0
    stale_generation_events: int = 0
    last_rptr: int | None = None
    last_event: str | None = None

    def register(self, sequence: int, address: int, *, expected_value: int | None = None,
                 ring_range: tuple[int, int] | None = None) -> FenceRecord:
        sequence = u32(sequence)
        u32(address & U32_MASK)
        if not 0 <= address <= U64_MASK:
            raise HostModelError("fence address outside 64-bit space")
        if sequence in self.tasks:
            raise HostModelError(f"fence sequence already active: {sequence:#x}")
        task = FenceRecord(sequence=sequence, generation=self.generation,
                           address=address,
                           expected_value=sequence if expected_value is None else u32(expected_value),
                           ring_range=ring_range)
        self.tasks[sequence] = task
        return task

    def _current_record(self, sequence: int, generation: int | None) -> FenceRecord | None:
        if generation is not None and generation != self.generation:
            self.stale_generation_events += 1
            return None
        return self.tasks.get(u32(sequence))

    def inject_irq(self, sequence: int, generation: int | None = None) -> str:
        record = self._current_record(sequence, generation)
        if record is None:
            self.last_event = "irq_ignored"
            return self.last_event
        if record.status == "quarantined":
            record.late_event_count += 1
            self.last_event = "irq_quarantined"
        elif record.status == "completed":
            if record.irq_count:
                record.duplicate_irq_count += 1
                self.last_event = "irq_duplicate"
            else:
                record.irq_count = 1
                self.last_event = "irq_late_after_completion"
        elif record.irq_count:
            record.duplicate_irq_count += 1
            self.last_event = "irq_duplicate"
        else:
            record.irq_count += 1
            self.last_event = "irq_observed"
        return self.last_event

    def inject_rptr(self, rptr: int, generation: int | None = None) -> str:
        if generation is not None and generation != self.generation:
            self.stale_generation_events += 1
            self.last_event = "rptr_stale_generation"
            return self.last_event
        u32(rptr)
        self.last_rptr = rptr
        for record in self.tasks.values():
            if record.status == "pending":
                record.rptr_observations += 1
        self.last_event = "rptr_observed"
        return self.last_event

    def inject_writeback(self, sequence: int, value: int,
                         generation: int | None = None) -> str:
        record = self._current_record(sequence, generation)
        if record is None:
            self.last_event = "writeback_ignored"
            return self.last_event
        if record.status == "quarantined":
            record.late_event_count += 1
            self.last_event = "writeback_quarantined"
            return self.last_event
        if record.status == "completed":
            record.duplicate_writeback_count += 1
            self.last_event = "writeback_duplicate"
            return self.last_event
        value = u32(value)
        if value != record.expected_value:
            record.mismatch_count += 1
            self.last_event = "writeback_mismatch"
            return self.last_event
        record.writeback_value = value
        record.status = "completed"
        self.completed_count += 1
        if record.ring_range is not None:
            self.released_ranges.append(record.ring_range)
        self.last_event = "completed"
        return self.last_event

    def timeout(self, sequence: int) -> str:
        record = self.tasks.get(u32(sequence))
        if record is None:
            self.last_event = "timeout_ignored"
            return self.last_event
        if record.status == "completed":
            self.last_event = "timeout_after_completion"
            return self.last_event
        if record.status == "pending":
            record.status = "quarantined"
            if record.ring_range is not None:
                self.quarantined_ranges.append(record.ring_range)
            self.last_event = "quarantined"
        else:
            self.last_event = "already_quarantined"
        return self.last_event

    def reopen(self) -> int:
        self.history.extend(self.tasks.values())
        self.tasks.clear()
        self.generation = (self.generation + 1) & U32_MASK
        self.last_rptr = None
        self.last_event = "reopened"
        return self.generation


def build_v1_marker_submission(ring: RingAllocator, marker_iova: int,
                               fence_sequence: int, *, irq: bool = True) -> tuple[RingReservation, list[int]]:
    """Encode a minimal marker-only submit and place it into the ring.

    Sequence: one empty NOP, then the A5xx CACHE_FLUSH_TS CP_EVENT_WRITE with
    low/high address and the fence payload.  The completion packet itself is
    the memory-write source; no device is invoked here.
    """
    encoder = Pm4Encoder()
    encoder.nop()
    encoder.event_write(marker_iova, fence_sequence, event=CACHE_FLUSH_TS, irq=irq)
    words = list(encoder.words)
    reservation = ring.allocate(words)
    return reservation, words
