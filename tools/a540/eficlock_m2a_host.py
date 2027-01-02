#!/usr/bin/env python3
"""Host-only EFIClock M2a record model and parser.

The firmware side is intentionally not implemented here.  This module fixes a
small, pointer-free, CRC-protected same-boot observation record and supplies a
mock for a future probe whose entire action is one LocateProtocol call followed
by one UINT64 version read.  It never calls any protocol table method.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from typing import Any, Callable

PROPERTY_NAME = "unixnu,eficlock-probe-v1"
MAGIC = int.from_bytes(b"ECLK", "little")
RECORD_VERSION = 1
RECORD_SIZE = 64
EXPECTED_PROTOCOL_VERSION = 0x0000000000010005
CLOCK_PROTOCOL_GUID = "241AFAE6-885F-4F6C-A7EA-C28EAB79C3E5"

EFI_SUCCESS = 0x0000000000000000
EFI_NOT_FOUND = 0x800000000000000E
EFI_INVALID_PARAMETER = 0x8000000000000002

FLAG_ATTEMPTED = 1 << 0
FLAG_LOCATE_CALLED = 1 << 1
FLAG_LOCATE_SUCCESS = 1 << 2
FLAG_INTERFACE_NONNULL = 1 << 3
FLAG_VERSION_READ = 1 << 4
FLAG_VERSION_MATCH = 1 << 5
FLAG_ALLOWED = (1 << 6) - 1

_BODY = struct.Struct("<IHHIIQQIIQQI")  # 60 bytes, CRC follows
_CRC = struct.Struct("<I")
assert _BODY.size + _CRC.size == RECORD_SIZE


def _crc32(body: bytes) -> int:
    return zlib.crc32(body) & 0xFFFFFFFF


def make_record(*, flags: int, locate_calls: int, locate_status: int,
                interface_version: int, method_calls: int = 0) -> bytes:
    """Build a sealed 64-byte record without any pointer/address field."""
    body = _BODY.pack(
        MAGIC, RECORD_VERSION, RECORD_SIZE, flags & 0xFFFFFFFF,
        locate_calls & 0xFFFFFFFF, locate_status & 0xFFFFFFFFFFFFFFFF,
        interface_version & 0xFFFFFFFFFFFFFFFF, method_calls & 0xFFFFFFFF,
        0, 0, 0, 0,
    )
    return body + _CRC.pack(_crc32(body))


def decode_record(blob: bytes, *, expected_version: int = EXPECTED_PROTOCOL_VERSION) -> dict[str, Any]:
    """Decode without dereferencing anything.  Bad records are never accepted.

    Unknown/not-attempted state is returned as ``accepted=False``; a structurally
    valid record can still describe a failed observation (protocol-missing,
    null-interface, or version-mismatch).  Only ``outcome == "ok"`` qualifies
    as the M2a positive observation.
    """
    if len(blob) != RECORD_SIZE:
        return {"accepted": False, "outcome": "wrong-size", "length": len(blob)}
    if blob == b"\x00" * RECORD_SIZE:
        return {"accepted": False, "outcome": "placeholder"}
    body = blob[:_BODY.size]
    stored_crc = _CRC.unpack(blob[_BODY.size:])[0]
    (magic, version, size, flags, locate_calls, locate_status,
     interface_version, method_calls, r0, r1, r2, r3) = _BODY.unpack(body)
    observed_crc = _crc32(body)
    base = {
        "accepted": False, "outcome": "invalid",
        "magic": magic, "version": version, "size": size, "flags": flags,
        "locate_calls": locate_calls, "locate_status": locate_status,
        "interface_version": interface_version, "method_calls": method_calls,
        "crc32": stored_crc, "crc32_expected": observed_crc,
    }
    if magic != MAGIC:
        base["outcome"] = "bad-magic"
        return base
    if version != RECORD_VERSION or size != RECORD_SIZE:
        base["outcome"] = "bad-version-or-size"
        return base
    if stored_crc != observed_crc:
        base["outcome"] = "crc-mismatch"
        return base
    if r0 | r1 | r2 | r3:
        base["outcome"] = "nonzero-reserved"
        return base
    if flags & ~FLAG_ALLOWED:
        base["outcome"] = "unknown-flags"
        return base
    if not (flags & FLAG_ATTEMPTED) or not (flags & FLAG_LOCATE_CALLED):
        base["outcome"] = "not-attempted"
        return base
    if locate_calls != 1:
        base["outcome"] = "invalid-locate-count"
        return base
    if method_calls != 0:
        base["outcome"] = "method-called"
        return base
    if bool(flags & FLAG_LOCATE_SUCCESS) != (locate_status == EFI_SUCCESS):
        base["outcome"] = "status-flag-mismatch"
        return base
    if not (flags & FLAG_LOCATE_SUCCESS):
        if flags & (FLAG_INTERFACE_NONNULL | FLAG_VERSION_READ | FLAG_VERSION_MATCH) or interface_version != 0:
            base["outcome"] = "missing-state-inconsistent"
            return base
        base["accepted"] = True
        base["outcome"] = "protocol-missing"
        return base
    if not (flags & FLAG_INTERFACE_NONNULL):
        if flags & (FLAG_VERSION_READ | FLAG_VERSION_MATCH) or interface_version != 0:
            base["outcome"] = "null-interface-inconsistent"
            return base
        base["accepted"] = True
        base["outcome"] = "null-interface"
        return base
    if not (flags & FLAG_VERSION_READ):
        base["outcome"] = "interface-version-unread"
        return base
    matches = interface_version == (expected_version & 0xFFFFFFFFFFFFFFFF)
    if bool(flags & FLAG_VERSION_MATCH) != matches:
        base["outcome"] = "version-flag-mismatch"
        return base
    base["accepted"] = True
    base["outcome"] = "ok" if matches else "version-mismatch"
    return base


def is_m2a_acceptance(blob: bytes) -> bool:
    d = decode_record(blob)
    return bool(d.get("accepted") and d.get("outcome") == "ok")


def format_com_line(blob: bytes) -> str:
    """Render a fixed numeric-only COM line; never prints an interface pointer."""
    d = decode_record(blob)
    if not d["accepted"]:
        if "crc32" in d:
            return f"CB-ECLK result={d['outcome']} crc={d['crc32']:08x}"
        return f"CB-ECLK result={d['outcome']}"
    return (f"CB-ECLK result={d['outcome']} calls={d['locate_calls']} "
            f"flags={d['flags']:02x} status={d['locate_status']:016x} "
            f"version=0x{d['interface_version']:016x} "
            f"method_calls={d['method_calls']} crc={d['crc32']:08x}")


@dataclass
class MockClockInterface:
    version: int
    pointer_sentinel: int = 0xDEADBEEF00001000
    version_reads: int = 0
    table_method_calls: int = 0

    def read_version_u64(self) -> int:
        self.version_reads += 1
        return self.version & 0xFFFFFFFFFFFFFFFF

    def call_table_method(self, *_args: Any, **_kwargs: Any) -> Any:
        self.table_method_calls += 1
        raise AssertionError("M2a must not call an EFI_CLOCK_PROTOCOL table method")


@dataclass
class MockFirmware:
    locate_status: int = EFI_SUCCESS
    interface: MockClockInterface | None = None
    locate_calls: int = 0
    observed_guid: str | None = None

    def locate_protocol(self, guid: str) -> tuple[int, MockClockInterface | None]:
        if guid != CLOCK_PROTOCOL_GUID:
            raise AssertionError("unexpected protocol GUID")
        self.locate_calls += 1
        self.observed_guid = guid
        if self.locate_status != EFI_SUCCESS:
            return self.locate_status, None
        return self.locate_status, self.interface


class MockEficlockProbe:
    """One-shot host model of the future DarwinBoot->ADT observation."""

    def __init__(self, firmware: MockFirmware):
        self.firmware = firmware
        self.record: bytes | None = None
        self.reentry_blocks = 0
        self.copied_count = 0

    def prepare_once(self) -> bytes | None:
        if self.record is not None:
            self.reentry_blocks += 1
            return self.record
        status, iface = self.firmware.locate_protocol(CLOCK_PROTOCOL_GUID)
        flags = FLAG_ATTEMPTED | FLAG_LOCATE_CALLED
        version = 0
        if status == EFI_SUCCESS:
            flags |= FLAG_LOCATE_SUCCESS
            if iface is not None:
                flags |= FLAG_INTERFACE_NONNULL
                version = iface.read_version_u64()
                flags |= FLAG_VERSION_READ
                if version == EXPECTED_PROTOCOL_VERSION:
                    flags |= FLAG_VERSION_MATCH
        self.record = make_record(
            flags=flags, locate_calls=1, locate_status=status,
            interface_version=version, method_calls=0,
        )
        return self.record

    def copy_after_ebs(self, adt: bytearray, offset: int, *, ebs_attempt: int,
                       ebs_success: bool) -> bool:
        """Copy only after a successful EBS; retries never re-run the probe."""
        if not ebs_success or self.record is None:
            return False
        if offset < 0 or offset + RECORD_SIZE > len(adt):
            raise ValueError("ADT record range is out of bounds")
        if self.copied_count != 0:
            return False
        adt[offset:offset + RECORD_SIZE] = self.record
        self.copied_count += 1
        return True
