# SPDX-License-Identifier: MIT
"""Pure-Python reference model for A5xx 16-bit flat varying conversions.

This is a CPU bit-level contract, not a hardware result.  It models the
explicit sequence emitted by the local Mesa patch:

* VS output: numeric widen 16 -> 32 before END/VPC;
* FS flat input: ldlv.u32 then numeric narrow 32 -> 16.

The tests use independently written expected 32-bit constants for edge values.
Hardware execution remains unqualified until a separately authorized on-device
test compares actual pixels/buffers.
"""
from __future__ import annotations

import struct
from typing import Literal

Kind = Literal["float16", "int16", "uint16"]


def widen_16(bits: int, kind: Kind) -> int:
    """Return the 32-bit value after f2f32/i2i32/u2u32-style widening."""
    bits &= 0xFFFF
    if kind == "float16":
        value = struct.unpack("<e", struct.pack("<H", bits))[0]
        return struct.unpack("<I", struct.pack("<f", value))[0]
    if kind == "int16":
        return (bits | 0xFFFF0000) if bits & 0x8000 else bits
    if kind == "uint16":
        return bits
    raise ValueError(f"unsupported kind: {kind}")


def narrow_32(bits: int, kind: Kind) -> int:
    """Return the 16-bit value after f2f16/i2i16/u2u16-style narrowing."""
    bits &= 0xFFFFFFFF
    if kind == "float16":
        value = struct.unpack("<f", struct.pack("<I", bits))[0]
        return struct.unpack("<H", struct.pack("<e", value))[0]
    if kind in ("int16", "uint16"):
        return bits & 0xFFFF
    raise ValueError(f"unsupported kind: {kind}")


def conversion_cases() -> list[dict[str, object]]:
    """Representative values including sign, subnormal, extrema and infinity."""
    inputs: dict[Kind, list[int]] = {
        "float16": [
            0x0000,  # +0
            0x8000,  # -0
            0x3C00,  # +1
            0xBC00,  # -1
            0x0001,  # min subnormal
            0x03FF,  # max subnormal
            0x0400,  # min normal
            0x7BFF,  # max finite
            0x7C00,  # +inf
            0xFC00,  # -inf
        ],
        "int16": [0x8000, 0x8001, 0xFFFF, 0x0000, 0x0001, 0x7FFF],
        "uint16": [0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF],
    }
    result: list[dict[str, object]] = []
    for kind, values in inputs.items():
        for bits in values:
            widened = widen_16(bits, kind)
            roundtrip = narrow_32(widened, kind)
            result.append({
                "kind": kind,
                "source_16": bits,
                "widened_32": widened,
                "narrowed_16": roundtrip,
                "exact_roundtrip": roundtrip == bits,
            })
    return result
