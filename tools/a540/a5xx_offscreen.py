# SPDX-License-Identifier: MIT
"""Host-only A5xx clear (V2) and synthetic triangle (V3) models.

This module intentionally models a *fragment* of the A5xx state stream against
the pinned Mesa 25.0.7 register layout and a separately written CPU reference.
It never submits to a GPU and makes no hardware pixel claim.  A fence event is
handled only by ``CompletionModel``; completing a fence does not mutate an
image.  Pixel mutation occurs only through an explicit ``apply_*`` call.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import struct
from typing import Mapping, Sequence

import a5xx_host as host

# Mesa 25.0.7 a5xx.xml register offsets (generated a5xx.xml.h values).
REG_A5XX_GRAS_CL_VPORT_XOFFSET_0 = 0xE010
REG_A5XX_GRAS_SU_DEPTH_BUFFER_INFO = 0xE098
REG_A5XX_GRAS_SC_CNTL = 0xE0A0
REG_A5XX_GRAS_SC_SCREEN_SCISSOR_CNTL = 0xE0A4
REG_A5XX_GRAS_SC_SCREEN_SCISSOR_TL_0 = 0xE0AA
REG_A5XX_GRAS_SC_SCREEN_SCISSOR_BR_0 = 0xE0AB
REG_A5XX_GRAS_SC_VIEWPORT_SCISSOR_TL_0 = 0xE0CA
REG_A5XX_GRAS_SC_VIEWPORT_SCISSOR_BR_0 = 0xE0CB
REG_A5XX_GRAS_SC_WINDOW_SCISSOR_TL = 0xE0EA
REG_A5XX_GRAS_SC_WINDOW_SCISSOR_BR = 0xE0EB
REG_A5XX_RB_CNTL = 0xE140
REG_A5XX_RB_RENDER_CNTL = 0xE141
REG_A5XX_RB_MRT_BLEND_CONTROL0 = 0xE151
REG_A5XX_RB_MRT_BUF_INFO0 = 0xE152
REG_A5XX_RB_MRT_PITCH0 = 0xE153
REG_A5XX_RB_MRT_ARRAY_PITCH0 = 0xE154
REG_A5XX_RB_MRT_BASE_LO0 = 0xE155
REG_A5XX_RB_MRT_BASE_HI0 = 0xE156
REG_A5XX_RB_BLEND_CNTL = 0xE1A9
REG_A5XX_RB_DEPTH_BUFFER_INFO = 0xE1B2
REG_A5XX_RB_STENCIL_INFO = 0xE1C1
REG_A5XX_RB_BLIT_CNTL = 0xE210
REG_A5XX_RB_RESOLVE_CNTL_1 = 0xE211
REG_A5XX_RB_RESOLVE_CNTL_2 = 0xE212
REG_A5XX_RB_CLEAR_COLOR_DW0 = 0xE218
REG_A5XX_RB_CLEAR_CNTL = 0xE21C

RB5_R8G8B8A8_UNORM = 48
TILE5_LINEAR = 0
SWAP_WZYX = 0  # native RGBA8
SWAP_WXYZ = 1  # native BGRA8
EVENT_BLIT = 30
CP_DRAW_INDX_OFFSET = 0x38
DI_PT_TRILIST = 4
DI_SRC_SEL_DMA = 0
INDEX4_SIZE_16_BIT = 1
DI_IGNORE_VISIBILITY = 0

OFFSCREEN_PROVENANCE = {
    "mesa_commit": "742a20f48c59e8649533c84c4d49dd95b403f5da",
    "a5xx_xml_sha256": "5d77e21ffdb5a82e8f26b37f00f26404b67be2a70c7f333fd7748c15416f0466",
    "fd5_draw_c_sha256": "0ac09aa5fac5431972bded3f7cb6077e0429f7c2661456a8a7672bb8f63c7e5c",
    "fd5_emit_c_sha256": "784b61bc4a2a1f1243319570af6ac6eb573e822538256e8d894b862cfab4e062",
    "fd5_gmem_c_sha256": "580dbe66d1ddccdcedf1ad5e20af97b752ff9ca203aaf03426e0dc8bb7cbc81f",
    "fd5_format_c_sha256": "65f06be8895f7674cbbcb319ee36e0fec02aa09f9df40a0e0cae840ade8073a9",
}


def f32_bits(value: float) -> int:
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f32_from_bits(value: int) -> float:
    return struct.unpack("<f", struct.pack("<I", host.u32(value)))[0]


def format_swap_code(pixel_format: str) -> int:
    if pixel_format == "RGBA8":
        return SWAP_WZYX
    if pixel_format == "BGRA8":
        return SWAP_WXYZ
    raise host.HostModelError(f"unsupported test pixel format: {pixel_format}")


def pack_color_dword(pixel_format: str, rgba: tuple[int, int, int, int]) -> int:
    r, g, b, a = rgba
    if not all(0 <= value <= 255 for value in rgba):
        raise host.HostModelError(f"color component out of range: {rgba}")
    if pixel_format == "RGBA8":
        return r | (g << 8) | (b << 16) | (a << 24)
    if pixel_format == "BGRA8":
        return b | (g << 8) | (r << 16) | (a << 24)
    raise host.HostModelError(f"unsupported test pixel format: {pixel_format}")


def unpack_color_dword(pixel_format: str, value: int) -> tuple[int, int, int, int]:
    value = host.u32(value)
    b0 = value & 0xFF
    b1 = (value >> 8) & 0xFF
    b2 = (value >> 16) & 0xFF
    b3 = (value >> 24) & 0xFF
    if pixel_format == "RGBA8":
        return b0, b1, b2, b3
    if pixel_format == "BGRA8":
        return b2, b1, b0, b3
    raise host.HostModelError(f"unsupported test pixel format: {pixel_format}")


@dataclass(frozen=True)
class FramebufferSpec:
    width: int
    height: int
    pixel_format: str
    pitch: int
    sentinel: int = 0xA5

    def __post_init__(self) -> None:
        if self.width <= 0 or self.height <= 0:
            raise host.HostModelError("framebuffer dimensions must be positive")
        format_swap_code(self.pixel_format)
        if not 0 <= self.sentinel <= 255:
            raise host.HostModelError("sentinel must be one byte")
        if self.pitch < self.width * 4:
            raise host.HostModelError("pitch is smaller than the active row")
        if self.pitch & 63:
            raise host.HostModelError("A5xx MRT pitch must be a multiple of 64 bytes")

    @property
    def active_row_bytes(self) -> int:
        return self.width * 4

    @property
    def row_tail_bytes(self) -> int:
        return self.pitch - self.active_row_bytes

    @property
    def size(self) -> int:
        return self.pitch * self.height


@dataclass
class HostResource:
    allocator: host.IovaAllocator
    mapping: host.IovaMapping
    data: bytes | bytearray

    def validate(self, *, write: bool = False) -> host.IovaMapping:
        return self.allocator.validate(self.mapping.address, self.mapping.size,
                                       generation=self.mapping.generation,
                                       write=write)


class Framebuffer:
    def __init__(self, spec: FramebufferSpec, data: bytes | bytearray | None = None) -> None:
        self.spec = spec
        if data is None:
            self.data = bytearray([spec.sentinel]) * spec.size
        else:
            if len(data) != spec.size:
                raise host.HostModelError(
                    f"framebuffer data size {len(data)} != {spec.size}")
            self.data = data if isinstance(data, bytearray) else bytearray(data)

    def clone(self) -> "Framebuffer":
        return Framebuffer(self.spec, bytearray(self.data))

    def clear_to_sentinel(self) -> None:
        self.data[:] = bytes([self.spec.sentinel]) * self.spec.size

    def apply_clear_dword(self, dword: int) -> None:
        pixel = struct.pack("<I", host.u32(dword))
        row_pattern = pixel * self.spec.width
        active = self.spec.active_row_bytes
        for y in range(self.spec.height):
            start = y * self.spec.pitch
            self.data[start:start + active] = row_pattern

    def set_pixel_dword(self, x: int, y: int, dword: int) -> None:
        if not (0 <= x < self.spec.width and 0 <= y < self.spec.height):
            return
        offset = y * self.spec.pitch + x * 4
        self.data[offset:offset + 4] = struct.pack("<I", host.u32(dword))

    def pixel(self, x: int, y: int) -> tuple[int, int, int, int]:
        offset = y * self.spec.pitch + x * 4
        value = struct.unpack_from("<I", self.data, offset)[0]
        return unpack_color_dword(self.spec.pixel_format, value)

    def row_tail(self, y: int) -> bytes:
        start = y * self.spec.pitch + self.spec.active_row_bytes
        end = (y + 1) * self.spec.pitch
        return bytes(self.data[start:end])

    def sentinel_tails_intact(self) -> bool:
        expected = bytes([self.spec.sentinel]) * self.spec.row_tail_bytes
        return all(self.row_tail(y) == expected for y in range(self.spec.height))

    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()


def cpu_reference_clear(spec: FramebufferSpec,
                        rgba: tuple[int, int, int, int]) -> Framebuffer:
    """Independent CPU clear reference, not driven by decoded packets."""
    r, g, b, a = rgba
    if spec.pixel_format == "RGBA8":
        pixel = bytes((r, g, b, a))
    elif spec.pixel_format == "BGRA8":
        pixel = bytes((b, g, r, a))
    else:
        raise host.HostModelError(f"unsupported test pixel format: {spec.pixel_format}")
    row = pixel * spec.width
    data = bytearray()
    tail = bytes([spec.sentinel]) * spec.row_tail_bytes
    for _ in range(spec.height):
        data.extend(row)
        data.extend(tail)
    return Framebuffer(spec, data)


def _emit_common_target(enc: host.Pm4Encoder, spec: FramebufferSpec,
                        target_iova: int, *, include_depth_blend: bool) -> None:
    br = (spec.width - 1) | ((spec.height - 1) << 16)
    enc.pkt4(REG_A5XX_RB_RENDER_CNTL, [0])
    enc.pkt4(REG_A5XX_GRAS_SC_CNTL, [0x8])
    enc.pkt4(REG_A5XX_GRAS_SC_SCREEN_SCISSOR_CNTL, [0])
    enc.pkt4(REG_A5XX_GRAS_SC_SCREEN_SCISSOR_TL_0, [0, br])
    enc.pkt4(REG_A5XX_GRAS_SC_VIEWPORT_SCISSOR_TL_0, [0, br])
    enc.pkt4(REG_A5XX_GRAS_SC_WINDOW_SCISSOR_TL, [0, br])

    xoff = spec.width / 2.0
    xscale = spec.width / 2.0
    yoff = spec.height / 2.0
    yscale = spec.height / 2.0
    enc.pkt4(REG_A5XX_GRAS_CL_VPORT_XOFFSET_0, [
        f32_bits(xoff), f32_bits(xscale), f32_bits(yoff), f32_bits(yscale),
        f32_bits(0.5), f32_bits(0.5)])

    # fd5_emit_sysmem_prep(): BYPASS with zero bin extents.
    enc.pkt4(REG_A5XX_RB_CNTL, [0x00020000])
    if include_depth_blend:
        enc.pkt4(REG_A5XX_RB_BLEND_CNTL, [0])
        enc.pkt4(REG_A5XX_RB_MRT_BLEND_CONTROL0, [0])
        enc.pkt4(REG_A5XX_RB_DEPTH_BUFFER_INFO, [0])  # DEPTH5_NONE
        enc.pkt4(REG_A5XX_GRAS_SU_DEPTH_BUFFER_INFO, [0])
        enc.pkt4(REG_A5XX_RB_STENCIL_INFO, [0])

    lo, hi = host.iova_parts(target_iova)
    info = (RB5_R8G8B8A8_UNORM | (TILE5_LINEAR << 8) |
            (format_swap_code(spec.pixel_format) << 13))
    enc.pkt4(REG_A5XX_RB_MRT_BUF_INFO0, [
        info, spec.pitch >> 6, spec.size >> 6, lo, hi])
    enc.pkt4(REG_A5XX_RB_RESOLVE_CNTL_1, [0, br])


def build_v2_clear_words(spec: FramebufferSpec, target_iova: int,
                         blit_iova: int, marker_iova: int, fence_sequence: int,
                         clear_rgba: tuple[int, int, int, int]) -> list[int]:
    """Encode a fixed A5xx fast-clear fragment a la fd5_clear()/fd5_emit_blit()."""
    if spec.size & 63:
        raise host.HostModelError("target size must be a multiple of 64 bytes")
    enc = host.Pm4Encoder()
    _emit_common_target(enc, spec, target_iova, include_depth_blend=False)
    clear_dword = pack_color_dword(spec.pixel_format, clear_rgba)
    enc.pkt4(REG_A5XX_RB_BLIT_CNTL, [0])  # BLIT_MRT0
    enc.pkt4(REG_A5XX_RB_CLEAR_CNTL, [0xF2])  # FAST_CLEAR | MASK(0xf)
    enc.pkt4(REG_A5XX_RB_CLEAR_COLOR_DW0,
             [clear_dword, 0x00000000, 0x00000000, 0x00000000])
    enc.event_write(blit_iova, 0, event=EVENT_BLIT, irq=False)
    enc.pkt4(REG_A5XX_RB_CLEAR_CNTL, [0])
    enc.event_write(marker_iova, fence_sequence, event=host.CACHE_FLUSH_TS, irq=True)
    return list(enc.words)


def build_v3_triangle_words(spec: FramebufferSpec, target_iova: int,
                            index_iova: int, marker_iova: int, sequence: int,
                            index_count: int = 3) -> list[int]:
    """Encode target/scissor/viewport, one indexed draw, and completion."""
    enc = host.Pm4Encoder()
    _emit_common_target(enc, spec, target_iova, include_depth_blend=True)
    enc.wait_for_idle()
    draw0 = (DI_PT_TRILIST | (DI_SRC_SEL_DMA << 6) |
             (DI_IGNORE_VISIBILITY << 8) | (INDEX4_SIZE_16_BIT << 10))
    idx_lo, idx_hi = host.iova_parts(index_iova)
    enc.pkt7(CP_DRAW_INDX_OFFSET, [
        draw0, 1, index_count, 0, idx_lo, idx_hi, index_count])
    enc.event_write(marker_iova, sequence, event=host.CACHE_FLUSH_TS, irq=True)
    return list(enc.words)


def _register_map(words: Sequence[int]) -> tuple[dict[int, int], list[dict], list[dict], list[dict[int, int]]]:
    packets = host.decode_stream(words)
    registers: dict[int, int] = {}
    events: list[dict] = []
    draws: list[dict] = []
    blit_snapshots: list[dict[int, int]] = []
    for packet in packets:
        if packet.packet_type == 4:
            for index, value in enumerate(packet.payload):
                registers[packet.identifier + index] = value
        elif packet.identifier == host.CP_EVENT_WRITE:
            if len(packet.payload) != 4:
                raise host.HostModelError("CP_EVENT_WRITE payload is not four dwords")
            flags, lo, hi, value = packet.payload
            event_record = {
                "event": flags & 0xFF,
                "irq": bool(flags & host.EVENT_WRITE_IRQ),
                "timestamp": bool(flags & host.EVENT_WRITE_TIMESTAMP),
                "address": lo | (hi << 32),
                "value": value,
            }
            events.append(event_record)
            if event_record["event"] == EVENT_BLIT:
                blit_snapshots.append(dict(registers))
        elif packet.identifier == CP_DRAW_INDX_OFFSET:
            if packet.count != 7:
                raise host.HostModelError("CP_DRAW_INDX_OFFSET must carry seven dwords")
            draw0, instances, count, first, ilo, ihi, max_indices = packet.payload
            draws.append({
                "prim_type": draw0 & 0x3F,
                "source_select": (draw0 >> 6) & 0x3,
                "vis_cull": (draw0 >> 8) & 0x3,
                "index_size": (draw0 >> 10) & 0x3,
                "instances": instances,
                "count": count,
                "first_index": first,
                "index_iova": ilo | (ihi << 32),
                "max_indices": max_indices,
            })
    return registers, events, draws, blit_snapshots


def decode_clear_or_draw(words: Sequence[int]) -> dict:
    """Decode target state, events, and optional draw from a V2/V3 stream."""
    registers, events, draws, blit_snapshots = _register_map(words)
    required = (
        REG_A5XX_GRAS_SC_SCREEN_SCISSOR_BR_0, REG_A5XX_RB_MRT_BUF_INFO0,
        REG_A5XX_RB_MRT_PITCH0, REG_A5XX_RB_MRT_ARRAY_PITCH0,
        REG_A5XX_RB_MRT_BASE_LO0, REG_A5XX_RB_MRT_BASE_HI0,
    )
    for reg in required:
        if reg not in registers:
            raise host.HostModelError(f"decoded stream is missing register {reg:#x}")
    br = registers[REG_A5XX_GRAS_SC_SCREEN_SCISSOR_BR_0]
    width = (br & 0x7FFF) + 1
    height = ((br >> 16) & 0x7FFF) + 1
    info = registers[REG_A5XX_RB_MRT_BUF_INFO0]
    color_format = info & 0xFF
    swap = (info >> 13) & 0x3
    if color_format != RB5_R8G8B8A8_UNORM:
        raise host.HostModelError(f"unsupported decoded RB format {color_format}")
    if swap == SWAP_WZYX:
        pixel_format = "RGBA8"
    elif swap == SWAP_WXYZ:
        pixel_format = "BGRA8"
    else:
        raise host.HostModelError(f"unsupported decoded swap code {swap}")
    viewport_bits = registers.get(REG_A5XX_GRAS_CL_VPORT_XOFFSET_0)
    viewport = None
    if viewport_bits is not None:
        viewport = {
            "xoffset": f32_from_bits(registers[REG_A5XX_GRAS_CL_VPORT_XOFFSET_0]),
            "xscale": f32_from_bits(registers[REG_A5XX_GRAS_CL_VPORT_XOFFSET_0 + 1]),
            "yoffset": f32_from_bits(registers[REG_A5XX_GRAS_CL_VPORT_XOFFSET_0 + 2]),
            "yscale": f32_from_bits(registers[REG_A5XX_GRAS_CL_VPORT_XOFFSET_0 + 3]),
            "zoffset": f32_from_bits(registers[REG_A5XX_GRAS_CL_VPORT_XOFFSET_0 + 4]),
            "zscale": f32_from_bits(registers[REG_A5XX_GRAS_CL_VPORT_XOFFSET_0 + 5]),
        }
    clear_state = blit_snapshots[-1] if blit_snapshots else registers
    return {
        "registers": registers,
        "events": events,
        "draws": draws,
        "target_iova": registers[REG_A5XX_RB_MRT_BASE_LO0] |
                       (registers[REG_A5XX_RB_MRT_BASE_HI0] << 32),
        "target_size": registers[REG_A5XX_RB_MRT_ARRAY_PITCH0] << 6,
        "pitch": registers[REG_A5XX_RB_MRT_PITCH0] << 6,
        "width": width,
        "height": height,
        "pixel_format": pixel_format,
        "clear_color_dword": clear_state.get(REG_A5XX_RB_CLEAR_COLOR_DW0),
        "clear_control": clear_state.get(REG_A5XX_RB_CLEAR_CNTL),
        "clear_control_final": registers.get(REG_A5XX_RB_CLEAR_CNTL),
        "render_control": registers.get(REG_A5XX_RB_RENDER_CNTL),
        "blend_control": registers.get(REG_A5XX_RB_BLEND_CNTL),
        "depth_format": registers.get(REG_A5XX_RB_DEPTH_BUFFER_INFO),
        "viewport": viewport,
    }


def decoded_fence(decoded: Mapping) -> dict | None:
    for event in reversed(decoded["events"]):
        if event["event"] == host.CACHE_FLUSH_TS:
            return event
    return None


def decoded_spec(decoded: Mapping, sentinel: int = 0xA5) -> FramebufferSpec:
    return FramebufferSpec(
        width=int(decoded["width"]), height=int(decoded["height"]),
        pixel_format=str(decoded["pixel_format"]), pitch=int(decoded["pitch"]),
        sentinel=sentinel)


def apply_decoded_clear(decoded: Mapping, target: HostResource,
                        sentinel: int = 0xA5) -> Framebuffer:
    """Explicitly execute the decoded clear model; no fence is involved."""
    target.validate(write=True)
    target_size = int(decoded["target_size"])
    if int(decoded["target_iova"]) != target.mapping.address:
        raise host.HostModelError("decoded target base differs from bound mapping")
    spec = decoded_spec(decoded, sentinel)
    if spec.size != target_size or len(target.data) != target_size:
        raise host.HostModelError("decoded target size differs from bound framebuffer")
    if decoded["clear_color_dword"] is None or decoded["clear_control"] is None:
        raise host.HostModelError("decoded stream has no clear registers")
    if (decoded["clear_control"] & 0x2) == 0 or ((decoded["clear_control"] >> 4) & 0xF) != 0xF:
        raise host.HostModelError("decoded clear control is not FAST_CLEAR/MASK(0xf)")
    frame = Framebuffer(spec, target.data)
    frame.apply_clear_dword(int(decoded["clear_color_dword"]))
    return frame

def _rasterize_triangle(frame: Framebuffer,
                        vertices: Sequence[tuple[float, float, int]],
                        indices: Sequence[int], count: int,
                        viewport: Mapping[str, float]) -> None:
    def transform(vertex: tuple[float, float, int]) -> tuple[float, float, int]:
        x = vertex[0] * viewport["xscale"] + viewport["xoffset"]
        y = vertex[1] * viewport["yscale"] + viewport["yoffset"]
        return x, y, vertex[2]

    transformed = [transform(vertex) for vertex in vertices]
    used = list(indices[:count])
    if len(used) < count or count % 3:
        raise host.HostModelError("synthetic draw count is not a complete triangle")
    for base in range(0, count, 3):
        tri = [transformed[used[base + i]] for i in range(3)]
        ax, ay, color = tri[0]
        bx, by, _ = tri[1]
        cx, cy, _ = tri[2]
        area = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
        if area == 0:
            continue
        minx = max(0, int(math.floor(min(ax, bx, cx))))
        maxx = min(frame.spec.width - 1, int(math.ceil(max(ax, bx, cx))))
        miny = max(0, int(math.floor(min(ay, by, cy))))
        maxy = min(frame.spec.height - 1, int(math.ceil(max(ay, by, cy))))
        for y in range(miny, maxy + 1):
            py = y + 0.5
            for x in range(minx, maxx + 1):
                px = x + 0.5
                c0 = (bx - ax) * (py - ay) - (by - ay) * (px - ax)
                c1 = (cx - bx) * (py - by) - (cy - by) * (px - bx)
                c2 = (ax - cx) * (py - cy) - (ay - cy) * (px - cx)
                if area > 0:
                    inside = c0 >= 0 and c1 >= 0 and c2 >= 0
                else:
                    inside = c0 <= 0 and c1 <= 0 and c2 <= 0
                if inside:
                    frame.set_pixel_dword(x, y, color)


def cpu_reference_triangle(spec: FramebufferSpec,
                           vertices: Sequence[tuple[float, float, int]],
                           indices: Sequence[int],
                           rgba: tuple[int, int, int, int]) -> Framebuffer:
    """Independent reference path built from fixed constants, not decoded state."""
    r, g, b, a = rgba
    if spec.pixel_format == "RGBA8":
        color = r | (g << 8) | (b << 16) | (a << 24)
    elif spec.pixel_format == "BGRA8":
        color = b | (g << 8) | (r << 16) | (a << 24)
    else:
        raise host.HostModelError(f"unsupported test pixel format: {spec.pixel_format}")
    frame = Framebuffer(spec)
    full_viewport = {
        "xoffset": spec.width / 2.0, "xscale": spec.width / 2.0,
        "yoffset": spec.height / 2.0, "yscale": spec.height / 2.0,
    }
    normalized = [(x, y, color) for x, y in vertices]
    _rasterize_triangle(frame, normalized, indices, len(indices), full_viewport)
    return frame


@dataclass(frozen=True)
class VertexBufferBinding:
    resource: HostResource
    stride: int = 12


def execute_decoded_triangle(decoded: Mapping, target: HostResource,
                             index: HostResource,
                             vertex_binding: VertexBufferBinding,
                             sentinel: int = 0xA5) -> Framebuffer:
    """Explicitly execute the decoded draw packet over bound host resources."""
    if len(decoded["draws"]) != 1:
        raise host.HostModelError("V3 expects exactly one decoded draw")
    draw = decoded["draws"][0]
    if draw["prim_type"] != DI_PT_TRILIST or draw["source_select"] != DI_SRC_SEL_DMA:
        raise host.HostModelError("decoded draw is not an indexed triangle list")
    if draw["index_size"] != INDEX4_SIZE_16_BIT or draw["instances"] != 1:
        raise host.HostModelError("decoded draw is not one 16-bit indexed instance")
    target.validate(write=True)
    vertex_binding.resource.validate()
    index.validate()
    target_size = int(decoded["target_size"])
    if int(decoded["target_iova"]) != target.mapping.address:
        raise host.HostModelError("decoded target base differs from bound mapping")
    if int(draw["index_iova"]) != index.mapping.address:
        raise host.HostModelError("decoded index base differs from bound mapping")
    spec = decoded_spec(decoded, sentinel)
    if spec.size != target_size or len(target.data) != target_size:
        raise host.HostModelError("decoded target size and pitch/height disagree")
    frame = Framebuffer(spec, target.data)

    max_indices = int(draw["max_indices"])
    count = int(draw["count"])
    first_index = int(draw["first_index"])
    if count > max_indices or first_index + count > max_indices:
        raise host.HostModelError("decoded draw exceeds bound index buffer")
    index_bytes_count = max_indices * 2
    if index_bytes_count > index.mapping.size:
        raise host.HostModelError("index access exceeds bound index mapping")
    raw_indices = bytes(index.data[:index_bytes_count])
    indices = list(struct.unpack("<%dH" % max_indices, raw_indices))
    indices = indices[first_index:first_index + count]

    vertex_bytes = bytes(vertex_binding.resource.data)
    if len(vertex_bytes) != vertex_binding.resource.mapping.size:
        raise host.HostModelError("vertex data and mapping size disagree")
    if len(vertex_bytes) % vertex_binding.stride:
        raise host.HostModelError("vertex buffer is not a whole number of vertices")
    vertex_count = len(vertex_bytes) // vertex_binding.stride
    if any(index_value >= vertex_count for index_value in indices):
        raise host.HostModelError("16-bit index exceeds the bound vertex buffer")
    vertices = []
    for i in range(vertex_count):
        x, y, color = struct.unpack_from("<ffI", vertex_bytes, i * vertex_binding.stride)
        vertices.append((x, y, color))
    viewport = decoded.get("viewport")
    if not viewport:
        raise host.HostModelError("decoded draw has no viewport")
    _rasterize_triangle(frame, vertices, indices, count, viewport)
    return frame


def clear_stream_sha256(words: Sequence[int]) -> str:
    payload = struct.pack("<%dI" % len(words), *[host.u32(word) for word in words])
    return hashlib.sha256(payload).hexdigest()
