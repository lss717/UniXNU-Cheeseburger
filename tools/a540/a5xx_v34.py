# SPDX-License-Identifier: MIT
"""Host-only A540 V3.4 fixed sysmem-style offscreen triangle template.

The V3.2/V3.3 344-dword vector remains unchanged. V3.4 builds a new fixed
single-target/single-sample/no-depth/no-texture/no-blend sysmem-style stream
from an explicit ordered operation list. Relocation positions are generated at
encode time and independently reconstructed from decoded PM4 packets.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import Any, Iterable, Mapping, Sequence

import a5xx_host as host
import a5xx_offscreen as off
import a5xx_v31 as v31
import a5xx_v33 as v33

PAGE_SIZE = v33.PAGE_SIZE
U32_MASK = v33.U32_MASK
U64_MASK = v33.U64_MASK

# PM4 opcodes from pinned Mesa 25.0.7 adreno_pm4.xml.
CP_SET_DRAW_STATE = 0x43
CP_SET_VISIBILITY_OVERRIDE = 0x64
CP_SET_RENDER_MODE = 0x6C
CP_SKIP_IB2_ENABLE_GLOBAL = 0x1D
CP_EVENT_WRITE = host.CP_EVENT_WRITE
CP_NOP = host.CP_NOP
CP_WAIT_FOR_IDLE = host.CP_WAIT_FOR_IDLE
CP_LOAD_STATE4 = v31.CP_LOAD_STATE4
CP_DRAW_INDX_OFFSET = off.CP_DRAW_INDX_OFFSET

# Event values from pinned Mesa 25.0.7 adreno_pm4.xml.
EVENT_CACHE_FLUSH_TS = host.CACHE_FLUSH_TS
EVENT_PC_CCU_INVALIDATE_COLOR = 25
EVENT_LRZ_FLUSH = 38
EVENT_PC_CCU_FLUSH_COLOR_TS = 29
EVENT_PC_CCU_FLUSH_DEPTH_TS = 28

# Register offsets resolved against pinned a5xx.xml and the validated V3.1
# vector. Only offsets/values used by this fixed subset are listed.
REG_UCHE_CACHE_INVALIDATE_MIN_LO = 0x0E91
REG_RB_MODE_CNTL = 0x0CC6
REG_RB_DBG_ECO_CNTL = 0x0CC4
REG_VFD_MODE_CNTL = 0x0E42
REG_PC_MODE_CNTL = 0x0D02
REG_SP_MODE_CNTL = 0x0EC2
REG_SP_DBG_ECO_CNTL = 0x0EC0
REG_HLSQ_DBG_ECO_CNTL = 0x0E04
REG_VPC_DBG_ECO_CNTL = 0x0E60
REG_TPL1_MODE_CNTL = 0x0F02
REG_HLSQ_TIMEOUT_THRESHOLD_0 = 0x0E00
REG_HLSQ_MODE_CNTL = 0x0E06
REG_VPC_MODE_CNTL = 0x0E62
REG_GRAS_SC_BIN_CNTL = 0xE0A1
REG_VPC_FS_PRIMITIVEID_CNTL = 0xE2A0
REG_VPC_SO_OVERRIDE = 0xE2A2
REG_PC_GS_PARAM = 0xE38E
REG_PC_HS_PARAM = 0xE38F
REG_TPL1_TP_FS_ROTATION_CNTL = 0xE764
REG_SP_HS_CTRL_REG0 = 0xE600
REG_SP_GS_CTRL_REG0 = 0xE640
REG_TPL1_VS_TEX_COUNT = 0xE700
REG_TPL1_FS_TEX_COUNT = 0xE750
REG_RB_CLEAR_CNTL = 0xE21C
REG_PC_POWER_CNTL = 0xE3B0
REG_VFD_POWER_CNTL = 0xE4F0
REG_RB_CCU_CNTL = 0x0CC7
REG_RB_CNTL = off.REG_A5XX_RB_CNTL
REG_RB_RENDER_CNTL = 0xE141
REG_GRAS_SC_CNTL = off.REG_A5XX_GRAS_SC_CNTL
REG_RB_DEPTH_BUFFER_INFO = 0xE1B2
REG_GRAS_SU_DEPTH_BUFFER_INFO = 0xE098
REG_RB_DEPTH_FLAG_BUFFER_BASE_LO = 0xE240
REG_RB_STENCIL_INFO = 0xE1C1
REG_RB_MRT_BUF_INFO = 0xE152
REG_SP_FS_MRT_REG = 0xE5D3
REG_RB_MRT_FLAG_BUFFER = 0xE243
REG_TPL1_TP_RAS_MSAA_CNTL = 0xE704
REG_RB_RAS_MSAA_CNTL = 0xE142
REG_GRAS_SC_RAS_MSAA_CNTL = 0xE0A2
REG_GRAS_LRZ_CNTL = 0xE100
REG_GRAS_SC_SCREEN_SCISSOR_TL_0 = v31.REG_GRAS_SC_SCREEN_SCISSOR_TL_0
REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0 = v31.REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0
REG_GRAS_SC_WINDOW_SCISSOR_TL = 0xE0EA
REG_RB_WINDOW_OFFSET = 0xE1D0
REG_RB_RESOLVE_CNTL_1 = 0xE211
REG_PC_RASTER_CNTL = 0xE388
REG_GRAS_SU_CONSERVATIVE_RAS_CNTL = 0xE099
REG_GRAS_SC_SCREEN_SCISSOR_CNTL = 0xE0A4
REG_SP_VS_CONFIG_MAX_CONST = 0xE58A
REG_SP_FS_CONFIG_MAX_CONST = 0xE58B
REG_UNKNOWN_E292 = 0xE292
REG_HLSQ_UPDATE_CNTL = 0xE78A

A540_NUM_SP_CORES = 4
POWER_CONTROL_VALUE = A540_NUM_SP_CORES - 1
WIDTH = v31.FIXED_WIDTH
HEIGHT = v31.FIXED_HEIGHT
PITCH = v31.FIXED_PITCH
BR = (WIDTH - 1) | ((HEIGHT - 1) << 16)
TARGET_INFO = v31.RB5_R8G8B8A8_UNORM | (v31.SWAP_WXYZ << 13)
TARGET_PITCH_DWORDS = PITCH >> 6
TARGET_ARRAY_PITCH_DWORDS = v31.FIXED_SPEC.size >> 6
VIEWPORT_WORDS = (
    off.f32_bits(WIDTH / 2.0), off.f32_bits(WIDTH / 2.0),
    off.f32_bits(HEIGHT / 2.0), off.f32_bits(HEIGHT / 2.0),
    off.f32_bits(0.5), off.f32_bits(0.5),
)
SCISSOR_SCREEN = (0, BR)
SCISSOR_VIEWPORT = (0, BR)
WINDOW_SCISSOR = (0, BR)


class V34Error(v33.V33Error):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise V34Error(message)


@dataclass(frozen=True)
class BeginStage:
    name: str


@dataclass(frozen=True)
class EndStage:
    name: str


@dataclass(frozen=True)
class Pkt4:
    reg: int
    payload: tuple[int, ...]


@dataclass(frozen=True)
class Pkt7:
    opcode: int
    payload: tuple[int, ...]


@dataclass(frozen=True)
class WaitIdle:
    pass


@dataclass(frozen=True)
class RelocPkt4:
    reg: int
    payload: tuple[int, ...]
    field: int
    site: str
    kind: str
    addend: int
    access_size: int
    write: bool
    required_valid_length: int
    stage: str


@dataclass(frozen=True)
class RelocPkt7:
    opcode: int
    payload: tuple[int, ...]
    field: int
    site: str
    kind: str
    addend: int
    access_size: int
    write: bool
    required_valid_length: int
    stage: str


@dataclass(frozen=True)
class RelocationSlot:
    site: str
    kind: str
    addend: int
    word_index: int
    access_size: int
    write: bool
    required_valid_length: int
    stage: str


@dataclass(frozen=True)
class BoundRelocation:
    slot: RelocationSlot
    handle: int
    generation: int


@dataclass(frozen=True)
class V34Plan:
    relocations: tuple[BoundRelocation, ...]


@dataclass(frozen=True)
class StateSpan:
    name: str
    first_word: int
    end_word: int


@dataclass(frozen=True)
class ObservedRelocation:
    slot: RelocationSlot
    address: int


@dataclass(frozen=True)
class V34Template:
    words: tuple[int, ...]
    slots: tuple[RelocationSlot, ...]
    state_spans: tuple[StateSpan, ...]
    code_spans: tuple[tuple[int, int], ...]
    sequence: int
    extra_leading_nops: int = 0
    prior_pollution: bool = False


@dataclass(frozen=True)
class V34Decoded:
    words: tuple[int, ...]
    packets: tuple[host.DecodedPacket, ...]
    addresses: Mapping[str, int]
    observed: tuple[ObservedRelocation, ...]
    state_spans: tuple[StateSpan, ...]
    code_spans: tuple[tuple[int, int], ...]
    registers: Mapping[int, int]
    packet_count: int


@dataclass(frozen=True)
class V34Result:
    words: tuple[int, ...]
    plan: V34Plan
    resolved: v33.ResolvedLayout
    addresses: Mapping[str, int]
    decoded: V34Decoded
    changed_dword_indices: tuple[int, ...]


def _pkt4(reg: int, *values: int) -> Pkt4:
    return Pkt4(reg, tuple(host.u32(value) for value in values))


def _pkt7(opcode: int, *values: int) -> Pkt7:
    return Pkt7(opcode, tuple(host.u32(value) for value in values))


def _reloc4(reg: int, payload: Sequence[int], field: int, *, site: str,
            kind: str, addend: int, access_size: int, write: bool,
            required_valid_length: int, stage: str) -> RelocPkt4:
    values = list(host.u32(value) for value in payload)
    require(0 <= field <= len(values) - 2, f"{site} relocation field is out of range")
    values[field] = 0
    values[field + 1] = 0
    return RelocPkt4(reg, tuple(values), field, site, kind, addend,
                     access_size, write, required_valid_length, stage)


def _reloc7(opcode: int, payload: Sequence[int], field: int, *, site: str,
            kind: str, addend: int, access_size: int, write: bool,
            required_valid_length: int, stage: str) -> RelocPkt7:
    values = list(host.u32(value) for value in payload)
    require(0 <= field <= len(values) - 2, f"{site} relocation field is out of range")
    values[field] = 0
    values[field + 1] = 0
    return RelocPkt7(opcode, tuple(values), field, site, kind, addend,
                     access_size, write, required_valid_length, stage)


def _v31_program_vfd_ops(pair: v31.ProgramPair, sequence: int) -> list[object]:
    """Lift the validated V3.1 program/VFD packet slice into typed V3.4 ops."""
    fixed = v31.build_v31_triangle_words(pair, sequence)
    packets = host.decode_stream(fixed)
    start = None
    end = None
    for index, packet in enumerate(packets):
        if (packet.packet_type == 4 and
                packet.identifier == v31.REG_HLSQ_VS_CONFIG and start is None):
            start = index
        if (start is not None and packet.packet_type == 4 and
                packet.identifier == v31.REG_VFD_CONTROL_0):
            end = index
            break
    require(start is not None and end is not None and start <= end,
            "V3.1 program/VFD packet slice was not found")
    ops: list[object] = []
    for packet in packets[start:end + 1]:
        if packet.packet_type == 4:
            payload = list(packet.payload)
            if packet.identifier == v31.REG_SP_VS_OBJ_START_LO:
                ops.append(_reloc4(
                    packet.identifier, payload, 0, site="vs_object",
                    kind="vs_code", addend=0, access_size=128, write=False,
                    required_valid_length=128, stage="program_vfd"))
            elif packet.identifier == v31.REG_SP_FS_OBJ_START_LO:
                ops.append(_reloc4(
                    packet.identifier, payload, 0, site="fs_object",
                    kind="fs_code", addend=0, access_size=128, write=False,
                    required_valid_length=128, stage="program_vfd"))
            elif packet.identifier == v31.REG_VFD_FETCH:
                ops.append(_reloc4(
                    packet.identifier, payload, 0, site="vertex_fetch0",
                    kind="vertex", addend=0, access_size=36, write=False,
                    required_valid_length=36, stage="program_vfd"))
            elif packet.identifier == v31.REG_VFD_FETCH + 4:
                ops.append(_reloc4(
                    packet.identifier, payload, 0, site="vertex_fetch1",
                    kind="vertex", addend=8, access_size=28, write=False,
                    required_valid_length=36, stage="program_vfd"))
            else:
                ops.append(_pkt4(packet.identifier, *payload))
        elif packet.packet_type == 7:
            ops.append(_pkt7(packet.identifier, *packet.payload))
        else:
            raise V34Error("unexpected PM4 packet type in V3.1 program slice")
    return ops


def _pollution_ops() -> list[object]:
    """A valid PM4 fragment representing state left by an earlier draw."""
    return [
        BeginStage("prior_pollution"),
        _pkt4(REG_GRAS_SC_SCREEN_SCISSOR_TL_0, 0, 0),
        _pkt4(REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0, 0, 0),
        _pkt4(REG_GRAS_SC_WINDOW_SCISSOR_TL, 0, 0),
        _pkt4(v31.REG_GRAS_CL_VPORT_XOFFSET_0, 0, 0, 0, 0, 0, 0),
        _pkt4(REG_RB_MRT_BUF_INFO, 0, 0, 0, 0, 0),
        _pkt4(v31.REG_RB_RENDER_COMPONENTS, 0),
        _pkt4(v31.REG_RB_DEPTH_CNTL, 0x5F),
        _pkt4(v31.REG_SP_BLEND_CNTL, 0x1FF),
        _pkt4(v31.REG_RB_BLEND_CNTL, 0xFF),
        _pkt4(REG_RB_RENDER_CNTL, 0),
        _pkt4(REG_GRAS_SC_CNTL, 0),
        EndStage("prior_pollution"),
    ]


def expected_v34_ops(pair: v31.ProgramPair, sequence: int = 0x22220001, *,
                     extra_leading_nops: int = 0,
                     prior_pollution: bool = False) -> tuple[object, ...]:
    """Canonical ordered V3.4 operation list used by encoder and decoder."""
    if extra_leading_nops < 0 or extra_leading_nops > 16:
        raise V34Error("leading NOP payload length must be in [0,16]")
    ops: list[object] = []
    if extra_leading_nops:
        ops.append(_pkt7(CP_NOP, *([0] * extra_leading_nops)))
    if prior_pollution:
        ops.extend(_pollution_ops())

    program = v31.derive_program_registers(pair)
    ops.extend([
        BeginStage("restore"),
        # fd5_set_render_mode(ring, BYPASS), without optional MESA_DEBUG markers.
        _pkt7(CP_SET_RENDER_MODE, 1, 0, 0, 0, 0),
        # fd5_cache_flush(): UCHE invalidate range plus WFI.
        _pkt4(REG_UCHE_CACHE_INVALIDATE_MIN_LO, 0, 0, 0, 0, 0x12),
        WaitIdle(),
        # fd5_emit_restore(): fixed A540 values from pinned fd5_emit.c.
        _pkt4(REG_HLSQ_UPDATE_CNTL, 0x000FFFFF),
        _pkt4(v31.REG_PC_RESTART_INDEX, 0xFFFFFFFF),
        _pkt4(REG_PC_RASTER_CNTL, 0x12),
        _pkt4(REG_GRAS_SU_CONSERVATIVE_RAS_CNTL, 0),
        _pkt4(REG_GRAS_SC_SCREEN_SCISSOR_CNTL, 0),
        _pkt4(REG_SP_VS_CONFIG_MAX_CONST, 0),
        _pkt4(REG_SP_FS_CONFIG_MAX_CONST, 0),
        _pkt4(REG_UNKNOWN_E292, 0, 0),
        _pkt4(REG_RB_MODE_CNTL, 0x44),
        _pkt4(REG_RB_DBG_ECO_CNTL, 0x00100000),
        _pkt4(REG_VFD_MODE_CNTL, 0),
        _pkt4(REG_PC_MODE_CNTL, 0x1F),
        _pkt4(REG_SP_MODE_CNTL, 0x1E),
        # A540 branch (gpu_id == 540).
        _pkt4(REG_SP_DBG_ECO_CNTL, 0x800),
        _pkt4(REG_HLSQ_DBG_ECO_CNTL, 0),
        _pkt4(REG_VPC_DBG_ECO_CNTL, 0x800400),
        _pkt4(REG_TPL1_MODE_CNTL, 0x544),
        _pkt4(REG_HLSQ_TIMEOUT_THRESHOLD_0, 0x80, 0),
        _pkt4(REG_VPC_DBG_ECO_CNTL, 0x400),
        _pkt4(REG_HLSQ_MODE_CNTL, 1),
        _pkt4(REG_VPC_MODE_CNTL, 0),
        _pkt7(CP_SET_DRAW_STATE, 0x00040000, 0, 0),
        _pkt4(REG_GRAS_SC_BIN_CNTL, 0),
        _pkt4(REG_VPC_FS_PRIMITIVEID_CNTL, 0xFF),
        _pkt4(REG_VPC_SO_OVERRIDE, 1),
        _pkt4(REG_PC_GS_PARAM, 0),
        _pkt4(REG_PC_HS_PARAM, 0),
        _pkt4(REG_TPL1_TP_FS_ROTATION_CNTL, 0),
        _pkt4(REG_SP_HS_CTRL_REG0, 0),
        _pkt4(REG_SP_GS_CTRL_REG0, 0),
        _pkt4(REG_TPL1_VS_TEX_COUNT, 0, 0, 0, 0),
        _pkt4(REG_TPL1_FS_TEX_COUNT, 0, 0),
        _pkt4(REG_RB_CLEAR_CNTL, 0),
        EndStage("restore"),

        BeginStage("sysmem_prep"),
        _pkt7(CP_SKIP_IB2_ENABLE_GLOBAL, 0),
        _pkt7(CP_EVENT_WRITE, EVENT_PC_CCU_INVALIDATE_COLOR),
        _pkt4(REG_PC_POWER_CNTL, POWER_CONTROL_VALUE),
        _pkt4(REG_VFD_POWER_CNTL, POWER_CONTROL_VALUE),
        WaitIdle(),
        _pkt4(REG_RB_CCU_CNTL, 0x10000000),
        _pkt4(REG_RB_CNTL, 0x00020000),
        _pkt4(REG_GRAS_SC_WINDOW_SCISSOR_TL, *WINDOW_SCISSOR),
        _pkt4(REG_RB_RESOLVE_CNTL_1, *SCISSOR_SCREEN),
        _pkt4(REG_RB_WINDOW_OFFSET, 0),
        _pkt4(REG_VPC_SO_OVERRIDE, 0),
        _pkt7(CP_SET_VISIBILITY_OVERRIDE, 1),
        # emit_zs(ring, NULL, NULL)
        _pkt4(REG_RB_DEPTH_BUFFER_INFO, 0, 0, 0, 0, 0),
        _pkt4(REG_GRAS_SU_DEPTH_BUFFER_INFO, 0),
        _pkt4(REG_RB_DEPTH_FLAG_BUFFER_BASE_LO, 0, 0, 0),
        _pkt4(REG_RB_STENCIL_INFO, 0),
    ])
    # emit_mrt(ring, 1, {BGRA8 linear target}, NULL), including the seven
    # inactive MRT descriptors that the pinned function still emits.
    for i in range(8):
        if i == 0:
            ops.append(_reloc4(
                REG_RB_MRT_BUF_INFO, (TARGET_INFO, TARGET_PITCH_DWORDS,
                                      TARGET_ARRAY_PITCH_DWORDS, 0, 0), 3,
                site="target", kind="target", addend=0,
                access_size=v31.FIXED_SPEC.size, write=True,
                required_valid_length=v31.FIXED_SPEC.size,
                stage="sysmem_prep"))
            ops.append(_pkt4(REG_SP_FS_MRT_REG + i, v31.RB5_R8G8B8A8_UNORM))
        else:
            ops.append(_pkt4(REG_RB_MRT_BUF_INFO + 7 * i, 0, 0, 0, 0, 0))
            ops.append(_pkt4(REG_SP_FS_MRT_REG + i, 0))
        ops.append(_pkt4(REG_RB_MRT_FLAG_BUFFER + 4 * i, 0, 0, 0, 0))
    ops.extend([
        # emit_msaa(samples=1) -> three two-dword pairs.
        _pkt4(REG_TPL1_TP_RAS_MSAA_CNTL, 0, 4),
        _pkt4(REG_RB_RAS_MSAA_CNTL, 0, 4),
        _pkt4(REG_GRAS_SC_RAS_MSAA_CNTL, 0, 4),
        EndStage("sysmem_prep"),

        BeginStage("draw_state"),
        _pkt4(v31.REG_GRAS_SC_SCREEN_SCISSOR_TL_0, *SCISSOR_SCREEN),
        _pkt4(v31.REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0, *SCISSOR_VIEWPORT),
        _pkt4(v31.REG_GRAS_CL_VPORT_XOFFSET_0, *VIEWPORT_WORDS),
        _pkt4(v31.REG_RB_MRT_CONTROL0, program["rb_mrt_control0"]),
        _pkt4(v31.REG_RB_MRT_BLEND_CONTROL0,
              program["rb_mrt_blend_control0"]),
        _pkt4(v31.REG_SP_BLEND_CNTL, program["sp_blend_cntl"]),
        _pkt4(v31.REG_RB_BLEND_CNTL, program["rb_blend_cntl"]),
        _pkt4(v31.REG_RB_RENDER_COMPONENTS,
              program["rb_render_components"]),
        _pkt4(v31.REG_RB_FS_OUTPUT_CNTL, program["rb_fs_output_cntl"]),
        _pkt4(v31.REG_SP_FS_OUTPUT_CNTL, program["sp_fs_output_cntl"]),
        _pkt4(v31.REG_RB_ALPHA_CONTROL, 0),
        _pkt4(v31.REG_RB_STENCIL_CONTROL, 0),
        _pkt4(v31.REG_RB_STENCILREFMASK, 0, 0),
        _pkt4(v31.REG_RB_DEPTH_CNTL, 0x1C),
        _pkt4(v31.REG_RB_DEPTH_PLANE_CNTL, 0),
        _pkt4(v31.REG_GRAS_SU_DEPTH_PLANE_CNTL, 0),
        _pkt4(v31.REG_GRAS_SU_CNTL, 0x10),
        _pkt4(v31.REG_GRAS_SU_POINT_MINMAX, 0x00100010),
        _pkt4(v31.REG_GRAS_SU_POINT_SIZE, 0x10),
        _pkt4(v31.REG_GRAS_SU_POLY_OFFSET_SCALE, 0, 0, 0),
        _pkt4(v31.REG_GRAS_CL_CNTL, 0),
        _pkt4(v31.REG_PC_PRIMITIVE_CNTL, program["pc_primitive_cntl"]),
        EndStage("draw_state"),

        BeginStage("program_vfd"),
        *_v31_program_vfd_ops(pair, sequence),
        EndStage("program_vfd"),

        BeginStage("draw"),
        _pkt4(v31.REG_VFD_INDEX_OFFSET, 0, 0),
        _pkt4(v31.REG_PC_RESTART_INDEX, 0xFFFFFFFF),
        # fd5_emit_render_cntl(blit=false, binning=false)
        _pkt4(REG_RB_RENDER_CNTL, 0x8),
        _pkt4(REG_GRAS_SC_CNTL, 0x8),
        _reloc7(CP_DRAW_INDX_OFFSET,
                (off.DI_PT_TRILIST | (off.DI_SRC_SEL_DMA << 6) |
                 (off.DI_IGNORE_VISIBILITY << 8) |
                 (off.INDEX4_SIZE_16_BIT << 10),
                 1, 3, 0, 0, 0, 3), 4,
                site="index", kind="index", addend=0, access_size=6,
                write=False, required_valid_length=6, stage="draw"),
        EndStage("draw"),

        BeginStage("sysmem_fini"),
        _pkt7(CP_SKIP_IB2_ENABLE_GLOBAL, 0),
        # fd5_emit_lrz_flush()
        _pkt4(REG_GRAS_LRZ_CNTL, 1),
        _pkt7(CP_EVENT_WRITE, EVENT_LRZ_FLUSH),
        _pkt4(REG_GRAS_LRZ_CNTL, 0),
        _reloc7(CP_EVENT_WRITE,
                (EVENT_PC_CCU_FLUSH_COLOR_TS, 0, 0, 0), 1,
                site="sysmem_flush_color", kind="marker", addend=0,
                access_size=4, write=True, required_valid_length=16,
                stage="sysmem_fini"),
        _reloc7(CP_EVENT_WRITE,
                (EVENT_PC_CCU_FLUSH_DEPTH_TS, 0, 0, 0), 1,
                site="sysmem_flush_depth", kind="marker", addend=0,
                access_size=4, write=True, required_valid_length=16,
                stage="sysmem_fini"),
        EndStage("sysmem_fini"),

        BeginStage("fence"),
        # fd_pipe_emit_fence() form: CP_EVENT_WRITE count4, CACHE_FLUSH_TS,
        # marker address, fence value. The marker addend 8 models a separate
        # control slot inside the fixed 16-byte host marker buffer; IRQ is an
        # external kernel/host delivery, not encoded in the packet flags.
        _reloc7(CP_EVENT_WRITE, (EVENT_CACHE_FLUSH_TS, 0, 0, sequence), 1,
                site="completion_fence", kind="marker", addend=8,
                access_size=4, write=True, required_valid_length=16,
                stage="fence"),
        EndStage("fence"),
    ])
    return tuple(ops)


def _encode_ops(ops: Sequence[object], sequence: int, extra_leading_nops: int,
                prior_pollution: bool) -> V34Template:
    enc = host.Pm4Encoder()
    slots: list[RelocationSlot] = []
    spans: list[StateSpan] = []
    code_spans: list[tuple[int, int]] = []
    stage_starts: dict[str, int] = {}
    for op in ops:
        if isinstance(op, BeginStage):
            require(op.name not in stage_starts, f"duplicate stage start {op.name}")
            stage_starts[op.name] = len(enc.words)
        elif isinstance(op, EndStage):
            require(op.name in stage_starts, f"stage end without start {op.name}")
            start = stage_starts.pop(op.name)
            spans.append(StateSpan(op.name, start, len(enc.words)))
        elif isinstance(op, WaitIdle):
            enc.wait_for_idle()
        elif isinstance(op, Pkt4):
            enc.pkt4(op.reg, op.payload)
        elif isinstance(op, Pkt7):
            before = len(enc.words)
            enc.pkt7(op.opcode, op.payload)
            if (op.opcode == CP_LOAD_STATE4 and len(op.payload) >= 3 and
                    ((op.payload[0] >> 16) & 0x3) == v31.SS4_DIRECT and
                    (op.payload[1] & 0x3) == v31.ST4_SHADER):
                code_spans.append((before + 4, before + 4 + len(op.payload) - 3))
        elif isinstance(op, RelocPkt4):
            before = len(enc.words)
            enc.pkt4(op.reg, op.payload)
            slots.append(RelocationSlot(
                op.site, op.kind, op.addend, before + 1 + op.field,
                op.access_size, op.write, op.required_valid_length, op.stage))
        elif isinstance(op, RelocPkt7):
            before = len(enc.words)
            enc.pkt7(op.opcode, op.payload)
            slots.append(RelocationSlot(
                op.site, op.kind, op.addend, before + 1 + op.field,
                op.access_size, op.write, op.required_valid_length, op.stage))
        else:
            raise V34Error(f"unknown V3.4 operation {type(op).__name__}")
    require(not stage_starts, "unclosed V3.4 state stage")
    return V34Template(
        tuple(host.u32(word) for word in enc.words), tuple(slots),
        tuple(spans), tuple(code_spans), sequence, extra_leading_nops,
        prior_pollution)


def build_v34_template(pair: v31.ProgramPair, sequence: int = 0x22220001, *,
                       extra_leading_nops: int = 0,
                       prior_pollution: bool = False) -> V34Template:
    ops = expected_v34_ops(pair, sequence,
                           extra_leading_nops=extra_leading_nops,
                           prior_pollution=prior_pollution)
    template = _encode_ops(ops, sequence, extra_leading_nops, prior_pollution)
    validate_v34_template(template, pair)
    return template


def _check_exact_packet(packet: host.DecodedPacket, op: Pkt4 | Pkt7,
                        expected_offset: int, pair: v31.ProgramPair) -> None:
    require(packet.offset == expected_offset,
            f"packet offset gap at {packet.offset} != {expected_offset}")
    if isinstance(op, Pkt4):
        require(packet.packet_type == 4 and packet.identifier == op.reg and
                packet.payload == op.payload,
                f"type-4 packet mismatch at dword {packet.offset}")
    else:
        if op.opcode == CP_NOP:
            require(packet.packet_type == 7 and
                    packet.identifier == CP_NOP and
                    packet.skipped_dwords == len(op.payload),
                    f"NOP length mismatch at dword {packet.offset}")
            return
        require(packet.packet_type == 7 and packet.identifier == op.opcode and
                packet.payload == op.payload,
                f"type-7 packet mismatch at dword {packet.offset}")
        if op.opcode == CP_LOAD_STATE4 and len(op.payload) >= 3:
            src = (op.payload[0] >> 16) & 0x3
            state_type = op.payload[1] & 0x3
            if src == v31.SS4_DIRECT and state_type == v31.ST4_SHADER:
                code = op.payload[3:]
                block = (op.payload[0] >> 18) & 0xF
                variant = (pair.vs if block == v31.SB4_VS_SHADER else
                           pair.fs if block == v31.SB4_FS_SHADER else None)
                require(variant is not None and
                        tuple(code) == variant.binary_words,
                        "inline shader payload differs from compiled AIR variant")


def decode_v34_stream(words: Sequence[int], pair: v31.ProgramPair,
                      *, sequence: int = 0x22220001,
                      extra_leading_nops: int = 0,
                      prior_pollution: bool = False) -> V34Decoded:
    """Independently decode and validate every canonical V3.4 packet.

    Relocation positions are derived from decoded packet headers, never from
    a supplied relocation table. Stale/offset tables are rejected by comparing
    against this independent observation.
    """
    stream = [host.u32(word) for word in words]
    packets = host.decode_stream(stream)
    ops = expected_v34_ops(pair, sequence,
                           extra_leading_nops=extra_leading_nops,
                           prior_pollution=prior_pollution)
    packet_index = 0
    word_cursor = 0
    observed: list[ObservedRelocation] = []
    spans: list[StateSpan] = []
    code_spans: list[tuple[int, int]] = []
    stage_starts: dict[str, int] = {}
    registers: dict[int, int] = {}
    for op in ops:
        if isinstance(op, BeginStage):
            require(op.name not in stage_starts,
                    f"duplicate decoder stage {op.name}")
            stage_starts[op.name] = (packets[packet_index].offset
                                     if packet_index < len(packets) else len(stream))
            continue
        if isinstance(op, EndStage):
            require(op.name in stage_starts,
                    f"decoder stage end without start {op.name}")
            start = stage_starts.pop(op.name)
            end = (packets[packet_index].offset
                   if packet_index < len(packets) else len(stream))
            spans.append(StateSpan(op.name, start, end))
            continue
        require(packet_index < len(packets),
                f"stream ended before expected state at word {word_cursor}")
        packet = packets[packet_index]
        if isinstance(op, WaitIdle):
            require(packet.offset == word_cursor and packet.packet_type == 7 and
                    packet.identifier == CP_WAIT_FOR_IDLE and not packet.payload,
                    f"expected CP_WAIT_FOR_IDLE at word {word_cursor}")
            word_cursor = packet.offset + packet.total_dwords
            packet_index += 1
        elif isinstance(op, (Pkt4, Pkt7)):
            _check_exact_packet(packet, op, word_cursor, pair)
            if isinstance(op, Pkt4):
                for i, value in enumerate(packet.payload):
                    registers[packet.identifier + i] = value
            else:
                if (op.opcode == CP_LOAD_STATE4 and len(packet.payload) >= 3 and
                        ((packet.payload[0] >> 16) & 0x3) == v31.SS4_DIRECT and
                        (packet.payload[1] & 0x3) == v31.ST4_SHADER):
                    code_spans.append((packet.offset + 4,
                                       packet.offset + 4 + len(packet.payload) - 3))
            word_cursor = packet.offset + packet.total_dwords
            packet_index += 1
        elif isinstance(op, (RelocPkt4, RelocPkt7)):
            require(packet.offset == word_cursor,
                    f"packet offset gap at {packet.offset} != {word_cursor}")
            if isinstance(op, RelocPkt4):
                require(packet.packet_type == 4 and
                        packet.identifier == op.reg and
                        len(packet.payload) == len(op.payload),
                        f"relocation packet shape mismatch at word {packet.offset}")
                for i, expected in enumerate(op.payload):
                    if i in (op.field, op.field + 1):
                        continue
                    require(packet.payload[i] == expected,
                            f"{op.site} non-address payload changed at index {i}")
                for i, value in enumerate(packet.payload):
                    registers[packet.identifier + i] = value
            else:
                require(packet.packet_type == 7 and
                        packet.identifier == op.opcode and
                        len(packet.payload) == len(op.payload),
                        f"relocation opcode mismatch at word {packet.offset}")
                for i, expected in enumerate(op.payload):
                    if i in (op.field, op.field + 1):
                        continue
                    require(packet.payload[i] == expected,
                            f"{op.site} non-address payload changed at index {i}")
            lo = int(packet.payload[op.field])
            hi = int(packet.payload[op.field + 1])
            address = lo | (hi << 32)
            word_index = packet.offset + 1 + op.field
            slot = RelocationSlot(
                op.site, op.kind, op.addend, word_index, op.access_size,
                op.write, op.required_valid_length, op.stage)
            observed.append(ObservedRelocation(slot, address))
            word_cursor = packet.offset + packet.total_dwords
            packet_index += 1
        else:
            raise V34Error(f"unknown decoder op {type(op).__name__}")
    require(packet_index == len(packets) and word_cursor == len(stream),
            "stream contains trailing/unexpected packets")
    for item in observed:
        start = item.slot.word_index
        end = start + 2
        for code_start, code_end in code_spans:
            require(not (start < code_end and code_start < end),
                    f"relocation {item.slot.site} overlaps inline shader bytes")
    return V34Decoded(
        tuple(stream), tuple(packets),
        {item.slot.site: item.address for item in observed},
        tuple(observed), tuple(spans), tuple(code_spans), registers,
        len(packets))


def _compare_slots(observed: Iterable[ObservedRelocation],
                   expected: Iterable[RelocationSlot]) -> None:
    observed_list = list(observed)
    expected_list = list(expected)
    require(len(observed_list) == len(expected_list),
            "relocation slot count differs from independently decoded slots")
    by_site = {item.slot.site: item.slot for item in observed_list}
    require(len(by_site) == len(observed_list),
            "duplicate decoded relocation site")
    require(set(by_site) == {slot.site for slot in expected_list},
            "relocation site set differs from independently decoded slots")
    for slot in expected_list:
        require(by_site[slot.site] == slot,
                f"stale/misplaced relocation slot for {slot.site}")


def validate_v34_template(template: V34Template, pair: v31.ProgramPair) -> None:
    require(isinstance(template, V34Template), "V3.4 template has wrong type")
    decoded = decode_v34_stream(
        template.words, pair, sequence=template.sequence,
        extra_leading_nops=template.extra_leading_nops,
        prior_pollution=template.prior_pollution)
    _compare_slots(decoded.observed, template.slots)
    for item in decoded.observed:
        require(item.address == 0,
                f"unrelocated template has nonzero address for {item.slot.site}")
    require(decoded.code_spans == template.code_spans,
            "inline shader code spans differ from decoded template")
    require(all(span.first_word <= span.end_word
                for span in template.state_spans),
            "invalid V3.4 state span order")


def bind_v34_plan(template: V34Template, table: v33.BufferTable) -> V34Plan:
    try:
        v33.validate_layout(table)
    except v33.V33Error as exc:
        raise V34Error(str(exc)) from exc
    buffers = table.by_kind()
    relocations = []
    for slot in template.slots:
        require(slot.kind in buffers, f"missing {slot.kind} buffer for {slot.site}")
        buffer = buffers[slot.kind]
        relocations.append(BoundRelocation(slot, buffer.handle, buffer.generation))
    require(len({item.slot.site for item in relocations}) == len(relocations),
            "duplicate relocation site in V3.4 template")
    return V34Plan(tuple(relocations))


def _resolve_slot(table: v33.BufferTable, resolved: v33.ResolvedLayout,
                  bound: BoundRelocation) -> int:
    slot = bound.slot
    buffers = table.by_kind()
    require(slot.kind in buffers, f"missing {slot.kind} buffer for {slot.site}")
    buffer = buffers[slot.kind]
    require(buffer.handle == bound.handle,
            f"{slot.site} handle mismatch for {slot.kind}")
    require(buffer.generation == bound.generation,
            f"{slot.site} stale generation for {slot.kind}")
    require(buffer.active, f"{slot.site} references inactive {slot.kind}")
    if slot.write:
        require(buffer.writable, f"{slot.site} write to read-only {slot.kind}")
    else:
        require(buffer.readable, f"{slot.site} read from inaccessible {slot.kind}")
    require(buffer.valid_length == slot.required_valid_length,
            f"{slot.site} required valid length mismatch")
    require(slot.addend + slot.access_size <= buffer.valid_length,
            f"{slot.site} access leaves valid {slot.kind} length")
    require(buffer.data_offset + slot.addend + slot.access_size <=
            buffer.mapping_size,
            f"{slot.site} access crosses mapping end")
    base = resolved.by_kind()[slot.kind].iova
    address = base + slot.addend
    require(address <= U64_MASK and address + slot.access_size - 1 <= U64_MASK,
            f"{slot.site} resolved address overflows 64-bit")
    return address


def validate_v34_plan(template: V34Template, pair: v31.ProgramPair,
                      table: v33.BufferTable, plan: V34Plan) -> dict[str, int]:
    validate_v34_template(template, pair)
    _compare_slots((ObservedRelocation(item.slot, 0)
                    for item in plan.relocations), template.slots)
    resolved = v33.resolve_layout(table)
    return {bound.slot.site: _resolve_slot(table, resolved, bound)
            for bound in plan.relocations}


def apply_v34_template(template: V34Template, pair: v31.ProgramPair,
                       table: v33.BufferTable,
                       plan: V34Plan | None = None) -> V34Result:
    validate_v34_template(template, pair)
    if plan is None:
        plan = bind_v34_plan(template, table)
    addresses = validate_v34_plan(template, pair, table, plan)
    words = list(template.words)
    for bound in plan.relocations:
        address = addresses[bound.slot.site]
        words[bound.slot.word_index] = host.u32(address & U32_MASK)
        words[bound.slot.word_index + 1] = host.u32(address >> 32)
    decoded = decode_v34_stream(
        words, pair, sequence=template.sequence,
        extra_leading_nops=template.extra_leading_nops,
        prior_pollution=template.prior_pollution)
    _compare_slots(decoded.observed, template.slots)
    for item in decoded.observed:
        require(item.address == addresses[item.slot.site],
                f"relocated decode mismatch for {item.slot.site}")
    for start, end in template.code_spans:
        require(tuple(words[start:end]) == template.words[start:end],
                "relocation modified inline shader bytes")
    permitted = {index for bound in plan.relocations
                 for index in (bound.slot.word_index, bound.slot.word_index + 1)}
    changed = tuple(index for index, (before, after)
                    in enumerate(zip(template.words, words)) if before != after)
    require(set(changed).issubset(permitted),
            "V3.4 relocation changed a non-permitted dword")
    return V34Result(tuple(words), plan, v33.resolve_layout(table),
                     addresses, decoded, changed)


def verify_v34_decoded(decoded: V34Decoded, pair: v31.ProgramPair,
                       table: v33.BufferTable) -> v33.ResolvedLayout:
    resolved = v33.resolve_layout(table)
    by_kind = resolved.by_kind()
    expected = {
        "target": by_kind["target"].iova,
        "vs_object": by_kind["vs_code"].iova,
        "fs_object": by_kind["fs_code"].iova,
        "vertex_fetch0": by_kind["vertex"].iova,
        "vertex_fetch1": by_kind["vertex"].iova + 8,
        "index": by_kind["index"].iova,
        "sysmem_flush_color": by_kind["marker"].iova,
        "sysmem_flush_depth": by_kind["marker"].iova,
        "completion_fence": by_kind["marker"].iova + 8,
    }
    for site, address in expected.items():
        require(decoded.addresses.get(site) == address,
                f"decoded V3.4 address mismatch for {site}")
    require(len(decoded.code_spans) == 2,
            "V3.4 decoded stream must contain two inline shader payloads")
    for (start, end), variant in zip(decoded.code_spans,
                                     (pair.vs, pair.fs)):
        require(end - start == len(variant.binary_words),
                "inline shader span length mismatch")
        require(tuple(decoded.words[start:end]) == variant.binary_words,
                "decoded inline shader bytes differ from compiled variant")
    view = {"registers": decoded.registers}
    require(v31._target_spec(view) == v31.FIXED_SPEC,
            "V3.4 target geometry/format changed")
    require(decoded.registers.get(REG_GRAS_SC_SCREEN_SCISSOR_CNTL) == 0,
            "V3.4 screen scissor control is enabled")
    require(decoded.registers.get(REG_VPC_SO_OVERRIDE) == 0,
            "V3.4 sysmem stream did not enable the non-binning streamout path")
    require(decoded.packet_count == len(decoded.packets),
            "V3.4 packet count changed")
    require(by_kind["target"].writable and by_kind["marker"].writable,
            "V3.4 target/marker buffer is read-only")
    require(by_kind["vertex"].readable and by_kind["index"].readable and
            by_kind["vs_code"].readable and by_kind["fs_code"].readable,
            "V3.4 input buffer is inaccessible")
    return resolved


def execute_v34_decoded(decoded: V34Decoded, pair: v31.ProgramPair,
                        table: v33.BufferTable
                        ) -> tuple[off.Framebuffer, list[dict[str, Any]]]:
    resolved = verify_v34_decoded(decoded, pair, table)
    vertex = resolved.by_kind()["vertex"]
    vertex_mapping = host.IovaMapping(
        address=vertex.iova, size=vertex.valid_length, owner=vertex.owner,
        generation=vertex.generation, readable=vertex.readable,
        writable=vertex.writable, guard_before=vertex.guard_before,
        guard_after=vertex.guard_after, active=True)
    regs = decoded.registers
    indices = list(struct.unpack("<3H", v31.INDEX_BYTES))
    clip_vertices = []
    vertex_colors = []
    for vertex_index in indices:
        xy = v31.decode_vfd_attribute(
            regs, 0, vertex_index, vertex_mapping, v31.VERTEX_BYTES)
        color = v31.decode_vfd_attribute(
            regs, 1, vertex_index, vertex_mapping, v31.VERTEX_BYTES)
        require(len(xy) == 2 and len(color) == 4,
                "V3.4 VFD attributes have unexpected arity")
        clip_vertices.append((xy[0], xy[1], 0.0, 1.0))
        vertex_colors.append(tuple(color))
    view = {"registers": regs}
    return v31._rasterize_decoded_pixels(
        v31._target_spec(view), clip_vertices, vertex_colors, indices,
        v31._viewport_from_registers(regs), v31.FIXED_SENTINEL)


def replay_register_state(packets: Sequence[host.DecodedPacket],
                          initial: Mapping[int, int] | None = None
                          ) -> dict[int, int]:
    regs = dict(initial or {})
    for packet in packets:
        if packet.packet_type == 4:
            for i, value in enumerate(packet.payload):
                regs[packet.identifier + i] = value
    return regs


def critical_final_state() -> dict[int, int]:
    return {
        REG_GRAS_SC_SCREEN_SCISSOR_TL_0: 0,
        REG_GRAS_SC_SCREEN_SCISSOR_TL_0 + 1: BR,
        REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0: 0,
        REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0 + 1: BR,
        REG_GRAS_SC_WINDOW_SCISSOR_TL: 0,
        REG_GRAS_SC_WINDOW_SCISSOR_TL + 1: BR,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0: VIEWPORT_WORDS[0],
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 1: VIEWPORT_WORDS[1],
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 2: VIEWPORT_WORDS[2],
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 3: VIEWPORT_WORDS[3],
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 4: VIEWPORT_WORDS[4],
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 5: VIEWPORT_WORDS[5],
        REG_RB_MRT_BUF_INFO: TARGET_INFO,
        REG_RB_MRT_BUF_INFO + 1: TARGET_PITCH_DWORDS,
        REG_RB_MRT_BUF_INFO + 2: TARGET_ARRAY_PITCH_DWORDS,
        v31.REG_RB_RENDER_COMPONENTS: 0xF,
        v31.REG_RB_DEPTH_CNTL: 0x1C,
        v31.REG_SP_BLEND_CNTL: 0x100,
        v31.REG_RB_BLEND_CNTL: 0xFFFF0000,
        REG_RB_RENDER_CNTL: 0x8,
        REG_GRAS_SC_CNTL: 0x8,
    }


def polluted_state_sample() -> dict[int, int]:
    """Prior-draw register state used only by the offline recovery replay."""
    return {
        REG_GRAS_SC_SCREEN_SCISSOR_TL_0: 0,
        REG_GRAS_SC_SCREEN_SCISSOR_TL_0 + 1: 0,
        REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0: 0,
        REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0 + 1: 0,
        REG_GRAS_SC_WINDOW_SCISSOR_TL: 0,
        REG_GRAS_SC_WINDOW_SCISSOR_TL + 1: 0,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0: 0,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 1: 0,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 2: 0,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 3: 0,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 4: 0,
        v31.REG_GRAS_CL_VPORT_XOFFSET_0 + 5: 0,
        REG_RB_MRT_BUF_INFO: 0,
        REG_RB_MRT_BUF_INFO + 1: 0,
        REG_RB_MRT_BUF_INFO + 2: 0,
        REG_RB_MRT_BUF_INFO + 3: 0,
        REG_RB_MRT_BUF_INFO + 4: 0,
        v31.REG_RB_RENDER_COMPONENTS: 0,
        v31.REG_RB_DEPTH_CNTL: 0x5F,
        v31.REG_SP_BLEND_CNTL: 0x1FF,
        v31.REG_RB_BLEND_CNTL: 0xFF,
        REG_RB_RENDER_CNTL: 0,
        REG_GRAS_SC_CNTL: 0,
    }
