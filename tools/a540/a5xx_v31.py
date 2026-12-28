# SPDX-License-Identifier: MIT
"""Host-only A540 V3.1 triangle model with compiled AIR shader evidence.

The model consumes the exact IR3 binaries and variant metadata produced by the
pinned Mesa/Hakios probe.  It validates VFD, VPC, SP/FS output and program
state, then executes a small high-level semantic mirror of the two audited
shaders.  It does not execute IR3 on a GPU and never opens a device.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import struct
from typing import Any, Mapping, Sequence

import a5xx_host as host
import a5xx_offscreen as off

FIXED_WIDTH = 63
FIXED_HEIGHT = 37
FIXED_PITCH = 320
FIXED_PIXEL_FORMAT = "BGRA8"
FIXED_SENTINEL = 0xA5
FIXED_STRIDE = 12

TARGET_IOVA = 0x00000003_00000000
VERTEX_IOVA = 0x00000004_00000000
INDEX_IOVA = 0x00000005_00000000
MARKER_IOVA = 0x00000006_00000000
VS_CODE_IOVA = 0x00000007_00000000
FS_CODE_IOVA = 0x00000007_00001000

VERTEX_BYTES = bytes(
    struct.pack("<ffBBBB", -0.75, -0.55, 240, 16, 32, 255) +
    struct.pack("<ffBBBB",  0.70, -0.35, 16, 224, 64, 255) +
    struct.pack("<ffBBBB", -0.05,  0.65, 32, 64, 240, 255))
INDEX_BYTES = struct.pack("<3H", 0, 1, 2)
VERTEX_COLORS = ((240, 16, 32, 255), (16, 224, 64, 255), (32, 64, 240, 255))
FIXED_SPEC = off.FramebufferSpec(FIXED_WIDTH, FIXED_HEIGHT, FIXED_PIXEL_FORMAT,
                                 FIXED_PITCH, FIXED_SENTINEL)

REG_GRAS_VS_CL_CNTL = 0xE001
REG_GRAS_CNTL = 0xE005
REG_GRAS_SU_CNTL = 0xE090
REG_GRAS_SU_POINT_MINMAX = 0xE091
REG_GRAS_SU_POINT_SIZE = 0xE092
REG_GRAS_SU_DEPTH_PLANE_CNTL = 0xE094
REG_GRAS_SU_POLY_OFFSET_SCALE = 0xE095
REG_GRAS_SU_DEPTH_BUFFER_INFO = 0xE098
REG_GRAS_SC_RAS_MSAA_CNTL = 0xE0A2
REG_GRAS_SC_DEST_MSAA_CNTL = 0xE0A3
REG_GRAS_CL_CNTL = 0xE000
REG_GRAS_CL_VPORT_XOFFSET_0 = off.REG_A5XX_GRAS_CL_VPORT_XOFFSET_0
REG_GRAS_SC_CNTL = off.REG_A5XX_GRAS_SC_CNTL
REG_GRAS_SC_SCREEN_SCISSOR_CNTL = off.REG_A5XX_GRAS_SC_SCREEN_SCISSOR_CNTL
REG_GRAS_SC_SCREEN_SCISSOR_TL_0 = off.REG_A5XX_GRAS_SC_SCREEN_SCISSOR_TL_0
REG_GRAS_SC_SCREEN_SCISSOR_BR_0 = off.REG_A5XX_GRAS_SC_SCREEN_SCISSOR_BR_0
REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0 = off.REG_A5XX_GRAS_SC_VIEWPORT_SCISSOR_TL_0
REG_GRAS_SC_VIEWPORT_SCISSOR_BR_0 = off.REG_A5XX_GRAS_SC_VIEWPORT_SCISSOR_BR_0
REG_GRAS_SC_WINDOW_SCISSOR_TL = off.REG_A5XX_GRAS_SC_WINDOW_SCISSOR_TL
REG_GRAS_SC_WINDOW_SCISSOR_BR = off.REG_A5XX_GRAS_SC_WINDOW_SCISSOR_BR
REG_PC_RASTER_CNTL = 0xE388
REG_PC_CLIP_CNTL = 0xE389
REG_PC_PRIM_VTX_CNTL = 0xE385
REG_PC_PRIMITIVE_CNTL = 0xE384
REG_PC_RESTART_INDEX = 0xE38C
REG_VPC_CNTL_0 = 0xE280
REG_VPC_VARYING_INTERP = 0xE282
REG_VPC_VARYING_PS_REPL = 0xE28A
REG_VPC_VAR_DISABLE = 0xE294
REG_VPC_GS_SIV_CNTL = 0xE298
REG_VPC_CLIP_CNTL = 0xE29A
REG_VPC_PACK = 0xE29D
REG_VPC_SO_OVERRIDE = 0xE2A2
REG_VFD_CONTROL_0 = 0xE400
REG_VFD_CONTROL_1 = 0xE401
REG_VFD_INDEX_OFFSET = 0xE408
REG_VFD_INSTANCE_START_OFFSET = 0xE409
REG_VFD_FETCH = 0xE40A
REG_VFD_DECODE = 0xE48A
REG_VFD_DEST_CNTL = 0xE4CA
REG_SP_SP_CNTL = 0xE580
REG_SP_VS_CONFIG = 0xE584
REG_SP_FS_CONFIG = 0xE585
REG_SP_VS_CONFIG_MAX_CONST = 0xE58A
REG_SP_FS_CONFIG_MAX_CONST = 0xE58B
REG_SP_VS_CTRL_REG0 = 0xE590
REG_SP_PRIMITIVE_CNTL = 0xE592
REG_SP_VS_OUT = 0xE593
REG_SP_VS_VPC_DST = 0xE5A3
REG_SP_VS_OBJ_START_LO = 0xE5AC
REG_SP_VS_PVT_MEM_PARAM = 0xE5AE
REG_SP_VS_PVT_MEM_ADDR = 0xE5AF
REG_SP_VS_PVT_MEM_SIZE = 0xE5B1
REG_SP_FS_CTRL_REG0 = 0xE5C0
REG_SP_FS_OBJ_START_LO = 0xE5C3
REG_SP_FS_PVT_MEM_PARAM = 0xE5C5
REG_SP_FS_PVT_MEM_ADDR = 0xE5C6
REG_SP_FS_PVT_MEM_SIZE = 0xE5C8
REG_SP_BLEND_CNTL = 0xE5C9
REG_SP_FS_OUTPUT_CNTL = 0xE5CA
REG_SP_FS_OUTPUT = 0xE5CB
REG_SP_FS_MRT_REG = 0xE5D3
REG_TPL1_TP_RAS_MSAA_CNTL = 0xE704
REG_TPL1_TP_DEST_MSAA_CNTL = 0xE705
REG_HLSQ_CONTROL_0 = 0xE784
REG_HLSQ_CONTROL_1 = 0xE785
REG_HLSQ_CONTROL_2 = 0xE786
REG_HLSQ_CONTROL_3 = 0xE787
REG_HLSQ_CONTROL_4 = 0xE788
REG_HLSQ_UPDATE_CNTL = 0xE78A
REG_HLSQ_VS_CONFIG = 0xE78B
REG_HLSQ_FS_CONFIG = 0xE78C
REG_HLSQ_VS_CNTL = 0xE791
REG_HLSQ_FS_CNTL = 0xE792
REG_HLSQ_VS_CONSTLEN = 0xE7C3
REG_HLSQ_FS_CONSTLEN = 0xE7D7
REG_RB_RENDER_CNTL = off.REG_A5XX_RB_RENDER_CNTL
REG_RB_RENDER_CONTROL0 = 0xE144
REG_RB_RENDER_CONTROL1 = 0xE145
REG_RB_FS_OUTPUT_CNTL = 0xE146
REG_RB_RENDER_COMPONENTS = 0xE147
REG_RB_MRT_CONTROL0 = off.REG_A5XX_RB_MRT_BLEND_CONTROL0 - 1
REG_RB_MRT_BLEND_CONTROL0 = off.REG_A5XX_RB_MRT_BLEND_CONTROL0
REG_RB_MRT_BUF_INFO0 = off.REG_A5XX_RB_MRT_BUF_INFO0
REG_RB_MRT_PITCH0 = off.REG_A5XX_RB_MRT_PITCH0
REG_RB_MRT_ARRAY_PITCH0 = off.REG_A5XX_RB_MRT_ARRAY_PITCH0
REG_RB_MRT_BASE_LO0 = off.REG_A5XX_RB_MRT_BASE_LO0
REG_RB_MRT_BASE_HI0 = off.REG_A5XX_RB_MRT_BASE_HI0
REG_RB_BLEND_CNTL = off.REG_A5XX_RB_BLEND_CNTL
REG_RB_ALPHA_CONTROL = 0xE1A8
REG_RB_DEPTH_PLANE_CNTL = 0xE1B0
REG_RB_DEPTH_CNTL = 0xE1B1
REG_RB_DEPTH_BUFFER_INFO = off.REG_A5XX_RB_DEPTH_BUFFER_INFO
REG_RB_STENCIL_CONTROL = 0xE1C0
REG_RB_STENCIL_INFO = off.REG_A5XX_RB_STENCIL_INFO
REG_RB_STENCILREFMASK = 0xE1C6
REG_RB_WINDOW_OFFSET = 0xE1D0
REG_RB_CCU_CNTL = 0x0CC7
REG_RB_CNTL = off.REG_A5XX_RB_CNTL
REG_RB_RESOLVE_CNTL_1 = off.REG_A5XX_RB_RESOLVE_CNTL_1
REG_RB_RESOLVE_CNTL_2 = off.REG_A5XX_RB_RESOLVE_CNTL_2
REG_RB_RAS_MSAA_CNTL = 0xE142
REG_RB_DEST_MSAA_CNTL = 0xE143
REG_RB_DEPTH_FLAG_BUFFER_BASE_LO = 0xE240
REG_HLSQ_CS_CONFIG = 0xE790
REG_SP_CS_CONFIG = 0xE589

RB5_R8G8B8A8_UNORM = 0x30
SWAP_WZYX = 0
SWAP_WXYZ = 1
VFMT5_8_8_8_8_UNORM = 0x30
VFMT5_32_32_FLOAT = 0x67
CP_LOAD_STATE4 = 0x30
SB4_VS_SHADER = 0x8
SB4_FS_SHADER = 0xC
ST4_SHADER = 0
SS4_DIRECT = 0

class V31Error(host.HostModelError):
    pass

def require(condition: bool, message: str) -> None:
    if not condition:
        raise V31Error(message)

def sha256_le32(words: Sequence[int]) -> str:
    payload = struct.pack("<%dI" % len(words), *[host.u32(w) for w in words])
    return hashlib.sha256(payload).hexdigest()


U64_MASK = 0xFFFF_FFFF_FFFF_FFFF
V31_CODE_PAGE_BYTES = 0x1000
V31_MARKER_BYTES = 16


@dataclass(frozen=True)
class ResourceRegion:
    name: str
    owner: str
    data_address: int
    size: int
    alignment: int
    readable: bool
    writable: bool
    block_first: int
    block_last: int

    @property
    def data_last(self) -> int:
        return self.data_address + self.size - 1


@dataclass
class V31Resources:
    target: off.HostResource
    vertex: off.HostResource
    index: off.HostResource
    marker: off.HostResource
    vs_code: off.HostResource
    fs_code: off.HostResource

    def by_region(self) -> dict[str, off.HostResource]:
        return {"target": self.target, "vertex": self.vertex,
                "index": self.index, "marker": self.marker,
                "vs_code": self.vs_code, "fs_code": self.fs_code}

    def validate(self, pair: "ProgramPair") -> None:
        regions = default_resource_layout(pair)
        validate_resource_layout(pair, regions)
        resources = self.by_region()
        for region in regions:
            resource = resources[region.name]
            resource.validate(write=region.writable)
            mapping = resource.mapping
            require(mapping.address == region.data_address,
                    f"V3.1 {region.name} mapping address mismatch")
            require(mapping.size == region.size and
                    len(resource.data) == region.size,
                    f"V3.1 {region.name} mapping size mismatch")
            require(mapping.owner == region.owner,
                    f"V3.1 {region.name} mapping owner mismatch: {mapping.owner}")
            require(mapping.readable and (mapping.writable or not region.writable),
                    f"V3.1 {region.name} mapping access mismatch")


def default_resource_layout(pair: "ProgramPair") -> tuple[ResourceRegion, ...]:
    require(pair.vs.binary_bytes == pair.vs.instrlen * 32 * 4 and
            pair.fs.binary_bytes == pair.fs.instrlen * 32 * 4,
            "V3.1 compiled program size is not instruction-group aligned")
    guard = 0x1000
    return (
        ResourceRegion("target", "target", TARGET_IOVA, FIXED_SPEC.size,
                       64, True, True, TARGET_IOVA - guard,
                       TARGET_IOVA + FIXED_SPEC.size - 1 + guard),
        ResourceRegion("vertex", "vertices", VERTEX_IOVA, len(VERTEX_BYTES),
                       64, True, False, VERTEX_IOVA - guard,
                       VERTEX_IOVA + len(VERTEX_BYTES) - 1 + guard),
        ResourceRegion("index", "indices", INDEX_IOVA, len(INDEX_BYTES),
                       64, True, False, INDEX_IOVA - guard,
                       INDEX_IOVA + len(INDEX_BYTES) - 1 + guard),
        ResourceRegion("marker", "fence", MARKER_IOVA, V31_MARKER_BYTES,
                       64, True, True, MARKER_IOVA - guard,
                       MARKER_IOVA + V31_MARKER_BYTES - 1 + guard),
        ResourceRegion("vs_code", "vs-shader", VS_CODE_IOVA,
                       pair.vs.binary_bytes, 128, True, False,
                       VS_CODE_IOVA, VS_CODE_IOVA + V31_CODE_PAGE_BYTES - 1),
        ResourceRegion("fs_code", "fs-shader", FS_CODE_IOVA,
                       pair.fs.binary_bytes, 128, True, False,
                       FS_CODE_IOVA, FS_CODE_IOVA + V31_CODE_PAGE_BYTES - 1),
    )


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def validate_resource_layout(pair: "ProgramPair",
                             regions: Sequence[ResourceRegion]) -> None:
    """Validate fixed ownership, alignment, size and non-alias invariants."""
    expected_names = ("target", "vertex", "index", "marker", "vs_code", "fs_code")
    require(tuple(region.name for region in regions) == expected_names,
            "V3.1 resource layout has missing/duplicate/renamed regions")
    for index, left in enumerate(regions):
        for right in regions[index + 1:]:
            require(left.block_last < right.block_first or
                    right.block_last < left.block_first,
                    f"V3.1 resource spaces alias: {left.name}/{right.name}")
    expected = {region.name: region for region in default_resource_layout(pair)}
    for region in regions:
        fixed = expected[region.name]
        require(region.owner == fixed.owner,
                f"V3.1 {region.name} owner mismatch")
        require(region.data_address == fixed.data_address,
                f"V3.1 {region.name} fixed address mismatch")
        require(region.size == fixed.size,
                f"V3.1 {region.name} size mismatch")
        require(region.alignment == fixed.alignment and
                _is_power_of_two(region.alignment),
                f"V3.1 {region.name} alignment mismatch")
        require(region.data_address % region.alignment == 0,
                f"V3.1 {region.name} data address is not aligned")
        require(region.data_address >= 0 and region.size > 0 and
                region.data_last <= U64_MASK,
                f"V3.1 {region.name} data range overflows")
        require(region.block_first <= region.data_address and
                region.data_last <= region.block_last and
                region.block_first >= 0 and region.block_last <= U64_MASK,
                f"V3.1 {region.name} ownership block does not contain data")
        require(region.block_first == fixed.block_first and
                region.block_last == fixed.block_last,
                f"V3.1 {region.name} ownership/guard boundary mismatch")
        require(region.readable,
                f"V3.1 {region.name} must be readable by the draw")
        require(region.writable == fixed.writable,
                f"V3.1 {region.name} writable policy mismatch")


@dataclass(frozen=True)
class Variant:
    entry: str
    stage: str
    binary_bytes: int
    code_dwords: int
    max_reg: int
    max_half_reg: int
    constlen: int
    instrlen: int
    total_in: int
    varying_in: int
    outputs: tuple[Mapping[str, Any], ...]
    inputs: tuple[Mapping[str, Any], ...]
    varyings: tuple[Mapping[str, Any], ...]
    function_constants: tuple[Mapping[str, Any], ...]
    resources: tuple[Mapping[str, Any], ...]
    flags: Mapping[str, Any]
    binary_words: tuple[int, ...]
    binary_sha256: str

    @classmethod
    def from_probe(cls, probe: Mapping[str, Any]) -> "Variant":
        words = tuple(host.u32(value) for value in probe["binary_words"])
        require(len(words) * 4 == int(probe["binary_bytes"]),
                "compiled binary byte length differs from word count")
        require(len(words) == int(probe["code_dwords"]),
                "compiled binary dword count differs from code_dwords")
        return cls(
            entry=str(probe["entry"]), stage=str(probe["stage"]),
            binary_bytes=int(probe["binary_bytes"]), code_dwords=int(probe["code_dwords"]),
            max_reg=int(probe["max_reg"]), max_half_reg=int(probe["max_half_reg"]),
            constlen=int(probe["constlen"]), instrlen=int(probe["instrlen"]),
            total_in=int(probe["total_in"]), varying_in=int(probe["varying_in"]),
            outputs=tuple(probe["outputs"]), inputs=tuple(probe["inputs"]),
            varyings=tuple(probe["varyings"]),
            function_constants=tuple(probe["function_constants"]),
            resources=tuple(probe["resources"]), flags=dict(probe["variant_flags"]),
            binary_words=words, binary_sha256=sha256_le32(words))

    def output_for_slot(self, slot: int) -> Mapping[str, Any] | None:
        return next((item for item in self.outputs if int(item["slot"]) == slot), None)

    def input_for_slot(self, slot: int) -> Mapping[str, Any] | None:
        return next((item for item in self.inputs
                     if not item.get("sysval") and int(item["slot"]) == slot), None)


@dataclass(frozen=True)
class ProgramPair:
    vs: Variant
    fs: Variant
    link: Mapping[str, Any]
    vs_interface: Mapping[str, Any]
    fs_interface: Mapping[str, Any]

    @classmethod
    def from_compiled_evidence(cls, evidence: Mapping[str, Any]) -> "ProgramPair":
        chain = evidence["air_full_chain"]
        vs = Variant.from_probe(chain["vs"]["compile_binary"])
        fs = Variant.from_probe(chain["fs"]["compile_binary"])
        raw_link = chain["link"]["json"]
        if "link" in raw_link and isinstance(raw_link["link"], Mapping):
            link = dict(raw_link["link"])
            link["strict_inputs_have_vs_output"] = raw_link.get(
                "strict_inputs_have_vs_output")
            link["first_error"] = raw_link.get("first_error")
        else:
            link = raw_link
        pair = cls(vs=vs, fs=fs, link=link,
                   vs_interface=chain["vs"]["interface"],
                   fs_interface=chain["fs"]["interface"])
        pair.validate()
        return pair

    def validate(self) -> None:
        require(self.vs.stage == "vertex" and self.fs.stage == "fragment",
                "program pair stages are reversed or wrong")
        require(self.vs.entry == "v31_attr_vs" and self.fs.entry == "v31_interp_fs",
                "unexpected V3.1 entry point")
        require(self.vs.constlen == 0 and self.fs.constlen == 0,
                "V3.1 fixed contract requires zero constant vectors")
        require(not self.vs.function_constants and not self.fs.function_constants,
                "V3.1 fixed contract requires no function constants")
        require(not self.vs.resources and not self.fs.resources,
                "V3.1 fixed contract requires no resource bindings")
        require(self.vs.instrlen == 1 and self.fs.instrlen == 1,
                "V3.1 fixed contract expects one 16-instruction group per stage")
        require(len(self.vs.varyings) == 1 and len(self.fs.varyings) == 1,
                "V3.1 pair must carry exactly one varying on each side")
        vs_vary = self.vs.varyings[0]
        fs_vary = self.fs.varyings[0]
        require(int(vs_vary["slot"]) == 32 and int(fs_vary["slot"]) == 32,
                "V3.1 varying is not VARYING_SLOT_VAR0 (slot 32)")
        require(vs_vary.get("canonical_name") == "color" and
                fs_vary.get("canonical_name") == "color",
                "V3.1 varying link names do not agree")
        require(int(vs_vary["components"]) == 4 and int(fs_vary["components"]) == 4,
                "V3.1 varying width is not four components")
        require(not bool(vs_vary["flat"]) and not bool(fs_vary["flat"]),
                "V3.1 varying must be smooth, not flat")
        pos = self.vs.output_for_slot(0)
        color_out = self.vs.output_for_slot(32)
        require(pos is not None and int(pos["regid"]) == 0 and not bool(pos["half"]),
                "VS position output register is not 32-bit regid 0")
        require(color_out is not None and int(color_out["regid"]) == 4 and
                not bool(color_out["half"]), "VS color output is not regid 4")
        fs_color = self.fs.input_for_slot(32)
        if fs_color is None or int(fs_color["compmask"]) == 0:
            raise V31Error(
                "FS IR3 varying input is missing/empty (compiler may have eliminated it)")
        require(int(fs_color["compmask"]) == 0xF and int(fs_color["inloc"]) == 0 and
                bool(fs_color["bary"]) and not bool(fs_color["flat"]) and
                not bool(fs_color["half"]),
                "FS varying is not full-width smooth barycentric at inloc 0")
        require(self.fs.total_in == 4 and self.fs.varying_in == 1,
                "FS VPC packing is not one full vec4 varying")
        fs_out = self.fs.output_for_slot(4)
        require(fs_out is not None and int(fs_out["regid"]) == 2,
                "FS render target regid is not 2")
        require(self.vs.max_reg == 1 and self.fs.max_reg == 1,
                "unexpected register footprint in V3.1 pair")
        require(self.vs.max_half_reg == -1 and self.fs.max_half_reg == -1,
                "unexpected half-register footprint in V3.1 pair")
        require(self.vs.flags.get("writes_pos") is True and
                self.vs.flags.get("writes_psize") is False,
                "VS position/point-size flags do not match fixed contract")
        require(self.vs.flags.get("clip_mask") == 0 and
                self.vs.flags.get("cull_mask") == 0,
                "V3.1 shader unexpectedly requests clip/cull planes")
        require(self.fs.flags.get("frag_face") is False and
                self.fs.flags.get("fragcoord_compmask") == 0,
                "FS unexpectedly consumes face or fragcoord system values")
        require(int(self.fs.flags.get("branchstack", 0)) == 0 and
                int(self.vs.flags.get("branchstack", 0)) == 0,
                "V3.1 shaders must have no branch stack")
        require(self.link.get("called") is True and
                self.link.get("strict_inputs_have_vs_output") is True,
                "Mesa stage-link probe did not accept the V3.1 pair")
        require(int(self.link["max_loc"]) == 4 and int(self.link["cnt"]) == 1 and
                list(self.link["varmask"]) == [15, 0, 0, 0] and
                len(self.link["vars"]) == 1,
                "unexpected Mesa linkage layout for V3.1 pair")
        var = self.link["vars"][0]
        require(int(var["slot"]) == 32 and int(var["regid"]) == 4 and
                int(var["compmask"]) == 15 and int(var["loc"]) == 0,
                "linked varying does not match VS regid 4 / FS loc 0")
        attrs = [entry for entry in self.vs_interface.get("entries", [])
                 if entry.get("kind") == "attribute"]
        require(len(attrs) == 2, "V3.1 VS must expose exactly two vertex attributes")
        require(int(attrs[0]["driver_location"]) == 0 and
                int(attrs[0]["components"]) == 2 and attrs[0].get("used") == "yes" and
                int(attrs[1]["driver_location"]) == 1 and
                int(attrs[1]["components"]) == 4 and attrs[1].get("used") == "yes",
                "V3.1 vertex attributes are not float2@0 + float4@1")


def _sp_xs_config(enabled: bool, constoff: int, instroff: int) -> int:
    require(0 <= constoff < 64 and 0 <= instroff < 64, "XS config offset out of range")
    return (1 if enabled else 0) | (constoff << 1) | (instroff << 8)


def _sp_xs_ctrl(max_reg: int, max_half_reg: int, instrlen: int,
                varying: bool, branchstack: int) -> int:
    half = max(0, max_half_reg + 1)
    full = max_reg + 1
    require(branchstack == 0, "V3.1 state model does not support branch stacks")
    return (0x2 |
            ((1 if instrlen else 0) << 2) |
            ((half & 0x3F) << 4) |
            ((full & 0x3F) << 10) |
            ((1 if varying else 0) << 16))


def _extended_linkage(pair: ProgramPair) -> dict[str, Any]:
    base = pair.link
    final_vars = [dict(item) for item in base["vars"]]
    next_loc = int(base["max_loc"])
    pos = pair.vs.output_for_slot(0)
    require(pos is not None, "missing VS position output")
    final_vars.append({"slot": 0, "regid": int(pos["regid"]), "compmask": 0xF,
                       "loc": next_loc})
    next_loc += 4
    return {"vars": final_vars, "max_loc": next_loc,
            "pre_link_max_loc": int(base["max_loc"]),
            "varmask": list(base["varmask"]),
            "clip0_loc": int(base.get("clip0_loc", 255)),
            "clip1_loc": int(base.get("clip1_loc", 255))}


def derive_program_registers(pair: ProgramPair) -> dict[str, Any]:
    """Derive the fixed V3.1 register values from fd5_program.c/fd5_emit.c."""
    pair.validate()
    link = _extended_linkage(pair)
    vs = pair.vs
    fs = pair.fs
    vs_instroff = 0
    fs_instroff = 64 - fs.instrlen
    require(vs.instrlen + fs.instrlen <= 64,
            "V3.1 state model only covers on-chip shader storage")
    vs_cfg = _sp_xs_config(True, 0, vs_instroff)
    fs_cfg = _sp_xs_config(True, 0, fs_instroff)
    vs_cntl = vs.instrlen << 1
    fs_cntl = fs.instrlen << 1
    # fd5_program.c does not set SP_VS_CTRL_REG0.VARYING for the vertex stage.
    vs_ctrl = _sp_xs_ctrl(vs.max_reg, vs.max_half_reg, vs.instrlen,
                          False, int(vs.flags.get("branchstack", 0)))
    fs_ctrl = _sp_xs_ctrl(fs.max_reg, fs.max_half_reg, fs.instrlen,
                          fs.total_in > 0, int(fs.flags.get("branchstack", 0)))
    fs_ctrl |= 0x40002  # fd5_program.c fixed workaround bits
    if fs.flags.get("need_pixlod"):
        fs_ctrl |= 1 << 20

    dst_groups = [0] * 8
    for group in range(8):
        value = 0
        for lane in range(4):
            index = group * 4 + lane
            loc = int(link["vars"][index]["loc"]) if index < len(link["vars"]) else 0
            value |= (loc & 0xFF) << (lane * 8)
        dst_groups[group] = value

    vs_out_groups = [0] * 16
    for group in range(16):
        value = 0
        for half_index in range(2):
            index = group * 2 + half_index
            if index < len(link["vars"]):
                item = link["vars"][index]
                shift = 0 if half_index == 0 else 16
                value |= ((int(item["regid"]) & 0xFF) |
                          ((int(item["compmask"]) & 0xF) << 8)) << shift
        vs_out_groups[group] = value

    vpc_var_disable = [((~int(mask)) & 0xFFFFFFFF) for mask in link["varmask"]]
    require(len(vpc_var_disable) == 4, "VPC varmask must contain four dwords")
    color0 = fs.output_for_slot(4)
    require(color0 is not None, "FS has no MRT0 color output")
    color_regid = int(color0["regid"])
    fs_output = [color_regid] + [0xFC] * 7
    depth_regid = 0xFC
    samplemask_regid = 0xFC
    sp_fs_output_cntl = (1 | ((depth_regid & 0xFF) << 5) |
                         ((samplemask_regid & 0xFF) << 13))
    psize_loc = 0xFF
    vpc_pack = (fs.total_in & 0xFF) | ((psize_loc & 0xFF) << 8)
    vpc_cntl0 = ((link["max_loc"] & 0x7F) |
                 ((1 if fs.total_in > 0 else 0) << 11) | 0x10000)
    pc_primitive = (link["max_loc"] & 0x7F) | 0x400
    clip_mask = int(vs.flags.get("clip_mask", 0))
    cull_mask = int(vs.flags.get("cull_mask", 0))
    clip_cull = clip_mask | cull_mask
    vpc_clip = ((clip_cull & 0xFF) |
                ((link["clip0_loc"] & 0xFF) << 8) |
                ((link["clip1_loc"] & 0xFF) << 16))
    # fd5_program.c writes the same IJ_PERSP_CENTROID field twice; consequently
    # the pinned Mesa source leaves IJ_LINEAR_CENTROID zero.
    hlsq_control_3 = 0x00FCFC00
    return {
        "vs_config": vs_cfg, "fs_config": fs_cfg,
        "vs_cntl": vs_cntl, "fs_cntl": fs_cntl,
        "vs_ctrl_reg0": vs_ctrl, "fs_ctrl_reg0": fs_ctrl,
        "vs_constlen": vs.constlen // 4, "fs_constlen": fs.constlen // 4,
        "vs_instrlen": vs.instrlen, "fs_instrlen": fs.instrlen,
        "vs_constoff": 0, "fs_constoff": 0,
        "vs_instroff": vs_instroff, "fs_instroff": fs_instroff,
        "vpc_var_disable": vpc_var_disable,
        "sp_vs_out": vs_out_groups[0], "sp_vs_vpc_dst": dst_groups[0],
        "sp_primitive_cntl": len(link["vars"]),
        "vpc_cntl_0": vpc_cntl0, "pc_primitive_cntl": pc_primitive,
        "vpc_pack": vpc_pack, "vpc_varying_interp": [0] * 8,
        "vpc_varying_ps_repl": [0] * 8, "vpc_clip_cntl": vpc_clip,
        "pc_clip_cntl": clip_mask,
        "gras_vs_cl_cntl": (clip_mask & 0xFF) | ((cull_mask & 0xFF) << 8),
        "sp_fs_output": fs_output, "sp_fs_output_cntl": sp_fs_output_cntl,
        "rb_fs_output_cntl": 1, "rb_render_components": 0xF,
        "hlsq_control_0": 0x00000880, "hlsq_control_1": 0x0000003F,
        "hlsq_control_2": 0xFCFCFCFC, "hlsq_control_3": hlsq_control_3,
        "hlsq_control_4": 0xFCFCFCFC, "gras_cntl": 0x1,
        "rb_render_control0": 0x1, "rb_render_control1": 0x0,
        "sp_sp_cntl": 0x10, "vpc_gs_siv_cntl": 0xFFFF,
        "hlsq_update_cntl": 0x020FFFFF, "sp_blend_cntl": 0x100,
        "rb_mrt_control0": 0x7E0, "rb_mrt_blend_control0": 0,
        "rb_blend_cntl": 0xFFFF0000, "link_final": link,
        "constant_state": {
            "constlen_vec4": 0, "constant_bytes": 0,
            "function_constant_count": 0, "user_constant_count": 0,
            "driver_param_effective_dwords": 0,
            "note": ("AIR/IR3 reports constlen=0 and no function constants; "
                     "effective driver-parameter payload is zero words."),
        },
    }
def _vertex_bindings() -> list[dict[str, Any]]:
    return [
        {"location": 0, "offset": 0, "size": 8,
         "format": VFMT5_32_32_FLOAT, "swap": SWAP_WZYX,
         "components": 2, "normalized": False, "type": "float32x2"},
        {"location": 1, "offset": 8, "size": 4,
         "format": VFMT5_8_8_8_8_UNORM, "swap": SWAP_WZYX,
         "components": 4, "normalized": True, "type": "unorm8x4"},
    ]


def derive_vfd_registers(pair: ProgramPair) -> dict[str, Any]:
    require(len(VERTEX_BYTES) == 36, "fixed V3.1 vertex buffer changed size")
    bindings = _vertex_bindings()
    non_sys_inputs = [item for item in pair.vs.inputs if not item.get("sysval")]
    require(len(non_sys_inputs) == 2, "VS must contain two non-system inputs")
    fetch = []
    decode = []
    dest = []
    for j, (binding, vinput) in enumerate(zip(bindings, non_sys_inputs)):
        base = VERTEX_IOVA + binding["offset"]
        fetch_size = len(VERTEX_BYTES) - binding["offset"]
        instr = ((j & 0x1F) |
                 ((binding["format"] & 0xFF) << 20) |
                 ((binding["swap"] & 0x3) << 28) |
                 (1 << 30) | (1 << 31))
        fetch.append({"index": j, "base": base, "size": fetch_size,
                      "stride": FIXED_STRIDE})
        decode.append({"instr": instr, "step_rate": 1,
                       "format": binding["format"], "swap": binding["swap"],
                       "float": True, "unk30": True, "idx": j})
        dest.append({"writemask": int(vinput["compmask"]) & 0xF,
                     "regid": int(vinput["regid"]) & 0xFF,
                     "value": ((int(vinput["regid"]) & 0xFF) << 4) |
                              (int(vinput["compmask"]) & 0xF)})
    return {"fetch": fetch, "decode": decode, "dest": dest,
            "control_0": len(fetch),
            "control_1_5": [0x00FCFCFC, 0x0000FCFC, 0x0000FCFC,
                            0x000000FC, 0],
            "bindings": bindings, "stride": FIXED_STRIDE}


def _encode_program_state(enc: host.Pm4Encoder, pair: ProgramPair) -> None:
    p = derive_program_registers(pair)
    enc.pkt4(REG_HLSQ_VS_CONFIG, [p["vs_config"], p["fs_config"], 0, 0, 0])
    enc.pkt4(REG_HLSQ_CS_CONFIG, [0])
    enc.pkt4(REG_HLSQ_VS_CNTL, [p["vs_cntl"], p["fs_cntl"], 0, 0, 0])
    enc.pkt4(REG_SP_VS_CONFIG, [p["vs_config"], p["fs_config"], 0, 0, 0])
    enc.pkt4(REG_SP_CS_CONFIG, [0])
    enc.pkt4(REG_SP_VS_CONFIG_MAX_CONST, [0, 0])
    enc.pkt4(REG_HLSQ_VS_CONSTLEN, [p["vs_constlen"], p["vs_instrlen"]])
    enc.pkt4(REG_HLSQ_FS_CONSTLEN, [p["fs_constlen"], p["fs_instrlen"]])
    enc.pkt4(REG_SP_VS_CTRL_REG0, [p["vs_ctrl_reg0"]])
    enc.pkt4(REG_SP_FS_CTRL_REG0, [p["fs_ctrl_reg0"]])
    enc.pkt4(REG_VPC_VAR_DISABLE, p["vpc_var_disable"])
    enc.pkt4(REG_SP_VS_OUT, [p["sp_vs_out"]])
    enc.pkt4(REG_SP_VS_VPC_DST, [p["sp_vs_vpc_dst"]])
    for base, iova in ((REG_SP_VS_OBJ_START_LO, VS_CODE_IOVA),
                       (REG_SP_FS_OBJ_START_LO, FS_CODE_IOVA)):
        lo, hi = host.iova_parts(iova)
        enc.pkt4(base, [lo, hi, 0, 0, 0, 0])
    for block, variant in ((SB4_VS_SHADER, pair.vs), (SB4_FS_SHADER, pair.fs)):
        d0 = ((SS4_DIRECT & 0x3) << 16) | ((block & 0xF) << 18) | \
             ((variant.instrlen & 0x3FF) << 22)
        d1 = ST4_SHADER & 0x3
        enc.pkt7(CP_LOAD_STATE4, [d0, d1, 0, *variant.binary_words])
    enc.pkt4(REG_PC_PRIM_VTX_CNTL,
             [0x800 if pair.vs.flags.get("writes_psize") else 0])
    enc.pkt4(REG_SP_PRIMITIVE_CNTL, [p["sp_primitive_cntl"]])
    enc.pkt4(REG_VPC_CNTL_0, [p["vpc_cntl_0"]])
    enc.pkt4(REG_HLSQ_CONTROL_0, [p["hlsq_control_0"], p["hlsq_control_1"],
                                   p["hlsq_control_2"], p["hlsq_control_3"],
                                   p["hlsq_control_4"]])
    enc.pkt4(REG_HLSQ_UPDATE_CNTL, [p["hlsq_update_cntl"]])
    enc.pkt4(REG_VPC_GS_SIV_CNTL, [p["vpc_gs_siv_cntl"]])
    enc.pkt4(REG_SP_SP_CNTL, [p["sp_sp_cntl"]])
    enc.pkt4(REG_GRAS_CNTL, [p["gras_cntl"]])
    enc.pkt4(REG_RB_RENDER_CONTROL0,
             [p["rb_render_control0"], p["rb_render_control1"]])
    enc.pkt4(REG_SP_FS_OUTPUT, p["sp_fs_output"])
    enc.pkt4(REG_VPC_PACK, [p["vpc_pack"]])
    enc.pkt4(REG_VPC_VARYING_INTERP, p["vpc_varying_interp"])
    enc.pkt4(REG_VPC_VARYING_PS_REPL, p["vpc_varying_ps_repl"])
    enc.pkt4(REG_GRAS_VS_CL_CNTL, [p["gras_vs_cl_cntl"]])
    enc.pkt4(REG_VPC_CLIP_CNTL, [p["vpc_clip_cntl"]])
    enc.pkt4(REG_PC_CLIP_CNTL, [p["pc_clip_cntl"]])
    enc.pkt4(REG_VFD_CONTROL_1, derive_vfd_registers(pair)["control_1_5"])


def _encode_fixed_pipeline_state(enc: host.Pm4Encoder, pair: ProgramPair,
                                 pixel_format: str = FIXED_PIXEL_FORMAT) -> None:
    p = derive_program_registers(pair)
    br = (FIXED_WIDTH - 1) | ((FIXED_HEIGHT - 1) << 16)
    enc.pkt4(REG_RB_CCU_CNTL, [0x10000000])
    enc.pkt4(REG_RB_CNTL, [0x00020000])
    enc.pkt4(REG_GRAS_SC_CNTL, [0x8])
    enc.pkt4(REG_GRAS_SC_SCREEN_SCISSOR_CNTL, [0])
    enc.pkt4(REG_GRAS_SC_SCREEN_SCISSOR_TL_0, [0, br])
    enc.pkt4(REG_GRAS_SC_VIEWPORT_SCISSOR_TL_0, [0, br])
    enc.pkt4(REG_GRAS_SC_WINDOW_SCISSOR_TL, [0, br])
    enc.pkt4(REG_RB_WINDOW_OFFSET, [0])
    enc.pkt4(REG_VPC_SO_OVERRIDE, [0])
    enc.pkt4(REG_TPL1_TP_RAS_MSAA_CNTL, [0, 4])
    enc.pkt4(REG_RB_RAS_MSAA_CNTL, [0, 4])
    enc.pkt4(REG_GRAS_SC_RAS_MSAA_CNTL, [0, 4])
    enc.pkt4(REG_RB_DEPTH_BUFFER_INFO, [0, 0, 0, 0, 0])
    enc.pkt4(REG_GRAS_SU_DEPTH_BUFFER_INFO, [0])
    enc.pkt4(REG_RB_DEPTH_FLAG_BUFFER_BASE_LO, [0, 0, 0])
    enc.pkt4(REG_RB_STENCIL_INFO, [0])
    enc.pkt4(REG_GRAS_CL_VPORT_XOFFSET_0, [
        off.f32_bits(FIXED_WIDTH / 2.0), off.f32_bits(FIXED_WIDTH / 2.0),
        off.f32_bits(FIXED_HEIGHT / 2.0), off.f32_bits(FIXED_HEIGHT / 2.0),
        off.f32_bits(0.5), off.f32_bits(0.5)])
    enc.pkt4(REG_RB_MRT_CONTROL0, [p["rb_mrt_control0"]])
    enc.pkt4(REG_RB_MRT_BLEND_CONTROL0, [p["rb_mrt_blend_control0"]])
    enc.pkt4(REG_SP_BLEND_CNTL, [p["sp_blend_cntl"]])
    enc.pkt4(REG_RB_BLEND_CNTL, [p["rb_blend_cntl"]])
    enc.pkt4(REG_RB_RENDER_COMPONENTS, [p["rb_render_components"]])
    enc.pkt4(REG_RB_FS_OUTPUT_CNTL, [p["rb_fs_output_cntl"]])
    enc.pkt4(REG_SP_FS_OUTPUT_CNTL, [p["sp_fs_output_cntl"]])
    enc.pkt4(REG_SP_FS_MRT_REG, [RB5_R8G8B8A8_UNORM])
    enc.pkt4(REG_RB_ALPHA_CONTROL, [0])
    enc.pkt4(REG_RB_STENCIL_CONTROL, [0])
    enc.pkt4(REG_RB_STENCILREFMASK, [0, 0])
    enc.pkt4(REG_RB_DEPTH_CNTL, [0x1C])  # ZFUNC_ALWAYS, no test/write
    enc.pkt4(REG_RB_DEPTH_PLANE_CNTL, [0])
    enc.pkt4(REG_GRAS_SU_DEPTH_PLANE_CNTL, [0])
    enc.pkt4(REG_GRAS_SU_CNTL, [0x10])  # fill, no cull, front CCW, width 1
    enc.pkt4(REG_GRAS_SU_POINT_MINMAX, [0x00100010])
    enc.pkt4(REG_GRAS_SU_POINT_SIZE, [0x10])
    enc.pkt4(REG_GRAS_SU_POLY_OFFSET_SCALE, [0, 0, 0])
    enc.pkt4(REG_PC_RASTER_CNTL, [0x12])  # front/back triangles, fill
    enc.pkt4(REG_GRAS_CL_CNTL, [0])
    enc.pkt4(REG_PC_PRIMITIVE_CNTL, [p["pc_primitive_cntl"]])
    lo, hi = host.iova_parts(TARGET_IOVA)
    info = RB5_R8G8B8A8_UNORM | (off.format_swap_code(pixel_format) << 13)
    enc.pkt4(REG_RB_MRT_BUF_INFO0,
             [info, FIXED_PITCH >> 6, FIXED_SPEC.size >> 6, lo, hi])
    enc.pkt4(REG_RB_RESOLVE_CNTL_1, [0, br])
    enc.pkt4(REG_RB_RENDER_CNTL, [0x8])


def _encode_vfd_state(enc: host.Pm4Encoder, pair: ProgramPair) -> None:
    v = derive_vfd_registers(pair)
    for j in range(2):
        fetch = v["fetch"][j]
        lo, hi = host.iova_parts(fetch["base"])
        enc.pkt4(REG_VFD_FETCH + 4 * j,
                 [lo, hi, fetch["size"], fetch["stride"]])
        enc.pkt4(REG_VFD_DECODE + 2 * j,
                 [v["decode"][j]["instr"], v["decode"][j]["step_rate"]])
        enc.pkt4(REG_VFD_DEST_CNTL + j, [v["dest"][j]["value"]])
    enc.pkt4(REG_VFD_CONTROL_0, [v["control_0"]])


def build_v31_triangle_words(pair: ProgramPair, sequence: int,
                             pixel_format: str = FIXED_PIXEL_FORMAT) -> list[int]:
    """Build the fixed V3.1 host stream; no device address is caller-supplied."""
    pair.validate()
    if pixel_format not in ("BGRA8", "RGBA8"):
        raise V31Error("V3.1 only models RGBA8/BGRA8 output for negative tests")
    enc = host.Pm4Encoder()
    _encode_fixed_pipeline_state(enc, pair, pixel_format)
    _encode_program_state(enc, pair)
    _encode_vfd_state(enc, pair)
    enc.pkt4(REG_VFD_INDEX_OFFSET, [0, 0])
    enc.pkt4(REG_PC_RESTART_INDEX, [0xFFFFFFFF])
    enc.pkt4(REG_RB_RENDER_CNTL, [0x8])
    enc.wait_for_idle()
    draw0 = (off.DI_PT_TRILIST | (off.DI_SRC_SEL_DMA << 6) |
             (off.DI_IGNORE_VISIBILITY << 8) | (off.INDEX4_SIZE_16_BIT << 10))
    ilo, ihi = host.iova_parts(INDEX_IOVA)
    enc.pkt7(off.CP_DRAW_INDX_OFFSET, [draw0, 1, 3, 0, ilo, ihi, 3])
    enc.event_write(MARKER_IOVA, sequence, event=host.CACHE_FLUSH_TS, irq=True)
    return list(enc.words)
def decode_v31_stream(words: Sequence[int]) -> dict[str, Any]:
    """Independently decode type-4 state, shader loads, draw and event packets."""
    packets = host.decode_stream(words)
    registers: dict[int, int] = {}
    events: list[dict[str, Any]] = []
    draws: list[dict[str, Any]] = []
    loads: list[dict[str, Any]] = []
    for packet_index, packet in enumerate(packets):
        if packet.packet_type == 4:
            for i, value in enumerate(packet.payload):
                registers[packet.identifier + i] = value
        elif packet.packet_type == 7 and packet.identifier == CP_LOAD_STATE4:
            require(len(packet.payload) >= 3,
                    "CP_LOAD_STATE4 payload shorter than three dwords")
            d0, d1, d2 = packet.payload[:3]
            block = (d0 >> 18) & 0xF
            src = (d0 >> 16) & 0x3
            dst_off = d0 & 0x3FFF
            num_unit = (d0 >> 22) & 0x3FF
            state_type = d1 & 0x3
            ext_lo = (d1 >> 2) & 0x3FFFFFFF
            code = tuple(packet.payload[3:])
            loads.append({"packet_index": packet_index,
                          "state_block": block, "state_src": src,
                          "dst_off": dst_off, "num_unit": num_unit,
                          "state_type": state_type,
                          "ext_src_addr": ext_lo | (d2 << 32),
                          "code_words": code, "code_sha256": sha256_le32(code)})
        elif packet.packet_type == 7 and packet.identifier == off.CP_DRAW_INDX_OFFSET:
            require(len(packet.payload) == 7, "V3.1 draw packet is not seven dwords")
            draw0, instances, count, first, lo, hi, max_indices = packet.payload
            draws.append({"packet_index": packet_index,
                          "prim_type": draw0 & 0x3F,
                          "source_select": (draw0 >> 6) & 0x3,
                          "vis_cull": (draw0 >> 8) & 0x3,
                          "index_size": (draw0 >> 10) & 0x3,
                          "instances": instances, "count": count,
                          "first_index": first,
                          "index_iova": lo | (hi << 32),
                          "max_indices": max_indices})
        elif packet.packet_type == 7 and packet.identifier == host.CP_EVENT_WRITE:
            require(len(packet.payload) == 4, "event payload is not four dwords")
            flags, lo, hi, value = packet.payload
            events.append({"packet_index": packet_index,
                           "event": flags & 0xFF,
                           "irq": bool(flags & host.EVENT_WRITE_IRQ),
                           "timestamp": bool(flags & host.EVENT_WRITE_TIMESTAMP),
                           "address": lo | (hi << 32), "value": value})
    return {"registers": registers, "events": events, "draws": draws,
            "shader_loads": loads, "packets": packets}


def _reg(regs: Mapping[int, int], address: int) -> int:
    require(address in regs, f"missing V3.1 register {address:#x}")
    return int(regs[address])


def _target_spec(decoded: Mapping[str, Any]) -> off.FramebufferSpec:
    regs = decoded["registers"]
    br = _reg(regs, REG_GRAS_SC_SCREEN_SCISSOR_BR_0)
    width = (br & 0x7FFF) + 1
    height = ((br >> 16) & 0x7FFF) + 1
    info = _reg(regs, REG_RB_MRT_BUF_INFO0)
    require((info & 0xFF) == RB5_R8G8B8A8_UNORM,
            "V3.1 MRT format is not R8G8B8A8")
    swap = (info >> 13) & 0x3
    if swap == SWAP_WZYX:
        pixel_format = "RGBA8"
    elif swap == SWAP_WXYZ:
        pixel_format = "BGRA8"
    else:
        raise V31Error(f"V3.1 MRT swap {swap} is unsupported")
    pitch = _reg(regs, REG_RB_MRT_PITCH0) << 6
    return off.FramebufferSpec(width, height, pixel_format, pitch, FIXED_SENTINEL)


def validate_v31_decoded(decoded: Mapping[str, Any], pair: ProgramPair) -> None:
    """Check decoded state, program bytes and fixed resource ownership."""
    regs = decoded["registers"]
    regions = {region.name: region for region in default_resource_layout(pair)}
    validate_resource_layout(pair, tuple(regions.values()))
    p = derive_program_registers(pair)
    v = derive_vfd_registers(pair)
    for name, address, expected in (
        ("vs_config", REG_HLSQ_VS_CONFIG, p["vs_config"]),
        ("fs_config", REG_HLSQ_FS_CONFIG, p["fs_config"]),
        ("vs_cntl", REG_HLSQ_VS_CNTL, p["vs_cntl"]),
        ("fs_cntl", REG_HLSQ_FS_CNTL, p["fs_cntl"]),
        ("vs_ctrl", REG_SP_VS_CTRL_REG0, p["vs_ctrl_reg0"]),
        ("fs_ctrl", REG_SP_FS_CTRL_REG0, p["fs_ctrl_reg0"]),
        ("vs_constlen", REG_HLSQ_VS_CONSTLEN, p["vs_constlen"]),
        ("fs_constlen", REG_HLSQ_FS_CONSTLEN, p["fs_constlen"]),
        ("sp_vs_out", REG_SP_VS_OUT, p["sp_vs_out"]),
        ("sp_vs_vpc_dst", REG_SP_VS_VPC_DST, p["sp_vs_vpc_dst"]),
        ("sp_primitive", REG_SP_PRIMITIVE_CNTL, p["sp_primitive_cntl"]),
        ("vpc_cntl", REG_VPC_CNTL_0, p["vpc_cntl_0"]),
        ("vpc_pack", REG_VPC_PACK, p["vpc_pack"]),
        ("sp_fs_output_cntl", REG_SP_FS_OUTPUT_CNTL, p["sp_fs_output_cntl"]),
        ("rb_render_components", REG_RB_RENDER_COMPONENTS,
         p["rb_render_components"]),
        ("rb_mrt_control", REG_RB_MRT_CONTROL0, p["rb_mrt_control0"]),
        ("rb_blend_cntl", REG_RB_BLEND_CNTL, p["rb_blend_cntl"]),
        ("sp_blend_cntl", REG_SP_BLEND_CNTL, p["sp_blend_cntl"]),
    ):
        actual = _reg(regs, address)
        require(actual == expected,
                f"V3.1 decoded {name} mismatch: {actual:#x} != {expected:#x}")
    require(all(_reg(regs, REG_VPC_VAR_DISABLE + i) == p["vpc_var_disable"][i]
                for i in range(4)), "V3.1 VPC_VAR_DISABLE differs from Mesa linkage")
    for index, expected in enumerate(p["sp_fs_output"]):
        require(_reg(regs, REG_SP_FS_OUTPUT + index) == expected,
                "V3.1 SP_FS_OUTPUT differs from FS color output")
    for index, expected in enumerate(p["vpc_varying_interp"]):
        require(_reg(regs, REG_VPC_VARYING_INTERP + index) == expected,
                "V3.1 smooth interpolation mode differs")
    require(_reg(regs, REG_VFD_CONTROL_0) == v["control_0"],
            "V3.1 VFD attribute count mismatch")
    for j in range(2):
        expected_fetch = v["fetch"][j]
        lo = _reg(regs, REG_VFD_FETCH + 4 * j)
        hi = _reg(regs, REG_VFD_FETCH + 4 * j + 1)
        size = _reg(regs, REG_VFD_FETCH + 4 * j + 2)
        stride = _reg(regs, REG_VFD_FETCH + 4 * j + 3)
        require((lo | (hi << 32)) == expected_fetch["base"] and
                size == expected_fetch["size"] and
                stride == expected_fetch["stride"],
                f"V3.1 VFD fetch {j} mismatch")
        require(_reg(regs, REG_VFD_DECODE + 2 * j) == v["decode"][j]["instr"],
                f"V3.1 VFD decode {j} mismatch")
        require(_reg(regs, REG_VFD_DEST_CNTL + j) == v["dest"][j]["value"],
                f"V3.1 VFD destination {j} mismatch")
    # SP_{VS,FS}_OBJ_START is a six-dword packet: start address, private
    # memory parameter/address, and private memory size.  The high words were
    # previously unvalidated; require both halves and the full object region.
    for label, base, variant, region_name in (
        ("VS", REG_SP_VS_OBJ_START_LO, pair.vs, "vs_code"),
        ("FS", REG_SP_FS_OBJ_START_LO, pair.fs, "fs_code"),
    ):
        region = regions[region_name]
        lo = _reg(regs, base)
        hi = _reg(regs, base + 1)
        address = lo | (hi << 32)
        require(address == region.data_address,
                f"V3.1 {label} shader object address mismatch")
        require(pair.vs.binary_bytes == pair.vs.instrlen * 32 * 4 and
                pair.fs.binary_bytes == pair.fs.instrlen * 32 * 4,
                "V3.1 shader object size is not instruction-group aligned")
        require(variant.binary_bytes == region.size and
                variant.code_dwords * 4 == variant.binary_bytes,
                f"V3.1 {label} shader object size mismatch")
        require(region.alignment == 128 and
                region.data_address % region.alignment == 0,
                f"V3.1 {label} shader object alignment mismatch")
        require(_reg(regs, base + 2) == 0 and
                _reg(regs, base + 3) == 0 and _reg(regs, base + 4) == 0 and
                _reg(regs, base + 5) == 0,
                f"V3.1 {label} shader private-memory state is not zero")

    spec = _target_spec(decoded)
    require(spec == FIXED_SPEC,
            "V3.1 decoded target is not the fixed 63x37 BGRA8 case")
    require(_reg(regs, REG_RB_MRT_BASE_LO0) == (TARGET_IOVA & 0xFFFFFFFF) and
            _reg(regs, REG_RB_MRT_BASE_HI0) == (TARGET_IOVA >> 32),
            "V3.1 target base mismatch")
    require(_reg(regs, REG_RB_MRT_ARRAY_PITCH0) == FIXED_SPEC.size >> 6,
            "V3.1 target array pitch mismatch")
    require(_reg(regs, REG_RB_RENDER_CNTL) == 0x8,
            "V3.1 draw RB_RENDER_CNTL mismatch")
    require(_reg(regs, REG_VFD_INDEX_OFFSET) == 0 and
            _reg(regs, REG_VFD_INSTANCE_START_OFFSET) == 0,
            "V3.1 VFD index/instance offset mismatch")
    loads = decoded["shader_loads"]
    require(len(loads) == 2,
            "V3.1 stream must load exactly VS and FS shader code")
    by_block = {int(item["state_block"]): item for item in loads}
    for block, variant, region_name in (
        (SB4_VS_SHADER, pair.vs, "vs_code"),
        (SB4_FS_SHADER, pair.fs, "fs_code"),
    ):
        load = by_block.get(block)
        require(load is not None, f"V3.1 shader block {block} was not loaded")
        region = regions[region_name]
        require(load["state_src"] == SS4_DIRECT and
                load["state_type"] == ST4_SHADER and load["dst_off"] == 0 and
                load["num_unit"] == variant.instrlen,
                f"V3.1 shader block {block} state header mismatch")
        require(len(load["code_words"]) * 4 == region.size and
                len(load["code_words"]) * 4 == variant.binary_bytes,
                f"V3.1 shader block {block} inline size mismatch")
        require(load["code_words"] == variant.binary_words and
                load["code_sha256"] == variant.binary_sha256,
                f"V3.1 shader block {block} binary differs from compiled AIR variant")
    require(len(decoded["draws"]) == 1, "V3.1 stream must contain one draw")
    draw = decoded["draws"][0]
    require(draw["prim_type"] == off.DI_PT_TRILIST and
            draw["source_select"] == off.DI_SRC_SEL_DMA and
            draw["index_size"] == off.INDEX4_SIZE_16_BIT and
            draw["count"] == 3 and draw["instances"] == 1 and
            draw["first_index"] == 0 and draw["max_indices"] == 3 and
            draw["index_iova"] == INDEX_IOVA,
            "V3.1 draw packet does not match fixed indexed triangle")
    require(draw["index_iova"] == regions["index"].data_address,
            "V3.1 draw index address differs from owned index mapping")
    fences = [event for event in decoded["events"]
              if event["event"] == host.CACHE_FLUSH_TS]
    require(len(fences) == 1 and fences[0]["address"] == regions["marker"].data_address and
            fences[0]["irq"],
            "V3.1 fence event does not target owned marker range")
    require(draw["packet_index"] < fences[0]["packet_index"],
            "V3.1 draw must precede the completion fence event")


def decode_vfd_attribute(regs: Mapping[int, int], attribute_index: int,
                         vertex_index: int, vertex_mapping: host.IovaMapping,
                         vertex_bytes: bytes) -> tuple[float, ...]:
    require(0 <= attribute_index < 32, "VFD attribute index out of range")
    base = _reg(regs, REG_VFD_FETCH + 4 * attribute_index) | (
        _reg(regs, REG_VFD_FETCH + 4 * attribute_index + 1) << 32)
    size = _reg(regs, REG_VFD_FETCH + 4 * attribute_index + 2)
    stride = _reg(regs, REG_VFD_FETCH + 4 * attribute_index + 3)
    instr = _reg(regs, REG_VFD_DECODE + 2 * attribute_index)
    dest = _reg(regs, REG_VFD_DEST_CNTL + attribute_index)
    fmt = (instr >> 20) & 0xFF
    swap = (instr >> 28) & 0x3
    require(dest & 0x0F,
            f"V3.1 VFD attribute {attribute_index} has empty write mask")
    require(stride == FIXED_STRIDE,
            f"V3.1 VFD stride {stride} != {FIXED_STRIDE}")
    require(vertex_mapping.address <= base and
            base + size <= vertex_mapping.address + vertex_mapping.size,
            f"V3.1 VFD fetch {attribute_index} leaves vertex mapping")
    read_size = 8 if fmt == VFMT5_32_32_FLOAT else 4
    offset = vertex_index * stride
    require(offset + read_size <= size,
            f"V3.1 vertex index {vertex_index} exceeds VFD fetch {attribute_index}")
    rel = base + offset - vertex_mapping.address
    if fmt == VFMT5_32_32_FLOAT:
        require(rel + 8 <= len(vertex_bytes),
                "V3.1 float2 read leaves vertex bytes")
        return struct.unpack_from("<ff", vertex_bytes, rel)
    if fmt == VFMT5_8_8_8_8_UNORM:
        require(rel + 4 <= len(vertex_bytes),
                "V3.1 unorm8x4 read leaves vertex bytes")
        raw = vertex_bytes[rel:rel + 4]
        if swap == SWAP_WZYX:
            ordered = raw
        elif swap == SWAP_WXYZ:
            ordered = bytes((raw[2], raw[1], raw[0], raw[3]))
        else:
            raise V31Error(f"V3.1 VFD swap {swap} is unsupported")
        return tuple(value / 255.0 for value in ordered)
    raise V31Error(f"V3.1 VFD format {fmt:#x} is unsupported")


def _viewport_from_registers(regs: Mapping[int, int]) -> dict[str, float]:
    base = REG_GRAS_CL_VPORT_XOFFSET_0
    return {"xoffset": off.f32_from_bits(_reg(regs, base)),
            "xscale": off.f32_from_bits(_reg(regs, base + 1)),
            "yoffset": off.f32_from_bits(_reg(regs, base + 2)),
            "yscale": off.f32_from_bits(_reg(regs, base + 3)),
            "zoffset": off.f32_from_bits(_reg(regs, base + 4)),
            "zscale": off.f32_from_bits(_reg(regs, base + 5))}
def _quantize_unorm(value: float) -> int:
    clamped = min(1.0, max(0.0, value))
    return min(255, max(0, int(math.floor(clamped * 255.0 + 0.5))))


def _rasterize_decoded_pixels(spec: off.FramebufferSpec,
                              clip_vertices: Sequence[tuple[float, float, float, float]],
                              vertex_colors: Sequence[tuple[float, float, float, float]],
                              indices: Sequence[int], viewport: Mapping[str, float],
                              sentinel: int) -> tuple[off.Framebuffer, list[dict[str, Any]]]:
    """Decoded execution path: rasterizes from decoded packets, not CPU constants."""
    frame = off.Framebuffer(spec)
    ids = list(indices)
    require(len(ids) == 3, "V3.1 decoded execution requires one triangle")
    pts = []
    for index in ids:
        cx, cy, cz, cw = clip_vertices[index]
        require(abs(cw) > 1e-12, "V3.1 clip w is zero")
        nx, ny = cx / cw, cy / cw
        sx = nx * viewport["xscale"] + viewport["xoffset"]
        sy = ny * viewport["yscale"] + viewport["yoffset"]
        pts.append((sx, sy, cw))
    (ax, ay, aw), (bx, by, bw), (cx, cy, cw) = pts
    area = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
    require(abs(area) > 1e-12, "V3.1 triangle has zero area")
    minx = max(0, int(math.floor(min(ax, bx, cx))))
    maxx = min(spec.width - 1, int(math.ceil(max(ax, bx, cx))))
    miny = max(0, int(math.floor(min(ay, by, cy))))
    maxy = min(spec.height - 1, int(math.ceil(max(ay, by, cy))))
    samples: list[dict[str, Any]] = []
    for y in range(miny, maxy + 1):
        py = y + 0.5
        for x in range(minx, maxx + 1):
            px = x + 0.5
            c0 = (bx - ax) * (py - ay) - (by - ay) * (px - ax)
            c1 = (cx - bx) * (py - by) - (cy - by) * (px - bx)
            c2 = (ax - cx) * (py - cy) - (ay - cy) * (px - cx)
            inside = ((c0 >= 0.0 and c1 >= 0.0 and c2 >= 0.0) if area > 0.0
                      else (c0 <= 0.0 and c1 <= 0.0 and c2 <= 0.0))
            if not inside:
                continue
            # Each edge's opposite vertex carries the matching weight.
            w0, w1, w2 = c1 / area, c2 / area, c0 / area
            p0, p1, p2 = w0 / aw, w1 / bw, w2 / cw
            denom = p0 + p1 + p2
            require(abs(denom) > 1e-12, "V3.1 perspective denominator is zero")
            l0, l1, l2 = p0 / denom, p1 / denom, p2 / denom
            col = [l0 * vertex_colors[ids[0]][c] +
                   l1 * vertex_colors[ids[1]][c] +
                   l2 * vertex_colors[ids[2]][c] for c in range(4)]
            rgba = tuple(_quantize_unorm(v) for v in col)
            frame.set_pixel_dword(x, y, off.pack_color_dword(spec.pixel_format, rgba))
            if (x, y) in {(30, 17), (29, 16), (31, 18)}:
                samples.append({"x": x, "y": y, "barycentric": [w0, w1, w2],
                                "perspective_weights": [l0, l1, l2],
                                "interpolated_float": col,
                                "rgba8": list(rgba)})
    samples.sort(key=lambda item: (item["y"], item["x"]))
    return frame, samples


def _cpu_reference_v31(spec: off.FramebufferSpec,
                       vertices_ndc: Sequence[tuple[float, float]],
                       colors: Sequence[tuple[int, int, int, int]]
                       ) -> tuple[off.Framebuffer, list[dict[str, Any]]]:
    """Independent CPU reference: constants only, never reads decoded state."""
    frame = off.Framebuffer(spec)
    xoff = xscale = spec.width / 2.0
    yoff = yscale = spec.height / 2.0
    screen = [(x * xscale + xoff, y * yscale + yoff) for x, y in vertices_ndc]
    (ax, ay), (bx, by), (cx, cy) = screen
    det = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
    require(abs(det) > 1e-12, "CPU reference triangle has zero area")
    rf = [[channel / 255.0 for channel in rgba] for rgba in colors]
    minx = max(0, int(math.floor(min(ax, bx, cx))))
    maxx = min(spec.width - 1, int(math.ceil(max(ax, bx, cx))))
    miny = max(0, int(math.floor(min(ay, by, cy))))
    maxy = min(spec.height - 1, int(math.ceil(max(ay, by, cy))))
    samples: list[dict[str, Any]] = []
    for y in range(miny, maxy + 1):
        py = y + 0.5
        for x in range(minx, maxx + 1):
            px = x + 0.5
            w0 = ((bx - px) * (cy - py) - (by - py) * (cx - px)) / det
            w1 = ((cx - px) * (ay - py) - (cy - py) * (ax - px)) / det
            w2 = 1.0 - w0 - w1
            if w0 < 0.0 or w1 < 0.0 or w2 < 0.0:
                continue
            p = [w0, w1, w2]
            denom = sum(p)
            l = [v / denom for v in p]
            rgbaf = [sum(l[i] * rf[i][c] for i in range(3)) for c in range(4)]
            rgba = tuple(_quantize_unorm(v) for v in rgbaf)
            frame.set_pixel_dword(x, y, off.pack_color_dword(spec.pixel_format, rgba))
            if (x, y) in {(30, 17), (29, 16), (31, 18)}:
                samples.append({"x": x, "y": y, "barycentric": p,
                                "perspective_weights": l,
                                "interpolated_float": rgbaf,
                                "rgba8": list(rgba)})
    samples.sort(key=lambda item: (item["y"], item["x"]))
    return frame, samples


def execute_v31_decoded(decoded: Mapping[str, Any], pair: ProgramPair,
                        target: off.HostResource, vertex: off.HostResource,
                        index: off.HostResource
                        ) -> tuple[off.Framebuffer, list[dict[str, Any]]]:
    """Execute decoded VFD/VPC/FS semantics over the fixed bound resources."""
    validate_v31_decoded(decoded, pair)
    target.validate(write=True)
    vertex.validate()
    index.validate()
    require(target.mapping.address == TARGET_IOVA and
            target.mapping.size == FIXED_SPEC.size,
            "V3.1 target resource is not the fixed target")
    require(vertex.mapping.address == VERTEX_IOVA and
            vertex.mapping.size == len(VERTEX_BYTES),
            "V3.1 vertex resource is not the fixed 36-byte buffer")
    require(index.mapping.address == INDEX_IOVA and
            index.mapping.size == len(INDEX_BYTES),
            "V3.1 index resource is not the fixed 6-byte buffer")
    raw_vertex = bytes(vertex.data)
    raw_index = bytes(index.data)
    require(raw_vertex == VERTEX_BYTES and raw_index == INDEX_BYTES,
            "V3.1 bound resources differ from fixed bytes")
    decoded_indices = list(struct.unpack("<3H", raw_index))
    regs = decoded["registers"]
    clip_vertices = []
    vertex_colors = []
    for vertex_index in decoded_indices:
        xy = decode_vfd_attribute(regs, 0, vertex_index, vertex.mapping,
                                  raw_vertex)
        color = decode_vfd_attribute(regs, 1, vertex_index, vertex.mapping,
                                     raw_vertex)
        require(len(xy) == 2 and len(color) == 4,
                "V3.1 VFD attributes have unexpected arity")
        # Exact audited semantic mirror of v31_attr_vs; this is not an IR3 CPU.
        clip_vertices.append((xy[0], xy[1], 0.0, 1.0))
        vertex_colors.append(tuple(color))
    return _rasterize_decoded_pixels(_target_spec(decoded), clip_vertices,
                                     vertex_colors, decoded_indices,
                                     _viewport_from_registers(regs), FIXED_SENTINEL)


def cpu_reference_v31(spec: off.FramebufferSpec = FIXED_SPEC
                      ) -> tuple[off.Framebuffer, list[dict[str, Any]]]:
    vertices = ((-0.75, -0.55), (0.70, -0.35), (-0.05, 0.65))
    return _cpu_reference_v31(spec, vertices, VERTEX_COLORS)


def mutate_register(words: Sequence[int], register: int, value: int) -> list[int]:
    """Return a test-only copy with one decoded type-4 destination replaced."""
    out = [host.u32(word) for word in words]
    changed = False
    for packet in host.decode_stream(out):
        if (packet.packet_type == 4 and
                packet.identifier <= register < packet.identifier + len(packet.payload)):
            out[packet.offset + 1 + register - packet.identifier] = host.u32(value)
            changed = True
    require(changed, f"register {register:#x} was not present for mutation")
    return out