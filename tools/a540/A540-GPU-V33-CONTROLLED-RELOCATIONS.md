# A540 GPU V3.3: controlled BO layout, typed PM4 relocation and fd5 state boundary

Status: offline host-only implementation. No device, `/dev`, MMIO, DRM ioctl,
SMMU, firmware, RPM, supply, Wi-Fi, Bluetooth or Data state is accessed. The
V3.2 fixed stream is retained byte-for-byte as the template; V3.3 is an
independent translation of that template into controlled BO layouts.

## 1. What V3.3 adds

V3.2 validated the fixed addresses in the 344-dword stream but hard-wired the
target, vertex, index, marker and shader-object addresses. V3.3 keeps that
vector and adds:

- a six-buffer controlled table (`target`, `vertex`, `index`, `marker`,
  `vs_code`, `fs_code`) addressed by a 32-bit handle, generation and data
  offset;
- page-aligned mapping ranges distinct from an exact valid-length range;
- explicit page-multiple guards around each mapping and non-alias checks over
  the whole ownership block;
- seven typed relocation sites only: target MRT base, VS object start, FS
  object start, VFD fetch 0, VFD fetch 1, indexed draw buffer and completion
  fence address;
- complete preflight before an atomic copy-and-apply operation; no input
  stream, ring or buffer table mutation on failure;
- two deterministic non-fixed layouts with different high/low address words;
- a 32-bit-low-to-high carry case in layout B and a 64-bit overflow rejection
  case;
- independent decode confirmation that only the permitted address dwords
  changed, while direct inline shader payloads remain byte-identical.

## 2. Controlled buffer contract

Each table entry has:

- `handle` and `generation`: both nonzero, handles unique; a relocation must
  match both the expected kind and handle/generation;
- `kind` and `owner_id`: exactly one of the six fixed types; target/vertices/
  indices/fence/VS/FS owner IDs are fixed;
- `mapping_iova`, `mapping_size`: page-aligned mapping base and a positive
  page-multiple actual mapping;
- `data_offset`, `valid_length`: offset inside that mapping and exact valid
  GPU data length; `data_offset + valid_length <= mapping_size`;
- `guard_before`, `guard_after`: nonzero page multiples; the complete
  `[mapping_iova-guard_before, mapping_iova+mapping_size+guard_after)` block
  must not alias any other controlled buffer.

The six valid lengths and data alignments are fixed for this case:

| kind | valid length | data alignment | mapping shape |
|---|---:|---:|---|
| target | 11,840 B | 64 B | page-aligned, may span pages |
| vertex | 36 B | 64 B | page-aligned, guard separated |
| index | 6 B | 64 B | page-aligned, guard separated |
| marker/fence | 16 B | 64 B | page-aligned, guard separated |
| VS code | 128 B | 128 B | page-aligned, guard separated |
| FS code | 128 B | 128 B | page-aligned, guard separated |

A mapping may be larger than the rounded valid span; the unused tail is not
treated as valid GPU data. The target's `RB_MRT_ARRAY_PITCH` remains the
V3.2 11,840-byte logical size (`185 << 6`), not the larger page mapping. The
host model rejects a missing/duplicate kind, duplicate handle, misaligned
mapping or mapping size, zero guard, guard alias, wrong owner, wrong valid
length, read-only target/fence, stale generation and 64-bit overflow. A
valid layout-B write has a real low-to-high carry: VS mapping base
`0x000000A0_FFFFF000` plus data offset `0x1000` resolves to
`0x000000A1_00000000`.

This is a host resource contract. It does not claim that hardware ignores
aliases or that a particular SMMU page policy is valid.

## 3. Typed relocation sites

The template is the unchanged V3.2 344-dword stream with sequence
`0x22220001`. The independent PM4 decoder confirms packet positions; the
relocator accepts only these fixed typed fields:

| site | kind | packet index | packet offset | payload dword | stream dword | addend | access bytes | write |
|---|---|---:|---:|---:|---:|---:|---:|---|
| target MRT base | target | 38 | 96 | 3 | 100 | 0 | 11840 | yes |
| VS `SP_VS_OBJ_START` | vs_code | 54 | 151 | 0 | 152 | 0 | 128 | no |
| FS `SP_FS_OBJ_START` | fs_code | 55 | 158 | 0 | 159 | 0 | 128 | no |
| VFD fetch 0 | vertex | 75 | 301 | 0 | 302 | 0 | 36 | no |
| VFD fetch 1 | vertex | 78 | 311 | 0 | 312 | 8 | 28 | no |
| indexed draw buffer | index | 86 | 331 | 4 | 336 | 0 | 6 | no |
| completion fence | marker | 87 | 339 | 1 | 341 | 0 | 4 | yes |

Each relocation writes the resolved 64-bit address as two little-endian
dwords at `stream dword` and `stream dword + 1`. The vertex buffer is
referenced twice with offsets 0 and 8, using the same handle/generation but a
different typed addend. The plan contains exactly seven unique sites; missing,
duplicate, misplaced, wrong-kind and stale-generation plans are rejected.

The direct inline shader payloads are immutable:

- VS code payload: dwords `[169, 201)`;
- FS code payload: dwords `[205, 237)`.

No relocation may overlap those spans. A plan attempting to place a
relocation inside the inline shader bytes is rejected before any mutation.
This is separate from an INDIRECT shader load, which would carry an
`EXT_SRC_ADDR` relocation; V3.3 deliberately keeps the direct inline form and
does not invent an indirect patch.

## 4. Mesa 25.0.7 packet audit

The fixed Mesa tree is pinned at commit
`742a20f48c59e8649533c84c4d49dd95b403f5da` (Mesa 25.0.7). Relevant fixed-source
facts are:

- `fd5_gmem.c:80-96`: `RB_MRT_BUF_INFO(i)` is a five-dword type-4 packet;
  payload dwords 3/4 are the `RB_MRT_BASE_LO/HI` relocation for the target.
  `fd5_gmem.c:511-520` uses the same form for the restore/blit target.
- `fd5_emit.c:446-495` (`fd5_emit_vertex_bufs`): each active attribute emits
  `VFD_FETCH(j)` with four payload dwords and `OUT_RELOC(rsc->bo, off)` in
  payload 0/1; `off` includes the vertex-buffer and attribute offsets. This is
  why V3.3 has two typed VFD sites with addends 0 and 8.
- `fd5_draw.h:39-55`: indexed `CP_DRAW_INDX_OFFSET` has seven payload dwords;
  the index buffer relocation is payload 4/5.
- `fd5_program.c:67-83`: `SP_VS/FS_OBJ_START` is a six-dword type-4 packet
  whose payload 0/1 is `OUT_RELOC(so->bo, 0)`. The private-memory words are
  separate; in this case they are zero. `fd5_program.c:26-61` separately
  emits the `CP_LOAD_STATE4` shader load. Its DIRECT form carries inline code
  (`SS4_DIRECT`), while non-DIRECT would use `SS4_INDIRECT` and
  `OUT_RELOC(so->bo, ST4_SHADER)`. V3.3 checks the former and does not treat
  its bytes as a relocation.
- `fd5_emit.h:123-135`: timestamped `CP_EVENT_WRITE` is a four-dword type-7
  packet with the address relocation in payload 1/2. Mesa's timestamp target
  is `fd5_context->blit_mem`; the V3.2 host completion model deliberately uses
  the fixed marker plus `IRQ` and a sequence value to exercise isolated
  completion. That host-only value/flag difference is preserved in V3.3 and
  is not presented as a byte-identical Mesa event.

The packet types, counts, payload offsets and dword indices above are checked
against the actual 344-dword V3.2 template before any relocation. They are a
fixed host-vector contract, not a claim that every future Mesa state stream
has identical packet numbering.

## 5. Two reproducible layouts and results

`a5xx_v33.py` and the C++ `layout_a()/layout_b()` provide the same two
layouts. The evidence records every field and resolved address; key values:

| region | layout A resolved IOVA | layout B resolved IOVA |
|---|---:|---:|
| target | `0x00000012_34566080` | `0x00000010_800000C0` |
| vertex | `0x00000034_56789040` | `0x00000021_234503C0` |
| index | `0x00000056_789AB000` | `0x00000032_ABCD0000` |
| marker/fence | `0x00000078_9ABC0040` | `0x00000043_DEAD0080` |
| VS object | `0x00000123_45678080` | `0x000000A1_00000000` |
| FS object | `0x00000456_789AB100` | `0x000000B5_12345080` |

Layout B's VS IOVA is the validated 32-bit carry case. Each layout changes
only the permitted address dwords: layout A changes the 14 dwords
`[100,101,152,153,159,160,302,303,312,313,336,337,341,342]`; layout B changes
13 because its VS low dword remains zero. The direct shader payloads
`[169,201)` and `[205,237)` are unchanged in both.

The independent decoded path and constants-only CPU reference remain
byte-identical to V3.2:

- frame SHA-256:
  `7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a`;
- pixel `(30,17)`: RGBA `(93,100,117,255)`, BGRA bytes `[117,100,93,255]`;
- 63x37, pitch 320, 68 row-tail bytes, sentinel `0xA5` intact;
- direct inline VS/FS payloads exact, AIR full-chain bytes unchanged.

Ring framing is also retained: a 512-dword ring at WPTR/RPTR 400 wraps with a
111-dword NOP pad at index 400, writes the relocated stream at index 0, ends
at WPTR 344 and never writes index 511. A second stream is rejected atomically
when full. Completion is still independent from pixel mutation: IRQ + RPTR
leaves the fence pending and the target sentinel unchanged; matching writeback
completes the fence but does not fill pixels. Explicit decoded execution then
produces the reference frame.

Evidence is in:

- `tools/a540/evidence/a5xx-v33-relocations.json` (Python vectors, layouts,
  stream/frame summaries and negative cases);
- `tools/a540/evidence/a5xx-host-cpp-core.json` (C++/Python V3.3 differential,
  frame equality, ASan/UBSan result and source hashes).

## 6. What is still missing from a complete fd5 state package

V3.3 is a controlled relocation core over a **minimal fixed triangle state**,
not a complete implementation of Mesa's `fd5_emit_state()` or
`fd5_emit_restore()`. The next stage must add the following concrete groups;
each requires independent state tests before any device-facing submission:

1. **Render-mode, synchronization and framing**
   - `emit_marker5()` around state/draw/IB and `CP_SET_DRAW_STATE` disable
     groups;
   - `fd5_set_render_mode()`: `CP_SET_RENDER_MODE` BYPASS/GMEM/BINNING,
     address/pitch/tile and binning/VSC flags;
   - `fd5_cache_flush()`: UCHE invalidate registers and WFI/waits;
   - `fd_wfi`/`fd_reset_wfi`, draw patches, and a real ring/IB publication
     protocol (the V3.3 host ring is only a fixed model).
2. **Complete framebuffer/depth state**
   - the full `RB_MRT_BUF_INFO(i)`/`RB_MRT_CONTROL`/
     `RB_MRT_BLEND_CONTROL` family for all declared MRTs;
   - `RB_RENDER_COMPONENTS`, `RB_RENDER_CNTL`, `RB_CCU_CNTL`,
     `RB_ALPHA_CONTROL`, `RB_STENCIL_CONTROL`, stencil ref/mask,
     `RB_DEPTH_CNTL`, depth-plane controls and LRZ buffer state;
   - MSAA (`TPL1_TP_RAS_MSAA_CNTL`, `RB_RAS_MSAA_CNTL`,
     `GRAS_SC_RAS_MSAA_CNTL`, destination MSAA), viewport/window/screen
     scissors, and restore-time blit/gmem target setup.
3. **Complete program and shader/code state**
   - the full `fd5_program_emit()` state beyond this minimal VS/FS pair
     (including binning-pass VS/FS selection, linkage, clip/cull outputs,
     streamout, per-stage config and constant lengths);
   - choose and qualify an actual code placement mode: direct inline
     `SS4_DIRECT` or indirect `SS4_INDIRECT` with `EXT_SRC_ADDR`/`so->bo`
     relocation, with shader-size/alignment/source ownership and code BO
     release;
   - constants/UBOs/SSBOs/images/textures/border colors:
     `fd5_emit_const_user`, `fd5_emit_const_bo`, `fd5_emit_const_ptrs`,
     `fd5_emit_images`, `emit_textures`, and their relocation lifetimes.
4. **Complete vertex/draw state**
   - the full `fd5_emit_vertex_bufs()` behavior for arbitrary active
     attributes (dynamic source format/stride, instance divisor, buffer
     offsets), primitive restart, `PC_PRIM_VTX_CNTL`, topology/index size,
     indirect draws and draw patches;
   - the VFD/VPC/SP subset currently present is valid only for the fixed
     two-attribute, 16-bit-indexed three-vertex case.
5. **Complete restore/prologue state**
   - `fd5_emit_restore()` register defaults and WFI/cache invalidation:
     `HLSQ_UPDATE_CNTL`, `PC_RESTART_INDEX`, `PC_RASTER_CNTL`, point/minmax,
     conservative raster, scissor/MRAA controls, `SP_*_CONFIG_MAX_CONST`,
     `RB_MODE_CNTL`, `RB_DBG_ECO_CNTL`, `VFD/PC/SP_MODE_CNTL`, debug/ECO
     registers, `TPL1_MODE_CNTL`, `HLSQ_TIMEOUT_THRESHOLD`, `HLSQ_MODE_CNTL`,
     `VPC_MODE_CNTL`, `CP_SET_DRAW_STATE`, `GRAS_SC_BIN_CNTL`, streamout
     base/flush/offset state, texture-count state and `RB_CLEAR_CNTL`;
   - the restore tail's `CP_MEM_TO_MEM` generic copies and its relocation
     table.
6. **External device state and ownership**
   - real SMMU/IOVA policy, page permissions, GPU power/GX clock/reset/CPR/
     supply lease, firmware/ZAP/PAS ownership and the actual KGSL submission
     path. None of those are supplied by this host core; V3.3 does not authorize
     a boot image, GPU power-up, firmware load or device write.

The V3.2/V3.3 flags remain `hardware=false`, `pixels=false`,
`gpu_execution_ready=false` and `device_access=false`; V3 `gpu_executable`
remains false. V3.4 subsequently replaces the fixed packet/dword relocation
literals for the expanded 549-dword sysmem-style template with encoder-generated
typed slots and an independent decoder; see
`A540-GPU-V34-FIXED-SYSMEM-TRIANGLE.md`.
