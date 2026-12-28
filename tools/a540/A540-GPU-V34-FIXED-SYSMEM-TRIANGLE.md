# A540 GPU V3.4: fixed sysmem-style triangle stream and encoder-generated relocation table

Status: offline host-only model. No device, `/dev`, MMIO, DRM ioctl, SMMU,
firmware, RPM, supply, Wi-Fi, Bluetooth or Data state is accessed. The V3.3
344-dword fixed vector remains unchanged; V3.4 is a separate 549-dword fixed
single-target/single-sample/no-depth/no-texture/no-blend stream.

## 1. Why V3.4 exists

V3.3 proved the controlled buffer and relocation contract on a minimal
344-dword fragment, but its seven relocation locations were frozen absolute
packet/dword positions. Prepending or changing a state packet would stale every
location. V3.4 fixes that scalability problem without changing the old vector:

- V3.3 `a5xx-v31/v33` vectors and evidence remain byte-identical;
- V3.4 defines an ordered typed operation list in `a5xx_v34.py` and
  `AdrenoA5xxV34.cpp`;
- while emitting each packet, the encoder records a `RelocationSlot` from the
  current output word count (`before + 1 + field`), not from a literal packet
  or dword number;
- the independent decoder parses actual PM4 packet headers, reconstructs the
  observed relocation locations and compares them with the encoder table;
- adding a leading NOP or changing a leading packet length shifts the table
  automatically.

The relocation operation list is also used by the independent decoder only as
an expected state grammar. The decoder never uses a supplied slot table to
locate fields in the stream.

## 2. Pinned Mesa 25.0.7 source audit

The fixed reference is Mesa commit
`742a20f48c59e8649533c84c4d49dd95b403f5da` (Mesa 25.0.7). The relevant sysmem
path for a single color target is:

1. `fd5_emit_sysmem_prep()` in `fd5_gmem.c:699-763` calls:
   - `fd5_emit_restore()` (`fd5_emit.c:905-1136`), which first calls
     `fd5_set_render_mode(..., BYPASS)` (`fd5_emit.h:107-120`) and
     `fd5_cache_flush()` (`fd5_emit.h:93-104`), then emits the fixed restore
     registers for the A540 branch;
   - `fd5_emit_lrz_flush()` (`fd5_emit.h:171-184`);
   - optional prologue IB, then `CP_SKIP_IB2_ENABLE_GLOBAL=0`;
   - `CP_EVENT_WRITE` with `PC_CCU_INVALIDATE_COLOR=25`;
   - `PC_POWER_CNTL` and `VFD_POWER_CNTL` from `num_sp_cores-1` (A540
     `num_sp_cores=4`, so value 3 in pinned `freedreno_devices.py`);
   - `fd_wfi()` (`CP_WAIT_FOR_IDLE` count 0), `RB_CCU_CNTL=0x10000000`,
     `RB_CNTL=0x00020000` (BYPASS, width/height zero);
   - `GRAS_SC_WINDOW_SCISSOR_TL/BR`, `RB_RESOLVE_CNTL_1/2`,
     `RB_WINDOW_OFFSET`, `VPC_SO_OVERRIDE=0`,
     `CP_SET_VISIBILITY_OVERRIDE=1`;
   - `patch_draws(..., IGNORE_VISIBILITY)`;
   - `emit_zs(NULL)`, `emit_mrt(nr_cbufs=1, BGRA8 linear target, NULL)` and
     `emit_msaa(1)`.
2. `render_sysmem()` in `freedreno_gmem.c:643-670` emits the draw IB. Its
   `fd5_draw_vbo` path calls `draw_impl()` (`fd5_draw.c:25-50`):
   - `fd5_emit_state()` (`fd5_emit.c:499-856`) for dirty render/program state;
   - `fd5_emit_vertex_bufs()` (`fd5_emit.c:447-496`);
   - `VFD_INDEX_OFFSET`, `VFD_INSTANCE_START_OFFSET`, `PC_RESTART_INDEX`;
   - `fd5_emit_render_cntl(false, false)` (`RB_RENDER_CNTL=0x8`,
     `GRAS_SC_CNTL=0x8`);
   - `fd5_draw_emit()` / `fd5_draw()` (`fd5_draw.h:25-60, 63-122`) with
     indexed `CP_DRAW_INDX_OFFSET` and `DI_IGNORE_VISIBILITY`.
3. `fd5_emit_sysmem_fini()` (`fd5_gmem.c:765-778`) emits
   `CP_SKIP_IB2_ENABLE_GLOBAL=0`, `fd5_emit_lrz_flush()` (event `LRZ_FLUSH=38`),
   timestamp events `PC_CCU_FLUSH_COLOR_TS=29` and
   `PC_CCU_FLUSH_DEPTH_TS=28` via `fd5_event_write()` (`fd5_emit.h:123-133`).
   The submit fence is emitted separately by
   `fd_pipe_emit_fence()` (`freedreno_pipe.c:189-215`) as a four-dword
   `CP_EVENT_WRITE` with `CACHE_FLUSH_TS=4`, a control-buffer relocation and
   the fence value.

The fixed `emit_marker5()` calls are `MESA_DEBUG`-only (`freedreno_util.h` /
`fd5_screen.h`); production build markers are omitted. `fd5_emit_restore()`'s
`CP_SET_DRAW_STATE` has `DISABLE_ALL_GROUPS` (`bit 18`, value `0x00040000`)
with zero addresses. `CP_EVENT_WRITE` count four carries an address and value;
the old-format packet has no intrinsic 64-bit timestamp claim.

## 3. The qualified V3.4 subset

The V3.4 stream is deliberately a **fixed scenario subset**, not a generic
`fd5_emit_state` implementation:

- V3.4 source slots are exactly 549 dwords and 9 relocations:
  - target MRT base (dword 130),
  - VS/FS shader object starts (338/345),
  - VFD fetch 0/1 (488/498, with vertex addend 8 on fetch 1),
  - indexed draw buffer (523),
  - sysmem color/depth timestamp flush marker addresses (536/541),
  - completion fence marker address (546, marker addend 8).
- The target is fixed 63x37 BGRA8 linear, pitch 320, size 11840, one MRT;
  `emit_mrt` consequently emits eight five-dword `RB_MRT_BUF_INFO` packets
  (MRT0 active, MRT1-7 zero descriptors), eight `SP_FS_MRT_REG` values and
  eight `RB_MRT_FLAG_BUFFER` zero packets.
- Single-sample MSAA is the Mesa `emit_msaa(1)` value pair `[0,4]` in the
  three MSAA register pairs.
- Depth and stencil are disabled (`RB_DEPTH_CNTL=0x1c` in the existing V3.1
  fixed contract; depth buffer info and stencil info zero). No depth/LRZ
  buffer is bound.
- Blend is disabled (`SP_BLEND_CNTL=0x100`, `RB_BLEND_CNTL=0xffff0000`,
  `RB_MRT_BLEND_CONTROL0=0`). Texture counts are zero and no texture, sampler,
  image, SSBO, constant or UBO relocation is present.
- Program/VFD state is copied from the already validated V3.1/V3.2 compiled
  AIR/IR3 packet slice (`HLSQ_VS_CONFIG` through `VFD_CONTROL_0`), but every
  shader object and VFD fetch address is stripped to a zero placeholder and
  recorded in the generated relocation table.
- The two `CP_LOAD_STATE4` shader loads are DIRECT inline payloads, not
  relocation fields. Their 32-dword code spans are independently compared with
  the embedded compiled VS/FS bytes and are rejected if any relocation tries
  to overlap them.
- The 16-byte marker resource is a single controlled buffer: sysmem color and
  depth timestamp events both reference offset 0 (mirroring Mesa's shared
  `blit_mem`), while the completion fence uses offset 8 in this host resource
  model. The event `IRQ` bit is not put in the V3.4 packet; host completion
  simulation injects IRQ/RPTR independently.

The omitted `fd5_emit_restore`/`fd5_emit_state` fields are explicit first
gaps: the full restore tail (point minmax macros, SO buffer/flush/offset and
private unknown restore registers), dynamic dirty-state selection, inactive
MRT blend/control registers beyond MRT0, constants/textures/SSBO/images,
indirect shader loads, real BO placement/SMMU policy and actual queue/IRQ
ownership. None are silently treated as validated.

## 4. Scalable typed relocation and independent decode

The encoder emits a typed operation (`Pkt4`, `Pkt7`, `WaitIdle`, `Reloc4`,
`Reloc7`, `ProgramVfdChunk`) in order. For a relocation packet it records:

```
word_index = current_output_word_count + 1 + field_offset
```

The `word_index` is therefore a function of actual preceding emitted packets.
The decoder builds the same expected state grammar, parses the actual PM4
headers with `AdrenoPM4Plan` / `host.decode_stream`, and derives the observed
field location from each actual packet header. It then compares:

- every state packet's identifier, length, order and non-address fields;
- the observed typed slot table with the encoder-generated table;
- absence of trailing, missing or reordered packets;
- no relocation overlapping either inline shader payload;
- decoded addresses against the controlled layout resolution;
- no byte changes outside the permitted address dwords.

The validated V3.1 program/VFD packet slice is checked independently against
the same compiled AIR/IR3 words. This is why the V3.4 path does not need to
copy or trust V3.3's seven absolute packet/dword literals.

## 5. Verification coverage

- **Layouts A/B**: both controlled layouts resolve all nine typed slots; only
  the permitted address dwords change; code spans `[355,387)` and `[391,423)`
  are unchanged; decoded frame and independent CPU reference are byte-equal.
- **Prefix variation**: a leading one- or five-dword NOP payload produces
  551- or 555-dword streams; every slot shifts by +2/+6 and the frame remains
  identical. Applying an old zero-prefix plan to the five-prefix template is
  rejected as a stale slot table.
- **Missing/reordered/misplaced state**: removing `HLSQ_UPDATE_CNTL`, swapping
  the first two packets, incrementing a slot word index, moving a slot into an
  inline shader span, and truncating/reordering state all fail independently
  before stream output.
- **Failure atomicity**: read-only target, stale plan, wrong generation and
  invalid layout leave output, ring storage and input untouched.
- **Ring/capacity**: a 1024-dword ring wraps a 549-dword stream at WPTR/RPTR
  900/800 with pad index 900/skip 123 and WPTR 549; the final dword is never
  written; a second full-ring submission is rejected atomically.
- **Prior-draw pollution**: a 583-dword variant prepends valid PM4 writes for
  bad scissor/viewport/MRT/depth/blend/render state, then runs the canonical
  restore/draw block. Final critical register values recover exactly and the
  frame equals the independent reference. A separate register replay through
  the clean packet sequence from the polluted initial map confirms the same.
- **No hardware/IR3 claim**: the output and evidence set `hardware=false`,
  `pixels=false`, `gpu_execution_ready=false`, `device_access=false`,
  `gpu_execution_claimed=false`, `ir3_execution_claimed=false`. The decoded
  pixel path is a host VFD/VPC/FS semantic mirror; it is not an IR3 CPU and
  not a GPU execution.

Evidence:

- `tools/a540/evidence/a5xx-v34-sysmem-stream.json`
  - template stream SHA-256:
    `862865a515e7c41eff00e84cf7d37dd2858f6b97b8f390739976c2be700f3fa3`;
  - layout A stream SHA-256:
    `a8d42d2aa15fbdf54e981c0db34af07750ee1fe4aee2fa8d1d88b3766996401b`;
  - layout B stream SHA-256:
    `09ac1de24b6ee14016ee035c50acda9d657a0cb96b841d96065f4385fd31d62f`;
  - pollution stream SHA-256:
    `40c77fcac89e152370db365cd287de5d81743bd1da7cb4600d5285199e557971`;
  - all decoded/reference frame SHA-256 values are the retained
    `7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a`.
- `tools/a540/evidence/a5xx-host-cpp-core.json`
  - `v34_differential` records the Python/C++ full-word, frame, prefix,
    pollution and negative-test equality under ASan/UBSan.
