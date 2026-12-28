# GPU A5xx V2 clear host core and Mesa 25.0.7 semantic audit

Status: host-only command-model verification.  No GPU, SMMU, firmware, Metal
device, device memory, MMIO, DRM ioctl, RPM or power operation is used.  It
does not claim hardware pixels or a complete submit stream.

## 1. Fixed V2 scope

`kits/AdrenoPM4/AdrenoA5xxV2.{h,cpp}` adds the two reviewed clear cases only:

| case | target | pitch | clear dword | stream |
| --- | --- | ---: | ---: | --- |
| `clear_256x256_rgba8_linear` | 256x256 RGBA8 | 1024 | `0xff302010` | 54 dwords, SHA-256 `3643faafd26850391ef5a684170d963e4c8ea0aee415c72d82405349a4f4e8fd` |
| `clear_63x37_noncompact_bgra8` | 63x37 BGRA8, 68-byte row tails | 320 | `0x44112233` | 54 dwords, SHA-256 `2932ddad7452eb42f8780745db5d091125b10d7a77ec83660ac8b3a033d61f8b` |

The V2 builder accepts only `ClearCase`, never caller-supplied addresses.  The
fixed case bases are `0x0000000200000000` and `0x0000000300000000`.  For each
case:

- target data is `base+0x1000`, size `262144` or `11840`, 64-byte aligned,
  writable, with a 4 KiB guard before and after inside `[base, base+size+0x2000)`;
- blit event destination is `base+0x700000`, a 16-byte, 64-byte-aligned,
  writable controlled range inside its 8 KiB model window;
- marker destination is `base+0x800000`, likewise a 16-byte aligned writable
  range inside its own 8 KiB model window;
- `validate_layout()` checks membership in each window, alignment, writability,
  guard contiguity/size and pairwise non-overlap.  The builder always uses the
  immutable case layout.

V2 uses an independent 64-dword command buffer and 64-dword ring.  A 54-dword
stream fits from WPTR 0; a controlled WPTR=58/RPTR=56 placement emits a NOP pad
at index 58 with skip count 5 and wraps the stream to offset 0, while index 63
stays `0xA5A5A5A5`.  A second 54-dword request after the first submit is
atomically refused without changing WPTR or ring bytes.

The fixed-array completion model keeps a V2 fence pending through IRQ/RPTR
observation, completes it only on matching page writeback, releases the
`(0,54)` range only after completion, and quarantines that range after timeout.
A late writeback remains quarantined; the next fence can complete its separate
`(54,62)` range without undoing the quarantine.

## 2. Fixed Mesa 25.0.7 source audit

Pinned Mesa revision: `742a20f48c59e8649533c84c4d49dd95b403f5da`.

Verified source hashes:

- `freedreno_pm4.h`: `74f9a3fda2ea27a21535ae310d911df3d30fb06f336eda70a9408be5309d996c`
- `adreno_pm4.xml`: `38910be0ba35799374c66b16a5538b407bd0032406934609c8d8a5fe48af7218`
- `a5xx.xml`: `5d77e21ffdb5a82e8f26b37f00f26404b67be2a70c7f333fd7748c15416f0466`
- `fd5_emit.c`: `784b61bc4a2a1f1243319570af6ac6eb573e822538256e8d894b862cfab4e062`
- `fd5_draw.c`: `0ac09aa5fac5431972bded3f7cb6077e0429f7c2661456a8a7672bb8f63c7e5c`
- `fd5_gmem.c`: `580dbe66d1ddccdcedf1ad5e20af97b752ff9ca203aaf03426e0dc8bb7cbc81f`
- `fd5_format.c`: `65f06be8895f7674cbbcb319ee36e0fec02aa09f9df40a0e0cae840ade8073a9`

Relevant semantics:

- `adreno_pm4.xml`: `CP_EVENT_WRITE` is opcode `0x46`; its payload is
  `[flags, ADDR_LO, ADDR_HI, value]`. `CACHE_FLUSH_TS` is event 4 and flushes
  dirty UCHE data and writes a GPU timestamp if an address is provided.
  `BLIT` is event 30 and triggers the A5xx 2D clear/blit resolve path.
- `fd5_emit.h`: `fd5_event_write()` emits `CP_EVENT_WRITE` length 4 for the
  timestamp/address form; the flag word is `CP_EVENT_WRITE_0_EVENT(evt)` and
  the address is the context `blit_mem`, with final payload 0.  `fd5_emit_blit()`
  wraps `fd5_event_write(..., BLIT, true)` in `emit_marker5(7)` packets.
- `fd5_context.h`: `fd5_emit_flush()` uses the same shape:
  `CP_EVENT_WRITE` count 4, flags `CACHE_FLUSH_TS`, `blit_mem` address, value 0.
- `fd5_draw.c` `fd5_clear()`: sets `RB_BLIT_CNTL.BUF=BLIT_MRT0`, sets
  `RB_CLEAR_CNTL=FAST_CLEAR|MASK(0xf)`, writes four `RB_CLEAR_COLOR_DWn`
  dwords, invokes `fd5_emit_blit()`, then clears `RB_CLEAR_CNTL` to 0.
- `a5xx.xml`: `RB_MRT[n].BUF_INFO` has COLOR_FORMAT low 8 bits, TILE_MODE bits
  8..9 and COLOR_SWAP bits 13..14; PITCH and ARRAY_PITCH are units of 64 bytes.
  `RB_BLIT_CNTL.BUF` selects `BLIT_MRT0`; `RB_CLEAR_CNTL` has FAST_CLEAR bit 1
  and MASK bits 4..7.

## 3. Deliberate differences between Mesa and the host golden vector

The Python AND C++ V2 goldens intentionally model a host-test completion
convention, not an exact Mesa A5xx submit stream:

1. **Cache flush packet:** Mesa `fd5_event_write(CACHE_FLUSH_TS, true)` writes
   flags `4` and payload value `0` to the `blit_mem` address.  The host golden
   writes flags `0x80000004` (IRQ bit set) and payload `fence_sequence` so the
   fixed completion model can observe a fence.  This IRQ/value is a host model
   convention and is not a claim about Mesa's emitted packet.
2. **BLIT markers:** Mesa wraps BLIT in `emit_marker5(7)` before and after the
   event.  The host fragment omits those marker packets to keep the 54-dword
   golden focused on target state, clear and completion.
3. **State prologue:** Mesa `fd5_clear()` starts from its broader
   `fd5_emit_render_cntl`/render state and target setup.  The host fragment
   emits only the reviewed target/scissor/viewport/MRT/clear registers needed
   for this fixed host model.
4. **Controlled buffers:** Mesa uses context `blit_mem`; the host model uses
   the fixed blit/marker ranges validated above.

The BLIT event itself matches Mesa's event id (30), four-dword payload form and
zero payload value; its difference is the controlled test address and omitted
marker5 wrappers.

## 4. Independent decode, CPU reference and byte comparison

`decode_clear()` uses `AdrenoPM4Plan` to parse the 16 PM4 packets without
using the builder's word list.  It reconstructs target/size/pitch/format,
scissor dimensions, clear color, clear-control snapshots at the BLIT event,
and the fence address/value.  It then applies only the decoded clear register
state to a sentinel-filled fixed frame; no fence event writes pixels.

`cpu_reference_clear()` independently packs the case's RGBA clear color into a
row pattern and leaves row tails at the sentinel byte.  For both cases the
decoded result and CPU reference are byte-identical:

- 256x256 RGBA8: both SHA-256
  `2ad7a8b543330f22287a208e1810812b3356c929cbb49aecd45198afee570846`;
- 63x37 non-compact BGRA8: both SHA-256
  `ea518bf9394b3f3cddb34c06695b9255a4c3d315d35ded209cd28a2b4b99deed`,
  with every 68-byte row tail still `0xA5`.

The ASan/UBSan differential checker is
`scripts/check-adreno-a5xx-host.py`; its machine-readable result is
`tools/a540/evidence/a5xx-host-cpp-core.json`.  It also re-runs the V0/V1
vectors unchanged and confirms the Mesa source-pin hashes.

## 5. V3 first real gap

The current V3 Python fragment has geometry/indices/draw state but only a
synthetic shader contract marked `gpu_executable=false`; it does not emit an
A5xx shader program, VPC linkage or the corresponding vertex/constant/SP
state.  Therefore the first real gap before promoting V3 to a reusable C++
core is a **host-qualified executable IR3 vertex+fragment shader pair with its
VPC input/output linkage and program/constant state**.  Without that input,
porting the existing V3 fragment to C++ would only duplicate an unexecutable
host scaffold and would still not be a complete A5xx draw submission.