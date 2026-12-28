# A540 GPU V3.5: full fixed restore, prep LRZ, kernel-ring fence split, and V1 completion

Status: offline host-only model. No device, `/dev`, MMIO, DRM ioctl, SMMU,
firmware, RPM, supply, Wi-Fi, Bluetooth or Data state is accessed.

## 1. What changed from V3.4

V3.4 remains byte-for-byte unchanged (549 dwords, template SHA-256
`862865a515e7c41eff00e84cf7d37dd2858f6b97b8f390739976c2be700f3fa3`).
V3.5 is a new 631-dword user-IB template plus an explicit 21-dword kernel-ring
wrapper. It does not change the V3.1/V3.2/V3.3/V3.4 vectors or the old
`gpu_executable` flags.

Pinned Mesa 25.0.7 (`742a20f48c59e8649533c84c4d49dd95b403f5da`) was rechecked:

- `fd5_emit_sysmem_prep()` (`fd5_gmem.c:699-763`) calls
  `fd5_emit_restore()`, then unconditionally calls
  `fd5_emit_lrz_flush()` before the optional prologue and before
  `CP_SKIP_IB2_ENABLE_GLOBAL`.
- `fd5_emit_lrz_flush()` (`fd5_emit.h:171-183`) is unconditional and emits
  `GRAS_LRZ_CNTL=1`, `CP_EVENT_WRITE(LRZ_FLUSH=38)` and `GRAS_LRZ_CNTL=0`.
- `fd5_emit_sysmem_fini()` (`fd5_gmem.c:765-778`) emits the same LRZ flush
  again before the color/depth timestamp events.
- `fd5_emit_restore()` (`fd5_emit.c:905-1136`) includes the full A540 fixed
  restore tail that V3.4 intentionally omitted: point min/max macros
  (`0xFFC00010`, `0x8`), the duplicate conservative/BIN controls, streamout
  buffer/flush/offset blocks, layered/unknown registers and the six
  `UNKNOWN_E7C0..E7D9` zero blocks.

V3.5 therefore has the following user-IB event order:

`LRZ_FLUSH(38) at prep -> PC_CCU_INVALIDATE_COLOR(25) -> LRZ_FLUSH(38) at
fini -> PC_CCU_FLUSH_COLOR_TS(29) -> PC_CCU_FLUSH_DEPTH_TS(28) -> Mesa user
pipe fence CACHE_FLUSH_TS(4, no IRQ)`.

The earlier V3.4 `[25,38,29,28,4]` vector is retained as history; V3.4 omitted
the unconditional prep LRZ flush. V3.5 records the correction in
`a5xx-v35-kernel-ring-completion.json` and does not rewrite V3.4 evidence.

## 2. Two fences are real and must not be conflated

### 2.1 Mesa user-space pipe fence (inside the user IB)

`fd_pipe_emit_fence()` (`src/freedreno/drm/freedreno_pipe.c:189-215`) emits
the A5xx form

`CP_EVENT_WRITE count=4 { CACHE_FLUSH_TS, control_ptr_lo, control_ptr_hi, pipe->last_fence }`.

Its flags are `4` (no IRQ bit in the pinned A5xx form). V3.5's final template
slot, currently named `completion_fence` for compatibility with the shared
V3.x decoder, means this Mesa user-pipe fence in V3.5. It writes the
controlled 16-byte marker at offset 8.

### 2.2 Linux kernel ring wrapper (outside the user IB)

Pinned LineageOS `9932c9e3` `drivers/gpu/msm/adreno_ringbuffer.c` wraps the
user IB in the kernel ring:

1. `CP_NOP(1) { KGSL_START_OF_IB_IDENTIFIER = 0x2EADEABE }`
2. `CP_INDIRECT_BUFFER_PFE count=3 { user_ib_lo, user_ib_hi, user_ib_dwords }`
3. `CP_NOP(1) { KGSL_END_OF_IB_IDENTIFIER = 0x2ABEDEAD }`
4. `CP_MEM_WRITE count=3 { ref_wait_ts_lo, ref_wait_ts_hi, ++_seq_cnt }`
5. `CP_EVENT_WRITE count=4 { CACHE_FLUSH_TS | (1<<31), context_eoptimestamp_lo,
   context_eoptimestamp_hi, drawobj->timestamp }`
6. `CP_MEM_WRITE count=3 { rb_eoptimestamp_lo, rb_eoptimestamp_hi,
   rb->timestamp }`

The IRQ bit is on packet 5 only. `a5xx_cp_callback()` (`adreno_a5xx.c:3277-3325`)
reads `ref_wait_ts` for storm detection and schedules the dispatcher; it does
not assert completion. The CPU-visible completion authority is the
context/eoptimestamp word written by packet 5 (or an explicit software retire).
The RB timestamp is a separate ring timestamp, and `_seq_cnt` is a separate
kernel-only sequence. None of these is interchangeable with Mesa's
`pipe->last_fence`.

V3.5 encodes both roles separately: one user-pipe fence in the 631-dword user
IB and one kernel completion event in the 21-dword wrapper. The wrapper model
has exactly one IRQ event and the user IB has none. No third fence is emitted.

## 3. V3.5 vector and controlled resources

- User IB template: 631 dwords, 9 typed relocation slots at
  `[212, 420, 427, 570, 580, 605, 618, 623, 628]`.
- Slot order: target, VS object, FS object, VFD fetch 0/1, index, color flush,
  depth flush, Mesa user-pipe fence. The two DIRECT shader code spans remain
  immutable; a typed slot may not overlap them.
- Layout A stream SHA-256:
  `04305759ee12119652e4f53fca9f80c1676a4a095d187e34bb5555034f3c24b1`.
- Layout B stream SHA-256:
  `1968b240737ae205bfef6fec10d5c56e3ad21112867b9beafa356d6f8feafaf6`.
- Pollution recovery stream: 665 dwords, SHA-256
  `37006d5ca4eea10534f3a98a4029f13b25fda88d992f95e414e109dcadf7c4b0`.
- Both layouts execute the independent CPU reference at 63x37 BGRA8, pitch 320,
  row-tail sentinels intact, frame SHA-256
  `7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a`.

The kernel wrapper uses fixed controlled host-only resources, never an
arbitrary address API:

- user IB mapping `0x000000A234567000` (page sized, guard-aligned);
- kernel memstore mapping `0x0000009123450000` (page sized; valid words at
  offsets 0, 4, 8 for ref-wait, context eop and RB eop).

The wrapper's first frame hash is
`7388908ddbbbe0181585fcb58cec2bf5bc2d4c4b45b1b9cce010fdb8c421195a`
and frame 2 is
`c4bcaf3c5f8b4a4f55ca0ec2799d88d1bf1c069e7da4d369d18897c5b0eeff25`.
A separate raw PM4 reference builder, not `Pm4Encoder` or the V3.5 operation
table, reconstructs packet headers/fields and matches the encoded 21 dwords.

## 4. V1 completion and failure behavior

`KernelCompletion` connects the decoded kernel wrapper to the existing V1
completion state machine:

- `register_decoded()` binds `(generation, drawobj timestamp)` to the decoded
  context/eoptimestamp address and expected value;
- `inject_irq()` records only `irq_observed` (or duplicate/late/quarantined
  diagnostics) and never completes;
- `inject_rptr()` records observations only;
- `inject_context_write()` accepts a writeback only when the decoded address,
  generation and sequence all match; a wrong address returns
  `writeback_address_mismatch` and leaves the fence pending;
- only the matching context writeback completes and releases the registered
  ring range;
- timeout quarantines the range and rejects later writeback as
  `writeback_quarantined`;
- `reopen()` clears bindings and starts a new generation. An old IRQ/writeback
  cannot complete a new same-sequence binding.

The tests use consecutive frames with distinct user/kernel/context/RB
sequences, delayed writeback, duplicate/late IRQ, a wrong-address write,
timeout isolation, and reopen. The fixed 64-dword kernel ring stores two
21-dword wrappers. A third wrapper is refused while both ranges are live, is
still refused after only the first frame completes, and wraps with pad index
42 / skip 21 only after both completions. The last ring word is never written.

## 5. First real empty-submit condition

A real A540 empty submit still cannot be issued from this project state.
A2b.29 proves only the offline `/chosen` ADT slot and DarwinBoot-to-XNU
control flow; its `predecessor_handoff_proven=false` and
`firmware_global_exclusion_proven=false` remain RPM-transport audit gaps, not
evidence for or against GPU ring ownership. They must not be reused as a GPU
submission permission, and they do not establish GPU power, clocks, reset,
SMMU or IRQ routing.

The first GPU hardware condition before an actual empty submit is a single
authoritative GPU/KGSL owner with all of the following proven in the same boot:

1. `adreno_ringbuffer`/KGSL (or the replacement driver) is the only AP writer of
   the selected GPU ring and no firmware/ABL predecessor still consumes it;
2. CX/GX/GFX3D power, root clock, resets and SMMU/IOMMU state are known and
   available under that owner;
3. ring, memstore and IRQ route are mapped and authorized before any WPTR
   publish, with a reversible stop condition.

The earliest verifiable next step is therefore not a V3.5 pixel draw. It is a
bounded, single-owner hardware probe that reads back GPUCC GX/GFX3D
power/clock/reset state and the SMMU/memstore mapping state before and after an
authorized reversible enable attempt. Missing/unknown readback means stop,
never retry. Only after that gate may an offline-tested empty ring submission
be attempted. No hardware pixels or full IR3 execution are claimed here.

## 6. Artifacts and verification

- `tools/a540/a5xx_v35.py`, `tools/a540/a5xx_v35_probe.py`
- `kits/AdrenoPM4/AdrenoA5xxV35.{h,cpp}`, `test_a5xx_v35_host.cpp`
- `tests/a540/test_a5xx_v35.py`
- `tools/a540/evidence/a5xx-v35-kernel-ring-completion.json`
- `tools/a540/evidence/a5xx-host-cpp-core.json` (regenerated with V3.5)
- `scripts/check-adreno-a5xx-host.py`

The V3.5 evidence explicitly keeps `hardware=false`, `pixels=false`,
`gpu_execution_ready=false`, `device_access=false` and
`ir3_execution_claimed=false`.
