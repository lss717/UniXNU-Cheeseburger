# Host-side A5xx offscreen command-stream and resource-boundary test plan

Status: V0/V1 and the fixed V2 clear are implemented both as independent
Python references in `a5xx_host.py`/`a5xx_offscreen.py` and as reusable
fixed-buffer C++ cores in `kits/AdrenoPM4/AdrenoA5xxHost.{h,cpp}` and
`AdrenoA5xxV2.{h,cpp}`, differentially checked by
`scripts/check-adreno-a5xx-host.py`. The original V3 solid-color host model is
retained unchanged as the synthetic legacy baseline. V3.1 now adds a separate,
compiled-shader host model in `a5xx_v31.py`: project-authored AIR VS/FS are
compiled through pinned Hakios/Mesa 25.0.7, assembled, linked by
`ir3_link_shaders()`, and consumed as exact binary/state evidence before the
host draw is decoded and executed. V3.2 adds the fixed-buffer, no-allocation
C++ V3.1 triangle core in `AdrenoA5xxV31.{h,cpp}` and differentially checks all
344 dwords plus the BGRA frame against the Python vector. V3.3 adds controlled
six-buffer handle/generation/offset layouts and seven typed PM4 relocations in
`a5xx_v33.py` and `AdrenoA5xxV33.{h,cpp}`, with two deterministic layouts,
page/guard checks, atomic preflight, 64-bit carry/overflow cases and the V3.2
inline shader bytes kept immutable. V3.4 adds the fixed 549-dword sysmem-style
triangle template and encoder-generated typed relocation positions in
`a5xx_v34.py` / `AdrenoA5xxV34.{h,cpp}`; it retains the V3.3 vector and avoids
absolute packet/dword relocation literals. V3.5 adds `a5xx_v35.py` /
`AdrenoA5xxV35.{h,cpp}`: the complete fixed A540 restore, the unconditional
sysmem-prep LRZ flush, the 21-dword LineageOS kernel-ring wrapper, and an
address-checked bridge to the V1 completion model. The V3.4 vector remains
unchanged. The exact fixed subset and missing context/state list are in
[A540-GPU-V34-FIXED-SYSMEM-TRIANGLE.md](A540-GPU-V34-FIXED-SYSMEM-TRIANGLE.md)
and [A540-GPU-V35-SUBMISSION-COMPLETION.md](A540-GPU-V35-SUBMISSION-COMPLETION.md).
It remains a host model: there is no hardware pixel claim, no IR3 CPU execution
claim, and no complete device submit stream. These tests run on the host without opening `/dev`, mapping MMIO,
issuing DRM ioctls, loading firmware, voting RPM, creating a Metal device, or
submitting work to a phone.

## 1. Purpose and boundary

The unit under test is a pure host model of the A540 command encoder and
resource table. It has no hardware-backed success path. Hardware qualification
starts only after this host contract passes and after separate authorization.

The model has four replaceable seams:

1. `Pm4Encoder`: writes little-endian 32-bit packets and validates packet type,
   opcode, and payload length.
2. `RingAllocator`: reserves packet extents in a fixed-size ring, inserts NOPs,
   and computes WPTR/RPTR in dwords.
3. `IovaAllocator`: assigns aligned IOVAs from a fixed window and maintains
   `(base, size, generation, mapping)` records.
4. `CompletionModel`: consumes only modeled fence interrupts and tracks
   completed sequence numbers; it never reads an interrupt controller.

The production A5xx encoder will later be checked against the same golden
vectors, so the tests do not encode device state or reuse a binary-only oracle.

## 2. Pinned inputs

Every vector records these inputs in JSON metadata:

- physical chip ID `0x05040001`, Freedreno name `FD540`, generation `5`
- ring `size_dwords` and starting IOVA/base offset
- resource table with `base`, `size`, alignment, read/write flags, and guard
  pages
- shader binary hashes produced by the offline AIR/IR3 probe
- deterministic scheduler seed and the expected sequence of packet indices
- Mesa 25.0.7 plus the repository's A5xx patch hash

No proprietary shader or firmware bytes are stored in the host-repository
fixtures. Tests use small synthetic shaders or hashes of locally supplied
binary inputs.

## 3. Fixed command-stream vectors

### V0: encoder and ring framing

- Encode a fixed packet sequence using NOP and register-write packets.
- Assert that each packet has a legal type/opcode/length and cannot cross the
  ring end.
- Force the ring tail to within one packet of the end and require the allocator
  to reserve a NOP pad before wrapping.
- Assert `WPTR = (start + emitted_dwords) % ring_dwords` and that the reserved
  tail word is never written.
- Snapshot the exact dword list and SHA-256; repeated runs must be byte-identical.

### V1: marker-only submission

- One shader-less submission writes a known fence sequence to a 64-byte marker
  buffer at a fixed IOVA, followed by the fixed completion packet sequence.
- Host golden expectations: packet count, ring WPTR, marker IOVA, fence ID, and
  `completion_count=1`.
- Simulated completion before interrupt delivery must still produce exactly one
  completed fence.

### V2: clear-only A5xx offscreen job

- Fixed 256x256 RGBA8 linear color target, row pitch 1024 bytes, no depth,
  one color attachment, no MSAA, fixed viewport/scissor.
- Resource table contains target, 4 KiB guard page before, and 4 KiB guard page
  after. The valid range is exactly 256 KiB.
- Compare the emitted command stream against a reviewed golden snapshot
  generated from the pinned Freedreno A5xx state layout. Golden data is stored as
  dwords plus a provenance hash, not as a black-box capture.
- Simulated fence completion produces a CPU-visible expected clear pattern; no
  hardware or syscall is involved.

### V3: fixed triangle with a synthetic shader

- Fixed vertex/index buffers, 16-bit indices, one viewport, depth disabled,
  scissor equal to the render target, fixed blend state.
- Shader binaries are the already qualified host outputs; only their hashes and
  sizes enter the golden JSON.
- Submission sequence: wait for previous fence, encode state/draw/end, flush
  marker, wait for fence, retire resources.
- Assert deterministic packet dwords, fence order, resource lifetime, and
  generated CPU reference pixels. Pixel comparison is a host model check only,
  not an A540 hardware pixel claim.

### C++ reusable core status

`AdrenoA5xxHost.{h,cpp}` reuses `AdrenoPM4Type4`/`AdrenoPM4Type7`/`AdrenoPM4Plan`
from the kit and adds only the host-model pieces required by V0/V1:

- fixed 16-dword ring (`0xA5A5A5A5` fill, never-writable index 15);
- fixed 64-bit model apertures (low `0x1_0000_0000+0x22000`, top window ending
  at `2^64`) with guard-aware allocation and generations;
- fixed marker IOVA `0x0000000200001000` and fence `0x12345678`;
- fixed-array completion state with writeback authority, IRQ/RPTR
  observability, timeout quarantine, sequence wrap, and reopened generations.

There is no heap allocation, arbitrary physical-address submission API, user
submission API, or device dependency in this core.  The differential checker
runs it under ASan/UBSan and compares exact words, ring boundaries, IOVA
boundaries and completion results against the existing Python vectors.

`AdrenoA5xxV2.{h,cpp}` extends the same fixed shape for the two reviewed V2
clear cases only.  It uses an independent 64-dword command buffer/ring, a
262144-byte maximum target frame, fixed case bases and fixed target/blit/marker
ranges.  Its builder accepts only the `ClearCase` enum, never caller-supplied
addresses.  It validates target/blit/marker range containment, 64-byte
alignment, writability, guard separation and pairwise non-overlap, decodes the
result with `AdrenoPM4Plan`, applies the decoded clear to a sentinel frame and
compares byte-for-byte with an independent CPU reference.  The original V3
solid-color baseline is retained for regression only. V3.1 supplies the
compiled AIR/IR3 shader and state pair, and V3.2 promotes that fixed contract
into `AdrenoA5xxV31.{h,cpp}` with independent decoding, resource-ledger checks,
ring wrap/timeout isolation and Python differential comparison. V3.3 adds
`AdrenoA5xxV33.{h,cpp}` for controlled BO layout and typed relocation over the
same 344-dword template; V3.4 adds a 549-dword fixed single-target/single-sample
sysmem-style template with encoder-generated relocation positions and an
independent packet decoder. It still does not promote the hardware gate. A
complete device-facing submission remains future work; the concrete missing
`fd5_emit_state`/`fd5_emit_restore` groups are listed in
[A540-GPU-V33-CONTROLLED-RELOCATIONS.md](A540-GPU-V33-CONTROLLED-RELOCATIONS.md)
and the qualified V3.4 subset boundary is in
[A540-GPU-V34-FIXED-SYSMEM-TRIANGLE.md](A540-GPU-V34-FIXED-SYSMEM-TRIANGLE.md).

### V3.1 compiled-shader host status

`tools/a540/shaders/v31_attr_vs.ll` and `v31_interp_fs.ll` are project-authored
minimal A540 AIR shaders.  They take a `float2` position at vertex location 0
and a normalized `float4` color at location 1, output `clip(x,y,0,1)` and the
smooth color varying, and return MRT0 from the fragment stage.  The pinned AIR
full chain reports:

- VS: regid 0 position + regid 4 color, `max_reg=1`, `constlen=0`,
  `instrlen=1`, 128-byte/32-dword binary.
- FS: regid 2 MRT0 output, full-width barycentric input at `inloc=0`,
  `max_reg=1`, `constlen=0`, `instrlen=1`, 128-byte/32-dword binary.
- Mesa link: `max_loc=4`, `cnt=1`, `varmask=[15,0,0,0]`, color at loc 0.
- The actual binaries and state are checked by `v3_shader_probe.py` and
  `a5xx_v31.py`; `a5xx_v31.py` emits the VFD/VPC/SP/RB state, decodes the
  stream independently, rejects wrong stride/mask/slot/format and a real
  compiler-eliminated input, and compares its decoded result byte-for-byte
  against a constants-only CPU reference.

V3.2 fixes the shader-object address checks and implements the fixed-buffer C++
core in `AdrenoA5xxV31.{h,cpp}` / `test_a5xx_v31_host.cpp`. The C++ core uses a
512-dword ring, fixed target/vertex/index/marker/VS/FS ownership ranges, an
exact 344-dword stream, and the real compiled shader words. It matches Python
dword-for-dword and byte-for-byte for the BGRA frame under ASan/UBSan. The
evidence remains host-only: hardware pixels, a full A5xx device submit
context, and the XNU/KGSL route remain unimplemented. V3.3 extends the fixed
core with controlled BO/relocation tests and preserves the 344-dword V3.2
stream as its immutable template. The old V3 `gpu_executable=false` flag is
untouched and is not silently promoted.

### V2 clear host-core status

`AdrenoA5xxV2.{h,cpp}` carries the two reviewed V2 clear cases:

- `clear_256x256_rgba8_linear`: 54 dwords, digest
  `3643faafd26850391ef5a684170d963e4c8ea0aee415c72d82405349a4f4e8fd`;
- `clear_63x37_noncompact_bgra8`: 54 dwords, digest
  `2932ddad7452eb42f8780745db5d091125b10d7a77ec83660ac8b3a033d61f8b`.

The target, blit and marker are three separately validated fixed ranges.  The
ring is independently bounded at 64 dwords, so the 54-dword stream fits only
at an allowed position; wrap, exact capacity and insufficient-space refusal
remain atomic and index 63 is never written.  A V2 fence is pending before its
matching writeback; timeout quarantines the range and isolates the next fence.

The Mesa 25.0.7 audit pins `fd5_emit.c`, `fd5_draw.c`, `fd5_gmem.c`,
`fd5_format.c`, `a5xx.xml` and `adreno_pm4.xml`.  The host golden deliberately
differs from Mesa in three ways: it adds IRQ and stores the fence value in the
`CACHE_FLUSH_TS` packet (Mesa `fd5_event_write` uses flags 4 and value 0), it
omits Mesa's `emit_marker5` wrappers around the BLIT event, and it uses a
reduced target/clear prologue rather than the full `fd5_clear` state stream.
These are host-model conventions, not an A5xx hardware command claim.

## 4. Resource-boundary cases

The following cases are table-driven and must all fail before any command is
emitted unless explicitly marked valid:

- `size == 0`, `size > max_buffer_bytes`, unaligned base for the resource class
- `offset + size` arithmetic overflow at 32-bit and 64-bit boundaries
- object crossing the end of the IOVA window
- address overlapping either guard page or wrapping onto a second object
- two live allocations sharing a range or aliasing with different owners
- a stale generation used after free/reallocation
- resource used in a submission after its mapping was unmapped
- buffer count, descriptor count, binding index, or offset beyond the bounded
  table (reject rather than truncate)
- command packet length causing ring overflow or a payload crossing the ring
  wrap point

Guard-page tests must assert both the exact accepted range and every rejected
boundary (`base-1`, `base+size`, `base+size+1`, and end-of-window).

## 5. Fence, timeout, and interrupt state machine

Use a deterministic state machine with an explicit event queue. The following
events must produce identical results regardless of delivery timing:

- normal advance, interrupt, and completion for fence `N`
- interrupt delivered twice for one completion (second is ignored)
- late interrupt for stale fence `N-1` after `N` completed (ignored, no state
  change)
- completion observed before interrupt delivery (idempotent)
- timeout for `N` while a stale interrupt for `N-1` arrives (stale is ignored)
- timeout followed by late completion for `N`: quarantine `N`, never recycle
  its ring range or buffers until explicit recovery

Assertions: monotonic `last_completed`, at most one completion per fence,
`timed_out` cannot transition back to success, and no buffer reference count
drops below zero.

## 6. Reset and recovery contract

The host model exposes `request_timeout`, `reset_in_progress`, and
`recovery_required` states. A timed-out ring segment remains quarantined. Reset
clears only modeled ring state, allocations, and pending fences; it must not
pretend to reset SMMU, firmware, or clocks. Reopening a queue starts at a new
sequence epoch so an old interrupt cannot complete a new submission.

## 7. Fixed test harness and output

Each host vector writes:

- `vector_id`, `seed`, and input hashes
- encoded packet count, dword count, and `sha256(command_stream)`
- final WPTR/RPTR, fence state, allocation count, and checks
- expected-versus-actual JSON diff on failure

The test process returns nonzero on any mismatch and writes no device access
logs. A test that cannot prove all four seams are pure host code must be
rejected rather than skipped silently.

## 8. Stage exit criteria

Host work may advance to a hardware-probe design only when all V0-V3 vectors,
resource boundaries, and fence/timeout cases pass, the command stream digest is
reviewed, and the CPU/GPU safety gates in `CHEESEBURGER-A540-METAL-PLAN.md` are
rechecked. Passing these tests does not authorize writing Data, touching RPM,
mapping SMMU/GPU registers, loading firmware, or enabling the system GPU.
