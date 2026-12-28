# A540 GPU V3.1: compiled AIR VS/FS and fixed triangle host model

Status: offline host work only. No hardware access, boot image, runtime probe,
Wi-Fi, RPM, SMMU, firmware, or Data changes were made. The committed evidence
is `tools/a540/evidence/20g81-v3-program.json` (compiler/link) and
`tools/a540/evidence/a5xx-v31-host.json` (host draw/reference/negative cases),
and `tools/a540/evidence/a5xx-host-cpp-core.json` (V3.2 fixed-buffer C++
differential under ASan/UBSan). V3.3 extends the same template with controlled
BO layouts and typed relocations; see
`A540-GPU-V33-CONTROLLED-RELOCATIONS.md`.

## 0. V3.2 closure: object addresses and fixed-buffer C++ core

The reported shader-object validation gap is fixed. For the sequence
`0x22220001`, `build_v31_triangle_words` places the six-dword
`SP_VS_OBJ_START` packet at word 151 and `SP_FS_OBJ_START` at word 158.
The decoder now validates both address halves (previously a mutation of word
`index+2` could pass), all three private-memory fields, the 128-byte object
size, 128-byte alignment, fixed owner, and non-alias with every other mapped
range. Independent negatives flip each of the six payload words for both
stages; every mutation is rejected.

The fixed V3.2 resource contract is:

| region | IOVA | size | alignment | GPU access | site |
|---|---:|---:|---:|---|---|
| target | `0x3_00000000` | 11,840 | 64 | read/write | MRT0 |
| vertex | `0x4_00000000` | 36 | 64 | read | VFD fetch 0/1 |
| index | `0x5_00000000` | 6 | 64 | read | 16-bit draw |
| marker/fence | `0x6_00000000` | 16 | 64 | write | `CACHE_FLUSH_TS` |
| VS code | `0x7_00000000` | 128 | 128 | read | `SP_VS_OBJ_START` |
| FS code | `0x7_00001000` | 128 | 128 | read | `SP_FS_OBJ_START` |

Target/vertex/index/marker ownership blocks include their guard pages. The
two shader spaces occupy disjoint 4 KiB ownership pages; their first 128 bytes
hold the exact compiled VS/FS words. Resource aliases, wrong owners, wrong
sizes, wrong alignments and out-of-block data are separate negatives.

Mesa 25.0.7 semantics were rechecked and are kept distinct from the host
model:

- `fd5_emit_shader_obj()` emits `SP_VS/FS_OBJ_START_LO/HI` and the private
  memory words from `so->bo` in both direct and non-direct builds.
- `fd5_emit_shader()` has two distinct load forms: `FD_DBG(DIRECT)` uses
  `CP_LOAD_STATE4` with `SS4_DIRECT` and inline `sz` dwords; normal mode uses
  `SS4_INDIRECT` and `EXT_SRC_ADDR` relocated to `so->bo`.
- Therefore the object address is not interchangeable with the inline load
  source address. Mesa does not prove that hardware ignores the object
  address in direct mode, nor does it prove a universal alias rule. The fixed
  address/alignment/non-alias checks are host-model resource invariants, not a
  hardware conclusion. The inline binary payload and link result are the real
  AIR full-chain evidence.

`kits/AdrenoPM4/AdrenoA5xxV31.{h,cpp}` reuses the existing `AdrenoPM4`
encoder/planner, `FixedPm4Buffer`, `FixedRing`, IOVA-status vocabulary and
`CompletionModel`, and adds a fixed-buffer V3.1 triangle core:

- exact 344-dword command stream and independent decoder (`packet_count=88`,
  unique `register_count=174`, draw packet 86, fence packet 87);
- 512-dword ring: fresh WPTR 344; wrap case starts at WPTR/RPTR 400, emits a
  111-dword NOP pad at index 400, writes the 344-dword stream at index 0,
  leaves index 511 untouched; exact-capacity second allocation and a bounded
  343-dword destination are rejected atomically;
- fixed `ResourceLedger` acquisition/validation/release and generation checks;
  timeout quarantines the first fence without releasing resources; the next
  fence completes and releases its range; release then rejects reuse and old
  generations return `IovaStaleGeneration`;
- says no IR3 CPU execution and no hardware pixel claim: the decoder uses the
  real compiled binary words and state validation, while the pixel path is a
  high-level semantic mirror plus an independently written CPU reference.

The C++ differential in `scripts/check-adreno-a5xx-host.py` matches Python
dword-for-dword for all 344 words, byte-for-byte for the BGRA decoded/reference
frames (SHA-256 `7fd8fa7f...159c04a`), preserves 68 bytes of pitch padding per
row, and checks the `(30,17)` pixel and all negative cases. It builds and runs
under ASan/UBSan with no device path.

## 1. What was built

The fixed target remains the original V3 geometry baseline:

- 63 x 37 pixels, BGRA8 linear, row pitch 320 bytes, size 11,840 bytes;
- vertex stride 12 bytes;
- vertex 0/1/2 at NDC `(-0.75,-0.55)`, `(0.70,-0.35)`, `(-0.05,0.65)`;
- 16-bit indices `[0, 1, 2]`;
- one viewport, depth/stencil/blend disabled, one color attachment.

Two project-authored AIR LLVM files under `tools/a540/shaders/` replace the
old synthesized shader contract for V3.1:

- `v31_attr_vs.ll`: reads `float2` location 0 and `float4` location 1, returns
  `air.position = clip(x,y,0,1)` and a `color` vertex output;
- `v31_interp_fs.ll`: reads the matching smooth perspective `color` varying
  with center sampling and writes `air.render_target 0 0` (`float4`).

`v31_dead_fs.ll` is an intentional negative input: its declared color input is
not read by the body. Mesa/IR3 removes it (`total_in=0`, `varying_in=0`, IR3
compmask 0), and the real stage-link precheck rejects the linked pair with
`slot 32: fragment IR3 input is missing`.

## 2. Real A540 AIR full-chain result

Pinned inputs: Mesa `742a20f48c59e8649533c84c4d49dd95b403f5da` (25.0.7),
Hakios `63fc2b4633bac3af8e57dadab9f5a8d4cb940438`, physical chip ID
`0x05040001`, Freedreno `FD540`, generation 5, AIR triple
`air64-apple-ios16.6.0`.

| field | VS `v31_attr_vs` | FS `v31_interp_fs` |
|---|---:|---:|
| IR3 binary | 32 dwords / 128 B | 32 dwords / 128 B |
| program alignment | 128 B | 128 B |
| `max_reg` / `max_half_reg` | 1 / -1 | 1 / -1 |
| `constlen` (vec4) | 0 | 0 |
| `instrlen` (16-instruction group) | 1 | 1 |
| `total_in` / `varying_in` | 6 / 0 | 4 / 1 |
| input regs | attr0 regid0 mask `0x3`; attr1 regid4 mask `0xf` | varying slot32 regid252 mask `0xf`, `inloc=0`, bary=true; bary system regid0 mask `0x3` |
| output regs | position slot0 regid0; color slot32 regid4 | MRT0 slot4 regid2 |
| binary SHA-256 (LE dwords) | `6cd39280f9596b305c0e80311c1b4dc73a05e210a6382c285debb22eeeec9ece` | `026c60df5accb7a7a02331adf1f069816608de99d49cf1ac8fc3b63b2c73b040` |

The shader pair has no function constants, no resources, and zero constant
vectors. `air2nir` reports no supplied constant values; `fd5_program.c` would
therefore emit `HLSQ_VS/Fs_CONSTLEN=0` and no constant payload for this
contract. The IR3 report's `need_driver_params` flag is not used to invent a
nonzero constant area: the effective driver-parameter payload is zero words.

Real Mesa `ir3_link_shaders()` result (not a synthetic table):

- `called=true`, `max_loc=4`, `cnt=1`, `varmask=[15,0,0,0]`;
- color variable: `slot=32`, `regid=4`, `compmask=0xf`, `loc=0`;
- `clip0_loc=clip1_loc=primid_loc=viewid_loc=255`;
- `strict_inputs_have_vs_output=true`.

`fd5_program.c` then appends the VS position to the linkage using the next
location (loc 4), making the host-model final `cnt=2`, `max_loc=8`. The exact
emitted state reflects that order:

- `SP_VS_OUT[0] = 0x0f000f04` (A=color regid4/mask15, B=position regid0/mask15);
- `SP_VS_VPC_DST[0] = 0x400` (color outloc 0, position outloc 4);
- `SP_PRIMITIVE_CNTL.VSOUT = 2`;
- `VPC_CNTL_0.STRIDE_IN_VPC = 8`;
- `PC_PRIMITIVE_CNTL = 0x408` (stride 8 plus provoking-vertex-last);
- `VPC_VAR_DISABLE = [0xfffffff0, 0xffffffff, 0xffffffff, 0xffffffff]`;
- `VPC_PACK = 0xff04` (`NUMNONPOSVAR=4`, `PSIZELOC=0xff` because no PSIZE);
- smooth interpolation: `VPC_VARYING_INTERP[0..7]` and PS-REPL are all zero.

The fixed program state derived from the pinned source is:

- `HLSQ_VS_CONFIG=0x00000001`, `HLSQ_FS_CONFIG=0x00003f01`
  (`FS.SHADEROBJOFFSET = 64 - 1`);
- `HLSQ_VS_CNTL=0x2`, `HLSQ_FS_CNTL=0x2`;
- `SP_VS_CTRL_REG0=0x806` (no VS VARYING bit; branch stack 0);
- `SP_FS_CTRL_REG0=0x50806` (VARYING bit, BUFFER, fixed `0x40002`);
- `HLSQ_CONTROL_0=0x880`, `CONTROL_1=0x3f`, `CONTROL_2=0xfcfcfcfc`,
  `CONTROL_4=0xfcfcfcfc`;
- `HLSQ_CONTROL_3=0x00fcfc00`: `fd5_program.c` writes the same
  `IJ_PERSP_CENTROID` field twice in the second OR; the source field for
  `IJ_LINEAR_CENTROID` remains zero. The host model records this source-level
  behavior instead of silently correcting it;
- `SP_FS_OUTPUT[0]=2`, `SP_FS_OUTPUT[1..7]=0xfc`;
- `SP_FS_OUTPUT_CNTL=0x1f9f81`, `RB_FS_OUTPUT_CNTL=1`,
  `RB_RENDER_COMPONENTS=0xf`;
- `HLSQ_UPDATE_CNTL=0x020fffff`, `VPC_GS_SIV_CNTL=0xffff`,
  `SP_SP_CNTL=0x10`.

## 3. VFD, channel order, and VPC/FS wiring

The fixed vertex layout and VFD state are:

| attribute | memory offset | VFD format/swap | fetch base/size | VS destination |
|---|---:|---|---|---|
| 0 position | 0 | `VFMT5_32_32_FLOAT`, `WZYX`, FLOAT+UNK30 | `vertex+0`, size 36, stride 12 | regid 0, mask `0x3` (`dest=0x03`) |
| 1 color | 8 | `VFMT5_8_8_8_8_UNORM`, `WZYX`, FLOAT+UNK30 | `vertex+8`, size 28, stride 12 | regid 4, mask `0xf` (`dest=0x4f`) |

Thus the vertex bytes are `f32 x, f32 y, u8 R, u8 G, u8 B, u8 A`. VFD decodes
the color as normalized `R,G,B,A` floats and supplies them to VS location 1;
the VS writes the same vec4 to VPC output regid 4. The FS input is smooth,
center-sampled perspective interpolation at `inloc=0`, and it writes MRT0
regid 2.

The MRT0 format is `RB5_R8G8B8A8_UNORM` with `COLOR_SWAP=WXYZ` for the fixed
BGRA8 target. The raw memory order is therefore `[B,G,R,A]`. At the selected
non-edge pixel `(30,17)` the independent reference gives RGBA
`(93,100,117,255)`, which is the BGRA storage dword `0xff5d6475` (decimal
`4284310645`). Swapping to RGBA8 would produce a different dword and is
rejected by the V3.1 fixed-target check.

## 4. Host-only execution and independent CPU reference

`a5xx_v31.py` builds 344 dwords of deterministic host state for fence
sequence `0x22220001` (SHA-256 of little-endian dwords
`7634d6a3b436622414e9e437a030a7615b4c7940152d2bd30303bf71523b978c`), decodes
it without sharing encoder helpers, validates every VFD/VPC/SP/MRT field
against the compiled variants, and then runs a high-level semantic mirror of
the two audited shaders. The decoder loads the exact 32-dword VS/FS binaries
into two direct `CP_LOAD_STATE4` packets, validates the separate
`SP_VS/FS_OBJ_START` address pairs at packet indices 151/158, and checks both
binary hashes plus the fixed resource ownership/non-alias contract.

The independent reference uses only the fixed constants and a separate
Cramer-form barycentric solve. Both paths use:

- pixel centers `(x+0.5, y+0.5)`;
- viewport `xoff=xscale=31.5`, `yoff=yscale=18.5`, `zoff=zscale=0.5`;
- smooth perspective-correct interpolation with `VS w=1`;
- inclusive edge ownership as a host convention (the selected interior
  samples do not depend on edge ties);
- UNORM quantization `clamp(floor(v*255+0.5),0,255)` as a host-model rule,
  not a hardware qualification.

The two full frames are byte-identical with SHA-256
`7fd8fa7f1811241035be4018f46d87d0751f1a67ccf2b039b61915a91359c04a`.
Selected non-edge samples are:

- `(30,17)`: barycentric `(0.3186166,0.3217141,0.3596693)`, RGBA
  `(93,100,117,255)`, BGRA bytes `[117,100,93,255]`;
- `(31,18)`: RGBA `(84,102,126,255)`;
- `(29,16)`: RGBA `(103,98,108,255)`.

The selected-pixel float difference between the decoded (f32 vertex values)
and constants-only reference is under `1e-6`; quantized RGBA is identical.

Fence completion is independent of pixel mutation: simulated IRQ + RPTR
leaves the fence pending and the target as the sentinel, and only a matching
writeback completes it. Explicit decoded execution is the operation that
writes pixels. This remains a host model; no GPU rendered these bytes.

## 5. Negative coverage

The host evidence includes:

- **channel swap**: BGRA and RGBA dwords differ; an RGBA stream is rejected by
  the fixed BGRA target check;
- **wrong stride**: changing VFD fetch stride to 16 is rejected by decoded
  state validation before execution;
- **partial mask**: changing `SP_VS_OUT` color mask `0xf -> 0x7` is rejected;
- **wrong slot**: moving the linked color varying from slot 32 to 33 is
  rejected;
- **missing/eliminated varying**: the real `v31_dead_fs` compile has
  `total_in=0`, `varying_in=0`, IR3 input compmask 0 and real Mesa link error
  `slot 32: fragment IR3 input is missing`;
- **wrong format**: an RGBA8 MRT stream cannot pass the fixed V3.1 target check;
- **truncated index resource**: shorter bound bytes are rejected before draw
  execution;
- **shader object address/private memory**: flipping either low/high address
  word or any of the three private-memory words in the VS or FS object packet
  is rejected;
- **resource contract**: wrong owner/size/alignment, guard containment,
  mapping alias and released mappings are rejected;
- **draw/fence order**: moving completion ahead of draw or duplicating the
  completion address/sequence is rejected before execution.

## 6. Independent NIR backend reference (not the AIR binary)

To keep the evidence paths separate, `v31_nir_ref.vert.tgsi` and
`v31_nir_ref.frag.tgsi` are compiled through `tgsi_text_translate ->
tgsi_to_nir_noscreen -> IR3 compile/assemble` in the same pinned Mesa tree.
This bypasses the AIR reader deliberately. It validates that the equivalent
minimal stage shapes compile and assemble for A540, but it is **not** expected
to produce identical IR3 bytes because TGSI and AIR lower IO differently:

- reference VS: 256 B, 64 dwords, `max_reg=5`, `instrlen=2`, SHA-256
  `47d82ea1bd25ebe01000990ad3accb75dce8ae8765b70bf23daedd0a8864fbd8`;
- reference FS: 256 B, 34 dwords in the padded binary, `max_reg=3`,
  `instrlen=1`, SHA-256
  `791c6de9c38ed8ebdc6791b95601d1344e41cdd75f81c106f9a03ff514c0a0d7`.

The AIR path remains the authoritative compiled program evidence for V3.1;
the binary match result is recorded as `vs=false`, `fs=false` rather than
hiding the front-end difference.

## 7. Reproduction

The probe script builds the isolated pinned Mesa/Hakios tools in a cache
outside Git. `llvm-as`, a C compiler, bison >= 3, Python 3 and Meson/deps
available through the script are required.

```sh
python3 tools/a540/v3_shader_probe.py \
  --workdir /path/outside/git/a540-work \
  --output /tmp/20g81-v3-program.json

python3 tools/a540/a5xx_v31_probe.py \
  --program-evidence tools/a540/evidence/20g81-v3-program.json \
  --output /tmp/a5xx-v31-host.json

python3 -m unittest discover -s tests/a540 -p "test_a5xx_v31.py" -v
```

The committed evidence contains hashes, binary words for the project-authored
shaders, variant/state metadata, and disassembly; it does not contain Apple or
vendor bitstreams or host cache paths.

## 8. Remaining work for a complete V3 status package

1. Completed in V3.2: the fixed V3.1 state/decoder/CPU-reference contract is
   now a reusable, no-allocation C++ core and is checked differentially against
   Python under ASan/UBSan (`kits/AdrenoPM4/AdrenoA5xxV31.{h,cpp}`).
2. V3.3 now covers controlled BO handle/generation/offset resolution and the
   audited target/VFD/index/VS/FS-object/fence relocations. V3.4 adds a fixed
   549-dword sysmem-style template with encoder-generated typed relocation
   positions and independent packet decoding. The remaining device-facing gap
   is the complete `fd5_emit_state`/`fd5_emit_restore` state, actual code-BO
   placement policy, SMMU/IOVA policy and reviewed completion/IRQ ownership;
   see `A540-GPU-V34-FIXED-SYSMEM-TRIANGLE.md`.
3. Run the shaders through a real A540 execution path (or an independently
   qualified emulator) and compare hardware pixels against the host reference,
   including edge ties and norm-to-unorm rounding.
4. Keep the hardware gate separate: V3.1 still has `hardware=false`,
   `pixels=false` and `gpu_execution_ready=false`; it does not authorize a
   boot image, GPU power-up, firmware load, or device write.